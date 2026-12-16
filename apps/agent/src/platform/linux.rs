use super::{DesktopStatus, PlatformEvent};
use futures_lite::StreamExt;
use inputshare_core::{
    InterfaceKind, NetAddr, NetInterface, NetRoute, NetworkSnapshot, normalize_ip,
};
use rustix::process::getuid;
use rustix::time::{ClockId, clock_gettime};
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zbus::MatchRule;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

pub fn boottime_ms() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

fn mask_to_prefix(mask: IpAddr) -> u8 {
    match normalize_ip(mask) {
        IpAddr::V4(v4) => u32::from(v4).leading_ones() as u8,
        IpAddr::V6(v6) => u128::from(v6).leading_ones() as u8,
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn classify_interface(name: &str) -> (InterfaceKind, bool) {
    let sys = Path::new("/sys/class/net").join(name);
    let flags = read_trimmed(&sys.join("flags"))
        .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    let if_type = read_trimmed(&sys.join("type"))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let operstate = read_trimmed(&sys.join("operstate")).unwrap_or_default();
    let is_up = (flags & libc::IFF_UP as u32) != 0
        && ((flags & libc::IFF_RUNNING as u32) != 0 || operstate == "up");

    if (flags & libc::IFF_LOOPBACK as u32) != 0 || if_type == 772 || name == "lo" {
        return (InterfaceKind::Loopback, is_up);
    }

    let uevent = read_trimmed(&sys.join("uevent")).unwrap_or_default();
    let has_tun_flags = sys.join("tun_flags").exists();
    if has_tun_flags
        || if_type == 65534
        || (flags & libc::IFF_POINTOPOINT as u32) != 0
        || uevent
            .lines()
            .any(|l| l == "DEVTYPE=tun" || l == "DEVTYPE=wireguard")
        || name.starts_with("tailscale")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("wg")
        || name.starts_with("utun")
        || name.starts_with("ppp")
    {
        return (InterfaceKind::Tunnel, is_up);
    }

    if sys.join("wireless").exists() || uevent.lines().any(|l| l == "DEVTYPE=wlan") {
        return (InterfaceKind::Wifi, is_up);
    }

    let virtual_prefix = [
        "docker", "virbr", "veth", "podman", "cni", "lxc", "vboxnet", "vmnet", "br-",
    ]
    .iter()
    .any(|p| name.starts_with(p));
    if virtual_prefix || (sys.join("bridge").exists() && !sys.join("device").exists()) {
        return (InterfaceKind::Virtual, is_up);
    }

    if if_type == 1 && (sys.join("device").exists() || !sys.exists()) {
        return (InterfaceKind::Ethernet, is_up);
    }

    (InterfaceKind::Other, is_up)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RouteDumpReq {
    nlh: libc::nlmsghdr,
    rtm: RtMsg,
}

fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

fn parse_rtnetlink_routes(buf: &[u8], out: &mut Vec<NetRoute>) -> bool {
    let mut offset = 0usize;
    let hdr_len = size_of::<libc::nlmsghdr>();
    let rtm_len = size_of::<RtMsg>();
    let rta_len = size_of::<libc::rtattr>();

    while offset + hdr_len <= buf.len() {
        let nlh =
            unsafe { std::ptr::read_unaligned(buf[offset..].as_ptr().cast::<libc::nlmsghdr>()) };
        let msg_len = nlh.nlmsg_len as usize;
        if msg_len < hdr_len || offset + msg_len > buf.len() {
            break;
        }
        if nlh.nlmsg_type == libc::NLMSG_DONE as u16 {
            return true;
        }
        if nlh.nlmsg_type == libc::NLMSG_ERROR as u16 {
            return true;
        }
        if nlh.nlmsg_type == libc::RTM_NEWROUTE && msg_len >= hdr_len + rtm_len {
            let rtm = unsafe {
                std::ptr::read_unaligned(buf[offset + hdr_len..].as_ptr().cast::<RtMsg>())
            };
            if rtm.rtm_type == libc::RTN_UNICAST {
                let mut table = u32::from(rtm.rtm_table);
                let mut oif: Option<u32> = None;
                let mut dst: Option<IpAddr> = None;
                let mut gateway: Option<IpAddr> = None;
                let mut attr_off = offset + hdr_len + nl_align(rtm_len);
                let msg_end = offset + msg_len;
                while attr_off + rta_len <= msg_end {
                    let rta = unsafe {
                        std::ptr::read_unaligned(buf[attr_off..].as_ptr().cast::<libc::rtattr>())
                    };
                    let alen = rta.rta_len as usize;
                    if alen < rta_len || attr_off + alen > msg_end {
                        break;
                    }
                    let payload = &buf[attr_off + rta_len..attr_off + alen];
                    match rta.rta_type {
                        libc::RTA_OIF if payload.len() == 4 => {
                            oif = Some(u32::from_ne_bytes(payload.try_into().unwrap()));
                        }
                        libc::RTA_TABLE if payload.len() == 4 => {
                            table = u32::from_ne_bytes(payload.try_into().unwrap());
                        }
                        libc::RTA_DST => {
                            if rtm.rtm_family == libc::AF_INET as u8 && payload.len() == 4 {
                                let octets: [u8; 4] = payload.try_into().unwrap();
                                dst = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                            } else if rtm.rtm_family == libc::AF_INET6 as u8 && payload.len() == 16
                            {
                                let octets: [u8; 16] = payload.try_into().unwrap();
                                dst = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                            }
                        }
                        libc::RTA_GATEWAY => {
                            if rtm.rtm_family == libc::AF_INET as u8 && payload.len() == 4 {
                                let octets: [u8; 4] = payload.try_into().unwrap();
                                gateway = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                            } else if rtm.rtm_family == libc::AF_INET6 as u8 && payload.len() == 16
                            {
                                let octets: [u8; 16] = payload.try_into().unwrap();
                                gateway = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                            }
                        }
                        _ => {}
                    }
                    attr_off += nl_align(alen);
                }
                if table != libc::RT_TABLE_LOCAL as u32
                    && let Some(iface_index) = oif
                {
                    let destination = dst.unwrap_or(if rtm.rtm_family == libc::AF_INET6 as u8 {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    });
                    out.push(NetRoute {
                        iface_index,
                        destination,
                        prefix_len: rtm.rtm_dst_len,
                        gateway,
                    });
                }
            }
        }
        offset += nl_align(msg_len);
    }
    false
}

fn dump_routes_family(family: u8, seq: u32) -> Vec<NetRoute> {
    let mut routes = Vec::new();
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return routes;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let tv = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        return routes;
    }
    let mut req: RouteDumpReq = unsafe { std::mem::zeroed() };
    req.nlh.nlmsg_len = size_of::<RouteDumpReq>() as u32;
    req.nlh.nlmsg_type = libc::RTM_GETROUTE;
    req.nlh.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    req.nlh.nlmsg_seq = seq;
    req.rtm.rtm_family = family;
    req.rtm.rtm_table = libc::RT_TABLE_UNSPEC;

    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            (&raw const req).cast(),
            size_of::<RouteDumpReq>(),
            0,
        )
    };
    if sent < 0 {
        return routes;
    }
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            break;
        }
        if parse_rtnetlink_routes(&buf[..n as usize], &mut routes) {
            break;
        }
    }
    routes
}

pub fn network_snapshot() -> NetworkSnapshot {
    let mut by_index: BTreeMap<u32, NetInterface> = BTreeMap::new();
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        let index = iface.index.unwrap_or_else(|| {
            let Ok(cstr) = std::ffi::CString::new(iface.name.as_str()) else {
                return 0;
            };
            unsafe { libc::if_nametoindex(cstr.as_ptr()) }
        });
        if index == 0 {
            continue;
        }
        let (kind, up) = classify_interface(&iface.name);
        let entry = by_index.entry(index).or_insert_with(|| NetInterface {
            index,
            name: iface.name.clone(),
            kind,
            up,
            addrs: Vec::new(),
        });
        let ip = normalize_ip(iface.ip());
        let prefix_len = match &iface.addr {
            if_addrs::IfAddr::V4(v4) => mask_to_prefix(IpAddr::V4(v4.netmask)),
            if_addrs::IfAddr::V6(v6) => mask_to_prefix(IpAddr::V6(v6.netmask)),
        };
        let addr = NetAddr { ip, prefix_len };
        if !entry.addrs.contains(&addr) {
            entry.addrs.push(addr);
        }
    }
    let mut routes = dump_routes_family(libc::AF_INET as u8, 1);
    routes.extend(dump_routes_family(libc::AF_INET6 as u8, 2));
    NetworkSnapshot {
        interfaces: by_index.into_values().collect(),
        routes,
    }
}

async fn get_prop<T: TryFrom<OwnedValue>>(
    conn: &zbus::Connection,
    path: &str,
    iface: &str,
    prop: &str,
) -> Option<T> {
    let reply = conn
        .call_method(
            Some("org.freedesktop.login1"),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(iface, prop),
        )
        .await
        .ok()?;
    let val: OwnedValue = reply.body().deserialize().ok()?;
    T::try_from(val).ok()
}

async fn query_desktop_status(conn: &zbus::Connection) -> DesktopStatus {
    let uid = getuid().as_raw();
    let sleeping = get_prop::<bool>(
        conn,
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "PreparingForSleep",
    )
    .await
    .unwrap_or(false);

    let mut candidate: Option<(String, OwnedObjectPath)> = None;
    if let Ok(reply) = conn
        .call_method(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "GetUser",
            &(uid,),
        )
        .await
        && let Ok(user_path) = reply.body().deserialize::<OwnedObjectPath>()
        && let Some((id, path)) = get_prop::<(String, OwnedObjectPath)>(
            conn,
            user_path.as_str(),
            "org.freedesktop.login1.User",
            "Display",
        )
        .await
        && !id.is_empty()
    {
        candidate = Some((id, path));
    }

    if candidate.is_none()
        && let Ok(reply) = conn
            .call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                "ListSessions",
                &(),
            )
            .await
        && let Ok(sessions) = reply
            .body()
            .deserialize::<Vec<(String, u32, String, String, OwnedObjectPath)>>()
    {
        for (id, sess_uid, _user, _seat, path) in sessions {
            if sess_uid != uid {
                continue;
            }
            let typ = get_prop::<String>(
                conn,
                path.as_str(),
                "org.freedesktop.login1.Session",
                "Type",
            )
            .await
            .unwrap_or_default();
            let remote = get_prop::<bool>(
                conn,
                path.as_str(),
                "org.freedesktop.login1.Session",
                "Remote",
            )
            .await
            .unwrap_or(true);
            let active = get_prop::<bool>(
                conn,
                path.as_str(),
                "org.freedesktop.login1.Session",
                "Active",
            )
            .await
            .unwrap_or(false);
            if !remote && (typ == "wayland" || typ == "x11") {
                candidate = Some((id, path));
                if active {
                    break;
                }
            }
        }
    }

    let Some((session_id, path)) = candidate else {
        return DesktopStatus {
            active_unlocked: false,
            sleeping,
            locked: false,
            display_off: false,
            can_receive: false,
            session_key: format!("{uid}:none"),
        };
    };

    let typ = get_prop::<String>(
        conn,
        path.as_str(),
        "org.freedesktop.login1.Session",
        "Type",
    )
    .await
    .unwrap_or_default();
    let remote = get_prop::<bool>(
        conn,
        path.as_str(),
        "org.freedesktop.login1.Session",
        "Remote",
    )
    .await
    .unwrap_or(true);
    let active = get_prop::<bool>(
        conn,
        path.as_str(),
        "org.freedesktop.login1.Session",
        "Active",
    )
    .await
    .unwrap_or(false);
    let locked = get_prop::<bool>(
        conn,
        path.as_str(),
        "org.freedesktop.login1.Session",
        "LockedHint",
    )
    .await
    .unwrap_or(true);
    let state = get_prop::<String>(
        conn,
        path.as_str(),
        "org.freedesktop.login1.Session",
        "State",
    )
    .await
    .unwrap_or_default();
    let seat = get_prop::<(String, OwnedObjectPath)>(
        conn,
        path.as_str(),
        "org.freedesktop.login1.Session",
        "Seat",
    )
    .await
    .map(|(s, _)| s)
    .unwrap_or_default();

    let graphical_local = !remote && (typ == "wayland" || typ == "x11");
    let active_unlocked = !sleeping && graphical_local && active && !locked && state == "active";
    DesktopStatus {
        active_unlocked,
        sleeping,
        locked,
        display_off: false,
        can_receive: active_unlocked && seat == "seat0",
        session_key: format!("{uid}:{session_id}"),
    }
}

async fn run_logind_monitor(tx: mpsc::Sender<PlatformEvent>, shared: Arc<Mutex<DesktopStatus>>) {
    loop {
        let Ok(conn) = zbus::Connection::system().await else {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        };
        let status = query_desktop_status(&conn).await;
        {
            let mut guard = shared.lock().unwrap();
            if *guard != status {
                *guard = status.clone();
                let _ = tx.try_send(PlatformEvent::Session(status));
            }
        }
        let Ok(rule) = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.login1")
            .map(|b| b.build())
        else {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        };
        let Ok(mut stream) = zbus::MessageStream::for_match_rule(rule, &conn, Some(64)).await
        else {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        };
        while let Some(item) = stream.next().await {
            let Ok(msg) = item else {
                break;
            };
            let header = msg.header();
            if header
                .member()
                .is_some_and(|m| m.as_str() == "PrepareForSleep")
                && let Ok(sleeping) = msg.body().deserialize::<bool>()
            {
                let _ = tx.send(PlatformEvent::PrepareForSleep(sleeping)).await;
            }
            let status = query_desktop_status(&conn).await;
            let changed = {
                let mut guard = shared.lock().unwrap();
                if *guard != status {
                    *guard = status.clone();
                    true
                } else {
                    false
                }
            };
            if changed {
                let _ = tx.send(PlatformEvent::Session(status)).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn run_netlink_monitor(tx: mpsc::Sender<PlatformEvent>) {
    loop {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE) as u32;
        if unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } < 0
        {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        #[allow(deprecated)]
        let Ok(async_fd) = AsyncFd::new(owned) else {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        };
        let mut buf = [0u8; 8192];
        loop {
            let Ok(mut guard) = async_fd.readable().await else {
                break;
            };
            let mut saw_any = false;
            loop {
                let n = unsafe {
                    libc::recv(
                        guard.get_inner().as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                    )
                };
                if n > 0 {
                    saw_any = true;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                    }
                    break;
                }
            }
            if saw_any && tx.try_send(PlatformEvent::NetworkChanged).is_err() {
                // Coalesce if channel already has pending NetworkChanged.
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub struct Watcher {
    rx: mpsc::Receiver<PlatformEvent>,
    desktop: Arc<Mutex<DesktopStatus>>,
    _tasks: JoinSet<()>,
}

impl Watcher {
    pub async fn start() -> Self {
        let initial = match tokio::time::timeout(Duration::from_millis(500), async {
            let conn = zbus::Connection::system().await.ok()?;
            Some(query_desktop_status(&conn).await)
        })
        .await
        {
            Ok(Some(status)) => status,
            _ => DesktopStatus::default(),
        };
        let desktop = Arc::new(Mutex::new(initial));
        let (tx, rx) = mpsc::channel(64);
        let mut tasks = JoinSet::new();
        tasks.spawn(run_logind_monitor(tx.clone(), desktop.clone()));
        tasks.spawn(run_netlink_monitor(tx));
        Self {
            rx,
            desktop,
            _tasks: tasks,
        }
    }

    pub async fn next(&mut self) -> PlatformEvent {
        match self.rx.recv().await {
            Some(ev) => ev,
            None => std::future::pending().await,
        }
    }

    pub fn desktop_status(&self) -> DesktopStatus {
        self.desktop.lock().unwrap().clone()
    }

    pub async fn refresh_desktop(&mut self) -> DesktopStatus {
        if let Ok(Ok(conn)) =
            tokio::time::timeout(Duration::from_millis(400), zbus::Connection::system()).await
        {
            let status = query_desktop_status(&conn).await;
            *self.desktop.lock().unwrap() = status.clone();
            return status;
        }
        self.desktop_status()
    }

    pub fn network_snapshot(&self) -> NetworkSnapshot {
        network_snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rtnetlink_unicast_and_gateway_routes() {
        let mut msg = Vec::new();
        let rtm = RtMsg {
            rtm_family: libc::AF_INET as u8,
            rtm_dst_len: 24,
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: libc::RT_TABLE_MAIN,
            rtm_protocol: 2,
            rtm_scope: 253,
            rtm_type: libc::RTN_UNICAST,
            rtm_flags: 0,
        };
        let attr1_len = size_of::<libc::rtattr>() + 4;
        let attr2_len = size_of::<libc::rtattr>() + 4;
        let total = size_of::<libc::nlmsghdr>()
            + nl_align(size_of::<RtMsg>())
            + nl_align(attr1_len)
            + nl_align(attr2_len);
        let nlh = libc::nlmsghdr {
            nlmsg_len: total as u32,
            nlmsg_type: libc::RTM_NEWROUTE,
            nlmsg_flags: 0,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };
        unsafe {
            msg.extend_from_slice(std::slice::from_raw_parts(
                (&raw const nlh).cast(),
                size_of::<libc::nlmsghdr>(),
            ));
            msg.extend_from_slice(std::slice::from_raw_parts(
                (&raw const rtm).cast(),
                size_of::<RtMsg>(),
            ));
        }
        msg.resize(
            size_of::<libc::nlmsghdr>() + nl_align(size_of::<RtMsg>()),
            0,
        );
        let rta_oif = libc::rtattr {
            rta_len: attr1_len as u16,
            rta_type: libc::RTA_OIF,
        };
        unsafe {
            msg.extend_from_slice(std::slice::from_raw_parts(
                (&raw const rta_oif).cast(),
                size_of::<libc::rtattr>(),
            ));
        }
        msg.extend_from_slice(&3u32.to_ne_bytes());
        let rta_dst = libc::rtattr {
            rta_len: attr2_len as u16,
            rta_type: libc::RTA_DST,
        };
        unsafe {
            msg.extend_from_slice(std::slice::from_raw_parts(
                (&raw const rta_dst).cast(),
                size_of::<libc::rtattr>(),
            ));
        }
        msg.extend_from_slice(&[192, 168, 1, 0]);
        let mut out = Vec::new();
        assert!(!parse_rtnetlink_routes(&msg, &mut out));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].iface_index, 3);
        assert_eq!(
            out[0].destination,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))
        );
        assert_eq!(out[0].prefix_len, 24);
        assert_eq!(out[0].gateway, None);
    }
}
