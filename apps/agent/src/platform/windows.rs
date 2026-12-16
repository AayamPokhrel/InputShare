use super::{DesktopStatus, PlatformEvent};
use inputshare_core::{
    InterfaceKind, NetAddr, NetInterface, NetRoute, NetworkSnapshot, normalize_ip,
};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE, HWND, LPARAM, LRESULT, WPARAM,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, FreeMibTable, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
    GetIpForwardTable2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{
    POWERBROADCAST_SETTING, RegisterPowerSettingNotification, UnregisterPowerSettingNotification,
};
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, ProcessIdToSessionId, WTS_CONNECTSTATE_CLASS,
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSConnectState, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSINFOEXW, WTSQuerySessionInformationW,
    WTSRegisterSessionNotification, WTSSessionInfoEx, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_READOBJECTS, GetProcessWindowStation, GetThreadDesktop,
    GetUserObjectInformationW, OpenInputDesktop, UOI_NAME,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::SystemServices::GUID_SESSION_DISPLAY_STATUS;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenProcessToken,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CREATESTRUCTW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, MSG, PBT_APMRESUMEAUTOMATIC,
    PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, PBT_POWERSETTINGCHANGE, PostMessageW, RegisterClassExW,
    SM_REMOTESESSION, SetWindowLongPtrW, TranslateMessage, WM_NCCREATE, WM_POWERBROADCAST, WM_QUIT,
    WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
    WTS_CONSOLE_CONNECT, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_CONNECT, WTS_REMOTE_DISCONNECT,
    WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
};

pub fn boottime_ms() -> u64 {
    unsafe { GetTickCount64() }
}

unsafe fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 && len < 512 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn current_user_sid() -> String {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return "unknown".into();
    }
    let mut size = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size) };
    if size == 0 || size > 65536 {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(token) };
        return "unknown".into();
    }
    let mut buf = vec![0u8; size as usize];
    let ok =
        unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut size) };
    unsafe { windows_sys::Win32::Foundation::CloseHandle(token) };
    if ok == 0 {
        return "unknown".into();
    }
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let mut str_ptr = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut str_ptr) } == 0 || str_ptr.is_null() {
        return "unknown".into();
    }
    let sid = unsafe { wide_to_string(str_ptr) };
    unsafe { LocalFree(str_ptr.cast()) };
    sid
}

fn object_is_named(obj: HANDLE, expected: &str) -> bool {
    if obj.is_null() {
        return false;
    }
    let mut buf = [0u16; 256];
    let mut bytes = 0u32;
    let ok = unsafe {
        GetUserObjectInformationW(
            obj,
            UOI_NAME,
            buf.as_mut_ptr().cast(),
            (buf.len() * 2) as u32,
            &mut bytes,
        )
    };
    if ok == 0 {
        return false;
    }
    let len = (bytes as usize / 2).min(buf.len());
    let name = String::from_utf16_lossy(&buf[..len]);
    name.trim_end_matches('\0').eq_ignore_ascii_case(expected)
}

fn input_desktop_is_default() -> bool {
    let desktop = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if desktop.is_null() {
        return false;
    }
    let ok = object_is_named(desktop, "Default");
    unsafe { CloseDesktop(desktop) };
    ok
}

pub fn query_desktop_status(sleeping: bool, display_off: bool) -> DesktopStatus {
    let sid = current_user_sid();
    let mut session_id = 0u32;
    let has_session = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) } != 0;
    if !has_session {
        return DesktopStatus {
            active_unlocked: false,
            sleeping,
            locked: true,
            display_off,
            can_receive: false,
            session_key: format!("{sid}:none"),
        };
    }
    let session_key = format!("{sid}:{session_id}");
    let remote = unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0;
    let console = unsafe { WTSGetActiveConsoleSessionId() } == session_id;
    let mut wts_active = false;
    let mut data: *mut u16 = null_mut();
    let mut bytes = 0u32;
    if unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSConnectState,
            &mut data,
            &mut bytes,
        )
    } != 0
    {
        if bytes as usize == size_of::<WTS_CONNECTSTATE_CLASS>() {
            wts_active = unsafe { *data.cast::<WTS_CONNECTSTATE_CLASS>() } == WTSActive;
        }
        unsafe { WTSFreeMemory(data.cast()) };
    }
    let mut unlocked = false;
    data = null_mut();
    bytes = 0;
    if unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSSessionInfoEx,
            &mut data,
            &mut bytes,
        )
    } != 0
    {
        if bytes as usize >= size_of::<WTSINFOEXW>() {
            let info = unsafe { &*data.cast::<WTSINFOEXW>() };
            if info.Level == 1 {
                unlocked = unsafe { info.Data.WTSInfoExLevel1.SessionFlags }
                    == WTS_SESSIONSTATE_UNLOCK as i32;
            }
        }
        unsafe { WTSFreeMemory(data.cast()) };
    }
    let default_station = unsafe { object_is_named(GetProcessWindowStation(), "WinSta0") };
    let default_thread_desktop =
        unsafe { object_is_named(GetThreadDesktop(GetCurrentThreadId()), "Default") };
    let default_input = input_desktop_is_default();
    let active_unlocked = !sleeping
        && !display_off
        && !remote
        && console
        && wts_active
        && unlocked
        && default_station
        && default_input;
    let _ = default_thread_desktop;
    DesktopStatus {
        active_unlocked,
        sleeping,
        locked: !unlocked,
        display_off,
        can_receive: active_unlocked,
        session_key,
    }
}

fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    let family = unsafe { (*sa).sa_family };
    if family == AF_INET {
        let sin = unsafe { &*sa.cast::<SOCKADDR_IN>() };
        let octets = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if family == AF_INET6 {
        let sin6 = unsafe { &*sa.cast::<SOCKADDR_IN6>() };
        let octets = unsafe { sin6.sin6_addr.u.Byte };
        Some(normalize_ip(IpAddr::V6(Ipv6Addr::from(octets))))
    } else {
        None
    }
}

fn sockaddr_inet_to_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    let family = unsafe { sa.si_family };
    if family == AF_INET {
        let octets = unsafe { sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() };
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if family == AF_INET6 {
        let octets = unsafe { sa.Ipv6.sin6_addr.u.Byte };
        Some(normalize_ip(IpAddr::V6(Ipv6Addr::from(octets))))
    } else {
        None
    }
}

fn classify_windows_adapter(if_type: u32, desc: &str, name: &str) -> InterfaceKind {
    let contains = |hay: &str, needle: &str| {
        hay.to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    };
    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return InterfaceKind::Loopback;
    }
    if if_type == IF_TYPE_TUNNEL
        || if_type == IF_TYPE_PPP
        || if_type == 53
        || contains(desc, "tailscale")
        || contains(name, "tailscale")
        || contains(desc, "wintun")
        || contains(desc, "wireguard")
        || contains(desc, "openvpn")
        || contains(desc, "tap-windows")
        || contains(desc, "zerotier")
    {
        return InterfaceKind::Tunnel;
    }
    if contains(desc, "hyper-v")
        || contains(desc, "virtualbox")
        || contains(desc, "vmware")
        || contains(name, "vethernet")
    {
        return InterfaceKind::Virtual;
    }
    match if_type {
        IF_TYPE_IEEE80211 => InterfaceKind::Wifi,
        IF_TYPE_ETHERNET_CSMACD => InterfaceKind::Ethernet,
        _ => InterfaceKind::Other,
    }
}

pub fn network_snapshot() -> NetworkSnapshot {
    let mut interfaces: BTreeMap<u32, NetInterface> = BTreeMap::new();
    let mut size = 16 * 1024u32;
    let mut buf = vec![0u8; size as usize];
    for _ in 0..4 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        if rc == ERROR_SUCCESS {
            let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            while !ptr.is_null() {
                let adapter = unsafe { &*ptr };
                let idx = unsafe {
                    let v4 = adapter.Anonymous1.Anonymous.IfIndex;
                    if v4 != 0 { v4 } else { adapter.Ipv6IfIndex }
                };
                if idx != 0 {
                    let friendly = unsafe { wide_to_string(adapter.FriendlyName) };
                    let desc = unsafe { wide_to_string(adapter.Description) };
                    let kind = classify_windows_adapter(adapter.IfType, &desc, &friendly);
                    let up = adapter.OperStatus == IfOperStatusUp;
                    let entry = interfaces.entry(idx).or_insert_with(|| NetInterface {
                        index: idx,
                        name: if friendly.is_empty() { desc } else { friendly },
                        kind,
                        up,
                        addrs: Vec::new(),
                    });
                    let mut u = adapter.FirstUnicastAddress;
                    while !u.is_null() {
                        let ua = unsafe { &*u };
                        if let Some(ip) = sockaddr_to_ip(ua.Address.lpSockaddr) {
                            let addr = NetAddr {
                                ip,
                                prefix_len: ua.OnLinkPrefixLength,
                            };
                            if !entry.addrs.contains(&addr) {
                                entry.addrs.push(addr);
                            }
                        }
                        u = ua.Next;
                    }
                }
                ptr = adapter.Next;
            }
        }
        break;
    }

    let mut routes = Vec::new();
    let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) } == ERROR_SUCCESS && !table.is_null() {
        let count = unsafe { (*table).NumEntries } as usize;
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in rows {
            if row.Loopback || row.InterfaceIndex == 0 {
                continue;
            }
            let Some(destination) = sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            let gateway = sockaddr_inet_to_ip(&row.NextHop).filter(|ip| !ip.is_unspecified());
            routes.push(NetRoute {
                iface_index: row.InterfaceIndex,
                destination,
                prefix_len: row.DestinationPrefix.PrefixLength,
                gateway,
            });
        }
        unsafe { FreeMibTable(table.cast()) };
    }

    NetworkSnapshot {
        interfaces: interfaces.into_values().collect(),
        routes,
    }
}

struct WindowCtx {
    tx: mpsc::Sender<PlatformEvent>,
    desktop: Arc<Mutex<DesktopStatus>>,
    session_id: u32,
    sleeping: bool,
    display_off: bool,
}

impl WindowCtx {
    fn update_desktop(&self) {
        let next = query_desktop_status(self.sleeping, self.display_off);
        let mut guard = self.desktop.lock().unwrap();
        if *guard != next {
            *guard = next.clone();
            let _ = self.tx.try_send(PlatformEvent::Session(next));
        }
    }
}

fn guid_eq(a: &windows_sys::core::GUID, b: &windows_sys::core::GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = unsafe { &*(lparam as *const CREATESTRUCTW) };
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize) };
    }
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WindowCtx;
    if !ptr.is_null() {
        let ctx = unsafe { &mut *ptr };
        match msg {
            WM_POWERBROADCAST => {
                let code = wparam as u32;
                if code == PBT_APMSUSPEND {
                    ctx.sleeping = true;
                    let _ = ctx.tx.try_send(PlatformEvent::PrepareForSleep(true));
                    ctx.update_desktop();
                } else if code == PBT_APMRESUMEAUTOMATIC || code == PBT_APMRESUMESUSPEND {
                    ctx.sleeping = false;
                    let _ = ctx.tx.try_send(PlatformEvent::PrepareForSleep(false));
                    ctx.update_desktop();
                } else if code == PBT_POWERSETTINGCHANGE && lparam != 0 {
                    let setting = unsafe { &*(lparam as *const POWERBROADCAST_SETTING) };
                    if guid_eq(&setting.PowerSetting, &GUID_SESSION_DISPLAY_STATUS)
                        && setting.DataLength == size_of::<u32>() as u32
                    {
                        let state = unsafe { *setting.Data.as_ptr().cast::<u32>() };
                        ctx.display_off = state == 0;
                        let _ = ctx.tx.try_send(PlatformEvent::DisplayPower(state != 0));
                        ctx.update_desktop();
                    }
                }
                return 1;
            }
            WM_WTSSESSION_CHANGE => {
                let code = wparam as u32;
                if lparam as u32 == ctx.session_id
                    && matches!(
                        code,
                        WTS_SESSION_LOCK
                            | WTS_SESSION_UNLOCK
                            | WTS_CONSOLE_CONNECT
                            | WTS_CONSOLE_DISCONNECT
                            | WTS_REMOTE_CONNECT
                            | WTS_REMOTE_DISCONNECT
                            | WTS_SESSION_LOGOFF
                    )
                {
                    ctx.update_desktop();
                }
            }
            _ => {}
        }
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

unsafe extern "system" fn on_iface_change(
    ctx: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let tx = unsafe { &*(ctx.cast::<mpsc::Sender<PlatformEvent>>()) };
        let _ = tx.try_send(PlatformEvent::NetworkChanged);
    }
}

unsafe extern "system" fn on_addr_change(
    ctx: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let tx = unsafe { &*(ctx.cast::<mpsc::Sender<PlatformEvent>>()) };
        let _ = tx.try_send(PlatformEvent::NetworkChanged);
    }
}

unsafe extern "system" fn on_route_change(
    ctx: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let tx = unsafe { &*(ctx.cast::<mpsc::Sender<PlatformEvent>>()) };
        let _ = tx.try_send(PlatformEvent::NetworkChanged);
    }
}

pub struct Watcher {
    rx: mpsc::Receiver<PlatformEvent>,
    desktop: Arc<Mutex<DesktopStatus>>,
    hwnd: Arc<Mutex<isize>>,
    ip_handles: [isize; 3],
    ip_ctx: *mut mpsc::Sender<PlatformEvent>,
    thread: Option<JoinHandle<()>>,
}

// Handles and raw pointer are freed deterministically in Drop after cancelling callbacks.
unsafe impl Send for Watcher {}

impl Watcher {
    pub fn start() -> Self {
        let initial = query_desktop_status(false, false);
        let desktop = Arc::new(Mutex::new(initial));
        let (tx, rx) = mpsc::channel(64);

        let ip_ctx = Box::into_raw(Box::new(tx.clone()));
        let mut h_iface: HANDLE = null_mut();
        let mut h_addr: HANDLE = null_mut();
        let mut h_route: HANDLE = null_mut();
        unsafe {
            let _ = NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_iface_change),
                ip_ctx.cast(),
                false,
                &mut h_iface,
            );
            let _ = NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(on_addr_change),
                ip_ctx.cast(),
                false,
                &mut h_addr,
            );
            let _ = NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                ip_ctx.cast(),
                false,
                &mut h_route,
            );
        }

        let hwnd_slot = Arc::new(Mutex::new(0isize));
        let hwnd_out = hwnd_slot.clone();
        let desktop_thread = desktop.clone();
        let thread = std::thread::Builder::new()
            .name("platform-watcher".into())
            .spawn(move || {
                let mut session_id = 0u32;
                unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
                let mut ctx = Box::new(WindowCtx {
                    tx,
                    desktop: desktop_thread,
                    session_id,
                    sleeping: false,
                    display_off: false,
                });
                let class_name: Vec<u16> = "InputShare.Agent.PlatformWatcher.v1\0"
                    .encode_utf16()
                    .collect();
                let hinst = unsafe { GetModuleHandleW(null()) };
                let cls = WNDCLASSEXW {
                    cbSize: size_of::<WNDCLASSEXW>() as u32,
                    lpfnWndProc: Some(window_proc),
                    hInstance: hinst,
                    lpszClassName: class_name.as_ptr(),
                    ..unsafe { std::mem::zeroed() }
                };
                unsafe { RegisterClassExW(&cls) };
                let title: [u16; 1] = [0];
                let hwnd = unsafe {
                    CreateWindowExW(
                        WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                        class_name.as_ptr(),
                        title.as_ptr(),
                        WS_POPUP,
                        0,
                        0,
                        0,
                        0,
                        null_mut(),
                        null_mut(),
                        hinst,
                        (&raw mut *ctx).cast(),
                    )
                };
                if hwnd.is_null() {
                    return;
                }
                *hwnd_out.lock().unwrap() = hwnd as isize;
                let wts_ok =
                    unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } != 0;
                let pwr = unsafe {
                    RegisterPowerSettingNotification(hwnd, &GUID_SESSION_DISPLAY_STATUS, 0)
                };
                ctx.update_desktop();
                let mut msg: MSG = unsafe { std::mem::zeroed() };
                while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
                    unsafe {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
                if pwr != 0 {
                    unsafe { UnregisterPowerSettingNotification(pwr) };
                }
                if wts_ok {
                    unsafe { WTSUnRegisterSessionNotification(hwnd) };
                }
                unsafe { DestroyWindow(hwnd) };
                *hwnd_out.lock().unwrap() = 0;
            })
            .ok();

        Self {
            rx,
            desktop,
            hwnd: hwnd_slot,
            ip_handles: [h_iface as isize, h_addr as isize, h_route as isize],
            ip_ctx,
            thread,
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

    pub fn refresh_desktop(&mut self) -> DesktopStatus {
        let prev = self.desktop.lock().unwrap().clone();
        let next = query_desktop_status(prev.sleeping, prev.display_off);
        *self.desktop.lock().unwrap() = next.clone();
        next
    }

    pub fn network_snapshot(&self) -> NetworkSnapshot {
        network_snapshot()
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        for raw in self.ip_handles {
            if raw != 0 {
                unsafe { CancelMibChangeNotify2(raw as HANDLE) };
            }
        }
        if !self.ip_ctx.is_null() {
            unsafe { drop(Box::from_raw(self.ip_ctx)) };
            self.ip_ctx = null_mut();
        }
        let hwnd = *self.hwnd.lock().unwrap();
        if hwnd != 0 {
            unsafe { PostMessageW(hwnd as HWND, WM_QUIT, 0, 0) };
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
