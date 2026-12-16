use crate::{Access, Bus, Device, DeviceId, DeviceKind};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkScope {
    #[default]
    LanOnly,
    LanAndInternet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PathKind {
    Lan,
    Tailscale,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportPath {
    #[default]
    None,
    Lan,
    Tailscale {
        relayed: Option<bool>,
    },
}

impl TransportPath {
    pub fn kind(self) -> Option<PathKind> {
        match self {
            Self::None => None,
            Self::Lan => Some(PathKind::Lan),
            Self::Tailscale { .. } => Some(PathKind::Tailscale),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "Offline",
            Self::Lan => "Local network",
            Self::Tailscale {
                relayed: Some(false),
            } => "Internet via Tailscale (direct)",
            Self::Tailscale {
                relayed: Some(true),
            } => "Internet via Tailscale (relayed)",
            Self::Tailscale { relayed: None } => "Internet via Tailscale",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportRole {
    Listener,
    Dialer,
}

/// Lexicographically smaller 32-byte SHA-256 certificate digest listens;
/// larger dials. Equal digests indicate a self or cloned identity conflict.
pub fn elect_role(local: &[u8; 32], peer: &[u8; 32]) -> Option<TransportRole> {
    match local.cmp(peer) {
        std::cmp::Ordering::Less => Some(TransportRole::Listener),
        std::cmp::Ordering::Greater => Some(TransportRole::Dialer),
        std::cmp::Ordering::Equal => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockReason {
    Paused,
    UpdateRequired,
    IdentityConflict,
    ProviderUnavailable,
    NoUsableLan,
    ProtocolError,
    SettingsInvalid,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectivityState {
    #[default]
    Offline,
    WaitingForUnlock,
    WaitingForNetwork,
    LookingForPeer,
    Authenticating,
    Authenticated,
    Backoff,
    Blocked(BlockReason),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputState {
    #[default]
    Private,
    NeedsLocalApproval,
    WaitingForPeerApproval,
    Preparing,
    Active,
    Releasing,
    ReleaseUnconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseOutcome {
    NotArmed,
    Confirmed,
    Pending,
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisconnectCause {
    UserStop,
    Quit,
    Forget,
    EmergencyStop,
    PeerStop,
    LocalLock,
    Suspend,
    DisplayOff,
    InactiveSession,
    LogoutOrUserSwitch,
    NetworkLoss,
    PeerTimeout,
    InterfaceChange,
    ProviderUnavailable,
    PooledDeviceRemoved,
    PermissionDenied,
    HelperFault,
    ReleaseUnconfirmed,
    IdentityMismatch,
    IncompatibleProtocol,
    ProtocolViolation,
}

impl DisconnectCause {
    pub fn pauses_locally(self) -> bool {
        matches!(
            self,
            Self::UserStop | Self::Quit | Self::Forget | Self::EmergencyStop
        )
    }

    pub fn clears_same_login_grant(self) -> bool {
        matches!(
            self,
            Self::UserStop
                | Self::Quit
                | Self::Forget
                | Self::EmergencyStop
                | Self::LogoutOrUserSwitch
                | Self::PooledDeviceRemoved
                | Self::PermissionDenied
                | Self::HelperFault
                | Self::ReleaseUnconfirmed
                | Self::IdentityMismatch
                | Self::IncompatibleProtocol
                | Self::ProtocolViolation
        )
    }

    pub fn is_desktop_unavailable(self) -> bool {
        matches!(
            self,
            Self::LocalLock
                | Self::Suspend
                | Self::DisplayOff
                | Self::InactiveSession
                | Self::LogoutOrUserSwitch
        )
    }

    pub fn is_permanent_path_error(self) -> bool {
        matches!(
            self,
            Self::IdentityMismatch | Self::IncompatibleProtocol | Self::ProtocolViolation
        )
    }

    pub fn blocks_input_locally(self) -> bool {
        matches!(
            self,
            Self::PooledDeviceRemoved
                | Self::PermissionDenied
                | Self::HelperFault
                | Self::ReleaseUnconfirmed
        )
    }

    pub fn allows_retry(self, auto_reconnect: bool, paused: bool) -> bool {
        if paused || self.pauses_locally() || self.is_permanent_path_error() {
            return false;
        }
        auto_reconnect
    }
}

/// Pure retry backoff scheduler with injected monotonic time and jitter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetryScheduler {
    attempt: usize,
    next_at_ms: Option<u64>,
    debounce_until_ms: Option<u64>,
}

impl RetryScheduler {
    pub const BACKOFF_SECS: [u64; 6] = [1, 2, 4, 8, 16, 30];
    pub const INTERFACE_DEBOUNCE_MS: u64 = 300;

    pub fn next_deadline_ms(&self) -> Option<u64> {
        match (self.next_at_ms, self.debounce_until_ms) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub fn due(&self, now_ms: u64) -> bool {
        self.next_deadline_ms().is_some_and(|at| now_ms >= at)
    }

    pub fn schedule_immediate(&mut self, now_ms: u64) {
        self.attempt = 0;
        self.debounce_until_ms = None;
        self.next_at_ms = Some(now_ms);
    }

    pub fn schedule_network_change(&mut self, now_ms: u64, topology_changed: bool) {
        if topology_changed {
            self.attempt = 0;
            self.debounce_until_ms = Some(now_ms.saturating_add(Self::INTERFACE_DEBOUNCE_MS));
            self.next_at_ms = Some(now_ms);
        } else if self.next_at_ms.is_none() {
            self.next_at_ms = Some(now_ms);
        }
    }

    /// `jitter_pm` is a factor in per-mille, typically 800..=1200 (+/- 20%).
    pub fn schedule_failure(&mut self, now_ms: u64, jitter_pm: u16) -> u64 {
        let clamped = u64::from(jitter_pm.clamp(800, 1200));
        let base_ms = Self::BACKOFF_SECS[self.attempt] * 1000;
        let delay_ms = (base_ms * clamped) / 1000;
        self.attempt = (self.attempt + 1).min(Self::BACKOFF_SECS.len() - 1);
        self.debounce_until_ms = None;
        let at = now_ms.saturating_add(delay_ms);
        self.next_at_ms = Some(at);
        delay_ms
    }

    pub fn take_due(&mut self, now_ms: u64) -> bool {
        if self.due(now_ms) {
            self.next_at_ms = None;
            self.debounce_until_ms = None;
            true
        } else {
            false
        }
    }

    pub fn reset_stable(&mut self) {
        self.attempt = 0;
        self.next_at_ms = None;
        self.debounce_until_ms = None;
    }

    pub fn pause(&mut self) {
        self.attempt = 0;
        self.next_at_ms = None;
        self.debounce_until_ms = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InterfaceKind {
    Ethernet,
    Wifi,
    Tunnel,
    Loopback,
    Virtual,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetAddr {
    pub ip: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetRoute {
    pub iface_index: u32,
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub gateway: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetInterface {
    pub index: u32,
    pub name: String,
    pub kind: InterfaceKind,
    pub up: bool,
    pub addrs: Vec<NetAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub interfaces: Vec<NetInterface>,
    pub routes: Vec<NetRoute>,
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

pub fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_usable_addr(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && v4 != Ipv4Addr::BROADCAST
        }
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast(),
    }
}

fn same_prefix(a: IpAddr, prefix_len: u8, b: IpAddr) -> bool {
    match (normalize_ip(a), normalize_ip(b)) {
        (IpAddr::V4(a4), IpAddr::V4(b4)) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 {
                0u32
            } else {
                u32::MAX
                    .checked_shl(u32::from(32 - prefix_len))
                    .unwrap_or(0)
            };
            (u32::from(a4) & mask) == (u32::from(b4) & mask)
        }
        (IpAddr::V6(a6), IpAddr::V6(b6)) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 {
                0u128
            } else {
                u128::MAX
                    .checked_shl(u32::from(128 - prefix_len))
                    .unwrap_or(0)
            };
            (u128::from(a6) & mask) == (u128::from(b6) & mask)
        }
        _ => false,
    }
}

fn is_on_link_gateway(gateway: Option<IpAddr>) -> bool {
    gateway.is_none_or(|gw| normalize_ip(gw).is_unspecified())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedPath {
    pub local_bind: SocketAddr,
    pub remote_target: SocketAddr,
    pub iface_index: u32,
}

impl NetInterface {
    pub fn is_eligible_lan(&self) -> bool {
        self.up
            && matches!(self.kind, InterfaceKind::Ethernet | InterfaceKind::Wifi)
            && self.addrs.iter().any(|a| is_usable_addr(a.ip))
    }
}

impl NetworkSnapshot {
    pub fn eligible_lan_interfaces(&self) -> Vec<&NetInterface> {
        self.interfaces
            .iter()
            .filter(|iface| iface.is_eligible_lan())
            .collect()
    }

    pub fn has_usable_lan(&self) -> bool {
        self.interfaces.iter().any(NetInterface::is_eligible_lan)
    }

    pub fn lan_bind_addrs(&self, port: u16) -> Vec<(u32, SocketAddr)> {
        let mut out = Vec::new();
        for iface in self.eligible_lan_interfaces() {
            for addr in &iface.addrs {
                let ip = normalize_ip(addr.ip);
                if !is_usable_addr(ip) {
                    continue;
                }
                let sock = match ip {
                    IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), port),
                    IpAddr::V6(v6) => {
                        let scope_id = if is_ipv6_link_local(v6) {
                            iface.index
                        } else {
                            0
                        };
                        SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id))
                    }
                };
                out.push((iface.index, sock));
            }
        }
        out
    }

    pub fn is_own_address(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        self.interfaces
            .iter()
            .any(|iface| iface.addrs.iter().any(|a| normalize_ip(a.ip) == ip))
    }

    fn best_route(&self, target: IpAddr, iface_hint: Option<u32>) -> Option<&NetRoute> {
        let target = normalize_ip(target);
        self.routes
            .iter()
            .filter(|r| same_prefix(r.destination, r.prefix_len, target))
            .max_by_key(|r| {
                (
                    r.prefix_len,
                    iface_hint.is_some_and(|idx| idx == r.iface_index),
                    is_on_link_gateway(r.gateway),
                )
            })
    }

    /// Validate that `target` is directly reachable on an eligible LAN link.
    /// Rejects loopback, unspecified, multicast, broadcast, local addresses,
    /// tunnels, overlays, and off-link gateways.
    pub fn validate_lan_target(
        &self,
        target: SocketAddr,
        scope_id_hint: u32,
    ) -> Option<ValidatedPath> {
        let target_ip = normalize_ip(target.ip());
        if target.port() == 0 || !is_usable_addr(target_ip) || self.is_own_address(target_ip) {
            return None;
        }
        let target_scope = match target {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => v6.scope_id(),
            _ => scope_id_hint,
        };

        if let IpAddr::V6(v6) = target_ip
            && is_ipv6_link_local(v6)
        {
            if target_scope == 0 {
                return None;
            }
            let iface = self
                .eligible_lan_interfaces()
                .into_iter()
                .find(|i| i.index == target_scope)?;
            let local = iface.addrs.iter().find(
                |a| matches!(normalize_ip(a.ip), IpAddr::V6(lv6) if is_ipv6_link_local(lv6)),
            )?;
            let IpAddr::V6(local_v6) = normalize_ip(local.ip) else {
                return None;
            };
            if let Some(route) = self.best_route(target_ip, Some(iface.index))
                && (route.iface_index != iface.index || !is_on_link_gateway(route.gateway))
            {
                return None;
            }
            return Some(ValidatedPath {
                local_bind: SocketAddr::V6(SocketAddrV6::new(local_v6, 0, 0, iface.index)),
                remote_target: SocketAddr::V6(SocketAddrV6::new(v6, target.port(), 0, iface.index)),
                iface_index: iface.index,
            });
        }

        for iface in self.eligible_lan_interfaces() {
            for local in &iface.addrs {
                let local_ip = normalize_ip(local.ip);
                if !is_usable_addr(local_ip)
                    || local.prefix_len == 0
                    || !same_prefix(local_ip, local.prefix_len, target_ip)
                {
                    continue;
                }
                if target_scope != 0 && target_scope != iface.index {
                    continue;
                }
                if let Some(route) = self.best_route(target_ip, Some(iface.index)) {
                    if route.iface_index != iface.index || !is_on_link_gateway(route.gateway) {
                        continue;
                    }
                } else if !self.routes.is_empty() {
                    // When a routing table is present, require a matching on-link route
                    // if any non-default route conflicts.
                    let has_conflicting_route = self.routes.iter().any(|r| {
                        same_prefix(r.destination, r.prefix_len, target_ip)
                            && (r.iface_index != iface.index || !is_on_link_gateway(r.gateway))
                    });
                    if has_conflicting_route {
                        continue;
                    }
                }
                return Some(ValidatedPath {
                    local_bind: SocketAddr::new(local_ip, 0),
                    remote_target: SocketAddr::new(target_ip, target.port()),
                    iface_index: iface.index,
                });
            }
        }
        None
    }

    pub fn validate_lan_incoming(&self, remote: SocketAddr, local: SocketAddr) -> bool {
        let local_ip = normalize_ip(local.ip());
        let remote_ip = normalize_ip(remote.ip());
        if remote.port() == 0
            || local.port() == 0
            || !is_usable_addr(local_ip)
            || !is_usable_addr(remote_ip)
            || self.is_own_address(remote_ip)
        {
            return false;
        }
        let local_scope = match local {
            SocketAddr::V6(v6) => v6.scope_id(),
            SocketAddr::V4(_) => 0,
        };
        let Some(iface) = self.eligible_lan_interfaces().into_iter().find(|i| {
            (local_scope == 0 || i.index == local_scope)
                && i.addrs.iter().any(|a| normalize_ip(a.ip) == local_ip)
        }) else {
            return false;
        };
        self.validate_lan_target(remote, iface.index)
            .is_some_and(|path| path.iface_index == iface.index)
    }

    pub fn validate_tailscale_target(
        &self,
        local_ts_ips: &[IpAddr],
        peer_ts_ips: &[IpAddr],
        target: SocketAddr,
    ) -> Option<ValidatedPath> {
        let target_ip = normalize_ip(target.ip());
        if target.port() == 0 || !is_usable_addr(target_ip) || self.is_own_address(target_ip) {
            return None;
        }
        if !peer_ts_ips.iter().any(|ip| normalize_ip(*ip) == target_ip) {
            return None;
        }
        for &local_raw in local_ts_ips {
            let local_ip = normalize_ip(local_raw);
            if local_ip.is_ipv4() != target_ip.is_ipv4() || !is_usable_addr(local_ip) {
                continue;
            }
            let Some(iface) = self.interfaces.iter().find(|i| {
                i.up && matches!(i.kind, InterfaceKind::Tunnel | InterfaceKind::Other)
                    && i.addrs.iter().any(|a| normalize_ip(a.ip) == local_ip)
            }) else {
                continue;
            };
            if let Some(route) = self.best_route(target_ip, Some(iface.index))
                && route.iface_index != iface.index
            {
                continue;
            }
            return Some(ValidatedPath {
                local_bind: SocketAddr::new(local_ip, 0),
                remote_target: SocketAddr::new(target_ip, target.port()),
                iface_index: iface.index,
            });
        }
        None
    }

    pub fn validate_tailscale_incoming(
        &self,
        local_ts_ips: &[IpAddr],
        peer_ts_ips: &[IpAddr],
        remote: SocketAddr,
        local: SocketAddr,
    ) -> bool {
        let local_ip = normalize_ip(local.ip());
        let remote_ip = normalize_ip(remote.ip());
        if !local_ts_ips.iter().any(|ip| normalize_ip(*ip) == local_ip) {
            return false;
        }
        self.validate_tailscale_target(local_ts_ips, peer_ts_ips, remote)
            .is_some_and(|p| p.local_bind.ip() == local_ip && p.remote_target.ip() == remote_ip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedDevice {
    pub key: [u8; 16],
    pub kind: DeviceKind,
    pub bus: Bus,
    pub name: String,
    pub strong_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryEntry {
    pub device: Device,
    pub strong_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceMatchResult {
    Matched(Vec<DeviceId>),
    Settling(Vec<String>),
    NeedsReview(Vec<String>),
}

pub fn match_approved_devices(
    approved: &[ApprovedDevice],
    inventory: &[InventoryEntry],
    settling_elapsed_ms: u64,
    settle_limit_ms: u64,
) -> DeviceMatchResult {
    let mut matched = Vec::with_capacity(approved.len());
    let mut settling = Vec::new();
    let mut review = Vec::new();

    for expected in approved {
        if expected.key == [0; 16] {
            review.push(format!("{} has no hardware identifier", expected.name));
            continue;
        }
        if !expected.strong_key {
            review.push(format!(
                "{} uses a port-only identifier; confirm before sharing",
                expected.name
            ));
            continue;
        }
        // Search the full physical inventory including Private/Unsupported/Restricted rows
        // so duplicate hardware keys cannot silently substitute another device.
        let hits: Vec<&InventoryEntry> = inventory
            .iter()
            .filter(|entry| entry.device.key == expected.key && entry.device.kind == expected.kind)
            .collect();
        match hits.as_slice() {
            [] => {
                if matches!(expected.bus, Bus::Usb | Bus::Bluetooth)
                    && settling_elapsed_ms < settle_limit_ms
                {
                    settling.push(expected.name.clone());
                } else {
                    review.push(format!("{} is missing", expected.name));
                }
            }
            [single] => {
                if !single.strong_key {
                    review.push(format!(
                        "{} lacks a unique hardware serial; confirm before sharing",
                        single.device.name
                    ));
                } else if single.device.access != Access::Available {
                    if matches!(expected.bus, Bus::Usb | Bus::Bluetooth)
                        && settling_elapsed_ms < settle_limit_ms
                    {
                        settling.push(expected.name.clone());
                    } else {
                        review.push(format!("{} is not accessible", single.device.name));
                    }
                } else {
                    matched.push(single.device.id);
                }
            }
            _ => {
                review.push(format!(
                    "Multiple {} devices match {}; confirm which to share",
                    format!("{:?}", expected.kind).to_lowercase(),
                    expected.name
                ));
            }
        }
    }

    if !review.is_empty() {
        DeviceMatchResult::NeedsReview(review)
    } else if !settling.is_empty() {
        DeviceMatchResult::Settling(settling)
    } else {
        DeviceMatchResult::Matched(matched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lan_snapshot() -> NetworkSnapshot {
        NetworkSnapshot {
            interfaces: vec![
                NetInterface {
                    index: 2,
                    name: "wlan0".into(),
                    kind: InterfaceKind::Wifi,
                    up: true,
                    addrs: vec![
                        NetAddr {
                            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                            prefix_len: 24,
                        },
                        NetAddr {
                            ip: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x10)),
                            prefix_len: 64,
                        },
                    ],
                },
                NetInterface {
                    index: 5,
                    name: "tailscale0".into(),
                    kind: InterfaceKind::Tunnel,
                    up: true,
                    addrs: vec![NetAddr {
                        ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
                        prefix_len: 32,
                    }],
                },
            ],
            routes: vec![
                NetRoute {
                    iface_index: 2,
                    destination: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
                    prefix_len: 24,
                    gateway: None,
                },
                NetRoute {
                    iface_index: 2,
                    destination: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)),
                    prefix_len: 16,
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
                },
                NetRoute {
                    iface_index: 5,
                    destination: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
                    prefix_len: 10,
                    gateway: None,
                },
            ],
        }
    }

    #[test]
    fn role_election_is_deterministic_and_rejects_equal() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(elect_role(&a, &b), Some(TransportRole::Listener));
        assert_eq!(elect_role(&b, &a), Some(TransportRole::Dialer));
        assert_eq!(elect_role(&a, &a), None);
    }

    #[test]
    fn scope_rejects_off_link_loopback_tunnels_and_own_ip() {
        let snap = lan_snapshot();
        // On-link peer succeeds
        let ok = snap
            .validate_lan_target("192.168.1.25:48736".parse().unwrap(), 0)
            .unwrap();
        assert_eq!(
            ok.local_bind.ip(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
        );
        // Own IP rejected
        assert!(
            snap.validate_lan_target("192.168.1.10:48736".parse().unwrap(), 0)
                .is_none()
        );
        // Loopback rejected
        assert!(
            snap.validate_lan_target("127.0.0.1:48736".parse().unwrap(), 0)
                .is_none()
        );
        // Off-link RFC1918 behind gateway rejected
        assert!(
            snap.validate_lan_target("10.20.0.5:48736".parse().unwrap(), 0)
                .is_none()
        );
        // Tunnel / CGNAT rejected in LAN mode
        assert!(
            snap.validate_lan_target("100.64.0.9:48736".parse().unwrap(), 0)
                .is_none()
        );
        // IPv4-mapped IPv6 normalized and accepted when on-link
        assert!(
            snap.validate_lan_target("[::ffff:192.168.1.25]:48736".parse().unwrap(), 0)
                .is_some()
        );
        // IPv6 link-local requires matching scope
        assert!(
            snap.validate_lan_target("[fe80::20]:48736".parse().unwrap(), 0)
                .is_none()
        );
        assert!(
            snap.validate_lan_target("[fe80::20%2]:48736".parse().unwrap(), 2)
                .is_some()
        );
    }

    #[test]
    fn retry_scheduler_caps_backoff_and_debounces_topology_changes() {
        let mut r = RetryScheduler::default();
        assert_eq!(r.schedule_failure(1000, 1000), 1000);
        assert!(!r.due(1999));
        assert!(r.due(2000));
        assert_eq!(r.schedule_failure(2000, 1000), 2000);
        // Repeated unchanged announcement must not reset backoff
        r.schedule_network_change(2500, false);
        assert_eq!(r.next_deadline_ms(), Some(4000));
        // Real topology change resets backoff with 300ms debounce
        r.schedule_network_change(2600, true);
        assert_eq!(r.next_deadline_ms(), Some(2900));
        assert!(!r.due(2899));
        assert!(r.take_due(2900));
    }

    #[test]
    fn device_matching_rejects_weak_zero_and_duplicate_keys() {
        let approved = vec![ApprovedDevice {
            key: [9; 16],
            kind: DeviceKind::Keyboard,
            bus: Bus::Usb,
            name: "Keychron".into(),
            strong_key: true,
        }];
        let make = |id, key, access, strong| InventoryEntry {
            device: Device {
                id,
                key,
                name: "Keychron".into(),
                kind: DeviceKind::Keyboard,
                bus: Bus::Usb,
                access,
            },
            strong_key: strong,
        };
        assert!(matches!(
            match_approved_devices(&approved, &[], 1000, 5000),
            DeviceMatchResult::Settling(_)
        ));
        assert!(matches!(
            match_approved_devices(&approved, &[], 5000, 5000),
            DeviceMatchResult::NeedsReview(_)
        ));
        assert_eq!(
            match_approved_devices(
                &approved,
                &[make(12, [9; 16], Access::Available, true)],
                0,
                5000
            ),
            DeviceMatchResult::Matched(vec![12])
        );
        // Duplicate key even on private/unsupported row forces review
        assert!(matches!(
            match_approved_devices(
                &approved,
                &[
                    make(12, [9; 16], Access::Available, true),
                    make(13, [9; 16], Access::Unsupported, true),
                ],
                0,
                5000
            ),
            DeviceMatchResult::NeedsReview(_)
        ));
        // Weak key forces review
        assert!(matches!(
            match_approved_devices(
                &approved,
                &[make(12, [9; 16], Access::Available, false)],
                0,
                5000
            ),
            DeviceMatchResult::NeedsReview(_)
        ));
    }
}
