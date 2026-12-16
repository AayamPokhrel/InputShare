use crate::discovery::{
    LanPairingCandidate, LanPeerCandidate,
    tailscale::{ProviderPeer, ProviderSnapshot},
};
use inputshare_core::{
    ConnectivityState, DisconnectCause, NetworkScope, NetworkSnapshot, PathKind, RetryScheduler,
    TransportPath, TransportRole, ValidatedPath, normalize_ip,
};
use inputshare_ipc::PendingOverlayLink;
use inputshare_protocol::PeerAvailability;
use inputshare_transport::{DialedAttempt, SessionListener};
use std::collections::{BTreeMap, BTreeSet, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};

pub const ONE_TIME_START_WINDOW_MS: u64 = 90_000;
pub const PAIRING_WINDOW_MS: u64 = 90_000;
pub const VERIFY_WINDOW_MS: u64 = 120_000;
pub const LAN_PREFERENCE_WINDOW_MS: u64 = 1_500;
pub const PRESENCE_PING_INTERVAL_MS: u64 = 2_000;
pub const PRESENCE_TIMEOUT_MS: u64 = 6_000;
pub const NONCE_ROTATE_INTERVAL_MS: u64 = 300_000;
pub const NETWORK_SANITY_INTERVAL_MS: u64 = 10_000;
pub const SUSPEND_GAP_THRESHOLD_MS: u64 = 5_000;

#[derive(Debug, Clone)]
pub struct ManualAttempt {
    pub listen: bool,
    pub addr: SocketAddr,
    pub until_ms: u64,
}

pub enum PairMode {
    None,
    Discoverable {
        until_ms: u64,
    },
    Browsing {
        until_ms: u64,
    },
    Manual {
        until_ms: u64,
    },
    TailscaleWaiting {
        until_ms: u64,
    },
    TailscaleDialing {
        until_ms: u64,
    },
    Verifying {
        cert: Vec<u8>,
        until_ms: u64,
        overlay_node_id: Option<String>,
    },
}

pub struct ConnectionState {
    pub generation: u64,
    pub connectivity: ConnectivityState,
    pub path: TransportPath,
    pub role: Option<TransportRole>,
    pub retry: RetryScheduler,
    pub one_time_until_ms: Option<u64>,
    pub lan_preference_until_ms: Option<u64>,
    pub manual_override: Option<ManualAttempt>,
    pub listener: Option<SessionListener>,
    pub listener_generation: u64,
    pub listener_addrs: Vec<SocketAddr>,
    pub lan_candidates: Vec<LanPeerCandidate>,
    pub dial_in_flight: BTreeSet<PathKind>,
    pub pending_dialed: Vec<(PathKind, DialedAttempt)>,
    pub presence_seq: u64,
    pub presence_ack: u64,
    pub presence_sent_ms: Option<u64>,
    pub presence_last_recv_ms: Option<u64>,
    pub peer_availability: Option<PeerAvailability>,
    pub peer_can_receive: bool,
    pub peer_allow_internet: bool,
    pub quarantined: BTreeMap<SocketAddr, (u64, DisconnectCause)>,
    pub last_network_hash: u64,
    pub last_boottime_ms: u64,
    pub last_sanity_check_ms: u64,
    pub last_nonce_rotate_ms: u64,
    pub pair_mode: PairMode,
    pub pair_candidates: BTreeMap<String, LanPairingCandidate>,
    pub tailscale_candidates: BTreeMap<String, ProviderPeer>,
    pub next_candidate_seq: u64,
    pub pending_overlay_link: Option<PendingOverlayLink>,
    pub provider_snapshot: ProviderSnapshot,
    pub provider_refresh_in_flight: bool,
    pub provider_last_query_ms: u64,
    pub last_cause: Option<DisconnectCause>,
    pub lan_available_to_switch: bool,
    #[cfg(test)]
    pub fixed_jitter_pm: Option<u16>,
    #[cfg(test)]
    pub test_allow_loopback: bool,
}

impl ConnectionState {
    pub fn new(now_ms: u64) -> Self {
        Self {
            generation: 1,
            connectivity: ConnectivityState::Offline,
            path: TransportPath::None,
            role: None,
            retry: RetryScheduler::default(),
            one_time_until_ms: None,
            lan_preference_until_ms: None,
            manual_override: None,
            listener: None,
            listener_generation: 0,
            listener_addrs: Vec::new(),
            lan_candidates: Vec::new(),
            dial_in_flight: BTreeSet::new(),
            pending_dialed: Vec::new(),
            presence_seq: 0,
            presence_ack: 0,
            presence_sent_ms: None,
            presence_last_recv_ms: None,
            peer_availability: None,
            peer_can_receive: false,
            peer_allow_internet: false,
            quarantined: BTreeMap::new(),
            last_network_hash: 0,
            last_boottime_ms: now_ms,
            last_sanity_check_ms: now_ms,
            last_nonce_rotate_ms: now_ms,
            pair_mode: PairMode::None,
            pair_candidates: BTreeMap::new(),
            tailscale_candidates: BTreeMap::new(),
            next_candidate_seq: 1,
            pending_overlay_link: None,
            provider_snapshot: ProviderSnapshot::not_installed(),
            provider_refresh_in_flight: false,
            provider_last_query_ms: 0,
            last_cause: None,
            lan_available_to_switch: false,
            #[cfg(test)]
            fixed_jitter_pm: None,
            #[cfg(test)]
            test_allow_loopback: false,
        }
    }

    pub fn bump_generation(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1).max(1);
        self.dial_in_flight.clear();
        for (_, attempt) in self.pending_dialed.drain(..) {
            attempt.cancel();
        }
        self.listener = None;
        self.listener_addrs.clear();
        self.presence_seq = 0;
        self.presence_ack = 0;
        self.presence_sent_ms = None;
        self.presence_last_recv_ms = None;
        self.peer_availability = None;
        self.peer_can_receive = false;
        self.peer_allow_internet = false;
        self.pending_overlay_link = None;
        self.lan_available_to_switch = false;
        self.generation
    }

    pub fn jitter_pm(&self) -> u16 {
        #[cfg(test)]
        if let Some(fixed) = self.fixed_jitter_pm {
            return fixed;
        }
        let mut raw = [0u8; 2];
        if getrandom::fill(&mut raw).is_ok() {
            let v = u16::from_ne_bytes(raw);
            800 + (v % 401)
        } else {
            1000
        }
    }

    pub fn is_pairing_active(&self) -> bool {
        !matches!(self.pair_mode, PairMode::None)
    }

    pub fn pair_remaining_secs(&self, now_ms: u64) -> Option<u64> {
        let until = match &self.pair_mode {
            PairMode::Discoverable { until_ms }
            | PairMode::Browsing { until_ms }
            | PairMode::Manual { until_ms }
            | PairMode::TailscaleWaiting { until_ms }
            | PairMode::TailscaleDialing { until_ms }
            | PairMode::Verifying { until_ms, .. } => *until_ms,
            PairMode::None => return None,
        };
        Some(until.saturating_sub(now_ms).div_ceil(1000))
    }

    pub fn next_candidate_id(&mut self, prefix: &str) -> String {
        let seq = self.next_candidate_seq;
        self.next_candidate_seq = self.next_candidate_seq.saturating_add(1);
        format!("{prefix}{seq}")
    }

    pub fn validate_target(
        &self,
        snapshot: &NetworkSnapshot,
        scope: NetworkScope,
        local_ts_ips: &[IpAddr],
        peer_ts_ips: &[IpAddr],
        target: SocketAddr,
        scope_id: u32,
    ) -> Option<(PathKind, ValidatedPath)> {
        #[cfg(test)]
        if self.test_allow_loopback && target.ip().is_loopback() && target.port() != 0 {
            let bind = if target.is_ipv4() {
                "127.0.0.1:0".parse().unwrap()
            } else {
                "[::1]:0".parse().unwrap()
            };
            return Some((
                PathKind::Lan,
                ValidatedPath {
                    local_bind: bind,
                    remote_target: target,
                    iface_index: 1,
                },
            ));
        }

        if let Some(path) = snapshot.validate_lan_target(target, scope_id) {
            return Some((PathKind::Lan, path));
        }
        if scope == NetworkScope::LanAndInternet
            && let Some(path) =
                snapshot.validate_tailscale_target(local_ts_ips, peer_ts_ips, target)
        {
            return Some((PathKind::Tailscale, path));
        }
        None
    }

    pub fn validate_incoming(
        &self,
        snapshot: &NetworkSnapshot,
        scope: NetworkScope,
        local_ts_ips: &[IpAddr],
        peer_ts_ips: &[IpAddr],
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Option<PathKind> {
        #[cfg(test)]
        if self.test_allow_loopback && remote.ip().is_loopback() && local.ip().is_loopback() {
            return Some(PathKind::Lan);
        }
        if snapshot.validate_lan_incoming(remote, local) {
            return Some(PathKind::Lan);
        }
        if scope == NetworkScope::LanAndInternet
            && snapshot.validate_tailscale_incoming(local_ts_ips, peer_ts_ips, remote, local)
        {
            return Some(PathKind::Tailscale);
        }
        None
    }

    pub fn sort_lan_candidates(&self, snapshot: &NetworkSnapshot) -> Vec<(u32, SocketAddr)> {
        let mut all = Vec::new();
        for cand in &self.lan_candidates {
            for &(scope, addr) in &cand.addrs {
                let norm = SocketAddr::new(normalize_ip(addr.ip()), addr.port());
                if self.quarantined.contains_key(&norm) {
                    continue;
                }
                if self
                    .validate_target(snapshot, NetworkScope::LanOnly, &[], &[], addr, scope)
                    .is_some()
                {
                    all.push((scope, addr));
                }
            }
        }
        // Prefer IPv4 first on equal terms, deterministic ordering.
        all.sort_by_key(|(scope, addr)| (addr.is_ipv6(), *scope, addr.to_string()));
        all.dedup();
        all
    }
}

pub fn network_topology_hash(snapshot: &NetworkSnapshot) -> u64 {
    let mut h = DefaultHasher::new();
    for iface in &snapshot.interfaces {
        if iface.up && iface.kind != inputshare_core::InterfaceKind::Loopback {
            iface.index.hash(&mut h);
            iface.kind.hash(&mut h);
            for addr in &iface.addrs {
                addr.ip.hash(&mut h);
                addr.prefix_len.hash(&mut h);
            }
        }
    }
    h.finish()
}
