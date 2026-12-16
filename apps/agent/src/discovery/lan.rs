use super::{LanEvent, LanPairingCandidate, LanPeerCandidate, sanitize_candidates_for_network};
use crate::platform::boottime_ms;
use anyhow::{Context, Result, ensure};
use inputshare_core::{NetworkSnapshot, display_name, normalize_ip};
use mdns_sd::{IfKind, IfPredicate, ScopedIp, ServiceDaemon, ServiceEvent, ServiceInfo};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub const PAIR_SERVICE: &str = "_inputshare._tcp.local.";
pub const PEER_SERVICE: &str = "_inputshare._udp.local.";
const HINT_DOMAIN: &[u8] = b"InputShare LAN hint v1";
const CANDIDATE_TTL_MS: u64 = 60_000;
const MAX_CANDIDATES: usize = 32;
const MAX_ADDRS_PER_SERVICE: usize = 16;

pub fn compute_hint(nonce: &[u8; 16], fp_a: &[u8; 32], fp_b: &[u8; 32]) -> [u8; 16] {
    let (first, second) = if fp_a <= fp_b {
        (fp_a, fp_b)
    } else {
        (fp_b, fp_a)
    };
    let digest = Sha256::new()
        .chain_update(HINT_DOMAIN)
        .chain_update(nonce)
        .chain_update(first)
        .chain_update(second)
        .finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let (chunks, _) = text.as_bytes().as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

fn random_label(prefix: &str, bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    let _ = getrandom::fill(&mut raw);
    format!("{prefix}{}", hex_encode(&raw))
}

fn extract_scoped_addrs(
    info: &mdns_sd::ResolvedService,
    snapshot: &NetworkSnapshot,
) -> Vec<(u32, SocketAddr)> {
    let port = info.get_port();
    if port == 0 {
        return Vec::new();
    }
    let mut raw = Vec::new();
    for scoped in info.get_addresses().iter().take(MAX_ADDRS_PER_SERVICE) {
        match scoped {
            ScopedIp::V4(v4) => {
                let ip = normalize_ip(IpAddr::V4(*v4.addr()));
                let iface = v4.interface_ids().first().map(|id| id.index).unwrap_or(0);
                raw.push((iface, SocketAddr::new(ip, port)));
            }
            ScopedIp::V6(v6) => {
                let scope = v6.scope_id().index;
                let addr = SocketAddr::V6(SocketAddrV6::new(*v6.addr(), port, 0, scope));
                raw.push((scope, addr));
            }
            _ => {}
        }
    }
    sanitize_candidates_for_network(&raw, snapshot)
}

#[cfg(test)]
pub type SimulatedPairingCell = Arc<std::sync::Mutex<Option<(String, u16)>>>;
#[cfg(test)]
pub type SimulatedPeerCell = Arc<std::sync::Mutex<Option<([u8; 32], u16)>>>;

pub enum LanManager {
    Real(Box<RealLanManager>),
    #[cfg(test)]
    Simulated {
        rx: mpsc::Receiver<LanEvent>,
        advertised_pairing: SimulatedPairingCell,
        advertised_peer: SimulatedPeerCell,
    },
}

pub struct RealLanManager {
    daemon: Option<ServiceDaemon>,
    allowed_indices: Arc<RwLock<BTreeSet<u32>>>,
    predicate: IfPredicate,
    pairing_fullname: Option<String>,
    peer_fullname: Option<String>,
    peer_nonce: [u8; 16],
    browsing_pairing: Option<JoinHandle<()>>,
    browsing_peer: Option<JoinHandle<()>>,
    pairing_cache: Arc<RwLock<BTreeMap<String, LanPairingCandidate>>>,
    peer_cache: Arc<RwLock<BTreeMap<String, LanPeerCandidate>>>,
    snapshot: Arc<RwLock<NetworkSnapshot>>,
    tx: mpsc::Sender<LanEvent>,
    rx: mpsc::Receiver<LanEvent>,
}

impl LanManager {
    pub fn new() -> Self {
        let allowed_indices = Arc::new(RwLock::new(BTreeSet::new()));
        let allowed_ref = allowed_indices.clone();
        let predicate = IfPredicate::new(move |intf| {
            !intf.is_loopback()
                && intf
                    .index
                    .is_some_and(|idx| allowed_ref.read().unwrap().contains(&idx))
        });
        let (tx, rx) = mpsc::channel(32);
        Self::Real(Box::new(RealLanManager {
            daemon: None,
            allowed_indices,
            predicate,
            pairing_fullname: None,
            peer_fullname: None,
            peer_nonce: [0; 16],
            browsing_pairing: None,
            browsing_peer: None,
            pairing_cache: Arc::new(RwLock::new(BTreeMap::new())),
            peer_cache: Arc::new(RwLock::new(BTreeMap::new())),
            snapshot: Arc::new(RwLock::new(NetworkSnapshot::default())),
            tx,
            rx,
        }))
    }

    #[cfg(test)]
    pub fn simulated() -> (
        Self,
        mpsc::Sender<LanEvent>,
        SimulatedPairingCell,
        SimulatedPeerCell,
    ) {
        let (tx, rx) = mpsc::channel(32);
        let advertised_pairing = Arc::new(std::sync::Mutex::new(None));
        let advertised_peer = Arc::new(std::sync::Mutex::new(None));
        (
            Self::Simulated {
                rx,
                advertised_pairing: advertised_pairing.clone(),
                advertised_peer: advertised_peer.clone(),
            },
            tx,
            advertised_pairing,
            advertised_peer,
        )
    }

    pub async fn next(&mut self) -> LanEvent {
        match self {
            Self::Real(real) => match real.rx.recv().await {
                Some(ev) => ev,
                None => std::future::pending().await,
            },
            #[cfg(test)]
            Self::Simulated { rx, .. } => match rx.recv().await {
                Some(ev) => ev,
                None => std::future::pending().await,
            },
        }
    }

    pub fn update_network(&mut self, snapshot: &NetworkSnapshot) {
        match self {
            Self::Real(real) => real.update_network(snapshot),
            #[cfg(test)]
            Self::Simulated { .. } => {}
        }
    }

    pub fn advertise_pairing(
        &mut self,
        display: &str,
        port: u16,
        snapshot: &NetworkSnapshot,
    ) -> Result<()> {
        match self {
            Self::Real(real) => real.advertise_pairing(display, port, snapshot),
            #[cfg(test)]
            Self::Simulated {
                advertised_pairing, ..
            } => {
                *advertised_pairing.lock().unwrap() = Some((display.to_string(), port));
                Ok(())
            }
        }
    }

    pub fn stop_pairing_advertise(&mut self) {
        match self {
            Self::Real(real) => real.stop_pairing_advertise(),
            #[cfg(test)]
            Self::Simulated {
                advertised_pairing, ..
            } => {
                *advertised_pairing.lock().unwrap() = None;
            }
        }
    }

    pub fn start_pairing_browse(&mut self, snapshot: &NetworkSnapshot) -> Result<()> {
        match self {
            Self::Real(real) => real.start_pairing_browse(snapshot),
            #[cfg(test)]
            Self::Simulated { .. } => Ok(()),
        }
    }

    pub fn stop_pairing_browse(&mut self) {
        match self {
            Self::Real(real) => real.stop_pairing_browse(),
            #[cfg(test)]
            Self::Simulated { .. } => {}
        }
    }

    pub fn advertise_peer(
        &mut self,
        local_fp: [u8; 32],
        peer_fp: [u8; 32],
        port: u16,
        snapshot: &NetworkSnapshot,
    ) -> Result<()> {
        match self {
            Self::Real(real) => real.advertise_peer(local_fp, peer_fp, port, snapshot),
            #[cfg(test)]
            Self::Simulated {
                advertised_peer, ..
            } => {
                *advertised_peer.lock().unwrap() = Some((peer_fp, port));
                Ok(())
            }
        }
    }

    pub fn stop_peer_advertise(&mut self) {
        match self {
            Self::Real(real) => real.stop_peer_advertise(),
            #[cfg(test)]
            Self::Simulated {
                advertised_peer, ..
            } => {
                *advertised_peer.lock().unwrap() = None;
            }
        }
    }

    pub fn start_peer_browse(
        &mut self,
        local_fp: [u8; 32],
        peer_fp: [u8; 32],
        snapshot: &NetworkSnapshot,
    ) -> Result<()> {
        match self {
            Self::Real(real) => real.start_peer_browse(local_fp, peer_fp, snapshot),
            #[cfg(test)]
            Self::Simulated { .. } => Ok(()),
        }
    }

    pub fn stop_peer_browse(&mut self) {
        match self {
            Self::Real(real) => real.stop_peer_browse(),
            #[cfg(test)]
            Self::Simulated { .. } => {}
        }
    }

    pub fn stop_all(&mut self) {
        self.stop_pairing_advertise();
        self.stop_pairing_browse();
        self.stop_peer_advertise();
        self.stop_peer_browse();
    }

    pub fn expire_stale(&mut self, now_ms: u64) {
        #[allow(irrefutable_let_patterns)]
        if let Self::Real(real) = self {
            real.expire_stale(now_ms);
        }
    }
}

impl RealLanManager {
    fn ensure_daemon(&mut self, snapshot: &NetworkSnapshot) -> Result<&ServiceDaemon> {
        self.update_network(snapshot);
        if self.daemon.is_none() {
            let daemon = ServiceDaemon::new().context("Could not start LAN mDNS service")?;
            daemon.disable_interface(IfKind::All)?;
            daemon.enable_interface(IfKind::Predicate(self.predicate.clone()))?;
            let monitor = daemon.monitor()?;
            let tx = self.tx.clone();
            tokio::spawn(async move {
                while let Ok(ev) = monitor.recv_async().await {
                    if let mdns_sd::DaemonEvent::Error(err) = ev {
                        let _ = tx.try_send(LanEvent::Blocked(err.to_string()));
                    }
                }
            });
            self.daemon = Some(daemon);
        }
        Ok(self.daemon.as_ref().unwrap())
    }

    fn update_network(&mut self, snapshot: &NetworkSnapshot) {
        *self.snapshot.write().unwrap() = snapshot.clone();
        let next: BTreeSet<u32> = snapshot
            .eligible_lan_interfaces()
            .into_iter()
            .map(|i| i.index)
            .collect();
        let changed = {
            let mut cur = self.allowed_indices.write().unwrap();
            if *cur == next {
                false
            } else {
                *cur = next;
                true
            }
        };
        if changed {
            self.pairing_cache.write().unwrap().clear();
            self.peer_cache.write().unwrap().clear();
            if let Some(daemon) = &self.daemon {
                // Re-evaluates our single IfPredicate without adding selections.
                let _ = daemon.enable_interface(Vec::<IfKind>::new());
            }
        }
    }

    fn allowed_ip_list(snapshot: &NetworkSnapshot) -> Vec<IpAddr> {
        snapshot
            .lan_bind_addrs(0)
            .into_iter()
            .map(|(_, addr)| addr.ip())
            .collect()
    }

    fn advertise_pairing(
        &mut self,
        display: &str,
        port: u16,
        snapshot: &NetworkSnapshot,
    ) -> Result<()> {
        self.stop_pairing_advertise();
        let ips = Self::allowed_ip_list(snapshot);
        ensure!(!ips.is_empty(), "No usable local network interface");
        let pred = self.predicate.clone();
        let daemon = self.ensure_daemon(snapshot)?;
        let instance = random_label("is-", 6);
        let host = format!("{}.local.", random_label("host-", 4));
        let clean_name = display_name(display, "Computer");
        let props = [("v", "3"), ("n", clean_name.as_str())];
        let mut info = ServiceInfo::new(
            PAIR_SERVICE,
            &instance,
            &host,
            ips.as_slice(),
            port,
            &props[..],
        )?;
        info.set_interfaces(vec![IfKind::Predicate(pred)]);
        let fullname = info.get_fullname().to_string();
        daemon.register(info)?;
        self.pairing_fullname = Some(fullname);
        Ok(())
    }

    fn stop_pairing_advertise(&mut self) {
        if let (Some(daemon), Some(fullname)) = (&self.daemon, self.pairing_fullname.take()) {
            let _ = daemon.unregister(&fullname);
        }
    }

    fn start_pairing_browse(&mut self, snapshot: &NetworkSnapshot) -> Result<()> {
        self.stop_pairing_browse();
        self.pairing_cache.write().unwrap().clear();
        let daemon = self.ensure_daemon(snapshot)?;
        let rx = daemon.browse(PAIR_SERVICE)?;
        let own = self.pairing_fullname.clone();
        let cache = self.pairing_cache.clone();
        let snap = self.snapshot.clone();
        let tx = self.tx.clone();
        self.browsing_pairing = Some(tokio::spawn(async move {
            while let Ok(event) = rx.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        if own.as_deref() == Some(info.get_fullname()) {
                            continue;
                        }
                        if info.get_property_val_str("v") != Some("3") {
                            continue;
                        }
                        let current_snap = snap.read().unwrap().clone();
                        let addrs = extract_scoped_addrs(&info, &current_snap);
                        if addrs.is_empty() {
                            continue;
                        }
                        let raw_name = info.get_property_val_str("n").unwrap_or("Computer");
                        let candidate = LanPairingCandidate {
                            instance: info.get_fullname().to_string(),
                            name: display_name(raw_name, "Computer"),
                            addrs,
                            seen_ms: boottime_ms(),
                        };
                        let list = {
                            let mut guard = cache.write().unwrap();
                            if guard.len() < MAX_CANDIDATES
                                || guard.contains_key(&candidate.instance)
                            {
                                guard.insert(candidate.instance.clone(), candidate);
                            }
                            guard.values().cloned().collect()
                        };
                        let _ = tx.send(LanEvent::PairingCandidates(list)).await;
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        let list = {
                            let mut guard = cache.write().unwrap();
                            guard
                                .remove(&fullname)
                                .map(|_| guard.values().cloned().collect())
                        };
                        if let Some(list) = list {
                            let _ = tx.send(LanEvent::PairingCandidates(list)).await;
                        }
                    }
                    _ => {}
                }
            }
        }));
        Ok(())
    }

    fn stop_pairing_browse(&mut self) {
        if let Some(handle) = self.browsing_pairing.take() {
            handle.abort();
        }
        if let Some(daemon) = &self.daemon {
            let _ = daemon.stop_browse(PAIR_SERVICE);
        }
        self.pairing_cache.write().unwrap().clear();
    }

    fn advertise_peer(
        &mut self,
        local_fp: [u8; 32],
        peer_fp: [u8; 32],
        port: u16,
        snapshot: &NetworkSnapshot,
    ) -> Result<()> {
        self.stop_peer_advertise();
        let ips = Self::allowed_ip_list(snapshot);
        ensure!(!ips.is_empty(), "No usable local network interface");
        getrandom::fill(&mut self.peer_nonce)
            .map_err(|_| anyhow::anyhow!("Random generator unavailable"))?;
        let hint = compute_hint(&self.peer_nonce, &local_fp, &peer_fp);
        let nonce_hex = hex_encode(&self.peer_nonce);
        let hint_hex = hex_encode(&hint);
        let pred = self.predicate.clone();
        let daemon = self.ensure_daemon(snapshot)?;
        let instance = random_label("is-", 6);
        let host = format!("{}.local.", random_label("host-", 4));
        let props = [
            ("v", "3"),
            ("n", nonce_hex.as_str()),
            ("h", hint_hex.as_str()),
        ];
        let mut info = ServiceInfo::new(
            PEER_SERVICE,
            &instance,
            &host,
            ips.as_slice(),
            port,
            &props[..],
        )?;
        info.set_interfaces(vec![IfKind::Predicate(pred)]);
        let fullname = info.get_fullname().to_string();
        daemon.register(info)?;
        self.peer_fullname = Some(fullname);
        Ok(())
    }

    fn stop_peer_advertise(&mut self) {
        if let (Some(daemon), Some(fullname)) = (&self.daemon, self.peer_fullname.take()) {
            let _ = daemon.unregister(&fullname);
        }
    }

    fn start_peer_browse(
        &mut self,
        local_fp: [u8; 32],
        peer_fp: [u8; 32],
        snapshot: &NetworkSnapshot,
    ) -> Result<()> {
        self.stop_peer_browse();
        self.peer_cache.write().unwrap().clear();
        let daemon = self.ensure_daemon(snapshot)?;
        let rx = daemon.browse(PEER_SERVICE)?;
        let own = self.peer_fullname.clone();
        let cache = self.peer_cache.clone();
        let snap = self.snapshot.clone();
        let tx = self.tx.clone();
        self.browsing_peer = Some(tokio::spawn(async move {
            while let Ok(event) = rx.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        if own.as_deref() == Some(info.get_fullname()) {
                            continue;
                        }
                        if info.get_property_val_str("v") != Some("3") {
                            continue;
                        }
                        let Some(nonce) = info.get_property_val_str("n").and_then(hex_decode_16)
                        else {
                            continue;
                        };
                        let Some(hint) = info.get_property_val_str("h").and_then(hex_decode_16)
                        else {
                            continue;
                        };
                        if hint != compute_hint(&nonce, &local_fp, &peer_fp) {
                            continue;
                        }
                        let current_snap = snap.read().unwrap().clone();
                        let addrs = extract_scoped_addrs(&info, &current_snap);
                        if addrs.is_empty() {
                            continue;
                        }
                        let candidate = LanPeerCandidate {
                            instance: info.get_fullname().to_string(),
                            addrs,
                            seen_ms: boottime_ms(),
                        };
                        let list = {
                            let mut guard = cache.write().unwrap();
                            if guard.len() < MAX_CANDIDATES
                                || guard.contains_key(&candidate.instance)
                            {
                                guard.insert(candidate.instance.clone(), candidate);
                            }
                            guard.values().cloned().collect()
                        };
                        let _ = tx.send(LanEvent::PeerCandidates(list)).await;
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        let list = {
                            let mut guard = cache.write().unwrap();
                            guard
                                .remove(&fullname)
                                .map(|_| guard.values().cloned().collect())
                        };
                        if let Some(list) = list {
                            let _ = tx.send(LanEvent::PeerCandidates(list)).await;
                        }
                    }
                    _ => {}
                }
            }
        }));
        Ok(())
    }

    fn stop_peer_browse(&mut self) {
        if let Some(handle) = self.browsing_peer.take() {
            handle.abort();
        }
        if let Some(daemon) = &self.daemon {
            let _ = daemon.stop_browse(PEER_SERVICE);
        }
        self.peer_cache.write().unwrap().clear();
    }

    fn expire_stale(&mut self, now_ms: u64) {
        let mut p_guard = self.pairing_cache.write().unwrap();
        let before_p = p_guard.len();
        p_guard.retain(|_, c| now_ms.saturating_sub(c.seen_ms) < CANDIDATE_TTL_MS);
        if p_guard.len() != before_p {
            let _ = self.tx.try_send(LanEvent::PairingCandidates(
                p_guard.values().cloned().collect(),
            ));
        }
        drop(p_guard);

        let mut peer_guard = self.peer_cache.write().unwrap();
        let before_peer = peer_guard.len();
        peer_guard.retain(|_, c| now_ms.saturating_sub(c.seen_ms) < CANDIDATE_TTL_MS);
        if peer_guard.len() != before_peer {
            let _ = self.tx.try_send(LanEvent::PeerCandidates(
                peer_guard.values().cloned().collect(),
            ));
        }
    }
}

impl Drop for RealLanManager {
    fn drop(&mut self) {
        self.stop_pairing_advertise();
        self.stop_pairing_browse();
        self.stop_peer_advertise();
        self.stop_peer_browse();
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hint_is_order_independent_and_rejects_wrong_pair() {
        let nonce = [7u8; 16];
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        assert_eq!(compute_hint(&nonce, &a, &b), compute_hint(&nonce, &b, &a));
        assert_ne!(compute_hint(&nonce, &a, &b), compute_hint(&nonce, &a, &c));
        assert_ne!(
            compute_hint(&[8u8; 16], &a, &b),
            compute_hint(&nonce, &a, &b)
        );
    }
}
