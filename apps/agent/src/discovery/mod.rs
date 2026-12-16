pub mod lan;
pub mod tailscale;

use inputshare_core::NetworkSnapshot;
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPairingCandidate {
    pub instance: String,
    pub name: String,
    pub addrs: Vec<(u32, SocketAddr)>,
    pub seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerCandidate {
    pub instance: String,
    pub addrs: Vec<(u32, SocketAddr)>,
    pub seen_ms: u64,
}

#[derive(Debug, Clone)]
pub enum LanEvent {
    PairingCandidates(Vec<LanPairingCandidate>),
    PeerCandidates(Vec<LanPeerCandidate>),
    Blocked(String),
}

pub fn sanitize_candidates_for_network(
    addrs: &[(u32, SocketAddr)],
    snapshot: &NetworkSnapshot,
) -> Vec<(u32, SocketAddr)> {
    let mut valid = Vec::new();
    for &(scope, addr) in addrs {
        if let Some(path) = snapshot.validate_lan_target(addr, scope) {
            let entry = (path.iface_index, path.remote_target);
            if !valid.contains(&entry) {
                valid.push(entry);
            }
        }
    }
    valid
}
