#[cfg(any(target_os = "linux", test))]
use crate::worker::LoginSupervisor;
use anyhow::{Result, bail, ensure};
#[cfg(any(target_os = "linux", test))]
use inputshare_core::DeviceKind;
use inputshare_core::{
    Access, ApprovedDevice, Device, DeviceId, DeviceMatchResult, InputState, InventoryEntry,
    MAX_DEVICES, NetworkScope, PathKind, Row, Side, Stage, display_name,
};
use std::collections::{BTreeMap, BTreeSet};

pub const SETTLING_WINDOW_MS: u64 = 5_000;
pub const NEGOTIATE_TIMEOUT_MS: u64 = 10_000;

#[cfg(any(target_os = "linux", test))]
pub type SupervisorGrantKey = (Vec<([u8; 16], DeviceKind)>, bool);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolatileGrant {
    pub session_key: String,
    pub peer_digest: [u8; 32],
    pub permitted_paths: NetworkScope,
    pub send_devices: Vec<ApprovedDevice>,
    pub allow_receive: bool,
    pub remember_for_login: bool,
    pub allow_internet_input: bool,
    pub revision: u64,
}

impl VolatileGrant {
    pub fn valid_for(&self, session_key: &str, peer_digest: &[u8; 32], path: PathKind) -> bool {
        if self.session_key != session_key || self.peer_digest != *peer_digest {
            return false;
        }
        if self.send_devices.is_empty() && !self.allow_receive {
            return false;
        }
        match path {
            PathKind::Lan => true,
            PathKind::Tailscale => {
                self.permitted_paths == NetworkScope::LanAndInternet && self.allow_internet_input
            }
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn supervisor_key(&self) -> SupervisorGrantKey {
        let mut devs: Vec<_> = self.send_devices.iter().map(|d| (d.key, d.kind)).collect();
        devs.sort_by_key(|(k, kind)| (*k, *kind as u8));
        (devs, self.allow_receive)
    }

    // A newly authorized helper assigns fresh row IDs. Only bridge this one
    // transition for an explicit selection. Never use a port to restore on wake.
    pub fn match_once(&self, inventory: &[InventoryEntry]) -> DeviceMatchResult {
        let mut ids = Vec::new();
        for expected in &self.send_devices {
            let mut hits = inventory.iter().filter(|entry| {
                entry.device.kind == expected.kind && entry.device.key == expected.key
            });
            let Some(entry) = hits.next().filter(|entry| {
                expected.key != [0; 16]
                    && entry.device.access == Access::Available
                    && entry.device.bus == expected.bus
                    && entry.device.name == expected.name
                    && entry.strong_key == expected.strong_key
            }) else {
                return DeviceMatchResult::NeedsReview(vec![format!(
                    "Check {} in the unlocked list and review input again.",
                    expected.name
                )]);
            };
            if hits.next().is_some() || ids.contains(&entry.device.id) {
                return DeviceMatchResult::NeedsReview(vec![format!(
                    "Multiple devices match {}. Select the correct row and review again.",
                    expected.name
                )]);
            }
            ids.push(entry.device.id);
        }
        DeviceMatchResult::Matched(ids)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PoolPhase {
    #[default]
    Idle,
    WaitingWorker,
    Settling {
        started_ms: u64,
    },
    WaitingOffer {
        local_nonce: [u8; 16],
        offered_ids: Vec<DeviceId>,
        can_receive: bool,
    },
    WaitingReady {
        local_nonce: [u8; 16],
        peer_nonce: [u8; 16],
        deadline_ms: u64,
        offered_ids: Vec<DeviceId>,
        can_receive: bool,
        peer_devices: Vec<Device>,
        peer_can_receive: bool,
    },
    Arming {
        dialer_nonce: [u8; 16],
        listener_nonce: [u8; 16],
        local_armed: bool,
        peer_armed: bool,
        deadline_ms: u64,
    },
    Active,
}

#[derive(Default)]
pub struct ResumeState {
    pub grant: Option<VolatileGrant>,
    pub grant_revision: u64,
    pub pool_phase: PoolPhase,
    pub withdrawn_nonce: Option<[u8; 16]>,
    pub current_worker_ids: Option<Vec<DeviceId>>,
    pub input_state: InputState,
    pub strong_keys: BTreeMap<DeviceId, bool>,
    pub needs_review: Vec<String>,
    pub release_unconfirmed: bool,
    pub worker_has_access: bool,
    pub worker_inventory_ready: bool,
    pub last_selected_keys: Vec<[u8; 16]>,
    pub last_allow_receive: bool,
    #[cfg(any(target_os = "linux", test))]
    pub supervisor: Option<LoginSupervisor>,
    #[cfg(any(target_os = "linux", test))]
    pub supervisor_grant: Option<SupervisorGrantKey>,
    #[cfg(any(target_os = "linux", test))]
    pub supervisor_pending: bool,
}

pub struct GrantRequest<'a> {
    pub device_ids: &'a [DeviceId],
    pub allow_receive: bool,
    pub remember_for_login: bool,
    pub allow_internet_input: bool,
    pub session_key: String,
    pub peer_digest: [u8; 32],
    pub permitted_paths: NetworkScope,
}

impl ResumeState {
    pub fn inventory_entries(&self, rows: &[Row]) -> Vec<InventoryEntry> {
        rows.iter()
            .filter(|r| r.host == Side::Local)
            .map(|r| InventoryEntry {
                device: r.device.clone(),
                strong_key: self.strong_keys.get(&r.device.id).copied().unwrap_or(false),
            })
            .collect()
    }

    pub fn build_grant_from_selection(
        &mut self,
        rows: &[Row],
        req: GrantRequest<'_>,
    ) -> Result<VolatileGrant> {
        ensure!(
            !req.device_ids.is_empty() || req.allow_receive,
            "Select at least one local device or allow receiving input"
        );
        let entries = self.inventory_entries(rows);
        let mut selected = Vec::with_capacity(req.device_ids.len());
        let mut seen_ids = BTreeSet::new();
        for &id in req.device_ids {
            ensure!(seen_ids.insert(id), "Duplicate device selected");
            let entry = entries
                .iter()
                .find(|e| e.device.id == id)
                .ok_or_else(|| anyhow::anyhow!("Selected device is no longer present"))?;
            ensure!(
                entry.device.access != Access::Unsupported
                    && entry.device.access != Access::Unconfirmed,
                "{} cannot be shared",
                entry.device.name
            );
            let unique = entries
                .iter()
                .filter(|other| {
                    other.device.key == entry.device.key && other.device.kind == entry.device.kind
                })
                .count()
                == 1;
            if req.remember_for_login {
                ensure!(
                    entry.device.key != [0; 16] && entry.strong_key,
                    "{} lacks a unique hardware serial and cannot be restored automatically after sleep",
                    entry.device.name
                );
                ensure!(
                    unique,
                    "Multiple devices share {}'s hardware ID; cannot restore automatically",
                    entry.device.name
                );
            }
            selected.push(ApprovedDevice {
                // Ambiguous IDs cannot be carried across a helper restart.
                key: if unique { entry.device.key } else { [0; 16] },
                kind: entry.device.kind,
                bus: entry.device.bus,
                name: entry.device.name.clone(),
                strong_key: entry.strong_key,
            });
        }
        self.grant_revision = self.grant_revision.saturating_add(1);
        self.last_selected_keys = selected.iter().map(|d| d.key).collect();
        self.last_allow_receive = req.allow_receive;
        self.current_worker_ids =
            (self.worker_has_access && self.worker_inventory_ready && !req.remember_for_login)
                .then(|| req.device_ids.to_vec());
        let grant = VolatileGrant {
            session_key: req.session_key,
            peer_digest: req.peer_digest,
            permitted_paths: req.permitted_paths,
            send_devices: selected,
            allow_receive: req.allow_receive,
            remember_for_login: req.remember_for_login,
            allow_internet_input: req.allow_internet_input,
            revision: self.grant_revision,
        };
        self.grant = Some(grant.clone());
        self.needs_review.clear();
        Ok(grant)
    }

    pub fn build_manual_grant_from_pool(
        &mut self,
        rows: &[Row],
        session_key: String,
        peer_digest: [u8; 32],
        scope: NetworkScope,
        can_receive: bool,
    ) -> VolatileGrant {
        let selected: Vec<_> = rows
            .iter()
            .filter(|r| r.host == Side::Local && r.stage == Stage::Home)
            .collect();
        self.current_worker_ids = Some(selected.iter().map(|r| r.device.id).collect());
        let send_devices = selected
            .into_iter()
            .map(|r| ApprovedDevice {
                key: r.device.key,
                kind: r.device.kind,
                bus: r.device.bus,
                name: r.device.name.clone(),
                strong_key: self.strong_keys.get(&r.device.id).copied().unwrap_or(false),
            })
            .collect();
        self.grant_revision = self.grant_revision.saturating_add(1);
        let grant = VolatileGrant {
            session_key,
            peer_digest,
            permitted_paths: scope,
            send_devices,
            allow_receive: can_receive,
            remember_for_login: false,
            allow_internet_input: scope == NetworkScope::LanAndInternet,
            revision: self.grant_revision,
        };
        self.grant = Some(grant.clone());
        grant
    }

    pub fn clear_grant(&mut self) {
        self.grant = None;
        self.current_worker_ids = None;
        self.needs_review.clear();
        self.pool_phase = PoolPhase::Idle;
        self.shutdown_supervisor();
    }

    pub fn shutdown_supervisor(&mut self) {
        #[cfg(any(target_os = "linux", test))]
        {
            self.supervisor_grant = None;
            self.supervisor_pending = false;
            if let Some(sup) = self.supervisor.take() {
                tokio::spawn(sup.shutdown());
            }
        }
    }
}

pub fn validate_remote_pool_offer(
    devices: &[Device],
    peer_can_receive: bool,
    local_offered_count: usize,
    local_can_receive: bool,
) -> Result<Vec<Device>> {
    ensure!(devices.len() <= MAX_DEVICES, "Too many offered devices");
    let mut seen = BTreeSet::new();
    let mut cleaned = Vec::with_capacity(devices.len());
    for dev in devices {
        ensure!(
            dev.access == Access::Available,
            "Unavailable peer device offered"
        );
        ensure!(seen.insert(dev.id), "Duplicate peer device ID");
        let mut dev = dev.clone();
        dev.name = display_name(&dev.name, &format!("{:?}", dev.kind));
        cleaned.push(dev);
    }
    if local_offered_count > 0 && !peer_can_receive {
        bail!("Peer computer has not allowed receiving input");
    }
    if !cleaned.is_empty() && !local_can_receive {
        bail!("Local computer has not allowed receiving input");
    }
    // As in v1.0, two consenting receivers can connect before picking
    // devices. Each local device stays private until its owner clicks Share.
    if local_offered_count == 0 && cleaned.is_empty() && !(peer_can_receive && local_can_receive) {
        bail!("Share a device or enable receiving on both computers");
    }
    Ok(cleaned)
}
