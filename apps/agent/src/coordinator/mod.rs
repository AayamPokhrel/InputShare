mod connection;
mod handoff;
mod resume;

#[cfg(any(target_os = "linux", test))]
use crate::worker::LoginSupervisor;
use crate::{
    cursor,
    discovery::{
        LanEvent,
        lan::LanManager,
        tailscale::{ProviderSnapshot, ProviderState, TailscaleProvider},
    },
    identity::{OverlayBinding, Store},
    platform::{DesktopStatus, PlatformEvent, PlatformWatcher, boottime_ms},
    pool::Pool,
    worker::{Worker, WorkerEvent},
};
use anyhow::{Context, Result, bail, ensure};
use connection::{
    ConnectionState, LAN_PREFERENCE_WINDOW_MS, ManualAttempt, NETWORK_SANITY_INTERVAL_MS,
    NONCE_ROTATE_INTERVAL_MS, ONE_TIME_START_WINDOW_MS, PAIRING_WINDOW_MS,
    PRESENCE_PING_INTERVAL_MS, PRESENCE_TIMEOUT_MS, PairMode, SUSPEND_GAP_THRESHOLD_MS,
    VERIFY_WINDOW_MS, network_topology_hash,
};
use handoff::Handoff;
use inputshare_core::{
    Access, BlockReason, ConnectivityState, Device, DeviceId, DeviceKind, DeviceMatchResult,
    DisconnectCause, InputState, LEASE, NetworkScope, NetworkSnapshot, PathKind, ReleaseOutcome,
    Route, Side, Stage, TransportPath, TransportRole, display_name, elect_role,
    match_approved_devices, normalize_ip, valid_report,
};
#[cfg(target_os = "linux")]
use inputshare_ipc::SupervisorInit;
use inputshare_ipc::{
    Action, CandidateSummary, Capabilities, Command, Event, HelperStopCause, LinkedOverlayInfo,
    PendingOverlayLink, Snapshot, State,
};
use inputshare_protocol::{Control, PeerAvailability, PeerStopReason, Report};
use inputshare_transport::{
    DialedAttempt, Link, ListenerEvent, Message, PairServer, PeerIntroInfo, SessionListener,
    TransportFailure, fingerprint, fingerprint_bytes, pair_dial,
};
use resume::{
    NEGOTIATE_TIMEOUT_MS, PoolPhase, ResumeState, SETTLING_WINDOW_MS, validate_remote_pool_offer,
};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

#[cfg(target_os = "windows")]
fn filter_driver_registered() -> bool {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };
    let subkey: Vec<u16> = "SYSTEM\\CurrentControlSet\\Services\\inputshare_filter\0"
        .encode_utf16()
        .collect();
    let mut key = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut key) };
    if rc == 0 {
        unsafe { RegCloseKey(key) };
        true
    } else {
        false
    }
}

#[cfg(target_os = "windows")]
fn windows_idle_notice(devices: &[Device]) -> String {
    if devices
        .iter()
        .any(|d| matches!(d.access, Access::Available | Access::Restricted))
    {
        return String::new();
    }
    if filter_driver_registered() {
        "Filter driver installed; reboot with Test Signing (or Microsoft-signed driver) to send input."
            .into()
    } else {
        "Windows devices stay local. Install the InputShare filter driver to send input.".into()
    }
}

enum Job {
    PairCert {
        pair_gen: u64,
        overlay_node_id: Option<String>,
        result: Result<Vec<u8>>,
    },
    Dialed {
        generation: u64,
        path: PathKind,
        target: SocketAddr,
        result: Result<DialedAttempt>,
    },
    Selected {
        generation: u64,
        path: PathKind,
        peer: PeerIntroInfo,
        result: Result<Link>,
    },
    Provider(ProviderSnapshot),
    #[cfg(any(target_os = "linux", test))]
    Supervisor {
        generation: u64,
        grant_rev: u64,
        grant_key: (Vec<([u8; 16], DeviceKind)>, bool),
        result: Result<LoginSupervisor>,
    },
}

pub struct Agent {
    store: Store,
    worker: Worker,
    pool: Pool,
    link: Option<Link>,
    jobs: JoinSet<Job>,
    state: State,
    notice: String,
    name: String,
    peer: Option<String>,
    handoff: Handoff,
    pulses: VecDeque<(u64, u64, Instant)>,
    early_reports: VecDeque<(Report, Instant)>,
    last_ack: u64,
    peer_pulse: u64,
    #[cfg(target_os = "linux")]
    warm: [bool; 2],
    platform: PlatformWatcher,
    desktop: DesktopStatus,
    network: NetworkSnapshot,
    lan: LanManager,
    tailscale: TailscaleProvider,
    conn: ConnectionState,
    resume: ResumeState,
    pair_generation: u64,
    pending_peer_offer: Option<([u8; 16], Vec<Device>, bool)>,
    #[cfg(test)]
    now_override: Option<u64>,
    #[cfg(test)]
    test_worker_factory: Option<Box<dyn FnMut(bool) -> Result<Worker> + Send>>,
}

impl Agent {
    pub async fn start(store: Store) -> Result<Self> {
        let mut worker = Worker::launch(false)?;
        let first = tokio::time::timeout(Duration::from_secs(4), worker.next())
            .await
            .context("Timed out starting input helper")??;
        #[cfg(target_os = "linux")]
        let name = display_name(
            &std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default(),
            "Linux",
        );
        #[cfg(target_os = "windows")]
        let name = display_name(
            &std::env::var("COMPUTERNAME").unwrap_or_default(),
            "Windows",
        );
        let platform = PlatformWatcher::start().await;
        let lan = LanManager::new();
        let tailscale = TailscaleProvider::new();
        let mut agent = Self::with_backends(store, worker, name, platform, lan, tailscale);
        agent.worker_event(first)?;
        if let Some(warn) = agent.store.settings_warning.clone() {
            agent.notice = warn;
        }
        let now_ms = agent.now_ms();
        agent.reconcile(now_ms).await;
        Ok(agent)
    }

    fn with_backends(
        store: Store,
        worker: Worker,
        name: String,
        platform: PlatformWatcher,
        mut lan: LanManager,
        tailscale: TailscaleProvider,
    ) -> Self {
        let now_ms = boottime_ms();
        let desktop = platform.desktop_status();
        let network = platform.network_snapshot();
        lan.update_network(&network);
        let mut conn = ConnectionState::new(now_ms);
        conn.last_network_hash = network_topology_hash(&network);
        let peer_name = store.connection.peer_name.clone();
        Self {
            store,
            worker,
            pool: Pool::default(),
            link: None,
            jobs: JoinSet::new(),
            state: State::Starting,
            notice: String::new(),
            name,
            peer: peer_name,
            handoff: Handoff::default(),
            pulses: VecDeque::new(),
            early_reports: VecDeque::new(),
            last_ack: 0,
            peer_pulse: 0,
            #[cfg(target_os = "linux")]
            warm: [false; 2],
            platform,
            desktop,
            network,
            lan,
            tailscale,
            conn,
            resume: ResumeState::default(),
            pair_generation: 1,
            pending_peer_offer: None,
            #[cfg(test)]
            now_override: None,
            #[cfg(test)]
            test_worker_factory: None,
        }
    }

    fn now_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(t) = self.now_override {
            return t;
        }
        boottime_ms()
    }

    fn display_name(&self) -> String {
        display_name(&self.store.preferences.name, &self.name)
    }

    fn local_fp(&self) -> [u8; 32] {
        fingerprint_bytes(&self.store.identity.cert)
    }

    fn peer_fp(&self) -> Option<[u8; 32]> {
        self.store.pin.as_deref().map(fingerprint_bytes)
    }

    pub fn idle(&self) -> bool {
        self.state == State::Idle && !self.conn.is_pairing_active() && self.link.is_none()
    }

    pub fn has_active_reconnect_intent(&self) -> bool {
        if self.store.pin.is_none() || self.store.connection.paused {
            return false;
        }
        let now_ms = self.now_ms();
        self.store.connection.auto_reconnect
            || self.conn.one_time_until_ms.is_some_and(|t| now_ms < t)
            || self.conn.manual_override.is_some()
            || self.link.is_some()
    }

    fn derive_state(&self) -> State {
        match &self.conn.pair_mode {
            PairMode::Verifying { .. } => return State::Verify,
            PairMode::None => {}
            _ => return State::Pairing,
        }
        if self.resume.input_state == InputState::Active && self.link.is_some() {
            return State::Connected;
        }
        if self.link.is_some() {
            return State::Authenticated;
        }
        if let Some(m) = &self.conn.manual_override {
            return if m.listen {
                State::Listening
            } else {
                State::Connecting
            };
        }
        if matches!(
            self.resume.pool_phase,
            PoolPhase::WaitingWorker | PoolPhase::Settling { .. }
        ) && self.link.is_none()
        {
            return State::Unlocking;
        }
        if self.resume.worker_has_access && self.link.is_none() {
            return State::Unlocked;
        }
        if self.state == State::Starting {
            State::Starting
        } else {
            State::Idle
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let now_ms = self.now_ms();
        let state = self.derive_state();
        let retry_in_secs = if matches!(self.conn.connectivity, ConnectivityState::Backoff) {
            self.conn
                .retry
                .next_deadline_ms()
                .map(|at| at.saturating_sub(now_ms).div_ceil(1000))
        } else {
            None
        };
        let candidate = match &self.conn.pair_mode {
            PairMode::Verifying { cert, .. } => Some(fingerprint(cert)),
            _ => None,
        };
        let pair_candidates = self
            .conn
            .pair_candidates
            .iter()
            .map(|(id, c)| CandidateSummary {
                id: id.clone(),
                name: c.name.clone(),
                source: "LAN".into(),
                detail: c
                    .addrs
                    .first()
                    .map(|(_, a)| a.ip().to_string())
                    .unwrap_or_default(),
            })
            .collect();
        let tailscale_peers = if self.store.connection.scope == NetworkScope::LanAndInternet {
            self.conn
                .tailscale_candidates
                .iter()
                .map(|(id, p)| CandidateSummary {
                    id: id.clone(),
                    name: p.name.clone(),
                    source: "Tailscale".into(),
                    detail: if p.online { "Online" } else { "Offline" }.into(),
                })
                .collect()
        } else {
            Vec::new()
        };
        let provider_status = match &self.conn.provider_snapshot.state {
            ProviderState::Ready => "Ready".into(),
            ProviderState::NotInstalled => "Tailscale not installed".into(),
            ProviderState::SignedOut(s)
            | ProviderState::Offline(s)
            | ProviderState::Unsupported(s)
            | ProviderState::Error(s) => s.clone(),
        };
        let provider_available = matches!(self.conn.provider_snapshot.state, ProviderState::Ready);
        let linked_overlay = self
            .store
            .connection
            .overlay
            .as_ref()
            .map(|o| LinkedOverlayInfo {
                local_node_id: o.local_node_id.clone(),
                peer_node_id: o.peer_node_id.clone(),
                peer_name: o.peer_name.clone(),
            });
        let strong_keys = self
            .resume
            .strong_keys
            .iter()
            .filter_map(|(&id, &strong)| strong.then_some(id))
            .collect();

        let paired_fp = self.store.pin.as_deref().map(fingerprint);
        let has_peer = self.store.pin.is_some();
        let authenticated = self.link.is_some();
        let connected = state == State::Connected;
        let can_stop = authenticated
            || self.has_active_reconnect_intent()
            || self.conn.is_pairing_active()
            || self.resume.worker_has_access
            || matches!(
                self.conn.connectivity,
                ConnectivityState::WaitingForUnlock
                    | ConnectivityState::WaitingForNetwork
                    | ConnectivityState::LookingForPeer
                    | ConnectivityState::Authenticating
                    | ConnectivityState::Backoff
            );
        let can_start = has_peer
            && !authenticated
            && (self.store.connection.paused
                || !self.has_active_reconnect_intent()
                || matches!(
                    self.conn.connectivity,
                    ConnectivityState::Offline | ConnectivityState::Blocked(_)
                ));
        let can_retry = has_peer
            && !self.store.connection.paused
            && !authenticated
            && matches!(
                self.conn.connectivity,
                ConnectivityState::Backoff
                    | ConnectivityState::WaitingForNetwork
                    | ConnectivityState::LookingForPeer
                    | ConnectivityState::Blocked(
                        BlockReason::NoUsableLan | BlockReason::ProviderUnavailable
                    )
            );
        let can_resume_input = authenticated
            && !connected
            && matches!(
                self.resume.pool_phase,
                PoolPhase::Idle | PoolPhase::WaitingOffer { .. }
            );
        let can_switch_to_local = authenticated
            && matches!(self.conn.path, TransportPath::Tailscale { .. })
            && self.conn.lan_available_to_switch;
        let can_pair_tailscale = self.store.connection.scope == NetworkScope::LanAndInternet
            && !has_peer
            && provider_available;
        let can_link_tailscale = self.conn.pending_overlay_link.is_some();
        let can_unlink_tailscale = linked_overlay.is_some();

        Snapshot {
            state,
            name: self.display_name(),
            preferences: self.store.preferences.clone(),
            identity: fingerprint(&self.store.identity.cert),
            paired: paired_fp,
            candidate,
            rows: self.pool.rows.clone(),
            strong_keys,
            peer: self.peer.clone(),
            notice: self.notice.clone(),
            layout: self.handoff.layout.clone(),
            handoff: self.handoff_status(),
            connectivity: self.conn.connectivity,
            path: self.conn.path,
            input_state: self.resume.input_state,
            scope: self.store.connection.scope,
            auto_reconnect: self.store.connection.auto_reconnect,
            paused: self.store.connection.paused,
            resume_for_login: self
                .resume
                .grant
                .as_ref()
                .is_some_and(|g| g.remember_for_login),
            allow_receive: self.resume.grant.as_ref().is_some_and(|g| g.allow_receive),
            allow_internet_input: self
                .resume
                .grant
                .as_ref()
                .is_some_and(|g| g.allow_internet_input),
            retry_in_secs,
            disconnect_cause: self.conn.last_cause,
            release_unconfirmed: self.resume.release_unconfirmed,
            needs_review: self.resume.needs_review.clone(),
            input_request: self
                .pending_peer_offer
                .as_ref()
                .map(|(_, devices, receive)| inputshare_ipc::InputRequest {
                    device_count: devices.len(),
                    allow_receive: *receive,
                }),
            provider_status,
            provider_available,
            linked_overlay,
            pending_overlay_link: self.conn.pending_overlay_link.clone(),
            pair_candidates,
            tailscale_peers,
            lan_available_to_switch: can_switch_to_local,
            pair_remaining_secs: self.conn.pair_remaining_secs(now_ms),
            settings_warning: self.store.settings_warning.clone(),
            capabilities: Capabilities {
                can_start,
                can_retry,
                can_resume_input,
                can_stop,
                can_switch_to_local,
                can_pair_tailscale,
                can_link_tailscale,
                can_unlink_tailscale,
            },
        }
    }

    fn send(&self, message: Control) -> Result<()> {
        self.link
            .as_ref()
            .context("No active session")?
            .send(inputshare_transport::Message::Control(message))
    }

    fn send_best_effort_stop(&self, reason: PeerStopReason) {
        if let Some(link) = &self.link {
            let _ = link.send(inputshare_transport::Message::Control(Control::Stop(
                reason,
            )));
        }
    }

    fn local_availability(&self) -> PeerAvailability {
        if self.store.connection.paused {
            PeerAvailability::Paused
        } else if !self.desktop.active_unlocked {
            PeerAvailability::WaitingForUnlock
        } else if !self.resume.needs_review.is_empty() {
            PeerAvailability::ReviewDevices
        } else if let (Some(grant), Some(peer_fp), Some(kind)) =
            (&self.resume.grant, self.peer_fp(), self.conn.path.kind())
            && grant.valid_for(&self.desktop.session_key, &peer_fp, kind)
        {
            PeerAvailability::ReadyToNegotiate
        } else {
            PeerAvailability::NeedsLocalApproval
        }
    }

    fn clear_volatile_session_state(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.warm = [false; 2];
        }
        self.handoff = Handoff::default();
        self.pulses.clear();
        self.early_reports.clear();
        self.last_ack = 0;
        self.peer_pulse = 0;
        self.pending_peer_offer = None;
        self.resume.withdrawn_nonce = None;
        self.pool.clear_session();
        self.resume.pool_phase = PoolPhase::Idle;
    }

    async fn break_session(&mut self, cause: DisconnectCause, detail: String, now_ms: u64) {
        // 1. Invalidate old generation synchronously and apply stop/grant rules.
        self.conn.bump_generation();
        self.conn.last_cause = Some(cause);
        self.conn.path = TransportPath::None;

        if cause.pauses_locally() {
            let mut next = self.store.connection.clone();
            next.paused = true;
            if let Err(err) = self.store.save_connection(next) {
                self.store.connection.paused = true;
                self.notice = format!("{detail}. Failed to save pause setting: {err:#}");
            }
            self.conn.one_time_until_ms = None;
            self.conn.manual_override = None;
            self.conn.retry.pause();
        }
        if cause.clears_same_login_grant()
            || self
                .resume
                .grant
                .as_ref()
                .is_some_and(|g| !g.remember_for_login)
        {
            self.resume.clear_grant();
        }

        // 2. Initiate local release immediately without waiting on network.
        let stop_reason = match cause {
            DisconnectCause::UserStop | DisconnectCause::Forget => PeerStopReason::UserStop,
            DisconnectCause::Quit => PeerStopReason::Quit,
            DisconnectCause::Suspend => PeerStopReason::Suspend,
            DisconnectCause::LocalLock | DisconnectCause::DisplayOff => PeerStopReason::Lock,
            DisconnectCause::InterfaceChange => PeerStopReason::PolicyChanged,
            DisconnectCause::IdentityMismatch | DisconnectCause::ProtocolViolation => {
                PeerStopReason::Conflict
            }
            _ => PeerStopReason::UserStop,
        };
        self.send_best_effort_stop(stop_reason);
        let was_armed = matches!(
            self.resume.input_state,
            InputState::Active | InputState::Preparing | InputState::Releasing
        ) || self.resume.worker_has_access;
        self.resume.input_state = if was_armed {
            InputState::Releasing
        } else {
            InputState::Private
        };

        // 3. Close transport and abort pending async jobs for the dead generation.
        self.link = None;
        self.jobs.abort_all();
        self.lan.stop_peer_advertise();
        self.lan.stop_peer_browse();
        self.conn.lan_candidates.clear();
        self.clear_volatile_session_state();

        let release = self.worker.shutdown().await;
        self.resume.worker_has_access = false;
        self.resume.worker_inventory_ready = false;

        // 4. Record confirmed or unconfirmed release outcome.
        if was_armed && !matches!(release, ReleaseOutcome::Confirmed) {
            self.resume.release_unconfirmed = true;
            self.resume.input_state = InputState::ReleaseUnconfirmed;
            self.resume.clear_grant();
            self.conn.last_cause = Some(DisconnectCause::ReleaseUnconfirmed);
            let err_msg = match release {
                ReleaseOutcome::Failed(s) => s,
                _ => "Could not confirm input release".into(),
            };
            self.notice = format!("{detail}. Release unconfirmed: {err_msg}");
        } else {
            if matches!(release, ReleaseOutcome::Confirmed)
                && cause != DisconnectCause::ReleaseUnconfirmed
            {
                self.resume.release_unconfirmed = false;
            }
            self.resume.input_state = if cause.blocks_input_locally() {
                if cause == DisconnectCause::ReleaseUnconfirmed {
                    self.resume.release_unconfirmed = true;
                    InputState::ReleaseUnconfirmed
                } else {
                    InputState::NeedsLocalApproval
                }
            } else {
                InputState::Private
            };
            if !detail.is_empty() {
                self.notice = detail;
            }
        }

        // 5. Restore read-only local inventory unless quitting.
        if cause != DisconnectCause::Quit {
            self.restore_readonly_worker().await;
            if cause.allows_retry(
                self.store.connection.auto_reconnect,
                self.store.connection.paused,
            ) && self.store.pin.is_some()
            {
                if cause == DisconnectCause::PeerStop {
                    // Wait quietly for peer to become available again without frantic retries.
                    self.conn
                        .retry
                        .schedule_failure(now_ms, self.conn.jitter_pm());
                } else if cause.is_desktop_unavailable() {
                    self.conn.retry.pause();
                } else {
                    self.conn
                        .retry
                        .schedule_failure(now_ms, self.conn.jitter_pm());
                }
            } else {
                self.conn.retry.pause();
                self.conn.one_time_until_ms = None;
                self.conn.manual_override = None;
            }
            self.reconcile(now_ms).await;
        }
    }

    async fn restore_readonly_worker(&mut self) {
        #[cfg(test)]
        if let Some(factory) = self.test_worker_factory.as_mut() {
            match factory(false) {
                Ok(worker) => {
                    self.worker = worker;
                }
                Err(e) => {
                    self.notice = format!("Could not launch input inventory helper: {e:#}");
                }
            }
            return;
        }
        match Worker::launch(false) {
            Ok(mut worker) => {
                match tokio::time::timeout(Duration::from_secs(4), worker.next()).await {
                    Ok(Ok(ev)) => {
                        self.worker = worker;
                        let _ = self.worker_event(ev);
                    }
                    _ => {
                        let _ = worker.shutdown().await;
                        #[cfg(test)]
                        {
                            let (sim, _, _) = Worker::simulated();
                            self.worker = sim;
                        }
                        #[cfg(not(test))]
                        {
                            self.notice = "Could not refresh local input device list".into();
                        }
                    }
                }
            }
            Err(e) => {
                self.notice = format!("Could not launch input inventory helper: {e:#}");
            }
        }
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.send_best_effort_stop(PeerStopReason::Quit);
        self.conn.bump_generation();
        self.link = None;
        self.jobs.abort_all();
        self.lan.stop_all();
        self.clear_volatile_session_state();
        self.resume.clear_grant();
        let release = self.worker.shutdown().await;
        match release {
            ReleaseOutcome::Confirmed | ReleaseOutcome::NotArmed => Ok(()),
            ReleaseOutcome::Pending => bail!("Input release is still pending"),
            ReleaseOutcome::Failed(s) => bail!("{s}"),
        }
    }

    fn cancel_pairing(&mut self, msg: Option<String>) {
        self.pair_generation = self.pair_generation.saturating_add(1);
        self.lan.stop_pairing_advertise();
        self.lan.stop_pairing_browse();
        self.conn.pair_mode = PairMode::None;
        self.conn.pair_candidates.clear();
        self.conn.tailscale_candidates.clear();
        if let Some(m) = msg {
            self.notice = m;
        }
        self.state = self.derive_state();
    }

    pub async fn command(&mut self, cmd: Command) -> Result<()> {
        let now_ms = self.now_ms();
        match cmd {
            Command::Status | Command::Watch => return Ok(()),
            Command::SetLayout(layout) => self.configure_layout(layout)?,
            Command::Configure(preferences) => {
                ensure!(
                    self.link.is_none() && !self.conn.is_pairing_active(),
                    "Stop sharing before changing settings"
                );
                self.store.configure(preferences)?;
            }
            Command::Quit => {
                let mut next = self.store.connection.clone();
                next.paused = true;
                let _ = self.store.save_connection(next);
                return self.shutdown().await;
            }
            Command::Stop => {
                if self.conn.is_pairing_active() {
                    self.cancel_pairing(Some("Pairing cancelled".into()));
                }
                self.break_session(DisconnectCause::UserStop, "Sharing stopped".into(), now_ms)
                    .await;
            }
            Command::Forget => {
                if self.conn.is_pairing_active() {
                    self.cancel_pairing(None);
                }
                let res = self.store.forget();
                self.peer = None;
                let msg = if res.is_ok() {
                    "Pairing removed".into()
                } else {
                    "Pairing cleared locally".into()
                };
                self.break_session(DisconnectCause::Forget, msg, now_ms)
                    .await;
                res?;
            }
            Command::CancelPair => {
                ensure!(self.conn.is_pairing_active(), "No pairing in progress");
                self.cancel_pairing(Some("Pairing cancelled".into()));
            }
            Command::PairDiscover(make_discoverable) => {
                ensure!(
                    self.store.pin.is_none()
                        && self.link.is_none()
                        && !self.conn.is_pairing_active(),
                    "Forget the existing peer and stop current operations before pairing"
                );
                self.pair_generation = self.pair_generation.saturating_add(1);
                let pair_gen = self.pair_generation;
                if make_discoverable {
                    let addrs: Vec<SocketAddr> = self
                        .network
                        .lan_bind_addrs(inputshare_protocol::PORT)
                        .into_iter()
                        .map(|(_, a)| a)
                        .collect();
                    ensure!(
                        !addrs.is_empty(),
                        "No usable local network interface for pairing"
                    );
                    let server = Arc::new(PairServer::bind(&addrs)?);
                    let port = server
                        .local_addrs()
                        .first()
                        .map(|a| a.port())
                        .unwrap_or(inputshare_protocol::PORT);
                    self.lan
                        .advertise_pairing(&self.display_name(), port, &self.network)?;
                    let local_cert = self.store.identity.cert.clone();
                    let net_snap = self.network.clone();
                    let srv = server.clone();
                    self.jobs.spawn(async move {
                        let res = srv
                            .accept(&local_cert, move |remote, local| {
                                net_snap.validate_lan_incoming(remote, local)
                            })
                            .await
                            .map(|(cert, _, _)| cert);
                        Job::PairCert {
                            pair_gen,
                            overlay_node_id: None,
                            result: res,
                        }
                    });
                    self.conn.pair_mode = PairMode::Discoverable {
                        until_ms: now_ms + PAIRING_WINDOW_MS,
                    };
                    self.notice = "Available for pairing on this local network".into();
                } else {
                    self.lan.start_pairing_browse(&self.network)?;
                    self.conn.pair_mode = PairMode::Browsing {
                        until_ms: now_ms + PAIRING_WINDOW_MS,
                    };
                    self.notice = "Looking for nearby computers…".into();
                }
            }
            Command::PairSelect(candidate_id) => {
                ensure!(
                    matches!(self.conn.pair_mode, PairMode::Browsing { .. }),
                    "Start looking for nearby computers first"
                );
                let candidate = self
                    .conn
                    .pair_candidates
                    .get(&candidate_id)
                    .cloned()
                    .context("Selected computer is no longer available")?;
                let mut valid_path = None;
                for &(scope, addr) in &candidate.addrs {
                    if let Some(p) = self.network.validate_lan_target(addr, scope) {
                        valid_path = Some(p);
                        break;
                    }
                }
                let path = valid_path.context("Selected computer is not on a usable local link")?;
                self.pair_generation = self.pair_generation.saturating_add(1);
                let pair_gen = self.pair_generation;
                let local_cert = self.store.identity.cert.clone();
                self.jobs.spawn(async move {
                    let res =
                        pair_dial(&local_cert, Some(path.local_bind), path.remote_target).await;
                    Job::PairCert {
                        pair_gen,
                        overlay_node_id: None,
                        result: res,
                    }
                });
                self.notice = format!("Pairing with {}…", candidate.name);
            }
            Command::Pair { addr, listen } => {
                ensure!(
                    self.store.pin.is_none()
                        && self.link.is_none()
                        && !self.conn.is_pairing_active(),
                    "Stop sharing and forget the existing peer before pairing"
                );
                self.pair_generation = self.pair_generation.saturating_add(1);
                let pair_gen = self.pair_generation;
                let local_cert = self.store.identity.cert.clone();
                if listen {
                    let addrs = self.resolve_listen_addrs(addr)?;
                    let server = Arc::new(PairServer::bind(&addrs)?);
                    let net_snap = self.network.clone();
                    let scope = self.store.connection.scope;
                    let ts_ips = self.conn.provider_snapshot.local_ips.clone();
                    let allow_loop = {
                        #[cfg(test)]
                        {
                            self.conn.test_allow_loopback
                        }
                        #[cfg(not(test))]
                        {
                            false
                        }
                    };
                    let srv = server.clone();
                    self.jobs.spawn(async move {
                        let res = srv
                            .accept(&local_cert, move |remote, local| {
                                if allow_loop
                                    && remote.ip().is_loopback()
                                    && local.ip().is_loopback()
                                {
                                    return true;
                                }
                                net_snap.validate_lan_incoming(remote, local)
                                    || (scope == NetworkScope::LanAndInternet
                                        && ts_ips.iter().any(|ip| {
                                            normalize_ip(*ip) == normalize_ip(local.ip())
                                        }))
                            })
                            .await
                            .map(|(cert, _, _)| cert);
                        Job::PairCert {
                            pair_gen,
                            overlay_node_id: None,
                            result: res,
                        }
                    });
                    self.conn.pair_mode = PairMode::Manual {
                        until_ms: now_ms + PAIRING_WINDOW_MS,
                    };
                    self.notice = format!("Waiting for pairing on {addr}");
                } else {
                    let (_, path) = self
                        .conn
                        .validate_target(
                            &self.network,
                            self.store.connection.scope,
                            &self.conn.provider_snapshot.local_ips,
                            &self
                                .conn
                                .provider_snapshot
                                .peers
                                .iter()
                                .flat_map(|p| p.ips.iter().copied())
                                .collect::<Vec<_>>(),
                            addr,
                            0,
                        )
                        .context("Address is outside the permitted network scope")?;
                    self.jobs.spawn(async move {
                        let res =
                            pair_dial(&local_cert, Some(path.local_bind), path.remote_target).await;
                        Job::PairCert {
                            pair_gen,
                            overlay_node_id: None,
                            result: res,
                        }
                    });
                    self.conn.pair_mode = PairMode::Manual {
                        until_ms: now_ms + PAIRING_WINDOW_MS,
                    };
                    self.notice = format!("Pairing with {addr}");
                }
            }
            Command::PairTailscale { node_id, listen } => {
                ensure!(
                    self.store.connection.scope == NetworkScope::LanAndInternet,
                    "Enable 'Same network + Internet' in Settings first"
                );
                ensure!(
                    self.store.pin.is_none()
                        && self.link.is_none()
                        && !self.conn.is_pairing_active(),
                    "Forget the existing peer before pairing"
                );
                let provider = self.tailscale.query(true).await;
                self.conn.provider_snapshot = provider.clone();
                ensure!(
                    provider.state == ProviderState::Ready,
                    "Tailscale is not ready"
                );
                let peer = provider
                    .peer_by_id(&node_id)
                    .cloned()
                    .context("Selected Tailscale device not found")?;
                let local_bind_addrs: Vec<SocketAddr> = provider
                    .local_ips
                    .iter()
                    .map(|&ip| SocketAddr::new(ip, inputshare_protocol::PORT))
                    .collect();
                ensure!(!local_bind_addrs.is_empty(), "No local Tailscale address");

                self.pair_generation = self.pair_generation.saturating_add(1);
                let pair_gen = self.pair_generation;
                let local_cert = self.store.identity.cert.clone();
                let peer_ips = peer.ips.clone();
                let peer_name = peer.name.clone();
                if listen {
                    let server = Arc::new(PairServer::bind(&local_bind_addrs)?);
                    let srv = server.clone();
                    let allowed_remote = peer_ips.clone();
                    let nid = node_id.clone();
                    self.jobs.spawn(async move {
                        let res = srv
                            .accept(&local_cert, move |remote, _| {
                                allowed_remote.contains(&normalize_ip(remote.ip()))
                            })
                            .await
                            .map(|(cert, _, _)| cert);
                        Job::PairCert {
                            pair_gen,
                            overlay_node_id: Some(nid),
                            result: res,
                        }
                    });
                    self.conn.pair_mode = PairMode::TailscaleWaiting {
                        until_ms: now_ms + PAIRING_WINDOW_MS,
                    };
                    self.notice = format!("Waiting for {peer_name} over Tailscale…");
                } else {
                    let path = self
                        .network
                        .validate_tailscale_target(
                            &provider.local_ips,
                            &peer.ips,
                            SocketAddr::new(peer.ips[0], inputshare_protocol::PORT),
                        )
                        .context("Tailscale route to selected peer is not active")?;
                    let nid = node_id.clone();
                    self.jobs.spawn(async move {
                        let res =
                            pair_dial(&local_cert, Some(path.local_bind), path.remote_target).await;
                        Job::PairCert {
                            pair_gen,
                            overlay_node_id: Some(nid),
                            result: res,
                        }
                    });
                    self.conn.pair_mode = PairMode::TailscaleDialing {
                        until_ms: now_ms + PAIRING_WINDOW_MS,
                    };
                    self.notice = format!("Pairing with {peer_name} over Tailscale…");
                }
            }
            Command::Trust(pin) => {
                let PairMode::Verifying {
                    cert,
                    until_ms,
                    overlay_node_id,
                } = std::mem::replace(&mut self.conn.pair_mode, PairMode::None)
                else {
                    bail!("No pairing in progress");
                };
                if now_ms >= until_ms {
                    self.cancel_pairing(Some("Pairing expired".into()));
                    bail!("Pairing expired");
                }
                if !pin.eq_ignore_ascii_case(&fingerprint(&cert)) {
                    self.conn.pair_mode = PairMode::Verifying {
                        cert,
                        until_ms,
                        overlay_node_id,
                    };
                    bail!("Fingerprint mismatch");
                }
                self.lan.stop_pairing_advertise();
                self.lan.stop_pairing_browse();
                self.conn.pair_candidates.clear();
                self.store.trust(cert.clone())?;
                if let Some(peer_node) = overlay_node_id
                    && let Some(local_node) = &self.conn.provider_snapshot.local_node_id
                {
                    let peer_name = self
                        .conn
                        .provider_snapshot
                        .peer_by_id(&peer_node)
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| "Tailscale peer".into());
                    let mut next = self.store.connection.clone();
                    next.overlay = Some(OverlayBinding {
                        peer_fingerprint: fingerprint_bytes(&cert),
                        local_node_id: local_node.clone(),
                        peer_node_id: peer_node,
                        peer_name,
                    });
                    self.store.save_connection(next)?;
                }
                self.notice =
                    "Paired. Enable Reconnect automatically in Settings or click Start.".into();
            }
            Command::SetScope(scope) => {
                let mut next = self.store.connection.clone();
                let narrowing =
                    next.scope == NetworkScope::LanAndInternet && scope == NetworkScope::LanOnly;
                next.scope = scope;
                self.store.save_connection(next)?;
                if narrowing {
                    self.tailscale.invalidate();
                    self.conn.tailscale_candidates.clear();
                    self.conn.pending_overlay_link = None;
                    if matches!(self.conn.path, TransportPath::Tailscale { .. }) {
                        self.break_session(
                            DisconnectCause::InterfaceChange,
                            "Switched to Same network only".into(),
                            now_ms,
                        )
                        .await;
                    }
                } else if scope == NetworkScope::LanAndInternet {
                    self.spawn_provider_refresh(true);
                }
                self.reconcile(now_ms).await;
            }
            Command::SetAutoReconnect(enabled) => {
                ensure!(
                    self.store.pin.is_some() || !enabled,
                    "Pair a computer before enabling automatic reconnect"
                );
                let mut next = self.store.connection.clone();
                next.auto_reconnect = enabled;
                // Enabling via Settings must never clear an existing local pause latch.
                self.store.save_connection(next)?;
                if !enabled {
                    // Disabling cancels pending automatic reconnects and revokes future
                    // automatic restores without breaking a healthy active pool.
                    if let Some(g) = self.resume.grant.as_mut() {
                        g.remember_for_login = false;
                    }
                    self.resume.shutdown_supervisor();
                    if self.link.is_none() && self.conn.one_time_until_ms.is_none() {
                        self.conn.bump_generation();
                        self.conn.retry.pause();
                        self.lan.stop_peer_advertise();
                        self.lan.stop_peer_browse();
                    }
                }
                self.reconcile(now_ms).await;
            }
            Command::Start => {
                ensure!(self.store.pin.is_some(), "Pair a computer first");
                ensure!(
                    self.desktop.active_unlocked,
                    "Unlock this desktop before starting"
                );
                let mut next = self.store.connection.clone();
                next.paused = false;
                self.store.save_connection(next)?;
                self.conn.quarantined.clear();
                self.conn.last_cause = None;
                self.resume.release_unconfirmed = false;
                if !self.store.connection.auto_reconnect {
                    self.conn.one_time_until_ms = Some(now_ms + ONE_TIME_START_WINDOW_MS);
                } else {
                    self.conn.one_time_until_ms = None;
                }
                self.conn.retry.schedule_immediate(now_ms);
                self.lan.update_network(&self.network);
                if self.store.connection.scope == NetworkScope::LanAndInternet {
                    self.spawn_provider_refresh(true);
                }
                self.reconcile(now_ms).await;
            }
            Command::RetryNow => {
                ensure!(self.store.pin.is_some(), "Pair a computer first");
                ensure!(
                    !self.store.connection.paused,
                    "Sharing is paused. Choose Start to reconnect."
                );
                ensure!(self.link.is_none(), "Already connected");
                self.conn.quarantined.clear();
                self.conn.retry.schedule_immediate(now_ms);
                if !self.store.connection.auto_reconnect {
                    self.conn.one_time_until_ms = Some(now_ms + ONE_TIME_START_WINDOW_MS);
                }
                if self.store.connection.scope == NetworkScope::LanAndInternet {
                    self.spawn_provider_refresh(true);
                }
                self.reconcile(now_ms).await;
            }
            Command::ResumeInput {
                device_ids,
                allow_receive,
                remember_for_login,
                allow_internet_input,
            } => {
                ensure!(self.store.pin.is_some(), "Pair a computer first");
                ensure!(
                    self.desktop.active_unlocked,
                    "An active unlocked desktop is required"
                );
                ensure!(
                    !self.store.connection.paused,
                    "Sharing is paused. Click Start first."
                );
                ensure!(
                    matches!(
                        self.resume.pool_phase,
                        PoolPhase::Idle | PoolPhase::WaitingOffer { .. }
                    ),
                    "Input is already starting or active. Stop sharing before changing permissions."
                );
                ensure!(
                    self.conn.path.kind() != Some(PathKind::Tailscale)
                        || (allow_internet_input
                            && self.store.connection.scope == NetworkScope::LanAndInternet),
                    "Allow input over Tailscale or switch to the local network."
                );
                if remember_for_login {
                    ensure!(
                        self.store.connection.auto_reconnect,
                        "Enable Reconnect automatically before saving devices for this login"
                    );
                }
                if allow_receive {
                    ensure!(
                        self.desktop.can_receive,
                        "Receiving requires the active local desktop"
                    );
                }
                let peer_fp = self.peer_fp().context("Pair a computer first")?;
                let grant = self.resume.build_grant_from_selection(
                    &self.pool.rows,
                    resume::GrantRequest {
                        device_ids: &device_ids,
                        allow_receive,
                        remember_for_login,
                        allow_internet_input,
                        session_key: self.desktop.session_key.clone(),
                        peer_digest: peer_fp,
                        permitted_paths: self.store.connection.scope,
                    },
                )?;
                self.resume.release_unconfirmed = false;
                if self.link.is_some() {
                    if let PoolPhase::WaitingOffer { local_nonce, .. } = self.resume.pool_phase {
                        // Withdraw the old selection on the ordered control stream
                        // before the replacement can be accepted.
                        self.send(Control::Availability(PeerAvailability::NeedsLocalApproval))?;
                        self.resume.withdrawn_nonce = Some(local_nonce);
                        self.resume.pool_phase = PoolPhase::Idle;
                        self.pool.clear_session();
                    }
                    self.start_pool_preparation(grant, now_ms).await?;
                } else {
                    self.notice = "Devices approved. Connecting…".into();
                    if !self.store.connection.auto_reconnect
                        && self.conn.one_time_until_ms.is_none()
                    {
                        self.conn.one_time_until_ms = Some(now_ms + ONE_TIME_START_WINDOW_MS);
                    }
                    self.conn.retry.schedule_immediate(now_ms);
                    self.reconcile(now_ms).await;
                }
            }
            Command::SwitchToLocal => {
                ensure!(
                    self.link.is_some()
                        && matches!(self.conn.path, TransportPath::Tailscale { .. }),
                    "Not currently on an internet path"
                );
                ensure!(
                    self.network.has_usable_lan(),
                    "No usable local network is available"
                );
                self.break_session(
                    DisconnectCause::InterfaceChange,
                    "Switching to local network…".into(),
                    now_ms,
                )
                .await;
                self.conn.retry.schedule_immediate(now_ms);
                self.reconcile(now_ms).await;
            }
            Command::LinkTailscale(approve) => {
                let pending = self
                    .conn
                    .pending_overlay_link
                    .take()
                    .context("No pending Tailscale link confirmation")?;
                if approve {
                    let peer_fp = self.peer_fp().context("Pair a computer first")?;
                    let mut next = self.store.connection.clone();
                    next.overlay = Some(OverlayBinding {
                        peer_fingerprint: peer_fp,
                        local_node_id: pending.local_node_id,
                        peer_node_id: pending.peer_node_id,
                        peer_name: pending.peer_name,
                    });
                    self.store.save_connection(next)?;
                    self.notice = "Tailscale internet backup linked for this peer.".into();
                } else {
                    self.notice = "Tailscale link declined.".into();
                }
            }
            Command::UnlinkTailscale => {
                let mut next = self.store.connection.clone();
                next.overlay = None;
                self.store.save_connection(next)?;
                self.conn.pending_overlay_link = None;
                if let Some(g) = self.resume.grant.as_mut() {
                    g.allow_internet_input = false;
                }
                if matches!(self.conn.path, TransportPath::Tailscale { .. }) {
                    self.break_session(
                        DisconnectCause::InterfaceChange,
                        "Tailscale peer link removed".into(),
                        now_ms,
                    )
                    .await;
                } else {
                    self.notice = "Tailscale peer link removed.".into();
                }
            }
            Command::Unlock => {
                ensure!(
                    self.link.is_none() && !self.resume.worker_has_access,
                    "Stop the current operation first"
                );
                ensure!(self.desktop.active_unlocked, "Unlock this desktop first");
                let mut next = self.store.connection.clone();
                next.paused = false;
                self.store.save_connection(next)?;
                self.worker.shutdown().await;
                self.worker = Worker::launch(true)?;
                self.pool = Pool::default();
                self.resume.worker_has_access = true;
                self.resume.worker_inventory_ready = false;
                self.resume.pool_phase = PoolPhase::WaitingWorker;
                self.notice = "Waiting for local authorization".into();
            }
            Command::Share(id, allowed) => {
                let st = self.derive_state();
                ensure!(
                    matches!(st, State::Unlocked | State::Connected),
                    "Unlock input first"
                );
                let row = self.pool.row(Side::Local, id)?;
                ensure!(
                    row.device.access == Access::Available,
                    "Device is local only"
                );
                if allowed {
                    ensure!(row.stage == Stage::Private, "Already shared");
                    let device = row.device.clone();
                    if st == State::Connected {
                        ensure!(
                            self.conn.peer_can_receive,
                            "The other computer has not approved receiving input."
                        );
                        self.send(Control::Offer(device))?;
                    }
                    self.pool.row(Side::Local, id)?.stage = Stage::Home;
                } else {
                    ensure!(st == State::Unlocked, "Stop the pool to withdraw a device");
                    row.stage = Stage::Private;
                }
                self.notice.clear();
            }
            Command::Listen(addr) | Command::Connect(addr) => {
                let listen = matches!(cmd, Command::Listen(_));
                ensure!(
                    self.derive_state() == State::Unlocked,
                    "Unlock input before starting a session"
                );
                let peer_fp = self.peer_fp().context("Pair a computer first")?;
                let mut next = self.store.connection.clone();
                next.paused = false;
                self.store.save_connection(next)?;
                self.resume.build_manual_grant_from_pool(
                    &self.pool.rows,
                    self.desktop.session_key.clone(),
                    peer_fp,
                    self.store.connection.scope,
                    self.desktop.can_receive,
                );
                self.conn.manual_override = Some(ManualAttempt {
                    listen,
                    addr,
                    until_ms: now_ms + ONE_TIME_START_WINDOW_MS,
                });
                self.conn.retry.schedule_immediate(now_ms);
                self.reconcile(now_ms).await;
                self.notice = if listen {
                    format!("Listening on {addr}")
                } else {
                    format!("Connecting to {addr}")
                };
            }
            Command::Route {
                host,
                route,
                target,
            } => {
                ensure!(!self.handoff.busy(), "Screen handoff in progress");
                ensure!(
                    self.derive_state() == State::Connected,
                    "Connect both computers first"
                );
                let row = self.pool.exact(host, route)?;
                ensure!(!row.stage.pending(), "Route already changing");
                if row.target() == target {
                    return Ok(());
                }
                if host == Side::Local {
                    self.change(route, target != host)?;
                } else {
                    self.send(Control::Request {
                        route,
                        forward: target != host,
                    })?;
                }
                self.notice.clear();
            }
        }
        self.state = self.derive_state();
        Ok(())
    }

    fn resolve_listen_addrs(&self, requested: SocketAddr) -> Result<Vec<SocketAddr>> {
        if !requested.ip().is_unspecified() {
            #[cfg(test)]
            if self.conn.test_allow_loopback && requested.ip().is_loopback() {
                return Ok(vec![requested]);
            }
            let norm = normalize_ip(requested.ip());
            let lan_ok = self
                .network
                .lan_bind_addrs(requested.port())
                .into_iter()
                .find(|(_, a)| normalize_ip(a.ip()) == norm)
                .map(|(_, a)| a);
            if let Some(a) = lan_ok {
                return Ok(vec![a]);
            }
            if self.store.connection.scope == NetworkScope::LanAndInternet
                && self
                    .conn
                    .provider_snapshot
                    .local_ips
                    .iter()
                    .any(|&ip| normalize_ip(ip) == norm)
            {
                return Ok(vec![SocketAddr::new(norm, requested.port())]);
            }
            bail!("Requested bind address is outside permitted network scope");
        }
        #[cfg(test)]
        if self.conn.test_allow_loopback {
            return Ok(vec![SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                0,
            )]);
        }
        let mut addrs: Vec<SocketAddr> = self
            .network
            .lan_bind_addrs(requested.port())
            .into_iter()
            .map(|(_, a)| a)
            .collect();
        if self.store.connection.scope == NetworkScope::LanAndInternet
            && self.store.connection.overlay.is_some()
        {
            for &ip in &self.conn.provider_snapshot.local_ips {
                let s = SocketAddr::new(ip, requested.port());
                if !addrs.contains(&s) {
                    addrs.push(s);
                }
            }
        }
        ensure!(
            !addrs.is_empty(),
            "No permitted network interface available"
        );
        Ok(addrs)
    }

    fn spawn_provider_refresh(&mut self, force: bool) {
        if self.store.connection.scope != NetworkScope::LanAndInternet
            || self.conn.provider_refresh_in_flight
        {
            return;
        }
        let now_ms = self.now_ms();
        if !force && now_ms.saturating_sub(self.conn.provider_last_query_ms) < 4_000 {
            return;
        }
        self.conn.provider_refresh_in_flight = true;
        self.conn.provider_last_query_ms = now_ms;
        // Run off the main loop. For Fake or cached, still resolves swiftly.
        let force_cli = force;
        #[cfg(test)]
        if let TailscaleProvider::Fake(cell) = &self.tailscale {
            let snap = cell.lock().unwrap().clone();
            self.conn.provider_refresh_in_flight = false;
            self.handle_provider_snapshot(snap);
            return;
        }
        let _ = force_cli;
        let ts_provider = TailscaleProvider::new();
        self.jobs.spawn(async move {
            let snap = ts_provider.query(force_cli).await;
            Job::Provider(snap)
        });
    }

    fn handle_provider_snapshot(&mut self, snap: ProviderSnapshot) {
        self.conn.provider_snapshot = snap.clone();
        // If local Tailscale node ID changed, invalidate the old overlay binding until re-verified.
        if let Some(overlay) = &self.store.connection.overlay
            && let Some(local_id) = &snap.local_node_id
            && overlay.local_node_id != *local_id
        {
            let mut next = self.store.connection.clone();
            next.overlay = None;
            let _ = self.store.save_connection(next);
            self.notice = "Tailscale account or device changed; link the peer again.".into();
        }
        self.conn.tailscale_candidates.clear();
        for peer in snap.peers {
            let id = self.conn.next_candidate_id("T");
            self.conn.tailscale_candidates.insert(id, peer);
        }
        if self.link.is_some()
            && matches!(self.conn.path, TransportPath::Lan)
            && self.store.connection.scope == NetworkScope::LanAndInternet
            && self.conn.peer_allow_internet
            && let Some(node_id) = self.conn.provider_snapshot.local_node_id.clone()
        {
            let _ = self.send(Control::ProviderBinding { node_id });
        }
    }

    async fn reconcile(&mut self, now_ms: u64) {
        // Expire pairing timers.
        match &self.conn.pair_mode {
            PairMode::Discoverable { until_ms }
            | PairMode::Browsing { until_ms }
            | PairMode::Manual { until_ms }
            | PairMode::TailscaleWaiting { until_ms }
            | PairMode::TailscaleDialing { until_ms }
                if now_ms >= *until_ms =>
            {
                self.cancel_pairing(Some("Pairing window expired".into()));
            }
            PairMode::Verifying { until_ms, .. } if now_ms >= *until_ms => {
                self.cancel_pairing(Some("Verification expired".into()));
            }
            _ => {}
        }

        // Promote a pending Tailscale dialed attempt if LAN preference elapsed or LAN failed.
        if self.link.is_none()
            && !self.conn.pending_dialed.is_empty()
            && (!self.conn.dial_in_flight.contains(&PathKind::Lan)
                || self
                    .conn
                    .lan_preference_until_ms
                    .is_some_and(|t| now_ms >= t))
        {
            let generation = self.conn.generation;
            let (path, attempt) = self.conn.pending_dialed.remove(0);
            let peer_info = attempt.peer.clone();
            self.jobs.spawn(async move {
                let res = attempt.select().await;
                Job::Selected {
                    generation,
                    path,
                    peer: peer_info,
                    result: res,
                }
            });
        }

        if let Some(m) = &self.conn.manual_override
            && now_ms >= m.until_ms
            && self.link.is_none()
        {
            self.conn.manual_override = None;
            self.conn.bump_generation();
            self.conn.connectivity = ConnectivityState::Offline;
            self.notice = "Manual connection window timed out".into();
        }

        if let Some(until) = self.conn.one_time_until_ms
            && now_ms >= until
            && self.link.is_none()
            && !self.store.connection.auto_reconnect
        {
            self.conn.one_time_until_ms = None;
            self.conn.bump_generation();
            self.lan.stop_peer_advertise();
            self.lan.stop_peer_browse();
            self.conn.connectivity = ConnectivityState::Offline;
            self.notice = "Connection window timed out".into();
        }

        if self.store.pin.is_none() {
            self.conn.connectivity = ConnectivityState::Offline;
            self.state = self.derive_state();
            return;
        }
        if self.store.connection.paused {
            self.conn.connectivity = ConnectivityState::Blocked(BlockReason::Paused);
            self.lan.stop_peer_advertise();
            self.lan.stop_peer_browse();
            self.conn.listener = None;
            self.state = self.derive_state();
            return;
        }
        if !self.desktop.active_unlocked {
            self.conn.connectivity = ConnectivityState::WaitingForUnlock;
            self.lan.stop_peer_advertise();
            self.lan.stop_peer_browse();
            self.conn.listener = None;
            self.state = self.derive_state();
            return;
        }

        // If already authenticated: verify path policy and handle settling/negotiation.
        if self.link.is_some() {
            self.conn.connectivity = ConnectivityState::Authenticated;
            if matches!(self.conn.path, TransportPath::Tailscale { .. }) {
                self.conn.lan_available_to_switch = self.network.has_usable_lan();
            } else {
                self.conn.lan_available_to_switch = false;
            }
            self.state = self.derive_state();
            return;
        }

        let intend = self.has_active_reconnect_intent();
        if !intend {
            self.conn.connectivity = ConnectivityState::Offline;
            self.lan.stop_peer_advertise();
            self.lan.stop_peer_browse();
            self.conn.listener = None;
            self.state = self.derive_state();
            return;
        }

        let Some(peer_fp) = self.peer_fp() else {
            return;
        };
        let local_fp = self.local_fp();

        // Manual override takes priority over automatic election for its attempt.
        if let Some(manual) = self.conn.manual_override.clone() {
            if manual.listen {
                if self.conn.listener.is_none()
                    || self.conn.listener_generation != self.conn.generation
                {
                    match self.start_listener(Some(manual.addr)) {
                        Ok(()) => {
                            self.conn.connectivity = ConnectivityState::LookingForPeer;
                        }
                        Err(e) => {
                            self.notice = format!("{e:#}");
                            self.conn.connectivity =
                                ConnectivityState::Blocked(BlockReason::NoUsableLan);
                        }
                    }
                }
            } else if self.conn.retry.take_due(now_ms) && self.conn.dial_in_flight.is_empty() {
                let peer_ips = self.bound_peer_tailscale_ips();
                if let Some((kind, path)) = self.conn.validate_target(
                    &self.network,
                    self.store.connection.scope,
                    &self.conn.provider_snapshot.local_ips,
                    &peer_ips,
                    manual.addr,
                    0,
                ) {
                    self.spawn_dial(kind, path);
                    self.conn.connectivity = ConnectivityState::Authenticating;
                } else {
                    self.notice = "Address is outside permitted network scope".into();
                    self.conn.manual_override = None;
                    self.conn.connectivity = ConnectivityState::Offline;
                }
            }
            self.state = self.derive_state();
            return;
        }

        let Some(role) = elect_role(&local_fp, &peer_fp) else {
            self.conn.connectivity = ConnectivityState::Blocked(BlockReason::IdentityConflict);
            self.notice = "Both computers share the same identity certificate".into();
            self.state = self.derive_state();
            return;
        };
        self.conn.role = Some(role);

        let has_lan = {
            #[cfg(test)]
            {
                self.network.has_usable_lan() || self.conn.test_allow_loopback
            }
            #[cfg(not(test))]
            {
                self.network.has_usable_lan()
            }
        };
        let overlay_ready = self.store.connection.scope == NetworkScope::LanAndInternet
            && self.store.connection.overlay.is_some()
            && self.conn.provider_snapshot.state == ProviderState::Ready
            && !self.bound_peer_tailscale_ips().is_empty();

        if !has_lan && !overlay_ready {
            self.conn.listener = None;
            self.lan.stop_peer_advertise();
            self.lan.stop_peer_browse();
            self.conn.connectivity = ConnectivityState::WaitingForNetwork;
            self.state = self.derive_state();
            return;
        }

        match role {
            TransportRole::Listener => {
                if self.conn.listener.is_none()
                    || self.conn.listener_generation != self.conn.generation
                {
                    match self.start_listener(None) {
                        Ok(()) => {
                            let port = self
                                .conn
                                .listener_addrs
                                .first()
                                .map(|a| a.port())
                                .unwrap_or(inputshare_protocol::PORT);
                            if has_lan {
                                let _ =
                                    self.lan
                                        .advertise_peer(local_fp, peer_fp, port, &self.network);
                                self.conn.last_nonce_rotate_ms = now_ms;
                            }
                            self.conn.connectivity = ConnectivityState::LookingForPeer;
                        }
                        Err(e) => {
                            self.notice = format!("{e:#}");
                            self.conn.connectivity = ConnectivityState::WaitingForNetwork;
                        }
                    }
                } else if has_lan
                    && now_ms.saturating_sub(self.conn.last_nonce_rotate_ms)
                        >= NONCE_ROTATE_INTERVAL_MS
                {
                    let port = self
                        .conn
                        .listener_addrs
                        .first()
                        .map(|a| a.port())
                        .unwrap_or(inputshare_protocol::PORT);
                    let _ = self
                        .lan
                        .advertise_peer(local_fp, peer_fp, port, &self.network);
                    self.conn.last_nonce_rotate_ms = now_ms;
                }
            }
            TransportRole::Dialer => {
                if has_lan {
                    let _ = self.lan.start_peer_browse(local_fp, peer_fp, &self.network);
                }
                if self.conn.retry.due(now_ms) {
                    self.try_dial_candidates(now_ms, has_lan, overlay_ready);
                } else if self.conn.dial_in_flight.is_empty() {
                    self.conn.connectivity = if self.conn.retry.next_deadline_ms().is_some() {
                        ConnectivityState::Backoff
                    } else {
                        ConnectivityState::LookingForPeer
                    };
                }
            }
        }
        self.state = self.derive_state();
    }

    fn bound_peer_tailscale_ips(&self) -> Vec<IpAddr> {
        let Some(overlay) = &self.store.connection.overlay else {
            return Vec::new();
        };
        self.conn
            .provider_snapshot
            .peer_by_id(&overlay.peer_node_id)
            .map(|p| p.ips.clone())
            .unwrap_or_default()
    }

    fn start_listener(&mut self, explicit_addr: Option<SocketAddr>) -> Result<()> {
        let addrs = match explicit_addr {
            Some(a) => self.resolve_listen_addrs(a)?,
            None => self.resolve_listen_addrs(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                inputshare_protocol::PORT,
            ))?,
        };
        let pin = self.store.pin.as_deref().context("No paired computer")?;
        let net = self.network.clone();
        let scope = self.store.connection.scope;
        let local_ts = self.conn.provider_snapshot.local_ips.clone();
        let peer_ts = self.bound_peer_tailscale_ips();
        #[cfg(test)]
        let allow_loop = self.conn.test_allow_loopback;
        #[cfg(not(test))]
        let allow_loop = false;

        let listener = SessionListener::bind(
            &self.store.identity,
            pin,
            &addrs,
            self.display_name(),
            self.store.connection.scope == NetworkScope::LanAndInternet,
            self.desktop.can_receive,
            move |remote, local| {
                if allow_loop && remote.ip().is_loopback() && local.ip().is_loopback() {
                    return Some(PathKind::Lan);
                }
                if net.validate_lan_incoming(remote, local) {
                    return Some(PathKind::Lan);
                }
                if scope == NetworkScope::LanAndInternet
                    && net.validate_tailscale_incoming(&local_ts, &peer_ts, remote, local)
                {
                    return Some(PathKind::Tailscale);
                }
                None
            },
        )?;
        self.conn.listener_addrs = listener.local_addrs();
        self.conn.listener = Some(listener);
        self.conn.listener_generation = self.conn.generation;
        Ok(())
    }

    fn try_dial_candidates(&mut self, now_ms: u64, has_lan: bool, overlay_ready: bool) {
        let lan_targets = self.conn.sort_lan_candidates(&self.network);
        let mut launched = false;

        if !self.conn.dial_in_flight.contains(&PathKind::Lan)
            && let Some(&(scope_id, target)) = lan_targets.first()
            && let Some((kind, path)) = self.conn.validate_target(
                &self.network,
                NetworkScope::LanOnly,
                &[],
                &[],
                target,
                scope_id,
            )
        {
            self.spawn_dial(kind, path);
            launched = true;
        }

        if overlay_ready && !self.conn.dial_in_flight.contains(&PathKind::Tailscale) {
            let allow_ts_now = if !has_lan {
                true
            } else {
                match self.conn.lan_preference_until_ms {
                    None => {
                        self.conn.lan_preference_until_ms = Some(now_ms + LAN_PREFERENCE_WINDOW_MS);
                        false
                    }
                    Some(until) => now_ms >= until,
                }
            };
            if allow_ts_now {
                let peer_ips = self.bound_peer_tailscale_ips();
                for ip in peer_ips {
                    let target = SocketAddr::new(ip, inputshare_protocol::PORT);
                    if self.conn.quarantined.contains_key(&target) {
                        continue;
                    }
                    if let Some(path) = self.network.validate_tailscale_target(
                        &self.conn.provider_snapshot.local_ips,
                        &self.bound_peer_tailscale_ips(),
                        target,
                    ) {
                        self.spawn_dial(PathKind::Tailscale, path);
                        launched = true;
                        break;
                    }
                }
            }
        }

        if launched {
            self.conn.retry.take_due(now_ms);
            self.conn.connectivity = ConnectivityState::Authenticating;
        } else {
            self.conn.connectivity = ConnectivityState::LookingForPeer;
        }
    }

    fn spawn_dial(&mut self, kind: PathKind, path: inputshare_core::ValidatedPath) {
        let Some(pin) = self.store.pin.clone() else {
            return;
        };
        let identity = self.store.identity.clone();
        let generation = self.conn.generation;
        let name = self.display_name();
        let allow_internet = self.store.connection.scope == NetworkScope::LanAndInternet;
        let can_receive = self.desktop.can_receive;
        self.conn.dial_in_flight.insert(kind);
        self.jobs.spawn(async move {
            let result = inputshare_transport::dial_intro(
                &identity,
                &pin,
                inputshare_transport::DialTarget {
                    local_bind: path.local_bind,
                    remote: path.remote_target,
                    local_name: name,
                    path: kind,
                    allow_internet,
                    can_receive,
                },
            )
            .await;
            Job::Dialed {
                generation,
                path: kind,
                target: path.remote_target,
                result,
            }
        });
    }

    async fn on_authenticated(
        &mut self,
        link: Link,
        peer: PeerIntroInfo,
        path_kind: PathKind,
        role: TransportRole,
        now_ms: u64,
    ) {
        self.conn.role = Some(role);
        self.conn.connectivity = ConnectivityState::Authenticated;
        self.conn.lan_preference_until_ms = None;
        self.conn.manual_override = None;
        self.conn.one_time_until_ms = None;
        self.conn.retry.reset_stable();
        self.conn.listener = None;
        self.lan.stop_peer_advertise();
        self.lan.stop_peer_browse();
        self.conn.lan_candidates.clear();
        self.conn.dial_in_flight.clear();
        for (_, attempt) in self.conn.pending_dialed.drain(..) {
            attempt.cancel();
        }

        let relayed = if path_kind == PathKind::Tailscale {
            self.store
                .connection
                .overlay
                .as_ref()
                .and_then(|o| self.conn.provider_snapshot.peer_by_id(&o.peer_node_id))
                .and_then(|p| p.relayed)
        } else {
            None
        };
        self.conn.path = match path_kind {
            PathKind::Lan => TransportPath::Lan,
            PathKind::Tailscale => TransportPath::Tailscale { relayed },
        };
        let clean_name = display_name(&peer.name, "Peer");
        self.peer = Some(clean_name.clone());
        let mut next_cfg = self.store.connection.clone();
        next_cfg.peer_name = Some(clean_name);
        let _ = self.store.save_connection(next_cfg);

        self.conn.peer_can_receive = peer.can_receive;
        self.conn.peer_allow_internet = peer.allow_internet;
        self.conn.presence_last_recv_ms = Some(now_ms);
        self.conn.presence_sent_ms = Some(now_ms);
        self.link = Some(link);

        let _ = self.send(Control::Availability(self.local_availability()));
        if path_kind == PathKind::Lan
            && self.store.connection.scope == NetworkScope::LanAndInternet
            && peer.allow_internet
        {
            if let Some(node_id) = self.conn.provider_snapshot.local_node_id.clone() {
                let _ = self.send(Control::ProviderBinding { node_id });
            } else {
                self.spawn_provider_refresh(false);
            }
        }

        // Check local input consent for this login, peer and path.
        let peer_fp = self.peer_fp();
        if let (Some(grant), Some(fp)) = (self.resume.grant.clone(), peer_fp)
            && grant.valid_for(&self.desktop.session_key, &fp, path_kind)
        {
            if let Err(e) = self.start_pool_preparation(grant, now_ms).await {
                self.resume.input_state = InputState::NeedsLocalApproval;
                self.notice = format!("{e:#}");
                let _ = self.send(Control::Availability(PeerAvailability::NeedsLocalApproval));
            }
        } else {
            self.resume.input_state = InputState::NeedsLocalApproval;
            self.notice = if path_kind == PathKind::Tailscale
                && self
                    .resume
                    .grant
                    .as_ref()
                    .is_some_and(|g| !g.allow_internet_input)
            {
                "Connected via Tailscale. Confirm local input access over internet.".into()
            } else {
                "Approval needed here. Enable receiving or select devices and review input.".into()
            };
        }
        self.state = self.derive_state();
    }

    fn begin_pool_negotiation_from_current_worker(&mut self, now_ms: u64) -> Result<()> {
        let Some(grant) = self.resume.grant.clone() else {
            return Ok(());
        };
        let entries = self.resume.inventory_entries(&self.pool.rows);
        if grant.send_devices.is_empty() && grant.allow_receive {
            return self.send_pool_offer(Vec::new(), true);
        }
        let result = if grant.remember_for_login {
            match_approved_devices(&grant.send_devices, &entries, 0, SETTLING_WINDOW_MS)
        } else if let Some(ids) = self.resume.current_worker_ids.take() {
            // The user reviewed the already unlocked list. No identity remap is needed.
            if ids.iter().all(|id| {
                entries
                    .iter()
                    .any(|e| e.device.id == *id && e.device.access == Access::Available)
            }) {
                DeviceMatchResult::Matched(ids)
            } else {
                DeviceMatchResult::NeedsReview(vec![
                    "Device access changed. Review the current list again.".into(),
                ])
            }
        } else {
            grant.match_once(&entries)
        };
        match result {
            DeviceMatchResult::Matched(ids) => {
                self.resume.needs_review.clear();
                self.send_pool_offer(ids, grant.allow_receive)
            }
            DeviceMatchResult::Settling(names) => {
                self.resume.pool_phase = PoolPhase::Settling { started_ms: now_ms };
                self.resume.input_state = InputState::Preparing;
                self.notice = format!("Waiting for {} to settle…", names.join(", "));
                Ok(())
            }
            DeviceMatchResult::NeedsReview(reasons) => {
                self.resume.needs_review = reasons.clone();
                self.resume.pool_phase = PoolPhase::Idle;
                self.resume.input_state = InputState::NeedsLocalApproval;
                self.notice = reasons.join("; ");
                let _ = self.send(Control::Availability(PeerAvailability::ReviewDevices));
                Ok(())
            }
        }
    }

    fn send_pool_offer(&mut self, offered_ids: Vec<DeviceId>, can_receive: bool) -> Result<()> {
        for r in &mut self.pool.rows {
            if r.host == Side::Local {
                r.stage = if offered_ids.contains(&r.device.id) {
                    Stage::Home
                } else {
                    Stage::Private
                };
            }
        }
        let devices: Vec<Device> = self
            .pool
            .rows
            .iter()
            .filter(|r| r.host == Side::Local && r.stage == Stage::Home)
            .map(|r| r.device.clone())
            .collect();
        let mut local_nonce = [0u8; 16];
        getrandom::fill(&mut local_nonce)
            .map_err(|_| anyhow::anyhow!("Random generator unavailable"))?;
        self.resume.pool_phase = PoolPhase::WaitingOffer {
            local_nonce,
            offered_ids,
            can_receive,
        };
        self.resume.input_state = InputState::WaitingForPeerApproval;
        self.notice = self.peer_approval_notice();
        self.send(Control::PoolOffer {
            pool_nonce: local_nonce,
            devices,
            can_receive,
        })?;
        self.maybe_process_pending_offer()?;
        Ok(())
    }

    fn peer_approval_notice(&self) -> String {
        format!(
            "Approved here. Open InputShare on {} and enable receiving or review input.",
            self.peer.as_deref().unwrap_or("the other computer")
        )
    }

    fn maybe_process_pending_offer(&mut self) -> Result<()> {
        let Some((peer_nonce, peer_devices, peer_can_receive)) = self.pending_peer_offer.clone()
        else {
            return Ok(());
        };
        let PoolPhase::WaitingOffer {
            local_nonce,
            offered_ids,
            can_receive,
        } = self.resume.pool_phase.clone()
        else {
            return Ok(());
        };
        let validated = match validate_remote_pool_offer(
            &peer_devices,
            peer_can_receive,
            offered_ids.len(),
            can_receive,
        ) {
            Ok(devs) => devs,
            Err(e) => {
                self.pending_peer_offer = None;
                self.pool.clear_session();
                self.resume.pool_phase = PoolPhase::Idle;
                self.resume.input_state = InputState::NeedsLocalApproval;
                self.notice = format!("{e:#}");
                let _ = self.send(Control::Availability(PeerAvailability::NeedsLocalApproval));
                return Ok(());
            }
        };
        self.pending_peer_offer = None;
        self.resume.input_state = InputState::Preparing;
        self.notice = "Both computers approved. Starting input…".into();
        let (dialer_nonce, listener_nonce) = match self.conn.role {
            Some(TransportRole::Listener) => (peer_nonce, local_nonce),
            Some(TransportRole::Dialer) => (local_nonce, peer_nonce),
            None => {
                if self.conn.manual_override.as_ref().is_some_and(|m| m.listen) {
                    (peer_nonce, local_nonce)
                } else {
                    (local_nonce, peer_nonce)
                }
            }
        };
        self.resume.pool_phase = PoolPhase::WaitingReady {
            local_nonce,
            peer_nonce,
            deadline_ms: self.now_ms() + NEGOTIATE_TIMEOUT_MS,
            offered_ids,
            can_receive,
            peer_devices: validated,
            peer_can_receive,
        };
        self.send(Control::PoolReady {
            dialer_nonce,
            listener_nonce,
        })
    }

    // The first heartbeat can finish arming. Tell desktop subscribers about
    // that transition without publishing every subsequent heartbeat.
    fn maybe_activate_pool(&mut self) -> Result<bool> {
        if let PoolPhase::Arming {
            local_armed: true,
            peer_armed: true,
            ..
        } = self.resume.pool_phase
            && self.last_ack > 0
            && self.peer_pulse > 0
        {
            self.resume.pool_phase = PoolPhase::Active;
            self.resume.input_state = InputState::Active;
            self.state = State::Connected;
            self.notice.clear();
            self.early_reports.clear();
            self.handoff = Handoff::default();
            self.handoff.layout = self.store.layout.clone();
            if self.handoff.layout.revision > 0 {
                self.send(Control::Layout(self.handoff.layout.clone()))?;
            }
            self.update_cursor();
            return Ok(true);
        }
        Ok(false)
    }

    async fn handle_job(&mut self, job: Job) -> Result<()> {
        let now_ms = self.now_ms();
        match job {
            Job::PairCert {
                pair_gen,
                overlay_node_id,
                result,
            } => {
                if pair_gen != self.pair_generation {
                    return Ok(());
                }
                match result {
                    Ok(cert) => {
                        self.lan.stop_pairing_advertise();
                        self.lan.stop_pairing_browse();
                        self.conn.pair_candidates.clear();
                        self.conn.pair_mode = PairMode::Verifying {
                            cert,
                            until_ms: now_ms + VERIFY_WINDOW_MS,
                            overlay_node_id,
                        };
                        self.notice = "Compare both fingerprints on the two computers".into();
                    }
                    Err(e) => {
                        let msg = if e
                            .downcast_ref::<TransportFailure>()
                            .is_some_and(|f| *f == TransportFailure::IncompatibleProtocol)
                        {
                            "Update InputShare on both computers".into()
                        } else {
                            format!("{e:#}")
                        };
                        self.cancel_pairing(Some(msg));
                    }
                }
            }
            Job::Provider(snap) => {
                self.conn.provider_refresh_in_flight = false;
                self.handle_provider_snapshot(snap);
                self.reconcile(now_ms).await;
            }
            Job::Dialed {
                generation,
                path,
                target,
                result,
            } => {
                self.conn.dial_in_flight.remove(&path);
                if generation != self.conn.generation || self.link.is_some() {
                    if let Ok(attempt) = result {
                        attempt.cancel();
                    }
                    return Ok(());
                }
                match result {
                    Ok(attempt) => {
                        if !self.desktop.active_unlocked || self.store.connection.paused {
                            attempt.cancel();
                            return Ok(());
                        }
                        if path == PathKind::Tailscale
                            && self.conn.dial_in_flight.contains(&PathKind::Lan)
                            && self
                                .conn
                                .lan_preference_until_ms
                                .is_some_and(|t| now_ms < t)
                        {
                            self.conn.pending_dialed.push((path, attempt));
                            return Ok(());
                        }
                        let peer_info = attempt.peer.clone();
                        self.jobs.spawn(async move {
                            let res = attempt.select().await;
                            Job::Selected {
                                generation,
                                path,
                                peer: peer_info,
                                result: res,
                            }
                        });
                    }
                    Err(e) => {
                        if let Some(failure) = e.downcast_ref::<TransportFailure>() {
                            match failure {
                                TransportFailure::IncompatibleProtocol => {
                                    self.conn.quarantined.insert(
                                        target,
                                        (now_ms, DisconnectCause::IncompatibleProtocol),
                                    );
                                    self.conn.connectivity =
                                        ConnectivityState::Blocked(BlockReason::UpdateRequired);
                                    self.notice = "Update InputShare on both computers".into();
                                    return Ok(());
                                }
                                TransportFailure::IdentityMismatch(_) => {
                                    self.conn.quarantined.insert(
                                        target,
                                        (now_ms, DisconnectCause::IdentityMismatch),
                                    );
                                    self.notice =
                                        "Ignored device with non-matching identity certificate"
                                            .into();
                                }
                                _ => {}
                            }
                        }
                        if self.conn.dial_in_flight.is_empty() && self.link.is_none() {
                            self.conn
                                .retry
                                .schedule_failure(now_ms, self.conn.jitter_pm());
                            self.conn.connectivity = ConnectivityState::Backoff;
                        }
                    }
                }
            }
            Job::Selected {
                generation,
                path,
                peer,
                result,
            } => {
                if generation != self.conn.generation || self.link.is_some() {
                    return Ok(());
                }
                match result {
                    Ok(link) => {
                        self.on_authenticated(link, peer, path, TransportRole::Dialer, now_ms)
                            .await;
                    }
                    Err(e) => {
                        self.notice = format!("{e:#}");
                        if self.conn.dial_in_flight.is_empty() && self.link.is_none() {
                            self.conn
                                .retry
                                .schedule_failure(now_ms, self.conn.jitter_pm());
                            self.conn.connectivity = ConnectivityState::Backoff;
                        }
                    }
                }
            }
            #[cfg(any(target_os = "linux", test))]
            Job::Supervisor {
                generation,
                grant_rev,
                grant_key,
                result,
            } => {
                self.resume.supervisor_pending = false;
                if generation != self.conn.generation || grant_rev != self.resume.grant_revision {
                    if let Ok(sup) = result {
                        tokio::spawn(sup.shutdown());
                    }
                    return Ok(());
                }
                match result {
                    Ok(mut sup) => {
                        let worker_res = sup.spawn_worker().await;
                        self.resume.supervisor = Some(sup);
                        self.resume.supervisor_grant = Some(grant_key);
                        self.handle_spawned_worker(generation, grant_rev, worker_res)
                            .await;
                    }
                    Err(e) => {
                        self.resume.pool_phase = PoolPhase::Idle;
                        self.resume.input_state = InputState::NeedsLocalApproval;
                        self.notice = format!("Authorization needed to resume input: {e:#}");
                        let _ =
                            self.send(Control::Availability(PeerAvailability::NeedsLocalApproval));
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_spawned_worker(
        &mut self,
        generation: u64,
        grant_rev: u64,
        result: Result<Worker>,
    ) {
        if generation != self.conn.generation || grant_rev != self.resume.grant_revision {
            if let Ok(mut w) = result {
                let _ = w.shutdown().await;
            }
            return;
        }
        match result {
            Ok(new_worker) => {
                self.worker.shutdown().await;
                self.worker = new_worker;
                self.resume.worker_has_access = true;
                self.resume.worker_inventory_ready = false;
                self.resume.pool_phase = PoolPhase::WaitingWorker;
                self.resume.input_state = InputState::Preparing;
            }
            Err(e) => {
                self.resume.pool_phase = PoolPhase::Idle;
                self.resume.input_state = InputState::NeedsLocalApproval;
                self.notice = format!("Could not prepare input access: {e:#}");
                let _ = self.send(Control::Availability(PeerAvailability::NeedsLocalApproval));
            }
        }
    }

    async fn start_pool_preparation(
        &mut self,
        grant: resume::VolatileGrant,
        now_ms: u64,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self.resume.worker_has_access
            && self.resume.supervisor_grant.is_some()
            && (!grant.remember_for_login
                || self.resume.supervisor_grant.as_ref() != Some(&grant.supervisor_key()))
        {
            // A supervisor only permits the specific devices and direction it authorized.
            self.worker.shutdown().await;
            self.resume.worker_has_access = false;
            self.resume.worker_inventory_ready = false;
            self.resume.shutdown_supervisor();
            if grant.remember_for_login {
                // Keep the read-only inventory alive while polkit authorizes
                // the new set of devices.
                self.restore_readonly_worker().await;
            }
        }
        if self.resume.worker_has_access && self.resume.worker_inventory_ready {
            return self.begin_pool_negotiation_from_current_worker(now_ms);
        }
        self.resume.current_worker_ids = None;
        self.notice = "Preparing input. Approve any local system permission request.".into();
        let generation = self.conn.generation;
        let grant_rev = grant.revision;
        self.resume.pool_phase = PoolPhase::WaitingWorker;
        self.resume.input_state = InputState::Preparing;

        #[cfg(any(target_os = "linux", test))]
        if grant.remember_for_login {
            let needed_key = grant.supervisor_key();
            if self.resume.supervisor.is_some()
                && self.resume.supervisor_grant.as_ref() == Some(&needed_key)
            {
                let mut sup = self.resume.supervisor.take().unwrap();
                let res = sup.spawn_worker().await;
                self.resume.supervisor = Some(sup);
                self.handle_spawned_worker(generation, grant_rev, res).await;
                return Ok(());
            }
            self.resume.shutdown_supervisor();
            #[cfg(test)]
            if let Some(factory) = self.test_worker_factory.as_mut() {
                self.worker.shutdown().await;
                let result = factory(true);
                self.handle_spawned_worker(generation, grant_rev, result)
                    .await;
                return Ok(());
            }
            #[cfg(target_os = "linux")]
            if !self.resume.supervisor_pending {
                self.resume.supervisor_pending = true;
                let init = SupervisorInit {
                    approved_devices: needed_key.0.clone(),
                    allow_receive: needed_key.1,
                };
                self.jobs.spawn(async move {
                    let result = LoginSupervisor::launch(init).await;
                    Job::Supervisor {
                        generation,
                        grant_rev,
                        grant_key: needed_key,
                        result,
                    }
                });
            }
            return Ok(());
        }

        // Single-use worker path (Windows or non-persistent Linux approval).
        self.worker.shutdown().await;
        #[cfg(test)]
        let result = if let Some(factory) = self.test_worker_factory.as_mut() {
            factory(true)
        } else {
            Worker::launch(true)
        };
        #[cfg(not(test))]
        let result = Worker::launch(true);
        self.handle_spawned_worker(generation, grant_rev, result)
            .await;
        Ok(())
    }

    fn change(&mut self, route: Route, forward: bool) -> Result<()> {
        let row = self.pool.row(Side::Local, route.id)?;
        ensure!(row.stage != Stage::Private, "Unshared device");
        if row.revision != route.revision || row.stage.pending() {
            return Ok(());
        }
        if forward && row.stage == Stage::Home {
            let next = row.prepare().context("Invalid route")?;
            self.send(Control::Prepare(next))?;
        } else if !forward && row.stage == Stage::Forwarding {
            self.worker.send(Action::Release(route))?;
            row.stage = Stage::Returning;
        }
        Ok(())
    }

    fn worker_event(&mut self, item: WorkerEvent) -> Result<bool> {
        let now_ms = self.now_ms();
        match item {
            WorkerEvent::Exited(exit) => {
                let cause = match exit.cause {
                    HelperStopCause::EmergencyStop => DisconnectCause::EmergencyStop,
                    HelperStopCause::DesktopUnavailable => DisconnectCause::LocalLock,
                    HelperStopCause::PeerTimeout => DisconnectCause::PeerTimeout,
                    HelperStopCause::DeviceRemoved => DisconnectCause::PooledDeviceRemoved,
                    HelperStopCause::PermissionDenied => DisconnectCause::PermissionDenied,
                    HelperStopCause::ReleasePending => DisconnectCause::HelperFault,
                    HelperStopCause::Fault | HelperStopCause::Orderly => {
                        if !exit.confirmed {
                            DisconnectCause::ReleaseUnconfirmed
                        } else {
                            DisconnectCause::HelperFault
                        }
                    }
                };
                bail!(HelperDisconnect(cause, exit.detail));
            }
            WorkerEvent::Event(event) => match event {
                Event::KeyQuality(list) => {
                    self.resume.strong_keys = list.into_iter().collect();
                    return Ok(true);
                }
                Event::Inventory(devices) => {
                    if self.state == State::Starting {
                        self.state = State::Idle;
                        #[cfg(target_os = "windows")]
                        if self.notice.is_empty() {
                            self.notice = windows_idle_notice(&devices);
                        }
                    }
                    if matches!(self.resume.pool_phase, PoolPhase::WaitingWorker)
                        && self.resume.worker_has_access
                    {
                        self.resume.worker_inventory_ready = true;
                        if self.link.is_none() {
                            // Manual Unlock path.
                            ensure!(
                                devices.iter().any(|d| {
                                    d.kind == DeviceKind::Keyboard
                                        && (d.access == Access::Available
                                            || (cfg!(target_os = "windows")
                                                && d.access == Access::Unsupported))
                                }),
                                "No accessible physical emergency keyboard for Ctrl+Alt+Esc"
                            );
                            self.resume.pool_phase = PoolPhase::Idle;
                            let has_available =
                                devices.iter().any(|d| d.access == Access::Available);
                            self.notice = if !cfg!(target_os = "windows") {
                                "Choose devices to share. Hold Ctrl+Alt+Esc to stop."
                            } else if has_available {
                                "Choose devices to share. Press Ctrl+Alt+Esc to stop."
                            } else {
                                "Receiving is enabled. Press Ctrl+Alt+Esc to stop sharing."
                            }
                            .into();
                        }
                    }
                    if let Err(e) = self.pool.inventory(devices) {
                        bail!(HelperDisconnect(
                            DisconnectCause::PooledDeviceRemoved,
                            format!("{e:#}")
                        ));
                    }
                    if self.link.is_some()
                        && self.resume.worker_has_access
                        && self.resume.worker_inventory_ready
                        && matches!(
                            self.resume.pool_phase,
                            PoolPhase::WaitingWorker | PoolPhase::Settling { .. }
                        )
                    {
                        self.begin_pool_negotiation_from_current_worker(now_ms)?;
                    }
                }
                Event::Armed => {
                    ensure!(self.link.is_some(), "Missing peer");
                    let is_listener = self.conn.role == Some(TransportRole::Listener)
                        || (self.conn.role.is_none()
                            && self.conn.manual_override.as_ref().is_some_and(|m| m.listen));
                    let PoolPhase::Arming {
                        dialer_nonce,
                        listener_nonce,
                        local_armed,
                        ..
                    } = &mut self.resume.pool_phase
                    else {
                        bail!("Unexpected helper Arm");
                    };
                    *local_armed = true;
                    let local_nonce = if is_listener {
                        *listener_nonce
                    } else {
                        *dialer_nonce
                    };
                    self.send(Control::PoolArmed(local_nonce))?;
                    self.maybe_activate_pool()?;
                }
                Event::Pulse(stamp) => {
                    let sequence = self.pulses.back().map_or(1, |(seq, _, _)| seq + 1);
                    self.pulses.push_back((sequence, stamp, Instant::now()));
                    if self.pulses.len() > 16 {
                        self.pulses.pop_front();
                    }
                    self.send(Control::Ping(sequence))?;
                    return Ok(false);
                }
                Event::Prepared(r) => {
                    let row = self.pool.exact(Side::Peer, r)?;
                    ensure!(
                        row.stage == Stage::Preparing,
                        "Unexpected receiver readiness"
                    );
                    row.stage = Stage::Ready;
                    self.send(Control::Ready(r))?;
                }
                Event::Grabbed(r) => {
                    let row = self.pool.exact(Side::Local, r)?;
                    ensure!(row.stage == Stage::Ready, "Unexpected capture");
                    row.stage = Stage::Forwarding;
                    self.send(Control::Active(r))?;
                    self.group_grabbed(r)?;
                }
                Event::GroupBusy(kind) => self.group_busy(kind)?,
                Event::Released(r) | Event::Busy(r) => {
                    let row = self.pool.exact(Side::Local, r)?;
                    if matches!(event, Event::Busy(_)) {
                        self.notice =
                            "Device busy. Release keys, buttons and contacts, then try again."
                                .into();
                    }
                    row.stage = Stage::Home;
                    self.send(Control::Home(r))?;
                }
                Event::Report(route, events) => {
                    let row = self.pool.exact(Side::Local, route)?;
                    if row.stage == Stage::Returning {
                        return Ok(false);
                    }
                    ensure!(
                        self.resume.pool_phase == PoolPhase::Active
                            && self.peer_pulse > 0
                            && row.stage == Stage::Forwarding
                            && valid_report(&events, row.device.kind),
                        "Invalid source input"
                    );
                    self.link
                        .as_ref()
                        .context("Missing peer")?
                        .send(Message::Input(Report {
                            route,
                            events,
                            pulse: self.peer_pulse,
                        }))?;
                    return Ok(false);
                }
                Event::Stopped {
                    cause,
                    released,
                    detail,
                } => {
                    let dc = match cause {
                        HelperStopCause::EmergencyStop => DisconnectCause::EmergencyStop,
                        HelperStopCause::DesktopUnavailable => DisconnectCause::LocalLock,
                        HelperStopCause::PeerTimeout => DisconnectCause::PeerTimeout,
                        HelperStopCause::DeviceRemoved => DisconnectCause::PooledDeviceRemoved,
                        HelperStopCause::PermissionDenied => DisconnectCause::PermissionDenied,
                        HelperStopCause::ReleasePending => DisconnectCause::HelperFault,
                        HelperStopCause::Fault | HelperStopCause::Orderly => {
                            if !released {
                                DisconnectCause::ReleaseUnconfirmed
                            } else {
                                DisconnectCause::HelperFault
                            }
                        }
                    };
                    let msg = if !released {
                        format!("{detail}. Could not confirm input release")
                    } else {
                        detail
                    };
                    bail!(HelperDisconnect(dc, msg));
                }
            },
        }
        Ok(true)
    }

    fn fresh(&self, seq: u64) -> Result<u64> {
        self.pulses
            .iter()
            .find(|(n, _, t)| *n == seq && t.elapsed() < LEASE)
            .map(|(_, stamp, _)| *stamp)
            .context("Expired peer data")
    }

    fn inject(&self, report: Report) -> Result<()> {
        self.fresh(report.pulse)?;
        self.worker
            .send(Action::Inject(report.route, report.events))
    }

    fn flush_ready(&mut self) -> Result<()> {
        for _ in 0..self.early_reports.len() {
            let (report, queued) = self.early_reports.pop_front().unwrap();
            let row = self.pool.exact(Side::Peer, report.route)?;
            if row.accepts(report.route) && !self.handoff.holds(row) {
                ensure!(
                    queued.elapsed() < inputshare_core::HEARTBEAT,
                    "Stale pending input"
                );
                self.inject(report)?;
            } else {
                self.early_reports.push_back((report, queued));
            }
        }
        Ok(())
    }

    fn incoming(&mut self, message: Message) -> Result<bool> {
        let now_ms = self.now_ms();
        let c = match message {
            Message::Input(report) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Input received before pool was armed"
                );
                let row = self.pool.row(Side::Peer, report.route.id)?;
                let awaiting_commit = row.stage == Stage::Ready && row.route() == report.route;
                if !awaiting_commit && !row.accepts(report.route) {
                    return Ok(false);
                }
                ensure!(
                    valid_report(&report.events, row.device.kind),
                    "Invalid incoming report"
                );
                if awaiting_commit || self.handoff.holds(row) {
                    ensure!(self.early_reports.len() < 128, "Pending input queue full");
                    self.fresh(report.pulse)?;
                    self.early_reports.push_back((report, Instant::now()));
                } else {
                    self.inject(report)?;
                }
                return Ok(false);
            }
            Message::Control(c) => c,
        };
        match c {
            Control::PresencePing(n) => {
                self.conn.presence_last_recv_ms = Some(now_ms);
                self.send(Control::PresencePong(n))?;
                return Ok(false);
            }
            Control::PresencePong(n) => {
                self.conn.presence_last_recv_ms = Some(now_ms);
                if n > self.conn.presence_ack {
                    self.conn.presence_ack = n;
                }
                return Ok(false);
            }
            Control::Availability(av) => {
                self.conn.peer_availability = Some(av);
                match av {
                    PeerAvailability::WaitingForUnlock => {
                        if matches!(self.resume.pool_phase, PoolPhase::WaitingOffer { .. }) {
                            self.notice = format!(
                                "Waiting for {} to unlock…",
                                self.peer.as_deref().unwrap_or("peer")
                            );
                        }
                    }
                    PeerAvailability::NeedsLocalApproval | PeerAvailability::ReviewDevices => {
                        self.pending_peer_offer = None;
                        if let PoolPhase::WaitingReady {
                            local_nonce,
                            offered_ids,
                            can_receive,
                            ..
                        } = &self.resume.pool_phase
                        {
                            // The peer edited an offer while our reply was in flight.
                            self.resume.pool_phase = PoolPhase::WaitingOffer {
                                local_nonce: *local_nonce,
                                offered_ids: offered_ids.clone(),
                                can_receive: *can_receive,
                            };
                            self.resume.input_state = InputState::WaitingForPeerApproval;
                        }
                        // Do not overwrite the local approval prompt or a device error.
                        if matches!(self.resume.pool_phase, PoolPhase::WaitingOffer { .. }) {
                            self.notice = self.peer_approval_notice();
                        }
                    }
                    PeerAvailability::Paused => {
                        self.notice =
                            format!("{} stopped sharing", self.peer.as_deref().unwrap_or("Peer"));
                    }
                    PeerAvailability::ReadyToNegotiate => {}
                }
            }
            Control::ProviderBinding { node_id } => {
                if self.store.connection.scope == NetworkScope::LanAndInternet
                    && matches!(self.conn.path, TransportPath::Lan)
                    && self.conn.peer_allow_internet
                    && !node_id.is_empty()
                    && node_id.len() <= 128
                    && let (Some(local_id), Some(peer)) = (
                        self.conn.provider_snapshot.local_node_id.clone(),
                        self.conn.provider_snapshot.peer_by_id(&node_id).cloned(),
                    )
                {
                    let already =
                        self.store.connection.overlay.as_ref().is_some_and(|o| {
                            o.local_node_id == local_id && o.peer_node_id == node_id
                        });
                    if !already {
                        self.conn.pending_overlay_link = Some(PendingOverlayLink {
                            local_node_id: local_id,
                            peer_node_id: node_id,
                            peer_name: peer.name,
                        });
                    }
                }
            }
            Control::PoolOffer {
                pool_nonce,
                devices,
                can_receive,
            } => {
                ensure!(
                    !matches!(
                        self.resume.pool_phase,
                        PoolPhase::Active
                            | PoolPhase::Arming { .. }
                            | PoolPhase::WaitingReady { .. }
                    ),
                    "Unexpected PoolOffer after negotiation"
                );
                self.conn.peer_can_receive = can_receive;
                if self.resume.pool_phase == PoolPhase::Idle && self.resume.needs_review.is_empty()
                {
                    let peer = self.peer.as_deref().unwrap_or("The other computer");
                    self.notice = if devices.is_empty() {
                        format!(
                            "{peer} is ready. Enable receiving here or select devices and review input."
                        )
                    } else {
                        format!("{peer} wants to share input. To accept, allow receiving here.")
                    };
                }
                self.pending_peer_offer = Some((pool_nonce, devices, can_receive));
                self.maybe_process_pending_offer()?;
            }
            Control::PoolReady {
                dialer_nonce,
                listener_nonce,
            } => {
                let our_nonce = if self.conn.role == Some(TransportRole::Listener) {
                    listener_nonce
                } else {
                    dialer_nonce
                };
                if self.resume.withdrawn_nonce == Some(our_nonce) {
                    return Ok(false);
                }
                let PoolPhase::WaitingReady {
                    local_nonce,
                    peer_nonce,
                    peer_devices,
                    ..
                } = self.resume.pool_phase.clone()
                else {
                    bail!("Unexpected PoolReady");
                };
                let expected = match self.conn.role {
                    Some(TransportRole::Listener) => (peer_nonce, local_nonce),
                    Some(TransportRole::Dialer) => (local_nonce, peer_nonce),
                    None => {
                        if self.conn.manual_override.as_ref().is_some_and(|m| m.listen) {
                            (peer_nonce, local_nonce)
                        } else {
                            (local_nonce, peer_nonce)
                        }
                    }
                };
                ensure!(
                    (dialer_nonce, listener_nonce) == expected,
                    "PoolReady nonce mismatch"
                );
                ensure!(
                    self.desktop.active_unlocked && self.resume.worker_has_access,
                    "Desktop locked or helper unavailable before arming"
                );
                for device in peer_devices {
                    self.pool.offer(device)?;
                }
                self.resume.pool_phase = PoolPhase::Arming {
                    dialer_nonce,
                    listener_nonce,
                    local_armed: false,
                    peer_armed: false,
                    deadline_ms: now_ms + NEGOTIATE_TIMEOUT_MS,
                };
                self.resume.input_state = InputState::Preparing;
                self.worker.send(Action::Arm)?;
            }
            Control::PoolArmed(nonce) => {
                let expected_peer = match self.conn.role {
                    Some(TransportRole::Listener) => {
                        if let PoolPhase::Arming { dialer_nonce, .. } = self.resume.pool_phase {
                            Some(dialer_nonce)
                        } else {
                            None
                        }
                    }
                    _ => {
                        if let PoolPhase::Arming { listener_nonce, .. } = self.resume.pool_phase {
                            Some(listener_nonce)
                        } else {
                            None
                        }
                    }
                };
                ensure!(expected_peer == Some(nonce), "Unexpected PoolArmed");
                if let PoolPhase::Arming { peer_armed, .. } = &mut self.resume.pool_phase {
                    *peer_armed = true;
                }
                self.maybe_activate_pool()?;
            }
            Control::Ping(n) => {
                ensure!(
                    matches!(
                        self.resume.pool_phase,
                        PoolPhase::Arming { .. } | PoolPhase::Active
                    ),
                    "Unexpected heartbeat before arming"
                );
                ensure!(n > self.peer_pulse, "Invalid heartbeat");
                self.peer_pulse = n;
                self.send(Control::Pong(n))?;
                return self.maybe_activate_pool();
            }
            Control::Pong(n) => {
                ensure!(
                    matches!(
                        self.resume.pool_phase,
                        PoolPhase::Arming { .. } | PoolPhase::Active
                    ),
                    "Unexpected heartbeat ack"
                );
                ensure!(n > self.last_ack, "Duplicate heartbeat");
                self.worker.send(Action::Renew(self.fresh(n)?))?;
                self.last_ack = n;
                return self.maybe_activate_pool();
            }
            Control::Layout(layout) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected layout"
                );
                self.receive_layout(layout)?;
            }
            Control::CursorReady { revision, ready } => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected cursor"
                );
                if revision == self.handoff.layout.revision {
                    self.handoff.peer_ready = ready;
                }
            }
            Control::Cross {
                revision,
                position,
                routes,
            } => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected cross"
                );
                self.accept_cross(revision, position, routes)?;
            }
            Control::AcceptCross(accepted) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected cross"
                );
                self.begin_cross(accepted)?;
            }
            Control::FinishCross(success) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected cross"
                );
                self.finish_cross(success)?;
            }
            Control::Offer(device) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected offer"
                );
                ensure!(
                    self.resume
                        .grant
                        .as_ref()
                        .is_some_and(|grant| grant.allow_receive),
                    "Receiving input was not approved"
                );
                self.pool.offer(device)?;
            }
            Control::Request { route, forward } => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected route"
                );
                self.change(route, forward)?;
            }
            Control::Prepare(r) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected prepare"
                );
                let row = self.pool.row(Side::Peer, r.id)?;
                ensure!(row.prepare() == Some(r), "Conflicting remote handoff");
                self.worker.send(Action::Prepare(r, row.device.kind))?;
            }
            Control::Ready(r) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected ready"
                );
                let row = self.pool.exact(Side::Local, r)?;
                ensure!(row.stage == Stage::Preparing, "Unexpected target readiness");
                row.stage = Stage::Ready;
                self.grab_ready(r)?;
            }
            Control::Active(r) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected active"
                );
                let row = self.pool.exact(Side::Peer, r)?;
                ensure!(row.stage == Stage::Ready, "Unexpected route activation");
                row.stage = Stage::Forwarding;
                self.flush_ready()?;
            }
            Control::Home(r) => {
                ensure!(
                    self.resume.pool_phase == PoolPhase::Active,
                    "Unexpected home"
                );
                let row = self.pool.exact(Side::Peer, r)?;
                ensure!(
                    matches!(row.stage, Stage::Ready | Stage::Forwarding),
                    "Unexpected route release"
                );
                self.early_reports.retain(|(report, _)| report.route != r);
                self.worker.send(Action::Remove(r))?;
                row.stage = Stage::Home;
            }
            Control::Stop(reason) => {
                let (cause, msg) = match reason {
                    PeerStopReason::UserStop | PeerStopReason::Quit => (
                        DisconnectCause::PeerStop,
                        format!("{} stopped sharing", self.peer.as_deref().unwrap_or("Peer")),
                    ),
                    PeerStopReason::Suspend | PeerStopReason::Lock => (
                        DisconnectCause::PeerTimeout,
                        format!(
                            "{} went to sleep or locked",
                            self.peer.as_deref().unwrap_or("Peer")
                        ),
                    ),
                    PeerStopReason::PolicyChanged => (
                        DisconnectCause::InterfaceChange,
                        "Peer changed network policy".into(),
                    ),
                    PeerStopReason::Conflict | PeerStopReason::Rejected => (
                        DisconnectCause::ProtocolViolation,
                        "Connection declined by peer".into(),
                    ),
                };
                bail!(HelperDisconnect(cause, msg));
            }
            Control::Intro { .. } | Control::Select(_) | Control::Selected(_) => {
                bail!("Unexpected handshake frame")
            }
        }
        Ok(true)
    }

    pub async fn next(&mut self) -> Result<bool> {
        let changed = tokio::select! {
            event = cursor::Monitor::next(&mut self.handoff.monitor) => {
                if let Err(e) = self.cursor_event(event) {
                    let now_ms = self.now_ms();
                    self.break_session(DisconnectCause::HelperFault, format!("{e:#}"), now_ms).await;
                }
                true
            }
            event = self.worker.next() => {
                match event {
                    Ok(item) => match self.worker_event(item) {
                        Ok(ch) => ch,
                        Err(e) => {
                            let now_ms = self.now_ms();
                            let (cause, msg) = classify_disconnect(&e, DisconnectCause::HelperFault);
                            self.break_session(cause, msg, now_ms).await;
                            true
                        }
                    }
                    Err(e) => {
                        let now_ms = self.now_ms();
                        let msg = format!("{e:#}");
                        if self.state == State::Starting {
                            return Err(e);
                        }
                        self.break_session(DisconnectCause::HelperFault, msg, now_ms).await;
                        true
                    }
                }
            }
            Some(job) = self.jobs.join_next() => {
                match job {
                    Ok(j) => {
                        if let Err(e) = self.handle_job(j).await {
                            let now_ms = self.now_ms();
                            self.break_session(DisconnectCause::HelperFault, format!("{e:#}"), now_ms).await;
                        }
                    }
                    Err(e) => {
                        let now_ms = self.now_ms();
                        self.break_session(DisconnectCause::HelperFault, format!("Task failed: {e}"), now_ms).await;
                    }
                }
                true
            }
            Some(ev) = async {
                match self.conn.listener.as_mut() {
                    Some(l) => l.next().await,
                    None => std::future::pending().await,
                }
            } => {
                self.handle_listener_event(ev).await;
                true
            }
            msg = async {
                match self.link.as_mut() {
                    Some(link) => link.next().await,
                    None => std::future::pending().await,
                }
            } => {
                match msg {
                    Ok(m) => match self.incoming(m) {
                        Ok(ch) => ch,
                        Err(e) => {
                            let now_ms = self.now_ms();
                            let (cause, msg) = classify_disconnect(&e, DisconnectCause::ProtocolViolation);
                            self.break_session(cause, msg, now_ms).await;
                            true
                        }
                    }
                    Err(e) => {
                        let now_ms = self.now_ms();
                        self.break_session(DisconnectCause::PeerTimeout, format!("{e:#}"), now_ms).await;
                        true
                    }
                }
            }
            plat = self.platform.next() => {
                self.handle_platform_event(plat).await;
                true
            }
            lan_ev = self.lan.next() => {
                self.handle_lan_event(lan_ev).await;
                true
            }
        };
        let now_ms = self.now_ms();
        self.reconcile(now_ms).await;
        Ok(changed)
    }

    async fn handle_listener_event(&mut self, ev: ListenerEvent) {
        let now_ms = self.now_ms();
        match ev {
            ListenerEvent::Selection(sel) => {
                if self.link.is_some()
                    || self.store.connection.paused
                    || !self.desktop.active_unlocked
                {
                    sel.reject(if self.store.connection.paused {
                        PeerStopReason::UserStop
                    } else {
                        PeerStopReason::Lock
                    });
                    return;
                }
                let path = sel.peer.path;
                let peer = sel.peer.clone();
                match sel.accept().await {
                    Ok(link) => {
                        self.on_authenticated(link, peer, path, TransportRole::Listener, now_ms)
                            .await;
                    }
                    Err(e) => {
                        self.notice = format!("{e:#}");
                    }
                }
            }
            ListenerEvent::Rejected { remote, failure } => {
                let norm = SocketAddr::new(normalize_ip(remote.ip()), remote.port());
                match failure {
                    TransportFailure::IncompatibleProtocol => {
                        self.conn
                            .quarantined
                            .insert(norm, (now_ms, DisconnectCause::IncompatibleProtocol));
                        self.conn.connectivity =
                            ConnectivityState::Blocked(BlockReason::UpdateRequired);
                        self.notice = "Update InputShare on both computers".into();
                    }
                    TransportFailure::IdentityMismatch(_) => {
                        self.conn
                            .quarantined
                            .insert(norm, (now_ms, DisconnectCause::IdentityMismatch));
                    }
                    _ => {}
                }
            }
        }
    }

    async fn handle_platform_event(&mut self, ev: PlatformEvent) {
        let now_ms = self.now_ms();
        match ev {
            PlatformEvent::PrepareForSleep(true) => {
                self.desktop.sleeping = true;
                self.desktop.active_unlocked = false;
                self.lan.stop_all();
                self.tailscale.invalidate();
                if self.link.is_some()
                    || self.resume.worker_has_access
                    || self.conn.listener.is_some()
                {
                    self.break_session(
                        DisconnectCause::Suspend,
                        "Computer going to sleep".into(),
                        now_ms,
                    )
                    .await;
                }
            }
            PlatformEvent::PrepareForSleep(false) => {
                self.desktop = self.platform.refresh_desktop().await;
                self.network = self.platform.network_snapshot();
                self.lan.update_network(&self.network);
                self.tailscale.invalidate();
                self.conn.quarantined.clear();
                self.conn.last_boottime_ms = now_ms;
                if self.desktop.active_unlocked && self.has_active_reconnect_intent() {
                    self.conn.retry.schedule_immediate(now_ms);
                    if self.store.connection.scope == NetworkScope::LanAndInternet {
                        self.spawn_provider_refresh(true);
                    }
                }
            }
            PlatformEvent::DisplayPower(on) => {
                self.desktop.display_off = !on;
                if !on {
                    self.desktop.active_unlocked = false;
                    if self.link.is_some()
                        || self.resume.worker_has_access
                        || self.conn.listener.is_some()
                    {
                        self.break_session(
                            DisconnectCause::DisplayOff,
                            "Display turned off".into(),
                            now_ms,
                        )
                        .await;
                    }
                }
            }
            PlatformEvent::Session(next_desktop) => {
                let prev_session = self.desktop.session_key.clone();
                let was_unlocked = self.desktop.active_unlocked;
                self.desktop = next_desktop.clone();
                if prev_session != next_desktop.session_key {
                    self.break_session(
                        DisconnectCause::LogoutOrUserSwitch,
                        "Desktop session changed; re-approval required".into(),
                        now_ms,
                    )
                    .await;
                } else if !next_desktop.active_unlocked
                    && (self.link.is_some()
                        || self.resume.worker_has_access
                        || self.conn.listener.is_some())
                {
                    let cause = if next_desktop.sleeping {
                        DisconnectCause::Suspend
                    } else if next_desktop.locked {
                        DisconnectCause::LocalLock
                    } else {
                        DisconnectCause::InactiveSession
                    };
                    self.break_session(cause, "Desktop locked or inactive".into(), now_ms)
                        .await;
                } else if !was_unlocked && next_desktop.active_unlocked {
                    self.network = self.platform.network_snapshot();
                    self.lan.update_network(&self.network);
                    self.conn.quarantined.clear();
                    if self.has_active_reconnect_intent() {
                        self.conn.retry.schedule_immediate(now_ms);
                        if self.store.connection.scope == NetworkScope::LanAndInternet {
                            self.spawn_provider_refresh(true);
                        }
                    }
                }
            }
            PlatformEvent::NetworkChanged => {
                self.handle_network_change(now_ms).await;
            }
        }
    }

    async fn handle_network_change(&mut self, now_ms: u64) {
        let next_net = self.platform.network_snapshot();
        let next_hash = network_topology_hash(&next_net);
        let topology_changed = next_hash != self.conn.last_network_hash;
        self.network = next_net;
        self.conn.last_network_hash = next_hash;
        self.lan.update_network(&self.network);

        if topology_changed {
            self.conn.quarantined.clear();
            self.conn.lan_candidates.clear();
            self.tailscale.invalidate();
            if self.store.connection.scope == NetworkScope::LanAndInternet {
                self.spawn_provider_refresh(true);
            }
        }

        // Verify an active session still complies with scope and addresses.
        if let Some(link) = &self.link {
            let remote = link.remote_address();
            let local_ip = link.local_ip();
            let valid = if let Some(lip) = local_ip {
                let local = SocketAddr::new(lip, inputshare_protocol::PORT);
                self.conn
                    .validate_incoming(
                        &self.network,
                        self.store.connection.scope,
                        &self.conn.provider_snapshot.local_ips,
                        &self.bound_peer_tailscale_ips(),
                        remote,
                        local,
                    )
                    .is_some()
            } else {
                true
            };
            if !valid {
                self.break_session(
                    DisconnectCause::InterfaceChange,
                    "Network interface changed or left policy scope".into(),
                    now_ms,
                )
                .await;
            } else if matches!(self.conn.path, TransportPath::Tailscale { .. }) {
                self.conn.lan_available_to_switch = self.network.has_usable_lan();
            }
        } else if self.has_active_reconnect_intent() && self.desktop.active_unlocked {
            self.conn
                .retry
                .schedule_network_change(now_ms, topology_changed);
        }
    }

    async fn handle_lan_event(&mut self, ev: LanEvent) {
        let now_ms = self.now_ms();
        match ev {
            LanEvent::PairingCandidates(list) => {
                if !matches!(self.conn.pair_mode, PairMode::Browsing { .. }) {
                    return;
                }
                self.conn.pair_candidates.clear();
                for c in list {
                    let id = self.conn.next_candidate_id("C");
                    self.conn.pair_candidates.insert(id, c);
                }
            }
            LanEvent::PeerCandidates(list) => {
                let had = !self.conn.lan_candidates.is_empty();
                self.conn.lan_candidates = list;
                if !had && !self.conn.lan_candidates.is_empty() && self.link.is_none() {
                    self.conn.retry.schedule_immediate(now_ms);
                }
            }
            LanEvent::Blocked(reason) => {
                if self.link.is_none() && self.has_active_reconnect_intent() {
                    self.notice =
                        format!("Cannot find the paired computer on this network ({reason})");
                }
            }
        }
    }

    pub async fn tick(&mut self) -> Result<()> {
        let now_ms = self.now_ms();

        // Detect missed suspend notifications via suspend-aware boottime jump.
        let elapsed = now_ms.saturating_sub(self.conn.last_boottime_ms);
        self.conn.last_boottime_ms = now_ms;
        if elapsed > SUSPEND_GAP_THRESHOLD_MS {
            self.desktop = self.platform.refresh_desktop().await;
            self.network = self.platform.network_snapshot();
            self.lan.update_network(&self.network);
            self.tailscale.invalidate();
            self.conn.quarantined.clear();
            if self.link.is_some() || self.resume.worker_has_access || self.conn.listener.is_some()
            {
                self.break_session(
                    DisconnectCause::Suspend,
                    "System woke from sleep".into(),
                    now_ms,
                )
                .await;
            }
        }

        // Low-frequency sanity check to repair missed network notifications.
        if now_ms.saturating_sub(self.conn.last_sanity_check_ms) >= NETWORK_SANITY_INTERVAL_MS {
            self.conn.last_sanity_check_ms = now_ms;
            self.lan.expire_stale(now_ms);
            let next_net = self.platform.network_snapshot();
            if network_topology_hash(&next_net) != self.conn.last_network_hash {
                self.handle_network_change(now_ms).await;
            }
        }

        // Presence pings while authenticated & unarmed.
        if self.link.is_some() && self.resume.pool_phase != PoolPhase::Active {
            if let Some(last_recv) = self.conn.presence_last_recv_ms
                && now_ms.saturating_sub(last_recv) >= PRESENCE_TIMEOUT_MS
            {
                self.break_session(
                    DisconnectCause::PeerTimeout,
                    "Peer connection timed out".into(),
                    now_ms,
                )
                .await;
            } else if self
                .conn
                .presence_sent_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= PRESENCE_PING_INTERVAL_MS)
            {
                self.conn.presence_seq = self.conn.presence_seq.saturating_add(1);
                self.conn.presence_sent_ms = Some(now_ms);
                if let Err(e) = self.send(Control::PresencePing(self.conn.presence_seq)) {
                    self.break_session(DisconnectCause::PeerTimeout, format!("{e:#}"), now_ms)
                        .await;
                }
            }
        }

        // Check settling window & negotiation deadline.
        if let PoolPhase::Settling { started_ms } = self.resume.pool_phase
            && let Some(grant) = self.resume.grant.clone()
        {
            let entries = self.resume.inventory_entries(&self.pool.rows);
            let elapsed_settle = now_ms.saturating_sub(started_ms);
            match match_approved_devices(
                &grant.send_devices,
                &entries,
                elapsed_settle,
                SETTLING_WINDOW_MS,
            ) {
                DeviceMatchResult::Matched(ids) => {
                    let _ = self.send_pool_offer(ids, grant.allow_receive);
                }
                DeviceMatchResult::Settling(_) => {}
                DeviceMatchResult::NeedsReview(reasons) => {
                    self.resume.needs_review = reasons.clone();
                    self.resume.pool_phase = PoolPhase::Idle;
                    self.resume.input_state = InputState::NeedsLocalApproval;
                    self.notice = reasons.join("; ");
                    let _ = self.send(Control::Availability(PeerAvailability::ReviewDevices));
                }
            }
        }
        if let PoolPhase::WaitingReady { deadline_ms, .. } | PoolPhase::Arming { deadline_ms, .. } =
            self.resume.pool_phase
            && now_ms >= deadline_ms
        {
            self.break_session(
                DisconnectCause::PeerTimeout,
                "Input did not start in time. Check both computers and try again.".into(),
                now_ms,
            )
            .await;
        }

        if let Err(e) = self.check_handoff() {
            self.break_session(DisconnectCause::HelperFault, format!("{e:#}"), now_ms)
                .await;
        }
        if let Err(e) = self.pool.check_pending() {
            self.break_session(DisconnectCause::HelperFault, format!("{e:#}"), now_ms)
                .await;
        }

        self.reconcile(now_ms).await;
        Ok(())
    }
}

#[derive(Debug)]
struct HelperDisconnect(DisconnectCause, String);

impl std::fmt::Display for HelperDisconnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}

impl std::error::Error for HelperDisconnect {}

fn classify_disconnect(err: &anyhow::Error, default: DisconnectCause) -> (DisconnectCause, String) {
    if let Some(HelperDisconnect(cause, msg)) = err.downcast_ref::<HelperDisconnect>() {
        return (*cause, msg.clone());
    }
    (default, format!("{err:#}"))
}

#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "windows"))]
#[path = "../coordinator_windows_tests.rs"]
mod windows_tests;
