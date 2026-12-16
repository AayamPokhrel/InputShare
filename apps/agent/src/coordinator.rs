mod handoff;
use crate::{cursor, identity::Store, pool::Pool, worker::Worker};
use anyhow::{Context, Result, bail, ensure};
use handoff::Handoff;
use inputshare_core::{Access, DeviceKind, LEASE, Route, Side, Stage, display_name, valid_report};
use inputshare_ipc::{Action, Command, Event, Snapshot, State};
use inputshare_protocol::{Control, Report};
use inputshare_transport::{Link, Message, fingerprint};
use std::collections::VecDeque;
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
fn windows_idle_notice(devices: &[inputshare_core::Device]) -> String {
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
    Candidate(Vec<u8>),
    Session(Box<Link>, Control),
}

pub struct Agent {
    store: Store,
    worker: Worker,
    pool: Pool,
    link: Option<Link>,
    jobs: JoinSet<Result<Job>>,
    state: State,
    notice: String,
    name: String,
    peer: Option<String>,
    candidate: Option<Vec<u8>>,
    verify_until: Option<Instant>,
    pulses: VecDeque<(u64, u64, Instant)>,
    early_reports: VecDeque<(Report, Instant)>,
    last_ack: u64,
    peer_pulse: u64,
    release_confirmed: bool,
    handoff: Handoff,
    #[cfg(target_os = "linux")]
    warm: [bool; 2],
}

impl Agent {
    pub async fn start(store: Store) -> Result<Self> {
        let mut worker = Worker::launch(false)?;
        let first = tokio::time::timeout(Duration::from_secs(4), worker.next()).await??;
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
        let mut agent = Self::new(store, worker, name);
        agent.event(first)?;
        Ok(agent)
    }

    fn new(store: Store, worker: Worker, name: String) -> Self {
        Self {
            store,
            worker,
            name,
            pool: Pool::default(),
            link: None,
            jobs: JoinSet::new(),
            state: State::Starting,
            notice: String::new(),
            peer: None,
            candidate: None,
            verify_until: None,
            pulses: VecDeque::new(),
            early_reports: VecDeque::new(),
            last_ack: 0,
            peer_pulse: 0,
            release_confirmed: false,
            handoff: Handoff::default(),
            #[cfg(target_os = "linux")]
            warm: [false; 2],
        }
    }

    fn display_name(&self) -> String {
        display_name(&self.store.preferences.name, &self.name)
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            state: self.state,
            name: self.display_name(),
            preferences: self.store.preferences.clone(),
            identity: fingerprint(&self.store.identity.cert),
            paired: self.store.pin.as_deref().map(fingerprint),
            candidate: self.candidate.as_deref().map(fingerprint),
            rows: self.pool.rows.clone(),
            peer: self.peer.clone(),
            notice: self.notice.clone(),
            layout: self.handoff.layout.clone(),
            handoff: self.handoff_status(),
        }
    }

    fn close(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.warm = [false; 2];
        }
        self.handoff = Handoff::default();
        self.jobs = JoinSet::new();
        self.link = None;
        self.peer = None;
        self.candidate = None;
        self.verify_until = None;
        self.pulses.clear();
        self.early_reports.clear();
        self.last_ack = 0;
        self.peer_pulse = 0;
        self.release_confirmed = false;
        self.pool = Pool::default();
        self.state = State::Starting;
    }

    pub async fn reset(&mut self, reason: String) -> Result<()> {
        let armed = self.link.is_some();
        let confirmed = self.release_confirmed;
        let release = self.shutdown().await;
        self.notice = match release {
            Err(e) if armed && !confirmed => format!("{reason}. Release unconfirmed. {e:#}"),
            _ => reason,
        };
        self.worker = Worker::launch(false)?;
        let first = tokio::time::timeout(Duration::from_secs(4), self.worker.next()).await??;
        self.event(first)?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        // Dropping the connection invalidates every revision without waiting
        // on the network. Retain the helper until it has released its inputs.
        self.close();
        self.worker.shutdown().await
    }

    pub fn idle(&self) -> bool {
        self.state == State::Idle
    }

    fn send(&self, message: Control) -> Result<()> {
        self.link
            .as_ref()
            .context("No active session")?
            .send(Message::Control(message))
    }

    pub async fn command(&mut self, cmd: Command) -> Result<()> {
        match cmd {
            Command::Status | Command::Watch => return Ok(()),
            Command::SetLayout(layout) => self.configure_layout(layout)?,
            Command::Configure(preferences) => {
                ensure!(self.idle(), "Stop sharing before changing settings");
                self.store.configure(preferences)?;
            }
            Command::Quit => return self.shutdown().await,
            Command::Stop => self.reset("Sharing stopped".into()).await?,
            Command::Forget => {
                let result = self.store.forget();
                let reason = if result.is_ok() {
                    "Pairing removed"
                } else {
                    "Sharing stopped"
                };
                self.reset(reason.into()).await?;
                result?;
            }
            Command::Pair { addr, listen } => {
                ensure!(
                    self.state == State::Idle && self.store.pin.is_none(),
                    "Stop sharing and forget the existing peer before pairing"
                );
                let identity = self.store.identity.clone();
                self.jobs.spawn(async move {
                    Ok(Job::Candidate(
                        inputshare_transport::pair(&identity.cert, (!listen).then_some(addr), addr)
                            .await?,
                    ))
                });
                self.state = State::Pairing;
                self.notice = if listen {
                    format!("Waiting for pairing on {addr}")
                } else {
                    format!("Pairing with {addr}")
                };
            }
            Command::Trust(pin) => {
                let cert = self
                    .candidate
                    .as_deref()
                    .context("No pairing in progress")?;
                ensure!(
                    self.state == State::Verify
                        && self.verify_until.is_some_and(|t| t > Instant::now()),
                    "Pairing expired"
                );
                ensure!(
                    pin.eq_ignore_ascii_case(&fingerprint(cert)),
                    "Fingerprint mismatch"
                );
                self.store.trust(cert.to_vec())?;
                self.state = State::Idle;
                self.candidate = None;
                self.verify_until = None;
                let can_send = self.pool.rows.iter().any(|r| {
                    r.host == Side::Local
                        && matches!(r.device.access, Access::Available | Access::Restricted)
                });
                self.notice = if !cfg!(target_os = "windows") || can_send {
                    "Paired. Unlock input to choose which devices to share."
                } else {
                    "Paired. Enable receiving to connect to your peer."
                }
                .into();
            }
            Command::Unlock => {
                ensure!(
                    self.state == State::Idle,
                    "Stop the current operation first"
                );
                self.worker = Worker::launch(true)?;
                self.pool = Pool::default();
                self.state = State::Unlocking;
                self.notice = "Waiting for local authorization".into();
            }
            Command::Share(id, allowed) => {
                ensure!(
                    matches!(self.state, State::Unlocked | State::Connected),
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
                    if self.state == State::Connected {
                        self.send(Control::Offer(device))?;
                    }
                    self.pool.row(Side::Local, id)?.stage = Stage::Home;
                } else {
                    ensure!(
                        self.state == State::Unlocked,
                        "Stop the pool to withdraw a device"
                    );
                    row.stage = Stage::Private;
                }
                self.notice.clear();
            }
            Command::Listen(addr) | Command::Connect(addr) => {
                let listen = matches!(cmd, Command::Listen(_));
                ensure!(
                    self.state == State::Unlocked,
                    "Unlock input before starting a session"
                );
                let pin = self.store.pin.clone().context("Pair a computer first")?;
                let identity = self.store.identity.clone();
                let hello = self.pool.hello(self.display_name());
                self.jobs.spawn(async move {
                    let (link, hello) =
                        inputshare_transport::open(&identity, &pin, addr, listen, hello).await?;
                    Ok(Job::Session(Box::new(link), hello))
                });
                self.state = if listen {
                    State::Listening
                } else {
                    State::Connecting
                };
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
                    self.state == State::Connected,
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
        Ok(())
    }

    fn change(&mut self, route: Route, forward: bool) -> Result<()> {
        let row = self.pool.row(Side::Local, route.id)?;
        ensure!(row.stage != Stage::Private, "Unshared device");
        // A concurrent change on the host wins. Its announcement is already in flight.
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

    fn job(&mut self, result: Job) -> Result<()> {
        match result {
            Job::Candidate(cert) => {
                self.candidate = Some(cert);
                self.state = State::Verify;
                self.verify_until = Some(Instant::now() + Duration::from_secs(120));
                self.notice = "Compare both fingerprints on the two computers".into();
            }
            Job::Session(link, Control::Hello { name, devices }) => {
                for device in devices {
                    self.pool.offer(device)?;
                }
                self.peer = Some(display_name(&name, "Peer"));
                self.link = Some(*link);
                self.handoff.layout = self.store.layout.clone();
                if self.handoff.layout.revision > 0 {
                    self.send(Control::Layout(self.handoff.layout.clone()))?;
                }
                self.worker.send(Action::Arm)?;
                self.notice = "Starting session".into();
            }
            Job::Session(..) => bail!("Unexpected greeting"),
        }
        Ok(())
    }

    fn event(&mut self, event: Event) -> Result<bool> {
        match event {
            Event::Inventory(devices) => {
                if self.state == State::Unlocking {
                    ensure!(
                        devices.iter().any(|d| {
                            d.kind == DeviceKind::Keyboard
                                && (d.access == Access::Available
                                    || (cfg!(target_os = "windows")
                                        && d.access == Access::Unsupported))
                        }),
                        "No accessible physical emergency keyboard for Ctrl+Alt+Esc"
                    );
                    let has_available = devices.iter().any(|d| d.access == Access::Available);
                    self.state = State::Unlocked;
                    self.notice = if !cfg!(target_os = "windows") {
                        "Choose devices to share. Hold Ctrl+Alt+Esc to stop."
                    } else if has_available {
                        "Choose devices to share. Press Ctrl+Alt+Esc to stop."
                    } else {
                        "Receiving is enabled. Press Ctrl+Alt+Esc to stop sharing."
                    }
                    .into();
                } else if self.state == State::Starting {
                    self.state = State::Idle;
                    #[cfg(target_os = "windows")]
                    if self.notice.is_empty() {
                        self.notice = windows_idle_notice(&devices);
                    }
                }
                self.pool.inventory(devices)?;
            }
            Event::Armed => {
                ensure!(self.link.is_some(), "Missing peer");
                self.state = State::Connected;
                self.notice.clear();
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
                        "Device busy. Release keys, buttons and contacts, then try again.".into();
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
                    row.stage == Stage::Forwarding && valid_report(&events, row.device.kind),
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
            Event::Stopped(reason) => {
                self.release_confirmed = !reason.contains("Could not confirm input release");
                bail!("{reason}")
            }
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
        let c = match message {
            Message::Input(report) => {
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
                    // QUIC may deliver reports before Active. A group also has
                    // to wait for cursor placement before the first click.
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
            Control::Layout(layout) => self.receive_layout(layout)?,
            Control::CursorReady { revision, ready } => {
                if revision == self.handoff.layout.revision {
                    self.handoff.peer_ready = ready;
                }
            }
            Control::Cross {
                revision,
                position,
                routes,
            } => self.accept_cross(revision, position, routes)?,
            Control::AcceptCross(accepted) => self.begin_cross(accepted)?,
            Control::FinishCross(success) => self.finish_cross(success)?,
            Control::Ping(n) => {
                ensure!(n > self.peer_pulse, "Invalid heartbeat");
                self.peer_pulse = n;
                self.send(Control::Pong(n))?;
                return Ok(false);
            }
            Control::Pong(n) => {
                ensure!(n > self.last_ack, "Duplicate heartbeat");
                self.worker.send(Action::Renew(self.fresh(n)?))?;
                self.last_ack = n;
                return Ok(false);
            }
            Control::Offer(device) => self.pool.offer(device)?,
            Control::Request { route, forward } => self.change(route, forward)?,
            Control::Prepare(r) => {
                let row = self.pool.row(Side::Peer, r.id)?;
                ensure!(row.prepare() == Some(r), "Conflicting remote handoff");
                self.worker.send(Action::Prepare(r, row.device.kind))?;
            }
            Control::Ready(r) => {
                let row = self.pool.exact(Side::Local, r)?;
                ensure!(row.stage == Stage::Preparing, "Unexpected target readiness");
                row.stage = Stage::Ready;
                self.grab_ready(r)?;
            }
            Control::Active(r) => {
                let row = self.pool.exact(Side::Peer, r)?;
                ensure!(row.stage == Stage::Ready, "Unexpected route activation");
                row.stage = Stage::Forwarding;
                self.flush_ready()?;
            }
            Control::Home(r) => {
                let row = self.pool.exact(Side::Peer, r)?;
                ensure!(
                    matches!(row.stage, Stage::Ready | Stage::Forwarding),
                    "Unexpected route release"
                );
                self.early_reports.retain(|(report, _)| report.route != r);
                self.worker.send(Action::Remove(r))?;
                row.stage = Stage::Home;
            }
            Control::Stop => bail!("Peer stopped sharing"),
            Control::Hello { .. } => bail!("Repeated greeting"),
        }
        Ok(true)
    }

    pub async fn next(&mut self) -> Result<bool> {
        tokio::select! {
            event = cursor::Monitor::next(&mut self.handoff.monitor) => self.cursor_event(event),
            event = self.worker.next() => self.event(event?),
            Some(job) = self.jobs.join_next() => { self.job(job??)?; Ok(true) },
            msg = async {
                match self.link.as_mut() {
                    Some(link) => link.next().await,
                    None => std::future::pending().await,
                }
            } => self.incoming(msg?),
        }
    }

    pub fn check(&mut self) -> Result<()> {
        self.check_handoff()?;
        ensure!(
            self.verify_until.is_none_or(|t| t > Instant::now()),
            "Pairing expired"
        );
        self.pool.check_pending()
    }
}

#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "windows"))]
#[path = "coordinator_windows_tests.rs"]
mod windows_tests;
