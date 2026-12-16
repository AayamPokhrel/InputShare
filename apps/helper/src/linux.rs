use super::*;
use inputshare_ipc::{SupervisorAction, SupervisorEvent, SupervisorInit};
use inputshare_native::{login_session_id, login_session_ready};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{DumpableBehavior, getuid, set_dumpable_behavior};
use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsFd;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn run(session: Option<Session>) -> Result<()> {
    let mut routes = Routes::default();
    match run_loop(session.as_ref(), &mut routes) {
        Ok(()) => routes.release_all().map_err(|e| {
            StopOutcome {
                cause: HelperStopCause::Fault,
                released: false,
                detail: format!("Could not confirm input release: {e:#}"),
            }
            .into()
        }),
        Err(err) => {
            let (cause, detail) = classify_error(&err);
            match routes.release_all() {
                Ok(()) => Err(StopOutcome {
                    cause,
                    released: true,
                    detail,
                }
                .into()),
                Err(release_err) => Err(StopOutcome {
                    cause,
                    released: false,
                    detail: format!("{detail}. Could not confirm input release: {release_err:#}"),
                }
                .into()),
            }
        }
    }
}

fn run_loop(session: Option<&Session>, routes: &mut Routes) -> Result<()> {
    let mut stdin = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut monitor = Monitor::open()?;
    let mut devices = Devices::new()?;
    let mut lease: Option<Lease> = None;
    let mut next_check = now() + PERIOD;
    let mut next_keys = now();
    let arm_limit = now() + 180_000;
    send_inventory(devices.refresh(session)?)?;

    loop {
        let time = now();
        if let Some(session) = session {
            if time >= next_check {
                session.check().map_err(|_| {
                    StopReason::new(
                        HelperStopCause::DesktopUnavailable,
                        "Desktop locked, suspended or inactive",
                    )
                })?;
                next_check = time + PERIOD;
            }
            if let Some(active) = lease.as_mut() {
                if time >= next_keys {
                    if devices.check_shortcuts()? {
                        return Err(StopReason::new(
                            HelperStopCause::EmergencyStop,
                            "Emergency stop",
                        )
                        .into());
                    }
                    next_keys = time + 30;
                }
                if let Some(t) = active
                    .tick(time)
                    .map_err(|e| StopReason::new(HelperStopCause::PeerTimeout, e.to_string()))?
                {
                    send(Event::Pulse(t))?;
                }
                routes.ready(time)?;
            } else {
                ensure!(time < arm_limit, "Input access expired");
            }
        }

        let mut fds = vec![
            PollFd::new(&stdin, PollFlags::IN),
            PollFd::new(&monitor, PollFlags::IN),
        ];
        if let Some(session) = session {
            fds.push(PollFd::from_borrowed_fd(
                session.signal_fd()?,
                PollFlags::IN,
            ));
        }
        let first_capture = fds.len();
        fds.extend(
            routes
                .captures
                .values()
                .map(|(_, c)| PollFd::new(c, PollFlags::IN)),
        );
        let wait = session.map(|_| {
            let until = if lease.is_some() {
                next_keys.min(next_check)
            } else {
                next_check
            };
            Duration::from_millis(until.saturating_sub(now()))
                .try_into()
                .unwrap()
        });
        match poll(&mut fds, wait.as_ref()) {
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(0) => continue,
            Ok(_) => {}
        }
        if fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR) {
            return Ok(());
        }
        let command = fds[0].revents().contains(PollFlags::IN);
        let changed = !fds[1].revents().is_empty();
        let session_changed = session.is_some() && !fds[2].revents().is_empty();
        let active: Vec<_> = fds[first_capture..]
            .iter()
            .zip(routes.captures.keys())
            .filter(|(fd, _)| !fd.revents().is_empty())
            .map(|(_, id)| *id)
            .collect();
        drop(fds);

        if session_changed && let Some(session) = session {
            session.check().map_err(|_| {
                StopReason::new(
                    HelperStopCause::DesktopUnavailable,
                    "Desktop locked, suspended or inactive",
                )
            })?;
        }
        if changed && monitor.changed()? {
            send_inventory(devices.refresh(session)?)?;
        }
        if command {
            let action = match read_sync(&mut stdin) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                result => result?,
            };
            if matches!(action, Action::Stop) {
                return Ok(());
            }
            let session = session.context("Read-only inventory")?;
            match action {
                Action::Arm if lease.is_none() => {
                    session.check().map_err(|_| {
                        StopReason::new(
                            HelperStopCause::DesktopUnavailable,
                            "Desktop locked, suspended or inactive",
                        )
                    })?;
                    devices.arm_shortcuts()?;
                    if devices.check_shortcuts()? {
                        return Err(StopReason::new(
                            HelperStopCause::EmergencyStop,
                            "Emergency stop",
                        )
                        .into());
                    }
                    let active = Lease::new();
                    session.watchdog(active.failsafe())?;
                    lease = Some(active);
                    send(Event::Armed)?;
                }
                Action::Renew(stamp) => {
                    let active = lease.as_mut().context("Not armed")?;
                    active.renew(stamp).map_err(|e| {
                        StopReason::new(HelperStopCause::PeerTimeout, e.to_string())
                    })?;
                    session.watchdog(active.failsafe())?;
                }
                Action::Prepare(..) if !session.can_receive() => {
                    return Err(StopReason::new(
                        HelperStopCause::PermissionDenied,
                        "Receiving requires the default desktop seat",
                    )
                    .into());
                }
                Action::WarmOutputs { .. } if !session.can_receive() => {}
                _ if lease.is_some() => routes.apply(action, &devices)?,
                _ => bail!("Sharing is inactive"),
            }
        }
        for id in active {
            if let Some((route, capture)) = routes.captures.get_mut(&id) {
                capture
                    .read(|batch| send(Event::Report(*route, batch)))
                    .map_err(|e| {
                        StopReason::new(HelperStopCause::DeviceRemoved, format!("{e:#}"))
                    })?;
            }
        }
    }
}

fn target_uid() -> Result<u32> {
    let uid = if getuid().is_root() {
        std::env::var("PKEXEC_UID")
            .map_err(|_| {
                StopReason::new(
                    HelperStopCause::PermissionDenied,
                    "Use InputShare to authorize the helper",
                )
            })?
            .parse()?
    } else {
        getuid().as_raw()
    };
    ensure!(uid != 0, "A desktop user is required");
    Ok(uid)
}

pub(super) fn start() -> Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    rustix::thread::set_no_new_privs(true)?;
    let session = if std::env::args_os().nth(1).as_deref() == Some("--session".as_ref()) {
        let uid = target_uid()?;
        Some(Session::open(uid).map_err(|e| {
            StopReason::new(
                HelperStopCause::DesktopUnavailable,
                format!("An active unlocked desktop is required: {e}"),
            )
        })?)
    } else {
        None
    };
    run(session)
}

enum SupMsg {
    Agent(io::Result<SupervisorAction>),
    WorkerEvent(Event),
    WorkerDone,
}

struct ActiveWorker {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    inventory: HashMap<DeviceId, ([u8; 16], DeviceKind)>,
    last_stopped: Option<(HelperStopCause, bool, String)>,
}

fn sup_send(ev: &SupervisorEvent) -> io::Result<()> {
    write_sync(&mut io::stdout().lock(), ev)
}

fn stop_and_reap(worker: &mut ActiveWorker) -> (bool, HelperStopCause, String) {
    if let Some(mut stdin) = worker.stdin.take() {
        let _ = write_sync(&mut stdin, &Action::Stop);
        drop(stdin);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match worker.child.try_wait() {
            Ok(Some(status)) => {
                let (cause, released, detail) = worker.last_stopped.take().unwrap_or((
                    if status.success() {
                        HelperStopCause::Orderly
                    } else {
                        HelperStopCause::Fault
                    },
                    status.success(),
                    if status.success() {
                        String::new()
                    } else {
                        "Input helper exited unexpectedly".into()
                    },
                ));
                return (status.success() && released, cause, detail);
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = worker.child.kill();
                let _ = worker.child.wait();
                return (
                    false,
                    HelperStopCause::Fault,
                    "Input helper did not stop in time".into(),
                );
            }
        }
    }
}

/// Login-scoped privileged supervisor for Linux. Holds zero device or uinput FDs
/// itself; pins approved devices and login session at creation and spawns an
/// isolated single-use `--session` worker per active pool.
pub(super) fn supervise_login() -> Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    rustix::thread::set_no_new_privs(true)?;
    let uid = target_uid()?;
    let pinned_session =
        login_session_id(uid).context("An active graphical login session is required")?;
    login_session_ready(uid, &pinned_session).context("An active unlocked desktop is required")?;

    let mut stdin = io::stdin().lock();
    let init: SupervisorInit = read_sync(&mut stdin).context("Missing supervisor grant")?;
    ensure!(
        init.approved_devices.len() <= MAX_DEVICES
            && (!init.approved_devices.is_empty() || init.allow_receive)
            && init.approved_devices.iter().all(|(k, _)| *k != [0; 16]),
        "Invalid login supervisor grant"
    );
    drop(stdin);

    sup_send(&SupervisorEvent::Ready)?;

    let (tx, rx) = mpsc::channel::<SupMsg>();
    let tx_agent = tx.clone();
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        loop {
            let msg = read_sync::<SupervisorAction>(&mut stdin);
            let done = msg.is_err() || matches!(msg, Ok(SupervisorAction::Shutdown));
            if tx_agent.send(SupMsg::Agent(msg)).is_err() || done {
                break;
            }
        }
    });

    let exe = std::env::current_exe().context("Missing helper executable")?;
    let mut active: Option<ActiveWorker> = None;

    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Tear down if user logged out or switched display session.
                if login_session_id(uid).ok().as_deref() != Some(pinned_session.as_str()) {
                    if let Some(mut w) = active.take() {
                        let _ = stop_and_reap(&mut w);
                    }
                    let _ = sup_send(&SupervisorEvent::Shutdown {
                        detail: "Login session ended".into(),
                    });
                    return Ok(());
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(mut w) = active.take() {
                    let _ = stop_and_reap(&mut w);
                }
                return Ok(());
            }
            Ok(SupMsg::WorkerEvent(ev)) => {
                let Some(worker) = active.as_mut() else {
                    continue;
                };
                match &ev {
                    Event::Inventory(devs) => {
                        worker.inventory.clear();
                        for d in devs {
                            worker.inventory.insert(d.id, (d.key, d.kind));
                        }
                    }
                    Event::Stopped {
                        cause,
                        released,
                        detail,
                    } => {
                        worker.last_stopped = Some((*cause, *released, detail.clone()));
                    }
                    _ => {}
                }
                if sup_send(&SupervisorEvent::Event(ev)).is_err() {
                    let _ = stop_and_reap(worker);
                    return Ok(());
                }
            }
            Ok(SupMsg::WorkerDone) => {
                let Some(mut worker) = active.take() else {
                    continue;
                };
                let (confirmed, cause, detail) = stop_and_reap(&mut worker);
                let _ = sup_send(&SupervisorEvent::WorkerExited {
                    confirmed,
                    cause,
                    detail: detail.clone(),
                });
                if !confirmed
                    || matches!(
                        cause,
                        HelperStopCause::EmergencyStop
                            | HelperStopCause::Fault
                            | HelperStopCause::PermissionDenied
                    )
                {
                    let _ = sup_send(&SupervisorEvent::Shutdown { detail });
                    return Ok(());
                }
            }
            Ok(SupMsg::Agent(Err(_))) | Ok(SupMsg::Agent(Ok(SupervisorAction::Shutdown))) => {
                if let Some(mut worker) = active.take() {
                    let _ = stop_and_reap(&mut worker);
                }
                return Ok(());
            }
            Ok(SupMsg::Agent(Ok(SupervisorAction::StopWorker))) => {
                if let Some(mut worker) = active.take() {
                    let (confirmed, cause, detail) = stop_and_reap(&mut worker);
                    let _ = sup_send(&SupervisorEvent::WorkerExited {
                        confirmed,
                        cause,
                        detail: detail.clone(),
                    });
                    if !confirmed {
                        let _ = sup_send(&SupervisorEvent::Shutdown { detail });
                        return Ok(());
                    }
                }
            }
            Ok(SupMsg::Agent(Ok(SupervisorAction::SpawnWorker))) => {
                if let Some(mut old) = active.take() {
                    let (confirmed, cause, detail) = stop_and_reap(&mut old);
                    let _ = sup_send(&SupervisorEvent::WorkerExited {
                        confirmed,
                        cause,
                        detail: detail.clone(),
                    });
                    if !confirmed {
                        let _ = sup_send(&SupervisorEvent::Shutdown { detail });
                        return Ok(());
                    }
                }
                if login_session_id(uid).ok().as_deref() != Some(pinned_session.as_str()) {
                    let _ = sup_send(&SupervisorEvent::Shutdown {
                        detail: "Login session changed".into(),
                    });
                    return Ok(());
                }
                if let Err(e) = login_session_ready(uid, &pinned_session) {
                    let _ = sup_send(&SupervisorEvent::WorkerExited {
                        confirmed: true,
                        cause: HelperStopCause::DesktopUnavailable,
                        detail: format!("Desktop is locked or inactive: {e}"),
                    });
                    continue;
                }
                let mut child = Command::new(&exe)
                    .arg("--session")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("Could not spawn session worker")?;
                let child_in = child.stdin.take();
                let mut child_out = child.stdout.take().context("Missing worker stdout")?;
                let tx_worker = tx.clone();
                std::thread::spawn(move || {
                    loop {
                        match read_sync::<Event>(&mut child_out) {
                            Ok(ev) => {
                                if tx_worker.send(SupMsg::WorkerEvent(ev)).is_err() {
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = tx_worker.send(SupMsg::WorkerDone);
                                break;
                            }
                        }
                    }
                });
                active = Some(ActiveWorker {
                    child,
                    stdin: child_in,
                    inventory: HashMap::new(),
                    last_stopped: None,
                });
                sup_send(&SupervisorEvent::WorkerStarted)?;
            }
            Ok(SupMsg::Agent(Ok(SupervisorAction::Action(action)))) => {
                let Some(worker) = active.as_mut() else {
                    continue;
                };
                // Enforce the pinned login grant independently of the unprivileged agent.
                let allowed = match &action {
                    Action::Grab(r) => worker
                        .inventory
                        .get(&r.id)
                        .is_some_and(|entry| init.approved_devices.contains(entry)),
                    Action::GrabGroup(routes) => routes.iter().all(|r| {
                        worker
                            .inventory
                            .get(&r.id)
                            .is_some_and(|entry| init.approved_devices.contains(entry))
                    }),
                    Action::Prepare(..) | Action::WarmOutputs { .. } => init.allow_receive,
                    _ => true,
                };
                if !allowed {
                    let _ = stop_and_reap(worker);
                    let _ = sup_send(&SupervisorEvent::Shutdown {
                        detail: "Requested action outside approved login grant".into(),
                    });
                    return Ok(());
                }
                if let Some(stdin) = worker.stdin.as_mut()
                    && write_sync(stdin, &action).is_err()
                {
                    let (confirmed, cause, detail) = stop_and_reap(worker);
                    active = None;
                    let _ = sup_send(&SupervisorEvent::WorkerExited {
                        confirmed,
                        cause,
                        detail: detail.clone(),
                    });
                    if !confirmed {
                        let _ = sup_send(&SupervisorEvent::Shutdown { detail });
                        return Ok(());
                    }
                }
            }
        }
    }
}
