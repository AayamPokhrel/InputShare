use super::*;
use inputshare_core::Input;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

enum HelperMsg {
    Action(io::Result<Action>),
    Capture(Route, io::Result<Vec<Input>>),
}

fn open_windows_session() -> Result<Session> {
    Session::open(0).map_err(|e| {
        let cause = match e.raw_os_error() {
            Some(170) => HelperStopCause::ReleasePending,
            Some(1349 | 50) => HelperStopCause::PermissionDenied,
            Some(1409) => HelperStopCause::Fault,
            _ => HelperStopCause::DesktopUnavailable,
        };
        StopReason::new(
            cause,
            format!("An active unlocked desktop is required: {e}"),
        )
        .into()
    })
}

pub(super) fn start() -> Result<()> {
    let session = if std::env::args_os().nth(1).as_deref() == Some("--session".as_ref()) {
        Some(open_windows_session()?)
    } else {
        None
    };
    let (tx, messages) = mpsc::channel::<HelperMsg>();
    let stop = Arc::new(AtomicBool::new(false));
    let cancelled = stop.clone();
    let tx_actions = tx.clone();
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        loop {
            let next = read_sync::<Action>(&mut stdin);
            let orderly = matches!(next, Ok(Action::Stop))
                || matches!(&next, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof);
            let done = next.is_err() || orderly;
            if orderly {
                cancelled.store(true, Ordering::Release);
            }
            if tx_actions.send(HelperMsg::Action(next)).is_err() || done {
                break;
            }
        }
    });
    let mut monitor = Monitor::open()?;
    let mut devices = Devices::new()?;
    let mut routes = Routes::default();
    let mut lease: Option<Lease> = None;
    let arm_limit = now() + 180_000;
    send_inventory(devices.refresh(session.as_ref())?)?;

    loop {
        let result = run_step(
            session.as_ref(),
            &tx,
            &messages,
            &stop,
            &mut monitor,
            &mut devices,
            &mut routes,
            &mut lease,
            arm_limit,
        );
        match result {
            Ok(true) => continue,
            Ok(false) => {
                return routes.release_all().map_err(|e| {
                    StopOutcome {
                        cause: HelperStopCause::Fault,
                        released: false,
                        detail: format!("Could not confirm input release: {e:#}"),
                    }
                    .into()
                });
            }
            Err(err) => {
                let (cause, detail) = classify_error(&err);
                return match routes.release_all() {
                    Ok(()) => Err(StopOutcome {
                        cause,
                        released: true,
                        detail,
                    }
                    .into()),
                    Err(release_err) => Err(StopOutcome {
                        cause,
                        released: false,
                        detail: format!(
                            "{detail}. Could not confirm input release: {release_err:#}"
                        ),
                    }
                    .into()),
                };
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_step(
    session: Option<&Session>,
    tx: &mpsc::Sender<HelperMsg>,
    messages: &mpsc::Receiver<HelperMsg>,
    stop: &Arc<AtomicBool>,
    monitor: &mut Monitor,
    devices: &mut Devices,
    routes: &mut Routes,
    lease: &mut Option<Lease>,
    arm_limit: u64,
) -> Result<bool> {
    if stop.load(Ordering::Acquire) {
        return Ok(false);
    }
    let time = now();
    if let Some(session) = session {
        session.check().map_err(|e| {
            let cause = match e.raw_os_error() {
                Some(1223) => HelperStopCause::EmergencyStop, // ERROR_CANCELLED
                Some(1460) => HelperStopCause::PeerTimeout,   // ERROR_TIMEOUT
                Some(1067) => HelperStopCause::Fault,         // ERROR_PROCESS_ABORTED
                _ => HelperStopCause::DesktopUnavailable,
            };
            StopReason::new(cause, "Desktop locked, suspended or inactive")
        })?;
        if let Some(active) = lease.as_mut() {
            if let Some(stamp) = active
                .tick(time)
                .map_err(|e| StopReason::new(HelperStopCause::PeerTimeout, e.to_string()))?
            {
                send(Event::Pulse(stamp))?;
            }
            routes.ready(time)?;
        } else {
            ensure!(time < arm_limit, "Input access expired");
        }
    }
    if monitor.changed()? {
        send_inventory(devices.refresh(session)?)?;
    }
    let mut wait = if session.is_some() { 30 } else { PERIOD };
    if let Some(keyboard) = routes.outputs.get_mut(&true)
        && let Some(delay) = keyboard.repeat(now())?
    {
        wait = wait.min(delay);
    }
    let first = match messages.recv_timeout(Duration::from_millis(wait)) {
        Ok(msg) => msg,
        Err(RecvTimeoutError::Disconnected) => return Ok(false),
        Err(RecvTimeoutError::Timeout) => return Ok(true),
    };

    let mut pending = Some(first);
    while let Some(msg) = pending.take().or_else(|| messages.try_recv().ok()) {
        match msg {
            HelperMsg::Capture(route, result) => {
                let active = routes
                    .captures
                    .get(&route.id)
                    .is_some_and(|(current, _)| *current == route);
                if !active {
                    continue;
                }
                let batch = result.map_err(|e| {
                    let cause = match e.kind() {
                        io::ErrorKind::Interrupted => HelperStopCause::EmergencyStop,
                        io::ErrorKind::TimedOut => HelperStopCause::PeerTimeout,
                        _ => HelperStopCause::DeviceRemoved,
                    };
                    StopReason::new(cause, format!("{e:#}"))
                })?;
                send(Event::Report(route, batch))?;
            }
            HelperMsg::Action(next) => {
                let action = match next {
                    Ok(action) => action,
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                    Err(e) => return Err(e.into()),
                };
                if matches!(action, Action::Stop) || stop.load(Ordering::Acquire) {
                    return Ok(false);
                }
                let session = session.context("Read-only inventory")?;
                match action {
                    Action::Arm if lease.is_none() => {
                        let active = Lease::new();
                        session.watchdog(active.failsafe())?;
                        *lease = Some(active);
                        send(Event::Armed)?;
                    }
                    Action::Renew(stamp) => {
                        let active = lease.as_mut().context("Not armed")?;
                        active.renew(stamp).map_err(|e| {
                            StopReason::new(HelperStopCause::PeerTimeout, e.to_string())
                        })?;
                        let failsafe = active.failsafe();
                        session.watchdog(failsafe)?;
                        let remaining = failsafe.saturating_sub(now()).clamp(200, 3500) as u32;
                        for (_, capture) in routes.captures.values() {
                            capture.renew(remaining)?;
                        }
                    }
                    Action::Prepare(..) if !session.can_receive() => {
                        return Err(StopReason::new(
                            HelperStopCause::PermissionDenied,
                            "Receiving requires the ordinary unlocked desktop",
                        )
                        .into());
                    }
                    Action::WarmOutputs { .. } => {}
                    _ if lease.is_some() => {
                        let grabs = match &action {
                            Action::Grab(route) => vec![*route],
                            Action::GrabGroup(routes) => routes.clone(),
                            _ => Vec::new(),
                        };
                        routes.apply(action, devices)?;
                        for route in grabs {
                            let Some((_, capture)) = routes.captures.get_mut(&route.id) else {
                                continue;
                            };
                            let tx_cap = tx.clone();
                            capture.start_reader(move |res| {
                                tx_cap.send(HelperMsg::Capture(route, res)).is_ok()
                            });
                        }
                    }
                    _ => bail!("Sharing is inactive"),
                }
            }
        }
    }
    Ok(true)
}
