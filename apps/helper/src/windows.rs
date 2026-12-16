use super::*;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

pub(super) fn start() -> Result<()> {
    let session = if std::env::args_os().nth(1).as_deref() == Some("--session".as_ref()) {
        Some(Session::open(0).context("An active unlocked desktop is required")?)
    } else {
        None
    };
    let (send_action, actions) = mpsc::sync_channel(32);
    let stop = Arc::new(AtomicBool::new(false));
    let cancelled = stop.clone();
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
            if send_action.send(next).is_err() || done {
                break;
            }
        }
    });
    let mut monitor = Monitor::open()?;
    let mut devices = Devices::new()?;
    let mut routes = Routes::default();
    let mut lease: Option<Lease> = None;
    let arm_limit = now() + 180_000;
    send(Event::Inventory(devices.refresh(session.as_ref())?))?;

    loop {
        if stop.load(Ordering::Acquire) {
            return routes.release_all();
        }
        let time = now();
        if let Some(session) = &session {
            session
                .check()
                .context("Desktop locked, suspended or inactive")?;
            if let Some(active) = lease.as_mut() {
                if let Some(stamp) = active.tick(time)? {
                    send(Event::Pulse(stamp))?;
                }
                routes.ready(time)?;
            } else {
                ensure!(time < arm_limit, "Input access expired");
            }
        }
        if monitor.changed()? {
            send(Event::Inventory(devices.refresh(session.as_ref())?))?;
        }
        let mut wait = if session.is_some() { 30 } else { PERIOD };
        if let Some(keyboard) = routes.outputs.get_mut(&true)
            && let Some(delay) = keyboard.repeat(now())?
        {
            wait = wait.min(delay);
        }
        let action = match actions.recv_timeout(Duration::from_millis(wait)) {
            Ok(Ok(action)) => action,
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return routes.release_all(),
            Ok(Err(e)) => return Err(e.into()),
            Err(RecvTimeoutError::Disconnected) => return routes.release_all(),
            Err(RecvTimeoutError::Timeout) => continue,
        };
        if matches!(action, Action::Stop) || stop.load(Ordering::Acquire) {
            return routes.release_all();
        }
        let session = session.as_ref().context("Read-only inventory")?;
        match action {
            Action::Arm if lease.is_none() => {
                let active = Lease::new();
                session.watchdog(active.failsafe())?;
                lease = Some(active);
                send(Event::Armed)?;
            }
            Action::Renew(stamp) => {
                let active = lease.as_mut().context("Not armed")?;
                active.renew(stamp)?;
                session.watchdog(active.failsafe())?;
            }
            Action::Prepare(..) if !session.can_receive() => {
                bail!("Receiving requires the ordinary unlocked desktop")
            }
            _ if lease.is_some() => routes.apply(action, &devices)?,
            _ => bail!("Sharing is inactive"),
        }
    }
}
