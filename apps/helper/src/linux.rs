use super::*;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{DumpableBehavior, getuid, set_dumpable_behavior};
use std::fs::File;
use std::os::fd::AsFd;
use std::time::Duration;

fn run(session: Option<Session>) -> Result<()> {
    let mut routes = Routes::default();
    match run_loop(session.as_ref(), &mut routes) {
        Ok(()) => routes.release_all(),
        Err(err) => {
            if let Err(release_err) = routes.release_all() {
                return Err(anyhow::anyhow!(
                    "{err:#}. Could not confirm input release: {release_err:#}"
                ));
            }
            Err(err)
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
    send(Event::Inventory(devices.refresh(session)?))?;

    loop {
        let time = now();
        if let Some(session) = session {
            if time >= next_check {
                session
                    .check()
                    .context("Desktop locked, suspended or inactive")?;
                next_check = time + PERIOD;
            }
            if let Some(active) = lease.as_mut() {
                if time >= next_keys {
                    devices.check_shortcuts()?;
                    next_keys = time + 30;
                }
                if let Some(t) = active.tick(time)? {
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
            session
                .check()
                .context("Desktop locked, suspended or inactive")?;
        }
        if changed && monitor.changed()? {
            send(Event::Inventory(devices.refresh(session)?))?;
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
                    session.check()?;
                    devices.arm_shortcuts()?;
                    devices.check_shortcuts()?;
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
                    bail!("Receiving requires the default desktop seat")
                }
                Action::WarmOutputs { .. } if !session.can_receive() => {}
                _ if lease.is_some() => routes.apply(action, &devices)?,
                _ => bail!("Sharing is inactive"),
            }
        }
        for id in active {
            if let Some((route, capture)) = routes.captures.get_mut(&id) {
                capture.read(|batch| send(Event::Report(*route, batch)))?;
            }
        }
    }
}

pub(super) fn start() -> Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    rustix::thread::set_no_new_privs(true)?;
    let session = if std::env::args_os().nth(1).as_deref() == Some("--session".as_ref()) {
        let uid = if getuid().is_root() {
            std::env::var("PKEXEC_UID")
                .context("Use InputShare to authorize the helper")?
                .parse()?
        } else {
            getuid().as_raw()
        };
        ensure!(uid != 0, "A desktop user is required");
        Some(Session::open(uid).context("An active unlocked desktop is required")?)
    } else {
        None
    };
    run(session)
}
