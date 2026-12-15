mod devices;
mod recovery;

use anyhow::{Context, Result, bail, ensure};
use devices::Devices;
use inputshare_core::{Access, DeviceId, DeviceKind, MAX_DEVICES, Route};
use inputshare_ipc::{Action, Event, read_sync, write_sync};
use inputshare_native::{Capture, Monitor, Output, Session};
use recovery::{Lease, PERIOD, now};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{DumpableBehavior, getuid, set_dumpable_behavior};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::time::Duration;

fn send(event: Event) -> io::Result<()> {
    write_sync(&mut io::stdout().lock(), &event)
}

struct Receiver {
    route: Route,
    keyboard: bool,
    ready_at: Option<u64>,
}

#[derive(Default)]
struct Routes {
    captures: BTreeMap<DeviceId, (Route, Capture)>,
    receivers: BTreeMap<DeviceId, Receiver>,
    outputs: BTreeMap<bool, Output>,
}

impl Routes {
    fn apply(&mut self, action: Action, devices: &Devices) -> Result<()> {
        match action {
            Action::Grab(route) => {
                ensure!(!self.captures.contains_key(&route.id), "Already captured");
                let node = devices.nodes.get(&route.id).context("Device removed")?;
                ensure!(node.access() == Access::Available, "Device unavailable");
                match Capture::open(node) {
                    Ok(c) => {
                        self.captures.insert(route.id, (route, c));
                        send(Event::Grabbed(route))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::ResourceBusy => send(Event::Busy(route))?,
                    Err(e) => return Err(e).context("Could not capture device"),
                }
            }
            Action::Release(route) => {
                let (current, capture) =
                    self.captures.remove(&route.id).context("Missing capture")?;
                ensure!(current == route, "Stale capture");
                drop(capture);
                send(Event::Released(route))?;
            }
            Action::Prepare(route, kind) => {
                ensure!(
                    !self.receivers.contains_key(&route.id) && self.receivers.len() < MAX_DEVICES,
                    "Invalid receiver request"
                );
                let keyboard = kind == DeviceKind::Keyboard;
                if let std::collections::btree_map::Entry::Vacant(e) = self.outputs.entry(keyboard)
                {
                    e.insert(Output::open(keyboard).context("Check uinput access")?);
                }
                // Allow udev and the compositor to attach the virtual device.
                self.receivers.insert(
                    route.id,
                    Receiver {
                        route,
                        keyboard,
                        ready_at: Some(now() + 200),
                    },
                );
            }
            Action::Inject(route, events) => {
                let rx = self.receivers.get(&route.id).context("Unknown receiver")?;
                ensure!(
                    rx.route == route && rx.ready_at.is_none(),
                    "Inactive receiver"
                );
                self.outputs
                    .get_mut(&rx.keyboard)
                    .context("Missing output")?
                    .inject(route.id, &events)?;
            }
            Action::Remove(route) => {
                let rx = self
                    .receivers
                    .remove(&route.id)
                    .context("Unknown receiver")?;
                ensure!(rx.route == route, "Stale receiver");
                self.outputs
                    .get_mut(&rx.keyboard)
                    .context("Missing output")?
                    .release(route.id)?;
                if self.receivers.values().all(|r| r.keyboard != rx.keyboard) {
                    self.outputs.remove(&rx.keyboard);
                }
            }
            _ => bail!("Invalid route operation"),
        }
        Ok(())
    }

    fn ready(&mut self, time: u64) -> Result<()> {
        for rx in self.receivers.values_mut() {
            if rx.ready_at.is_some_and(|when| when <= time) {
                rx.ready_at = None;
                send(Event::Prepared(rx.route))?;
            }
        }
        Ok(())
    }
}

fn run(session: Option<Session>) -> Result<()> {
    let mut stdin = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut monitor = Monitor::open()?;
    let mut devices = Devices::new()?;
    let mut routes = Routes::default();
    let mut lease: Option<Lease> = None;
    let mut next_check = now() + PERIOD;
    let mut next_keys = now();
    let arm_limit = now() + 180_000;
    send(Event::Inventory(devices.refresh(session.as_ref())?))?;

    loop {
        let time = now();
        if let Some(session) = &session {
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
        if let Some(session) = &session {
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
        let wait = session.as_ref().map(|_| {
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

        if session_changed && let Some(session) = &session {
            session
                .check()
                .context("Desktop locked, suspended or inactive")?;
        }
        if changed && monitor.changed()? {
            send(Event::Inventory(devices.refresh(session.as_ref())?))?;
        }
        if command {
            let action = match read_sync(&mut stdin) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                result => result?,
            };
            if matches!(action, Action::Stop) {
                return Ok(());
            }
            let session = session.as_ref().context("Read-only inventory")?;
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

fn start() -> Result<()> {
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
        let session = Session::open(uid).context("An active unlocked desktop is required")?;
        Some(session)
    } else {
        None
    };
    run(session)
}

fn main() {
    if let Err(error) = start() {
        let _ = send(Event::Stopped(format!("{error:#}")));
        std::process::exit(1);
    }
}
