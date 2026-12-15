mod devices;
mod recovery;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

use anyhow::{Context, Result, bail, ensure};
use devices::Devices;
use inputshare_core::{Access, DeviceId, DeviceKind, MAX_DEVICES, Route};
use inputshare_ipc::{Action, Event, read_sync, write_sync};
use inputshare_native::{Capture, Monitor, Output, Session};
use recovery::{Lease, PERIOD, now};
use std::collections::BTreeMap;
use std::io;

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
    fn release_all(&mut self) -> Result<()> {
        self.captures.clear();
        for (&id, receiver) in &self.receivers {
            self.outputs
                .get_mut(&receiver.keyboard)
                .context("Missing output")?
                .release(id)
                .context("Could not confirm input release")?;
        }
        self.receivers.clear();
        self.outputs.clear();
        Ok(())
    }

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
                let current = self
                    .captures
                    .remove(&route.id)
                    .context("Missing capture")?
                    .0;
                ensure!(current == route, "Stale capture");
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
                    e.insert(
                        Output::open(keyboard).context("Could not open desktop input output")?,
                    );
                }
                // Linux needs time for udev and the compositor to attach the virtual device.
                let delay = if cfg!(target_os = "linux") { 200 } else { 0 };
                self.receivers.insert(
                    route.id,
                    Receiver {
                        route,
                        keyboard,
                        ready_at: Some(now() + delay),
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

fn main() {
    #[cfg(target_os = "windows")]
    if std::env::args_os().nth(1).as_deref() == Some("--supervise".as_ref()) {
        if let Err(error) = inputshare_native::supervise() {
            std::process::exit(error.raw_os_error().unwrap_or(1));
        }
        return;
    }
    #[cfg(target_os = "linux")]
    let result = linux::start();
    #[cfg(target_os = "windows")]
    let result = windows::start();
    if let Err(error) = result {
        let _ = send(Event::Stopped(format!("{error:#}")));
        std::process::exit(1);
    }
}
