mod devices;
mod recovery;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

use anyhow::{Context, Result, bail, ensure};
use devices::Devices;
use inputshare_core::{Access, Device, DeviceId, DeviceKind, MAX_DEVICES, Route};
use inputshare_ipc::{Action, Event, HelperStopCause, read_sync, write_sync};
use inputshare_native::{Capture, Monitor, Output, Session};
use recovery::{Lease, PERIOD, now};
use std::collections::BTreeMap;
use std::fmt;
use std::io;

#[derive(Debug)]
pub(crate) struct StopReason {
    pub cause: HelperStopCause,
    pub detail: String,
}

impl StopReason {
    pub fn new(cause: HelperStopCause, detail: impl Into<String>) -> Self {
        Self {
            cause,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for StopReason {}

#[derive(Debug)]
pub(crate) struct StopOutcome {
    pub cause: HelperStopCause,
    pub released: bool,
    pub detail: String,
}

impl fmt::Display for StopOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for StopOutcome {}

pub(crate) fn classify_error(err: &anyhow::Error) -> (HelperStopCause, String) {
    if let Some(reason) = err.downcast_ref::<StopReason>() {
        return (reason.cause, format!("{err:#}"));
    }
    (HelperStopCause::Fault, format!("{err:#}"))
}

fn send(event: Event) -> io::Result<()> {
    write_sync(&mut io::stdout().lock(), &event)
}

fn send_inventory(devices: (Vec<Device>, Vec<(DeviceId, bool)>)) -> io::Result<()> {
    send(Event::KeyQuality(devices.1))?;
    send(Event::Inventory(devices.0))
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
    attached_at: [u64; 2],
    warm: [bool; 2],
}

impl Routes {
    fn output(&mut self, keyboard: bool) -> Result<u64> {
        let index = usize::from(keyboard);
        if let std::collections::btree_map::Entry::Vacant(entry) = self.outputs.entry(keyboard) {
            entry.insert(Output::open(keyboard).context("Could not open desktop input output")?);
            // udev and the compositor need time to attach a new virtual device.
            self.attached_at[index] = now() + if cfg!(target_os = "linux") { 200 } else { 0 };
        }
        Ok(self.attached_at[index])
    }

    fn discard_unused(&mut self, keyboard: bool) {
        if !self.warm[usize::from(keyboard)]
            && self.receivers.values().all(|r| r.keyboard != keyboard)
        {
            self.outputs.remove(&keyboard);
        }
    }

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
            Action::GrabGroup(routes) => {
                ensure!(
                    (1..=MAX_DEVICES).contains(&routes.len()),
                    "Invalid group size"
                );
                // Dropping the temporary map releases every grab on a busy member.
                let mut pending = BTreeMap::new();
                for &route in &routes {
                    ensure!(
                        !self.captures.contains_key(&route.id) && !pending.contains_key(&route.id),
                        "Already captured"
                    );
                    let node = devices.nodes.get(&route.id).ok_or_else(|| {
                        StopReason::new(HelperStopCause::DeviceRemoved, "Device removed")
                    })?;
                    ensure!(node.access() == Access::Available, "Device unavailable");
                    match Capture::open(node) {
                        Ok(c) => {
                            pending.insert(route.id, (route, c));
                        }
                        Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
                            drop(pending);
                            send(Event::GroupBusy(node.kind()))?;
                            return Ok(());
                        }
                        Err(e) => {
                            return Err(anyhow::Error::new(e)).context(StopReason::new(
                                HelperStopCause::DeviceRemoved,
                                "Could not capture group",
                            ));
                        }
                    }
                }
                self.captures.append(&mut pending);
                for route in routes {
                    send(Event::Grabbed(route))?;
                }
            }
            Action::Grab(route) => {
                ensure!(!self.captures.contains_key(&route.id), "Already captured");
                let node = devices.nodes.get(&route.id).ok_or_else(|| {
                    StopReason::new(HelperStopCause::DeviceRemoved, "Device removed")
                })?;
                ensure!(node.access() == Access::Available, "Device unavailable");
                match Capture::open(node) {
                    Ok(c) => {
                        self.captures.insert(route.id, (route, c));
                        send(Event::Grabbed(route))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::ResourceBusy => send(Event::Busy(route))?,
                    Err(e) => {
                        return Err(anyhow::Error::new(e)).context(StopReason::new(
                            HelperStopCause::DeviceRemoved,
                            "Could not capture device",
                        ));
                    }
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
            Action::WarmOutputs { pointer, keyboard } => {
                self.warm = [pointer, keyboard];
                for kind in [false, true] {
                    if self.warm[usize::from(kind)] {
                        // Preparation is an optimization. A real route still
                        // validates and reports any failure to open the output.
                        let _ = self.output(kind);
                    } else {
                        self.discard_unused(kind);
                    }
                }
            }
            Action::Prepare(route, kind) => {
                ensure!(
                    !self.receivers.contains_key(&route.id) && self.receivers.len() < MAX_DEVICES,
                    "Invalid receiver request"
                );
                let keyboard = kind == DeviceKind::Keyboard;
                let ready_at = self.output(keyboard)?;
                self.receivers.insert(
                    route.id,
                    Receiver {
                        route,
                        keyboard,
                        ready_at: Some(ready_at),
                    },
                );
            }
            Action::Inject(route, events) => {
                // Remove takes priority over the injection queue during a handoff.
                let Some(rx) = self.receivers.get(&route.id) else {
                    return Ok(());
                };
                if rx.route.revision > route.revision {
                    return Ok(());
                }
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
                self.discard_unused(rx.keyboard);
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
    if std::env::args_os().nth(1).as_deref() == Some("--supervise-login".as_ref()) {
        if let Err(error) = linux::supervise_login() {
            let _ = write_sync(
                &mut io::stdout().lock(),
                &inputshare_ipc::SupervisorEvent::Shutdown {
                    detail: format!("{error:#}"),
                },
            );
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    let result = linux::start();
    #[cfg(target_os = "windows")]
    let result = windows::start();
    match result {
        Ok(()) => {
            let _ = send(Event::Stopped {
                cause: HelperStopCause::Orderly,
                released: true,
                detail: String::new(),
            });
        }
        Err(error) => {
            let (cause, released, detail) = match error.downcast_ref::<StopOutcome>() {
                Some(outcome) => (outcome.cause, outcome.released, outcome.detail.clone()),
                None => {
                    let (c, d) = classify_error(&error);
                    (c, true, d)
                }
            };
            let _ = send(Event::Stopped {
                cause,
                released,
                detail,
            });
            std::process::exit(1);
        }
    }
}
