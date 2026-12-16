#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use anyhow::{Context, Result, bail};
use inputshare_core::{Access, DeviceKind, Edge, Layout, Member, Row, Side, Stage};
use inputshare_ipc::{
    self as ipc, Command, Preferences, Snapshot, State, Theme as Appearance, address, row_id,
    row_label,
};
use slint::{ComponentHandle, Model, SharedString, VecModel};
use std::cell::Cell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

slint::include_modules!();

fn formatted(pin: &str) -> SharedString {
    pin.as_bytes()
        .chunks(32)
        .map(|line| {
            line.chunks(8)
                .filter_map(|b| std::str::from_utf8(b).ok())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
        .into()
}

fn device(row: &Row, state: &Snapshot) -> Peripheral {
    let host = |side| match side {
        Side::Local => SharedString::from("This computer"),
        Side::Peer => state.peer.as_deref().unwrap_or("Peer").into(),
    };
    let action = match (state.state, row.stage) {
        (State::Unlocked | State::Connected, Stage::Private)
            if row.device.access == Access::Available =>
        {
            "Share"
        }
        (State::Unlocked, Stage::Home) => "Unshare",
        (State::Connected, Stage::Forwarding) => "Return home",
        (State::Connected, Stage::Home) if row.host == Side::Local => "Send to peer",
        (State::Connected, Stage::Home) => "Use here",
        _ => "",
    };
    let member = Member {
        host: row.host,
        key: row.device.key,
    };
    let selectable = row.stage != Stage::Private
        && member.key != [0; 16]
        && state.rows.iter().filter(|r| member.matches(r)).count() == 1;
    Peripheral {
        selectable,
        selected: selectable && state.layout.members.contains(&member),
        id: row_id(row).into(),
        name: row.device.name.as_str().into(),
        kind: format!("{:?}", row.device.kind).into(),
        bus: row.device.bus.to_string().into(),
        host: host(row.host),
        target: host(row.target()),
        status: row_label(row).into(),
        forwarded: row.stage == Stage::Forwarding,
        available: !action.is_empty(),
        action: action.into(),
    }
}

fn peripherals(state: &Snapshot) -> (Vec<Peripheral>, Vec<Peripheral>) {
    let (mut visible, extra): (Vec<_>, Vec<_>) = state
        .rows
        .iter()
        .partition(|r| r.device.access != Access::Unconfirmed);
    // Put usable devices above local-only rows. Keep the order stable during handoffs.
    visible.sort_by_key(|r| r.device.access != Access::Available);
    let models = |rows: Vec<&Row>| rows.into_iter().map(|r| device(r, state)).collect();
    (models(visible), models(extra))
}

fn render(app: &App, state: &Snapshot) {
    app.set_saved_edge(
        Edge::ALL
            .iter()
            .position(|&edge| Some(edge) == state.layout.edge)
            .map_or(0, |i| i as i32 + 1),
    );
    app.set_handoff(state.handoff.as_str().into());
    app.set_local_name(state.name.as_str().into());
    app.set_custom_name(state.preferences.name.as_str().into());
    app.set_appearance(match state.preferences.theme {
        Appearance::System => 0,
        Appearance::Light => 1,
        Appearance::Dark => 2,
    });
    let peer = if let Some(name) = &state.peer {
        name.clone()
    } else if let Some(pin) = state.candidate.as_ref().or(state.paired.as_ref()) {
        format!(
            "{}  ·  {}",
            if state.paired.is_some() {
                "Paired"
            } else {
                "Verify"
            },
            pin.get(..8).unwrap_or(pin)
        )
    } else {
        "Not paired".into()
    };
    app.set_peer_name(peer.into());
    app.set_my_pin(formatted(&state.identity));
    app.set_peer_pin(formatted(state.candidate.as_deref().unwrap_or("")));
    app.set_receive_only(!state.rows.iter().any(|r| {
        r.host == Side::Local && matches!(r.device.access, Access::Available | Access::Restricted)
    }));
    app.set_paired(state.paired.is_some());
    app.set_phase(format!("{:?}", state.state).into());
    app.set_notice(state.notice.as_str().into());
    app.set_error("".into());
    let (mut rows, extra) = peripherals(state);
    app.set_devices(rows.as_slice().into());
    if extra.is_empty() {
        app.set_show_interfaces(false);
        app.set_all_devices(Default::default());
    } else {
        rows.extend(extra);
        app.set_all_devices(rows.as_slice().into());
    }
}

fn command(state: &Snapshot, action: &str, param: &str) -> Result<Command> {
    Ok(match action {
        "wait" => Command::Pair {
            addr: address("0.0.0.0")?,
            listen: true,
        },
        "pair" => Command::Pair {
            addr: address(param)?,
            listen: false,
        },
        "trust" => Command::Trust(state.candidate.clone().context("No pending pairing")?),
        "forget" => Command::Forget,
        "unlock" => Command::Unlock,
        "listen" => Command::Listen(address("0.0.0.0")?),
        "connect" => Command::Connect(address(param)?),
        "device" => {
            let row = state
                .rows
                .iter()
                .find(|row| row_id(row) == param)
                .context("Device disconnected")?;
            if !device(row, state).available {
                bail!("This device has no available action");
            }
            if row.stage == Stage::Private || state.state == State::Unlocked {
                Command::Share(row.device.id, row.stage == Stage::Private)
            } else {
                let target = if row.target() == Side::Local {
                    Side::Peer
                } else {
                    Side::Local
                };
                Command::Route {
                    host: row.host,
                    route: row.route(),
                    target,
                }
            }
        }
        "stop" => Command::Stop,
        "quit" => Command::Quit,
        _ => bail!("Unknown action"),
    })
}

type Current = Arc<Mutex<Snapshot>>;

fn group_settings(app: &App, current: Current, tx: mpsc::Sender<Command>) {
    let revision = Rc::new(Cell::new(0));
    let draft = revision.clone();
    let state = current.clone();
    let ui = app.as_weak();
    app.on_edit_group(move || {
        let Some(app) = ui.upgrade() else { return };
        let snapshot = state.lock().unwrap();
        draft.set(snapshot.layout.revision);
        let rows: Vec<_> = snapshot
            .rows
            .iter()
            .filter(|r| r.stage != Stage::Private)
            .map(|row| device(row, &snapshot))
            .collect();
        app.set_group_rows(Rc::new(VecModel::from(rows)).into());
        app.set_error("".into());
    });
    let ui = app.as_weak();
    app.on_save_group(move |index| {
        let Some(app) = ui.upgrade() else {
            return false;
        };
        let state = current.lock().unwrap();
        let edge = Edge::ALL.get((index - 1) as usize).copied();
        let mut layout = Layout {
            revision: revision.get(),
            edge,
            members: vec![],
        };
        if edge.is_some() {
            let mut pointer = false;
            for item in app.get_group_rows().iter().filter(|item| item.selected) {
                let Some(row) = state
                    .rows
                    .iter()
                    .find(|r| row_id(r) == item.id.as_str() && r.stage != Stage::Private)
                else {
                    app.set_error("Devices changed. Reopen Settings.".into());
                    return false;
                };
                pointer |= row.device.kind != DeviceKind::Keyboard;
                layout.members.push(Member {
                    host: row.host,
                    key: row.device.key,
                });
            }
            if !pointer {
                app.set_error("Select at least one shared mouse or trackpad.".into());
                return false;
            }
        }
        if tx.try_send(Command::SetLayout(layout)).is_err() {
            app.set_error("Agent unavailable".into());
            return false;
        }
        app.set_error("".into());
        true
    });
}

fn error(ui: &slint::Weak<App>, err: anyhow::Error) {
    let _ = ui.upgrade_in_event_loop(move |app| app.set_error(format!("{err:#}").into()));
}

async fn updates(ui: slint::Weak<App>, current: Current) -> Result<()> {
    let mut socket = ipc::subscribe().await?;
    loop {
        let next = ipc::read::<ipc::Response>(&mut socket)
            .await?
            .map_err(anyhow::Error::msg)?;
        let model = current.clone();
        ui.upgrade_in_event_loop(move |app| {
            render(&app, &next);
            *model.lock().unwrap() = next;
        })?;
    }
}

fn connect(ui: slint::Weak<App>, current: Current, mut rx: mpsc::Receiver<Command>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::spawn(move || {
        runtime.block_on(async {
            let mut watch = tokio::spawn(updates(ui.clone(), current));
            loop {
                tokio::select! {
                    response = &mut watch => {
                        if let Ok(Err(e)) = response {
                            let _ = ui.upgrade_in_event_loop(move |app| {
                                render(&app, &Snapshot::default());
                                app.set_phase("Offline".into());
                                app.set_error(format!("Agent disconnected. {e:#}").into());
                            });
                        }
                        break;
                    }
                    item = rx.recv() => {
                        let Some(cmd) = item else { break };
                        let quit = matches!(cmd,Command::Quit);
                        match ipc::request(cmd).await {
                            Ok(_) if quit => {
                                let _ = slint::quit_event_loop();
                                break;
                            }
                            Err(e) => error(&ui, e),
                            Ok(_) => {}
                        }
                    }
                }
            }
        })
    });
    Ok(())
}

fn main() -> Result<()> {
    let app = App::new()?;
    app.set_receive_only(false);
    let about = About::new()?;
    about.set_version(env!("CARGO_PKG_VERSION").into());
    app.on_about(move || {
        let _ = about.show();
    });
    let local = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.ip())
        .find(|a| a.is_ipv4() && !a.is_loopback() && !a.is_unspecified());
    if let Some(ip) = local {
        app.set_local_ip(ip.to_string().into());
    }
    let current = Current::default();
    let (send, receive) = mpsc::channel(16);
    connect(app.as_weak(), current.clone(), receive)?;
    group_settings(&app, current.clone(), send.clone());
    let config = send.clone();
    let ui = app.as_weak();
    app.on_save_settings(move |name, index| {
        let preferences = Preferences {
            name: name.to_string(),
            theme: match index {
                1 => Appearance::Light,
                2 => Appearance::Dark,
                _ => Appearance::System,
            },
        };
        if config.try_send(Command::Configure(preferences)).is_err() {
            error(&ui, anyhow::anyhow!("Agent unavailable"));
        }
    });
    let ui = app.as_weak();
    app.on_action(move |name, param| {
        if name == "quit" && send.is_closed() {
            let _ = slint::quit_event_loop();
            return;
        }
        let res = command(&current.lock().unwrap(), &name, &param)
            .and_then(|cmd| send.try_send(cmd).context("Agent unavailable"));
        if let Err(e) = res {
            error(&ui, e);
        }
    });
    let tray = Tray::new()?;
    let ui = app.as_weak();
    tray.on_open(move || {
        if let Some(app) = ui.upgrade() {
            app.window().set_minimized(false);
            let _ = app.show();
        }
    });
    let ui = app.as_weak();
    tray.on_stop(move || {
        if let Some(app) = ui.upgrade() {
            app.invoke_action("stop".into(), "".into());
        }
    });
    let ui = app.as_weak();
    tray.on_quit(move || {
        if let Some(app) = ui.upgrade() {
            app.invoke_action("quit".into(), "".into());
        }
    });
    app.show()?;
    let has_tray = tray.show().is_ok();
    let ui = app.as_weak();
    app.window().on_close_requested(move || {
        // A listening session can become connected while the window is hidden.
        if !has_tray
            || ui.upgrade().is_none_or(|app| {
                matches!(app.get_phase().as_str(), "Starting" | "Idle" | "Offline")
            })
        {
            let _ = slint::quit_event_loop();
        }
        slint::CloseRequestResponse::HideWindow
    });
    slint::run_event_loop()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use inputshare_core::{Bus, Device, DeviceKind};

    fn row(access: Access, host: Side) -> Row {
        Row::new(
            Device {
                key: [7; 16],
                id: 7,
                name: "Mouse".into(),
                kind: DeviceKind::Mouse,
                bus: Bus::Usb,
                access,
            },
            host,
        )
    }

    #[test]
    fn both_fingerprint_lines_are_complete() {
        let pin = "0123456789ABCDEF".repeat(4);
        let display = formatted(&pin);
        assert_eq!(display.lines().count(), 2);
        assert_eq!(display.split_whitespace().collect::<String>(), pin);
    }

    #[test]
    fn local_only_devices_never_offer_sharing() {
        let state = Snapshot {
            state: State::Unlocked,
            ..Snapshot::default()
        };
        let model = device(&row(Access::Unsupported, Side::Local), &state);
        assert_eq!(model.status, "Local only");
        assert!(!model.available);
        assert!(model.action.is_empty());
    }

    #[test]
    fn shared_devices_precede_local_only_rows_and_extras_stay_separate() {
        let state = Snapshot {
            state: State::Connected,
            rows: vec![
                row(Access::Unsupported, Side::Local),
                row(Access::Unconfirmed, Side::Local),
                row(Access::Available, Side::Peer),
            ],
            ..Snapshot::default()
        };
        let (rows, extra) = peripherals(&state);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].action, "Use here");
        assert_eq!(rows[1].status, "Local only");
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0].status, "Interface");
    }

    #[test]
    fn remote_device_can_route_here_and_return_home() {
        let mut state = Snapshot {
            state: State::Connected,
            ..Snapshot::default()
        };
        state.rows.push(row(Access::Available, Side::Peer));
        assert_eq!(device(&state.rows[0], &state).action, "Use here");
        assert!(matches!(
            command(&state, "device", "R7").unwrap(),
            Command::Route {
                host: Side::Peer,
                target: Side::Local,
                ..
            }
        ));
        state.rows[0].stage = Stage::Forwarding;
        assert_eq!(device(&state.rows[0], &state).action, "Return home");
        assert!(matches!(
            command(&state, "device", "R7").unwrap(),
            Command::Route {
                host: Side::Peer,
                target: Side::Peer,
                ..
            }
        ));
    }

    #[test]
    fn invalid_pairing_address_is_rejected() {
        assert!(command(&Snapshot::default(), "pair", "not-an-address").is_err());
        assert!(command(&Snapshot::default(), "trust", "").is_err());
    }

    #[test]
    fn driver_backed_local_devices_enable_unlock_mode() {
        let can_send = |rows: &[Row]| {
            rows.iter().any(|r| {
                r.host == Side::Local
                    && matches!(r.device.access, Access::Available | Access::Restricted)
            })
        };
        assert!(!can_send(&[row(Access::Unsupported, Side::Local)]));
        assert!(can_send(&[row(Access::Restricted, Side::Local)]));
        assert!(can_send(&[row(Access::Available, Side::Local)]));
    }
}
