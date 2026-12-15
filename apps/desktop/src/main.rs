use anyhow::{Context, Result, bail};
use inputshare_core::{Access, Row, Side, Stage};
use inputshare_ipc::{self as ipc, Command, Snapshot, State, address, row_id, row_label};
use slint::{ComponentHandle, ModelRc, SharedString};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

slint::include_modules!();

fn formatted(pin: &str) -> SharedString {
    pin.as_bytes()
        .chunks(8)
        .filter_map(|b| std::str::from_utf8(b).ok())
        .collect::<Vec<_>>()
        .join(" ")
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
    Peripheral {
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

fn render(app: &App, state: &Snapshot) {
    app.set_local_name(state.name.as_str().into());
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
            &pin[..8]
        )
    } else {
        "Not paired".into()
    };
    app.set_peer_name(peer.into());
    app.set_my_pin(formatted(&state.identity));
    app.set_peer_pin(formatted(state.candidate.as_deref().unwrap_or("")));
    app.set_paired(state.paired.is_some());
    app.set_phase(format!("{:?}", state.state).into());
    app.set_notice(state.notice.as_str().into());
    app.set_error("".into());
    app.set_devices(ModelRc::from(
        state
            .rows
            .iter()
            .map(|r| device(r, state))
            .collect::<Vec<_>>()
            .as_slice(),
    ));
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
                        if let Err(e) = ipc::request(cmd).await { error(&ui,e); }
                        if quit {
                            let _ = slint::quit_event_loop();
                            break;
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
    let ui = app.as_weak();
    app.window().on_close_requested(move || {
        // When a tray host is present keep the emergency action available.
        if ui
            .upgrade()
            .is_none_or(|app| app.get_phase() != "Connected")
        {
            let _ = slint::quit_event_loop();
        }
        slint::CloseRequestResponse::HideWindow
    });
    app.show()?;
    let _ = tray.show();
    slint::run_event_loop()?;
    Ok(())
}
