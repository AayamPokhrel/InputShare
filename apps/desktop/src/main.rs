#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use anyhow::{Context, Result, bail, ensure};
use inputshare_core::{
    Access, ConnectivityState, DeviceId, DeviceKind, Edge, InputState, Layout, Member,
    NetworkScope, Row, Side, Stage, TransportPath,
};
use inputshare_ipc::{
    self as ipc, CandidateSummary, Command, Preferences, Snapshot, State, Theme as Appearance,
    address, row_id, row_label,
};
use slint::{ComponentHandle, Model, SharedString, VecModel};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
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

fn device(row: &Row, state: &Snapshot, checked_ids: &BTreeSet<DeviceId>) -> Peripheral {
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
    let checkable = !matches!(
        state.state,
        State::Connected | State::Unlocked | State::Unlocking
    ) && state.input_state != InputState::Preparing
        && state.paired.is_some()
        && row.host == Side::Local
        && matches!(row.device.access, Access::Available | Access::Restricted);
    let weak_key = row.host == Side::Local && !can_restore(row, state);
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
        checkable,
        checked: checkable && checked_ids.contains(&row.device.id),
        weak_key,
        id: row_id(row).into(),
        name: row.device.name.as_str().into(),
        kind: format!("{:?}", row.device.kind).into(),
        bus: row.device.bus.to_string().into(),
        host: host(row.host),
        target: host(row.target()),
        status: if checkable && row.stage == Stage::Home {
            "Offered"
        } else {
            row_label(row)
        }
        .into(),
        forwarded: row.stage == Stage::Forwarding,
        available: !action.is_empty(),
        action: action.into(),
    }
}

fn peripherals(
    state: &Snapshot,
    checked_ids: &BTreeSet<DeviceId>,
) -> (Vec<Peripheral>, Vec<Peripheral>) {
    let (mut visible, extra): (Vec<_>, Vec<_>) = state
        .rows
        .iter()
        .partition(|r| r.device.access != Access::Unconfirmed);
    visible.sort_by_key(|r| r.device.access != Access::Available);
    let models = |rows: Vec<&Row>| {
        rows.into_iter()
            .map(|r| device(r, state, checked_ids))
            .collect()
    };
    (models(visible), models(extra))
}

fn discovery_items(list: &[CandidateSummary]) -> Vec<DiscoveryItem> {
    list.iter()
        .map(|c| DiscoveryItem {
            id: c.id.as_str().into(),
            name: c.name.as_str().into(),
            source: c.source.as_str().into(),
            detail: c.detail.as_str().into(),
        })
        .collect()
}

fn status_label(state: &Snapshot) -> String {
    match state.connectivity {
        ConnectivityState::Offline => match state.state {
            State::Pairing => "Pairing".into(),
            State::Verify => "Verify".into(),
            State::Unlocked => "Unlocked".into(),
            State::Starting => "Starting".into(),
            _ => "Local".into(),
        },
        ConnectivityState::WaitingForUnlock => "Waiting for unlock".into(),
        ConnectivityState::WaitingForNetwork => "Waiting for network".into(),
        ConnectivityState::LookingForPeer => "Looking for peer".into(),
        ConnectivityState::Authenticating => "Authenticating".into(),
        ConnectivityState::Authenticated => match state.input_state {
            InputState::Active if !state.has_shared_devices() => "Ready to share".into(),
            InputState::Active => "Sharing".into(),
            InputState::Preparing => "Preparing input".into(),
            InputState::WaitingForPeerApproval => "Waiting for peer approval".into(),
            InputState::NeedsLocalApproval => "Approval needed here".into(),
            InputState::ReleaseUnconfirmed => "Release unconfirmed".into(),
            _ => "Connected · Input paused".into(),
        },
        ConnectivityState::Backoff => match state.retry_in_secs {
            Some(secs) => format!("Reconnecting in {secs}s"),
            None => "Reconnecting".into(),
        },
        ConnectivityState::Blocked(reason) => format!("{reason:?}"),
    }
}

fn render(app: &App, state: &Snapshot, checked_ids: &BTreeSet<DeviceId>) {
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
    } else if state.candidate.is_some() {
        "Verify computer".into()
    } else if state.paired.is_some() {
        "Paired computer".into()
    } else {
        "Not paired".into()
    };
    app.set_peer_name(peer.into());
    let short_id = state
        .paired
        .as_deref()
        .map(|p| p.get(..8).unwrap_or(p))
        .unwrap_or("");
    app.set_peer_short_id(short_id.into());
    app.set_my_pin(formatted(&state.identity));
    app.set_my_pin_raw(state.identity.as_str().into());
    app.set_peer_pin(formatted(state.candidate.as_deref().unwrap_or("")));
    app.set_paired_pin_raw(state.paired.as_deref().unwrap_or("").into());
    app.set_receive_only(!state.rows.iter().any(|r| {
        r.host == Side::Local && matches!(r.device.access, Access::Available | Access::Restricted)
    }));
    app.set_paired(state.paired.is_some());
    app.set_authenticated(matches!(
        state.connectivity,
        ConnectivityState::Authenticated
    ));
    app.set_paused(state.paused);
    app.set_auto_reconnect(state.auto_reconnect);
    app.set_internet_scope(state.scope == NetworkScope::LanAndInternet);
    app.set_provider_available(state.provider_available);
    app.set_provider_status(state.provider_status.as_str().into());
    app.set_linked_overlay_label(
        state
            .linked_overlay
            .as_ref()
            .map(|o| format!("{} ({})", o.peer_name, o.peer_node_id))
            .unwrap_or_default()
            .into(),
    );
    app.set_pending_overlay_label(
        state
            .pending_overlay_link
            .as_ref()
            .map(|o| format!("{} ({})", o.peer_name, o.peer_node_id))
            .unwrap_or_default()
            .into(),
    );
    app.set_has_pending_overlay(state.pending_overlay_link.is_some());
    app.set_can_start(state.capabilities.can_start);
    app.set_can_retry(state.capabilities.can_retry);
    app.set_can_resume_input(state.capabilities.can_resume_input);
    app.set_has_shared_devices(state.has_shared_devices());
    app.set_receive_once_available(can_receive_once(state) && checked_ids.is_empty());
    app.set_waiting_for_peer(state.input_state == InputState::WaitingForPeerApproval);
    app.set_incoming_request(state.input_request.is_some() && state.capabilities.can_resume_input);
    app.set_can_stop(state.capabilities.can_stop);
    app.set_can_switch_to_local(state.capabilities.can_switch_to_local);
    app.set_can_unlink(state.capabilities.can_unlink_tailscale);
    app.set_pair_remaining_secs(state.pair_remaining_secs.unwrap_or(0) as i32);
    app.set_phase(format!("{:?}", state.state).into());
    app.set_status_label(status_label(state).into());
    app.set_path_label(state.path.label().into());
    app.set_notice(state.notice.as_str().into());
    app.set_pair_candidates(
        Rc::new(VecModel::from(discovery_items(&state.pair_candidates))).into(),
    );
    app.set_tailscale_peers(
        Rc::new(VecModel::from(discovery_items(&state.tailscale_peers))).into(),
    );

    let (mut rows, extra) = peripherals(state, checked_ids);
    app.set_devices(Rc::new(VecModel::from(rows.clone())).into());
    if extra.is_empty() {
        app.set_show_interfaces(false);
        app.set_all_devices(Default::default());
    } else {
        rows.extend(extra);
        app.set_all_devices(Rc::new(VecModel::from(rows)).into());
    }
}

fn can_receive_once(state: &Snapshot) -> bool {
    state.capabilities.can_resume_input
        && state.path == TransportPath::Lan
        && state.input_state == InputState::NeedsLocalApproval
        && state.needs_review.is_empty()
        && !state.release_unconfirmed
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
        "discover-wait" => Command::PairDiscover(true),
        "discover-browse" => Command::PairDiscover(false),
        "pair-select" => Command::PairSelect(param.to_string()),
        "ts-wait" => Command::PairTailscale {
            node_id: param.to_string(),
            listen: true,
        },
        "ts-dial" => Command::PairTailscale {
            node_id: param.to_string(),
            listen: false,
        },
        "cancel-pair" => Command::CancelPair,
        "trust" => Command::Trust(state.candidate.clone().context("No pending pairing")?),
        "forget" => Command::Forget,
        "start" => Command::Start,
        "receive-once" => {
            ensure!(
                can_receive_once(state),
                "The connection changed. Review input again."
            );
            Command::ResumeInput {
                device_ids: Vec::new(),
                allow_receive: true,
                remember_for_login: false,
                allow_internet_input: false,
            }
        }
        "retry" => Command::RetryNow,
        "switch-local" => Command::SwitchToLocal,
        "link-yes" => Command::LinkTailscale(true),
        "link-no" => Command::LinkTailscale(false),
        "unlink" => Command::UnlinkTailscale,
        "unlock" => Command::Unlock,
        "listen" => Command::Listen(address("0.0.0.0")?),
        "connect" => Command::Connect(address(param)?),
        "device" => {
            let row = state
                .rows
                .iter()
                .find(|row| row_id(row) == param)
                .context("Device disconnected")?;
            if !device(row, state, &BTreeSet::new()).available {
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
type Checked = Arc<Mutex<BTreeSet<DeviceId>>>;

fn can_restore(row: &Row, state: &Snapshot) -> bool {
    row.device.key != [0; 16]
        && state.strong_keys.contains(&row.device.id)
        && state
            .rows
            .iter()
            .filter(|other| {
                other.host == Side::Local
                    && other.device.key == row.device.key
                    && other.device.kind == row.device.kind
            })
            .count()
            == 1
}

fn reconcile_checked(prev: &Snapshot, next: &Snapshot, checked: &mut BTreeSet<DeviceId>) {
    // Helper IDs change on unlock. Drop stale selections, then seed the new
    // offered rows once so an explicit uncheck survives subsequent snapshots.
    checked.retain(|id| {
        prev.paired == next.paired
            && next.rows.iter().any(|row| {
                row.host == Side::Local
                    && row.device.id == *id
                    && matches!(row.device.access, Access::Available | Access::Restricted)
                    && prev
                        .rows
                        .iter()
                        .any(|old| old.host == Side::Local && old.device == row.device)
            })
    });
    for row in &next.rows {
        if row.host == Side::Local
            && row.stage == Stage::Home
            && !prev.rows.iter().any(|old| old == row)
        {
            checked.insert(row.device.id);
        }
    }
}

struct Approval {
    command: Command,
    summary: String,
    detail: String,
    button: &'static str,
}

fn review_input(
    state: &Snapshot,
    checked: &BTreeSet<DeviceId>,
    allow_receive: bool,
    remember: bool,
    internet: bool,
) -> Result<Approval> {
    ensure!(
        state.paired.is_some() && !state.paused,
        "Start the paired connection first."
    );
    ensure!(
        state.capabilities.can_resume_input
            || (state.connectivity != ConnectivityState::Authenticated
                && !state.capabilities.can_start),
        "The connection changed. Review input again."
    );
    ensure!(
        !checked.is_empty() || allow_receive,
        "Select Share beside a local device or allow receiving input."
    );
    let internet = internet && state.scope == NetworkScope::LanAndInternet;
    ensure!(
        !matches!(state.path, TransportPath::Tailscale { .. }) || internet,
        "Allow input over Tailscale or switch to the local network."
    );
    if let Some(request) = &state.input_request {
        ensure!(
            request.device_count == 0 || allow_receive,
            "To accept the other computer's devices, allow receiving here."
        );
        ensure!(
            checked.is_empty() || request.allow_receive,
            "The other computer must allow receiving before you can send devices."
        );
    }
    let mut manual = false;
    for id in checked {
        let row = state
            .rows
            .iter()
            .find(|r| {
                r.host == Side::Local
                    && r.device.id == *id
                    && matches!(r.device.access, Access::Available | Access::Restricted)
            })
            .context("Device list changed. Select the devices again.")?;
        manual |= !can_restore(row, state);
    }
    let remember = remember && state.auto_reconnect && !manual;
    let duration = if manual {
        "Manual-only device selected. Approve once and review again after reconnecting."
    } else if remember {
        "Resume after sleep for this login."
    } else {
        "This connection only."
    };
    let network = if internet {
        "LAN and Tailscale"
    } else {
        "Local network only"
    };
    let direction = if allow_receive {
        "Allow peer control"
    } else {
        "No peer control"
    };
    Ok(Approval {
        command: Command::ResumeInput {
            device_ids: checked.iter().copied().collect(),
            allow_receive,
            remember_for_login: remember,
            allow_internet_input: internet,
        },
        summary: format!(
            "Share {} local device{}  ·  {direction}  ·  {network}",
            checked.len(),
            if checked.len() == 1 { "" } else { "s" }
        ),
        detail: duration.into(),
        button: if remember {
            "Confirm for login"
        } else {
            "Confirm once"
        },
    })
}

fn approval_changed(prev: &Snapshot, next: &Snapshot) -> bool {
    prev.paired != next.paired
        || prev.peer != next.peer
        || prev.rows != next.rows
        || prev.strong_keys != next.strong_keys
        || prev.path != next.path
        || prev.scope != next.scope
        || prev.auto_reconnect != next.auto_reconnect
        || prev.paused != next.paused
        || prev.input_state != next.input_state
        || prev.input_request != next.input_request
        || prev.capabilities.can_resume_input != next.capabilities.can_resume_input
}

fn group_settings(app: &App, current: Current, checked: Checked, tx: mpsc::Sender<Command>) {
    let revision = Rc::new(Cell::new(0));
    let draft = revision.clone();
    let state = current.clone();
    let ui = app.as_weak();
    app.on_edit_group(move || {
        let Some(app) = ui.upgrade() else { return };
        let snapshot = state.lock().unwrap();
        let ch = checked.lock().unwrap();
        draft.set(snapshot.layout.revision);
        let rows: Vec<_> = snapshot
            .rows
            .iter()
            .filter(|r| r.stage != Stage::Private)
            .map(|row| device(row, &snapshot, &ch))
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

async fn updates_once(ui: &slint::Weak<App>, current: &Current, checked: &Checked) -> Result<()> {
    let mut socket = ipc::subscribe().await?;
    loop {
        let next = ipc::read::<ipc::Response>(&mut socket)
            .await?
            .map_err(anyhow::Error::msg)?;
        let model = current.clone();
        let ch_ref = checked.clone();
        ui.upgrade_in_event_loop(move |app| {
            let mut ch = ch_ref.lock().unwrap();
            let mut prev = model.lock().unwrap();
            if *prev != next {
                reconcile_checked(&prev, &next, &mut ch);
                if approval_changed(&prev, &next) {
                    app.set_review_summary("".into());
                }
                if prev.paired != next.paired {
                    app.set_allow_receive(false);
                    app.set_remember_login(false);
                    app.set_allow_internet_input(false);
                }
                if next.input_state == InputState::WaitingForPeerApproval
                    && prev.input_state != next.input_state
                {
                    app.set_allow_receive(next.allow_receive);
                    app.set_remember_login(next.resume_for_login);
                    app.set_allow_internet_input(next.allow_internet_input);
                }
                if next.input_request.is_some()
                    && prev.input_request.is_none()
                    && next.capabilities.can_resume_input
                {
                    app.set_settings(false);
                    app.window().set_minimized(false);
                    let _ = app.show();
                }
                render(&app, &next, &ch);
                *prev = next;
            }
        })?;
    }
}

fn connect(
    ui: slint::Weak<App>,
    current: Current,
    checked: Checked,
    quitting: Arc<AtomicBool>,
    mut rx: mpsc::Receiver<Command>,
) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::spawn(move || {
        runtime.block_on(async {
            let mut delay_ms = 500u64;
            let mut watch = tokio::spawn({
                let ui = ui.clone();
                let current = current.clone();
                let checked = checked.clone();
                async move { updates_once(&ui, &current, &checked).await }
            });
            loop {
                tokio::select! {
                    response = &mut watch => {
                        if quitting.load(Ordering::Acquire) {
                            break;
                        }
                        if let Ok(Err(e)) = response {
                            let ui_c = ui.clone();
                            let current_c = current.clone();
                            let checked_c = checked.clone();
                            let _ = ui_c.upgrade_in_event_loop(move |app| {
                                let blank = Snapshot::default();
                                app.set_review_summary("".into());
                                checked_c.lock().unwrap().clear();
                                *current_c.lock().unwrap() = blank.clone();
                                render(&app, &blank, &checked_c.lock().unwrap());
                                app.set_phase("Offline".into());
                                app.set_status_label("Agent disconnected".into());
                                app.set_error(format!("Agent disconnected. {e:#}").into());
                            });
                        }
                        // Reconnect with bounded backoff unless quit intentionally.
                        let wait = Duration::from_millis(delay_ms);
                        delay_ms = (delay_ms * 2).min(5_000);
                        tokio::select! {
                            _ = tokio::time::sleep(wait) => {}
                            item = rx.recv() => {
                                let Some(cmd) = item else { break };
                                let quit = matches!(cmd, Command::Quit);
                                if quit {
                                    quitting.store(true, Ordering::Release);
                                    let _ = ipc::request(cmd).await;
                                    let _ = slint::quit_event_loop();
                                    break;
                                }
                                if let Err(e) = ipc::request(cmd).await {
                                    error(&ui, e);
                                }
                            }
                        }
                        if quitting.load(Ordering::Acquire) {
                            break;
                        }
                        watch = tokio::spawn({
                            let ui = ui.clone();
                            let current = current.clone();
                            let checked = checked.clone();
                            async move { updates_once(&ui, &current, &checked).await }
                        });
                    }
                    item = rx.recv() => {
                        let Some(cmd) = item else { break };
                        let quit = matches!(cmd, Command::Quit);
                        if quit {
                            quitting.store(true, Ordering::Release);
                        }
                        match ipc::request(cmd).await {
                            Ok(_) if quit => {
                                let _ = slint::quit_event_loop();
                                break;
                            }
                            Err(e) => error(&ui, e),
                            Ok(_) => {
                                delay_ms = 500;
                                let _ = ui.upgrade_in_event_loop(|app| app.set_error("".into()));
                            }
                        }
                    }
                }
            }
        })
    });
    Ok(())
}

fn input_controls(
    app: &App,
    snapshot: Current,
    checked: Checked,
    resume_tx: mpsc::Sender<Command>,
) {
    let ui = app.as_weak();
    let selection = checked.clone();
    let current = snapshot.clone();
    app.on_check_device(move |row, enabled| {
        let Some(app) = ui.upgrade() else { return };
        let Some(id) = row
            .strip_prefix('L')
            .and_then(|id| id.parse::<DeviceId>().ok())
        else {
            return;
        };
        if enabled {
            selection.lock().unwrap().insert(id);
        } else {
            selection.lock().unwrap().remove(&id);
        }
        app.set_receive_once_available(
            can_receive_once(&current.lock().unwrap()) && selection.lock().unwrap().is_empty(),
        );
        for model in [app.get_devices(), app.get_all_devices()] {
            if let Some((i, mut device)) = model.iter().enumerate().find(|(_, d)| d.id == row) {
                device.checked = enabled;
                model.set_row_data(i, device);
            }
        }
    });

    let ui = app.as_weak();

    app.on_resume_input(move |confirm| {
        let Some(app) = ui.upgrade() else { return };
        let result = review_input(
            &snapshot.lock().unwrap(),
            &checked.lock().unwrap(),
            app.get_allow_receive(),
            app.get_remember_login(),
            app.get_allow_internet_input(),
        );
        match result {
            Err(e) => {
                app.set_review_summary("".into());
                app.set_error(e.to_string().into());
            }
            Ok(review) if !confirm => {
                app.set_error("".into());
                app.set_review_summary(review.summary.into());
                app.set_review_detail(review.detail.into());
                app.set_confirm_label(review.button.into());
                app.set_review_devices(
                    Rc::new(VecModel::from(
                        app.get_devices()
                            .iter()
                            .filter(|d| d.checkable && d.checked)
                            .collect::<Vec<_>>(),
                    ))
                    .into(),
                );
            }
            Ok(review) => {
                if app.get_review_summary().is_empty() {
                    return;
                }
                app.set_review_summary("".into());
                if resume_tx.try_send(review.command).is_err() {
                    error(&ui, anyhow::anyhow!("Agent unavailable"));
                }
            }
        }
    });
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
    let checked = Checked::default();
    let quitting = Arc::new(AtomicBool::new(false));
    let (send, receive) = mpsc::channel(16);
    connect(
        app.as_weak(),
        current.clone(),
        checked.clone(),
        quitting.clone(),
        receive,
    )?;
    group_settings(&app, current.clone(), checked.clone(), send.clone());

    let ui = app.as_weak();
    app.on_dismiss_error(move || {
        if let Some(app) = ui.upgrade() {
            app.set_error("".into());
        }
    });

    let ui = app.as_weak();
    app.on_copy_text(move |text| {
        match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(text.to_string())) {
            Ok(()) => {}
            Err(e) => error(&ui, anyhow::anyhow!("Could not copy to clipboard: {e}")),
        }
    });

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

    let scope_tx = send.clone();
    let ui = app.as_weak();
    app.on_set_scope(move |internet| {
        let scope = if internet {
            NetworkScope::LanAndInternet
        } else {
            NetworkScope::LanOnly
        };
        if scope_tx.try_send(Command::SetScope(scope)).is_err() {
            error(&ui, anyhow::anyhow!("Agent unavailable"));
        }
    });

    let rec_tx = send.clone();
    let ui = app.as_weak();
    app.on_set_reconnect(move |enabled| {
        if rec_tx.try_send(Command::SetAutoReconnect(enabled)).is_err() {
            error(&ui, anyhow::anyhow!("Agent unavailable"));
        }
    });

    input_controls(&app, current.clone(), checked, send.clone());

    let ui = app.as_weak();
    let quit_flag = quitting.clone();
    app.on_action(move |name, param| {
        if name == "quit" {
            quit_flag.store(true, Ordering::Release);
            if send.is_closed() {
                let _ = slint::quit_event_loop();
                return;
            }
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
        let keep_bg = ui.upgrade().is_some_and(|app| {
            !matches!(app.get_phase().as_str(), "Starting" | "Idle" | "Offline")
                || app.get_auto_reconnect()
        });
        if !has_tray || !keep_bg {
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
    fn review_confirms_the_visible_selection_only_once() {
        use slint::platform::{
            PlatformError, WindowAdapter,
            software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
        };
        struct TestPlatform(Rc<MinimalSoftwareWindow>);
        impl slint::platform::Platform for TestPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
                Ok(self.0.clone())
            }
        }
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(TestPlatform(window.clone()))).unwrap();
        let app = App::new().unwrap();
        let mut state = Snapshot {
            state: State::Authenticated,
            connectivity: ConnectivityState::Authenticated,
            path: TransportPath::Lan,
            input_state: InputState::NeedsLocalApproval,
            name: "Laptop".into(),
            peer: Some("Workstation".into()),
            paired: Some("12345678".into()),
            auto_reconnect: true,
            rows: vec![row(Access::Restricted, Side::Local)],
            ..Snapshot::default()
        };
        state.capabilities.can_resume_input = true;
        state.capabilities.can_stop = true;
        let mut keyboard = row(Access::Restricted, Side::Local);
        keyboard.device.kind = DeviceKind::Keyboard;
        keyboard.device.id = 9;
        keyboard.device.name = "USB Keyboard".into();
        state.rows.push(keyboard);
        let mut extra = row(Access::Unconfirmed, Side::Local);
        extra.device.id = 10;
        state.rows.push(extra);
        let (tx, mut rx) = mpsc::channel(4);
        let checked = Checked::default();
        input_controls(
            &app,
            Arc::new(Mutex::new(state.clone())),
            checked.clone(),
            tx,
        );
        render(&app, &state, &BTreeSet::new());
        window.set_size(slint::PhysicalSize::new(860, 640));
        app.show().unwrap();
        let draw = || {
            let mut buffer = vec![slint::Rgb8Pixel::default(); 860 * 640];
            window.request_redraw();
            assert!(window.draw_if_needed(|renderer| {
                renderer.render(&mut buffer, 860);
            }));
        };
        assert!(app.get_receive_once_available());
        assert!(
            matches!(command(&state,"receive-once","").unwrap(), Command::ResumeInput {
            device_ids, allow_receive: true, remember_for_login: false, allow_internet_input: false,
        } if device_ids.is_empty())
        );
        draw();
        app.invoke_resume_input(false);
        assert!(!app.get_error().is_empty());
        app.set_show_interfaces(true);
        app.invoke_check_device("L7".into(), true);
        assert!(!app.get_receive_once_available());
        app.set_show_interfaces(false);
        app.invoke_check_device("L9".into(), true);
        app.set_remember_login(true);
        app.set_allow_receive(true);
        app.set_error("".into());
        draw();
        app.invoke_resume_input(false);
        assert!(rx.try_recv().is_err());
        assert_eq!(app.get_confirm_label(), "Confirm once");
        assert_eq!(app.get_review_devices().row_count(), 2);
        draw();
        app.set_review_summary("".into());
        app.invoke_resume_input(true);
        assert!(rx.try_recv().is_err());
        app.invoke_resume_input(false);
        app.invoke_resume_input(true);
        assert!(matches!(rx.try_recv(), Ok(Command::ResumeInput {
            device_ids, allow_receive: true, remember_for_login: false, allow_internet_input: false,
        }) if device_ids == [7,9]));
        app.invoke_resume_input(true);
        assert!(rx.try_recv().is_err());
        state.capabilities.can_resume_input = false;
        state.input_state = InputState::Preparing;
        state.notice = "Both computers approved. Starting input…".into();
        render(&app, &state, &BTreeSet::new());
        assert!(!app.get_receive_once_available());
        draw();
        state.state = State::Connected;
        state.input_state = InputState::Active;
        state.notice.clear();
        state.rows[0].device.access = Access::Available;
        state.rows[1].device.access = Access::Available;
        render(&app, &state, &BTreeSet::new());
        assert_eq!(app.get_status_label(), "Ready to share");
        assert_eq!(app.get_devices().row_data(0).unwrap().action, "Share");
        draw();
        state.rows[0].stage = Stage::Home;
        state.rows[1].stage = Stage::Home;
        state.rows.push(row(Access::Available, Side::Peer));
        render(&app, &state, &BTreeSet::new());
        assert_eq!(app.get_phase(), "Connected");
        assert_eq!(app.get_status_label(), "Sharing");
        assert!(app.get_notice().is_empty());
        assert_eq!(
            app.get_devices().row_data(0).unwrap().action,
            "Send to peer"
        );
        assert_eq!(app.get_devices().row_data(2).unwrap().action, "Use here");
        draw();
        app.hide().unwrap();
    }

    #[test]
    fn peer_request_requires_compatible_directions() {
        let mut state = Snapshot {
            paired: Some("test".into()),
            auto_reconnect: true,
            input_request: Some(ipc::InputRequest {
                device_count: 2,
                allow_receive: false,
            }),
            rows: vec![row(Access::Restricted, Side::Local)],
            strong_keys: vec![7],
            ..Snapshot::default()
        };
        let selected = BTreeSet::from([7]);
        assert!(review_input(&state, &selected, false, true, false).is_err());
        assert!(review_input(&state, &selected, true, true, false).is_err());
        assert!(review_input(&state, &BTreeSet::new(), true, false, false).is_ok());
        state.input_request = Some(ipc::InputRequest {
            device_count: 0,
            allow_receive: true,
        });
        assert!(review_input(&state, &BTreeSet::new(), true, false, false).is_ok());
        let review = review_input(&state, &selected, false, true, false).unwrap();
        assert!(matches!(
            review.command,
            Command::ResumeInput {
                remember_for_login: true,
                ..
            }
        ));
    }

    #[test]
    fn new_worker_ids_replace_old_ones_and_unchecking_sticks() {
        let mut prev = Snapshot::default();
        prev.rows.push(row(Access::Restricted, Side::Local));
        let mut next = prev.clone();
        next.rows[0].device.id = 107;
        next.rows[0].device.access = Access::Available;
        next.rows[0].stage = Stage::Home;
        let mut checked = BTreeSet::from([7]);
        reconcile_checked(&prev, &next, &mut checked);
        assert_eq!(checked, BTreeSet::from([107]));
        checked.clear();
        reconcile_checked(&next, &next, &mut checked);
        assert!(checked.is_empty());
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
        let model = device(
            &row(Access::Unsupported, Side::Local),
            &state,
            &BTreeSet::new(),
        );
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
        let (rows, extra) = peripherals(&state, &BTreeSet::new());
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
        assert_eq!(
            device(&state.rows[0], &state, &BTreeSet::new()).action,
            "Use here"
        );
        assert!(matches!(
            command(&state, "device", "R7").unwrap(),
            Command::Route {
                host: Side::Peer,
                target: Side::Local,
                ..
            }
        ));
        state.rows[0].stage = Stage::Forwarding;
        assert_eq!(
            device(&state.rows[0], &state, &BTreeSet::new()).action,
            "Return home"
        );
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
