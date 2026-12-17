use anyhow::{Context, Result, bail, ensure};
use inputshare_core::{Access, ConnectivityState, InputState, NetworkScope, Route, Side};
use inputshare_ipc::{
    self as ipc, Command, Response, Snapshot, State, address, request, row_id, row_label,
};
use std::io::{self, BufRead, IsTerminal, Write};
use std::time::Duration;

const HELP: &str = "InputShare

  devices [--all]                         Include unconfirmed hardware interfaces
  status | watch
  discover [wait|browse]                  Advertise for pairing or browse nearby
  select <candidate ID>                   Choose a discovered nearby computer
  pair [host IP]                          Manual fallback (omit IP to wait)
  pair-tailscale <node ID> [--wait]       Pair over Tailscale when internet mode is on
  trust <peer fingerprint>                Compare both screens first
  forget
  start                                   Connect (and clear a local pause)
  retry                                   Retry connectivity now
  resume [--receive] [--remember] [--internet] [local ID ...]
                                          Review and approve input access
  scope <lan|internet>                    Set network scope
  reconnect <on|off>                      Toggle automatic reconnect
  link <yes|no> | unlink                  Confirm or remove Tailscale peer binding
  switch-local                            Switch active Tailscale session to LAN
  unlock                                  Manual single-session unlock
  share <local ID> | unshare <ID>         Choose local devices
  listen [bind IP] | connect <IP>         Manual session fallback
  route <ID> <here|peer|home>
  stop                                    Return all devices and pause locally
  quit                                    Release input and exit the agent

Default port 48736. Hold Ctrl+Alt+Esc on a physical keyboard to stop.";

fn show(s: &Snapshot, details: bool) -> io::Result<()> {
    display(s, details, false)
}

fn format_connectivity(s: &Snapshot) -> String {
    match s.connectivity {
        ConnectivityState::Offline => "Offline".into(),
        ConnectivityState::WaitingForUnlock => "Waiting for unlock".into(),
        ConnectivityState::WaitingForNetwork => "Waiting for network".into(),
        ConnectivityState::LookingForPeer => "Looking for peer".into(),
        ConnectivityState::Authenticating => "Authenticating".into(),
        ConnectivityState::Authenticated => match s.input_state {
            InputState::Active if !s.has_shared_devices() => "Ready to share".into(),
            InputState::Active => "Sharing".into(),
            InputState::Preparing => "Preparing input".into(),
            InputState::NeedsLocalApproval => "Approval needed here".into(),
            InputState::WaitingForPeerApproval => "Waiting for peer approval".into(),
            _ => "Connected · Input paused".into(),
        },
        ConnectivityState::Backoff => match s.retry_in_secs {
            Some(secs) => format!("Reconnecting in {secs}s"),
            None => "Reconnecting".into(),
        },
        ConnectivityState::Blocked(reason) => format!("Blocked ({reason:?})"),
    }
}

fn display(s: &Snapshot, details: bool, all: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if details {
        writeln!(out, "{}  ·  {}", s.name, format_connectivity(s))?;
        writeln!(out, "This computer  {}", s.identity)?;
        if let Some(pin) = &s.paired {
            let short = pin.get(..8).unwrap_or(pin);
            writeln!(
                out,
                "Paired peer    {} ({short})",
                s.peer.as_deref().unwrap_or("Paired computer")
            )?;
            writeln!(out, "Peer identity  {pin}")?;
        }
        if let Some(pin) = &s.candidate {
            writeln!(out, "Proposed peer  {pin}")?;
        }
        writeln!(out, "Path           {}", s.path.label())?;
        writeln!(
            out,
            "Settings       scope={:?} · reconnect={} · paused={}",
            s.scope,
            if s.auto_reconnect { "on" } else { "off" },
            if s.paused { "yes" } else { "no" }
        )?;
        writeln!(out, "Input access   {:?}", s.input_state)?;
        if s.scope == NetworkScope::LanAndInternet || !s.provider_status.is_empty() {
            writeln!(out, "Tailscale      {}", s.provider_status)?;
        }
        if let Some(linked) = &s.linked_overlay {
            writeln!(
                out,
                "Linked node    {} ({})",
                linked.peer_name, linked.peer_node_id
            )?;
        }
        if let Some(pending) = &s.pending_overlay_link {
            writeln!(
                out,
                "Link request   {} ({}) — run 'inputshare link yes' or 'no'",
                pending.peer_name, pending.peer_node_id
            )?;
        }
        if let Some(secs) = s.pair_remaining_secs {
            writeln!(out, "Pairing window {secs}s remaining")?;
        }
        if let Some(edge) = s.layout.edge {
            writeln!(
                out,
                "Handoff        {edge:?} · {} devices · {}",
                s.layout.members.len(),
                s.handoff
            )?;
        }
    }
    if let Some(warn) = &s.settings_warning {
        writeln!(out, "Warning: {warn}")?;
    }
    if !s.needs_review.is_empty() {
        writeln!(out, "Review needed: {}", s.needs_review.join("; "))?;
    }
    if !s.notice.is_empty() {
        writeln!(out, "{}", s.notice)?;
    }
    if !s.pair_candidates.is_empty() {
        writeln!(out, "Nearby computers:")?;
        for c in &s.pair_candidates {
            writeln!(
                out,
                "  {:<6} {:<24} {} ({})",
                c.id, c.name, c.source, c.detail
            )?;
        }
    }
    if !s.tailscale_peers.is_empty() {
        writeln!(out, "Tailscale devices:")?;
        for c in &s.tailscale_peers {
            writeln!(out, "  {:<6} {:<24} {}", c.id, c.name, c.detail)?;
        }
    }
    let extra = s
        .rows
        .iter()
        .filter(|r| r.device.access == Access::Unconfirmed)
        .count();
    if extra > 0 {
        if all {
            writeln!(
                out,
                "Interface rows may belong to an idle receiver or an auxiliary controller."
            )?;
        } else {
            writeln!(
                out,
                "{extra} unconfirmed interfaces hidden. Use 'inputshare devices --all' to include them."
            )?;
        }
    }
    if s.rows.is_empty() || (!all && extra == s.rows.len()) {
        if s.state == State::Idle {
            writeln!(out, "No keyboards, mice or trackpads found.")?;
        }
        return Ok(());
    }
    writeln!(
        out,
        "{:<10} {:<10} {:<10} {:<9} {:<9} {:<12} DEVICE",
        "ID", "KIND", "BUS", "HOST", "TARGET", "STATE"
    )?;
    for r in &s.rows {
        if !all && r.device.access == Access::Unconfirmed {
            continue;
        }
        writeln!(
            out,
            "{:<10} {:<10} {:<10} {:<9} {:<9} {:<12} {}",
            row_id(r),
            format!("{:?}", r.device.kind),
            r.device.bus.to_string(),
            format!("{:?}", r.host),
            format!("{:?}", r.target()),
            row_label(r),
            r.device.name
        )?;
    }
    Ok(())
}

async fn watch(until: Option<State>) -> Result<()> {
    let mut stream = ipc::subscribe().await?;
    loop {
        let snapshot = ipc::read::<Response>(&mut stream)
            .await?
            .map_err(anyhow::Error::msg)?;
        if let Some(state) = until {
            if snapshot.state == state {
                show(&snapshot, true)?;
                return Ok(());
            }
            if matches!(snapshot.state, State::Starting | State::Idle) {
                bail!("{}", snapshot.notice);
            }
        } else {
            show(&snapshot, true)?;
        }
    }
}

async fn wait_for_route(host: Side, route: Route, target: Side) -> Result<()> {
    let mut socket = ipc::subscribe().await?;
    loop {
        let s = ipc::read::<Response>(&mut socket)
            .await?
            .map_err(anyhow::Error::msg)?;
        if s.state != State::Connected {
            bail!("Sharing ended. {}", s.notice);
        }
        let row = s
            .rows
            .iter()
            .find(|r| r.host == host && r.device.id == route.id)
            .context("Device disconnected")?;
        if row.stage.pending() {
            continue;
        }
        if row.target() == target {
            show(&s, false)?;
            return Ok(());
        }
        if row.revision != route.revision {
            bail!("Device stayed local. Release held keys or buttons and try again.");
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    match run().await {
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn confirm_resume_prompt(
    s: &Snapshot,
    device_ids: &[u32],
    allow_receive: bool,
    remember: bool,
    internet: bool,
) -> Result<()> {
    ensure!(
        io::stdin().is_terminal(),
        "Interactive terminal confirmation is required to approve local input access"
    );
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Peer: {} ({})",
        s.peer.as_deref().unwrap_or("Paired computer"),
        s.paired.as_deref().unwrap_or("")
    )?;
    writeln!(
        out,
        "Network paths: {}",
        if internet {
            "Local network + Internet via Tailscale"
        } else {
            "Local network only"
        }
    )?;
    writeln!(
        out,
        "Allow peer to control this desktop: {}",
        if allow_receive { "yes" } else { "no" }
    )?;
    writeln!(
        out,
        "Resume these devices after sleep for this login: {}",
        if remember {
            "yes"
        } else {
            "no (this session only)"
        }
    )?;
    if device_ids.is_empty() {
        writeln!(out, "Local devices shared: none (receive-only)")?;
    } else {
        writeln!(out, "Local devices shared:")?;
        for &id in device_ids {
            if let Some(row) = s
                .rows
                .iter()
                .find(|r| r.host == Side::Local && r.device.id == id)
            {
                writeln!(
                    out,
                    "  {}  {:?}  {}",
                    row_id(row),
                    row.device.kind,
                    row.device.name
                )?;
            }
        }
    }
    write!(out, "Approve these input permissions? [y/N] ")?;
    out.flush()?;
    drop(out);

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    ensure!(answer == "y" || answer == "yes", "Input approval cancelled");
    Ok(())
}

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let mut wait = None;
    let cmd = match words.as_slice() {
        ["--help" | "-h" | "help"] => {
            writeln!(io::stdout(), "{HELP}")?;
            return Ok(());
        }
        [] | ["devices" | "status"] | ["devices", "--all"] => Command::Status,
        ["watch"] => return watch(None).await,
        ["discover", "wait"] => {
            wait = Some(State::Verify);
            Command::PairDiscover(true)
        }
        ["discover"] | ["discover", "browse"] => Command::PairDiscover(false),
        ["select", id] => {
            wait = Some(State::Verify);
            Command::PairSelect((*id).to_string())
        }
        ["pair-tailscale", node_id] => {
            wait = Some(State::Verify);
            Command::PairTailscale {
                node_id: (*node_id).to_string(),
                listen: false,
            }
        }
        ["pair-tailscale", node_id, "--wait"] => {
            wait = Some(State::Verify);
            Command::PairTailscale {
                node_id: (*node_id).to_string(),
                listen: true,
            }
        }
        ["pair"] | ["pair", _] => {
            wait = Some(State::Verify);
            Command::Pair {
                addr: address(words.get(1).copied().unwrap_or("0.0.0.0"))?,
                listen: words.len() == 1,
            }
        }
        ["trust", pin] => Command::Trust(pin.to_string()),
        ["start"] => Command::Start,
        ["retry"] => Command::RetryNow,
        ["scope", "lan"] => Command::SetScope(NetworkScope::LanOnly),
        ["scope", "internet"] => Command::SetScope(NetworkScope::LanAndInternet),
        ["reconnect", "on"] => Command::SetAutoReconnect(true),
        ["reconnect", "off"] => Command::SetAutoReconnect(false),
        ["link", "yes"] => Command::LinkTailscale(true),
        ["link", "no"] => Command::LinkTailscale(false),
        ["unlink"] => Command::UnlinkTailscale,
        ["switch-local"] => Command::SwitchToLocal,
        ["resume", rest @ ..] => {
            let status = request(Command::Status).await?;
            let mut allow_receive = false;
            let mut remember = false;
            let mut internet = false;
            let mut ids = Vec::new();
            for item in rest {
                match *item {
                    "--receive" => allow_receive = true,
                    "--remember" => remember = true,
                    "--internet" => internet = true,
                    other => {
                        let id: u32 = other
                            .trim_start_matches(['l', 'L'])
                            .parse()
                            .context("Expected local device ID or flag")?;
                        ids.push(id);
                    }
                }
            }
            confirm_resume_prompt(&status, &ids, allow_receive, remember, internet)?;
            Command::ResumeInput {
                device_ids: ids,
                allow_receive,
                remember_for_login: remember,
                allow_internet_input: internet,
            }
        }
        ["unlock"] => {
            wait = Some(State::Unlocked);
            Command::Unlock
        }
        ["listen"] | ["listen", _] => {
            wait = Some(State::Connected);
            Command::Listen(address(words.get(1).copied().unwrap_or("0.0.0.0"))?)
        }
        ["connect", ip] => {
            wait = Some(State::Connected);
            Command::Connect(address(ip)?)
        }
        ["share" | "unshare", id] => Command::Share(
            id.trim_start_matches(['l', 'L'])
                .parse()
                .context("Use a local device ID")?,
            words[0] == "share",
        ),
        ["route", id, destination] => {
            let state = request(Command::Status).await?;
            let row = state
                .rows
                .iter()
                .find(|row| row_id(row).eq_ignore_ascii_case(id))
                .context("Unknown device ID")?;
            let target = match *destination {
                "home" => row.host,
                "here" => Side::Local,
                "peer" => Side::Peer,
                _ => bail!("Expected here, peer or home"),
            };
            Command::Route {
                host: row.host,
                route: row.route(),
                target,
            }
        }
        ["stop"] => Command::Stop,
        ["forget"] => Command::Forget,
        ["quit"] => Command::Quit,
        _ => bail!("{HELP}"),
    };
    let state = request(cmd.clone()).await?;
    if let Command::Route {
        host,
        route,
        target,
    } = cmd
    {
        return tokio::time::timeout(Duration::from_secs(6), wait_for_route(host, route, target))
            .await
            .context("Route change timed out")?;
    }
    if words == ["quit"] {
        return Ok(());
    }
    if let Some(until) = wait {
        writeln!(io::stdout(), "{}", state.notice)?;
        tokio::select! {
            outcome = tokio::time::timeout(Duration::from_secs(185), watch(Some(until))) => outcome??,
            _ = tokio::signal::ctrl_c() => { request(Command::Stop).await?; }
        }
    } else {
        display(&state, words == ["status"], words == ["devices", "--all"])?;
    }
    Ok(())
}
