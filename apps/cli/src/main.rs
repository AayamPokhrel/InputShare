use anyhow::{Context, Result, bail};
use inputshare_core::{Access, Route, Side};
use inputshare_ipc::{
    self as ipc, Command, Response, Snapshot, State, address, request, row_id, row_label,
};
use std::io::{self, Write};
use std::time::Duration;

const HELP: &str = "InputShare

  devices [--all]                   Include unconfirmed hardware interfaces
  status | watch
  pair [host IP]                    Omit the IP on the listening computer
  trust <peer fingerprint>          Compare both screens first
  forget
  unlock                            Authorize this desktop session
  share <local ID> | unshare <ID>   Choose local devices
  listen [bind IP] | connect <IP>   Allow input from the paired computer
  route <ID> <here|peer|home>
  stop                              Return all devices immediately
  quit                              Release input and exit the agent

Default port 48736. Hold Ctrl+Alt+Esc on a physical keyboard to stop.";

fn show(s: &Snapshot, details: bool) -> io::Result<()> {
    display(s, details, false)
}

fn display(s: &Snapshot, details: bool, all: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if details {
        writeln!(out, "{}  ·  {:?}", s.name, s.state)?;
        writeln!(out, "This computer  {}", s.identity)?;
        if let Some(pin) = &s.paired {
            writeln!(out, "Trusted peer   {pin}")?;
        }
        if let Some(pin) = &s.candidate {
            writeln!(out, "Proposed peer  {pin}")?;
        }
        if let Some(name) = &s.peer {
            writeln!(out, "Connected to   {name}")?;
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
    if !s.notice.is_empty() {
        writeln!(out, "{}", s.notice)?;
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
        ["pair"] | ["pair", _] => {
            wait = Some(State::Verify);
            Command::Pair {
                addr: address(words.get(1).copied().unwrap_or("0.0.0.0"))?,
                listen: words.len() == 1,
            }
        }
        ["trust", pin] => Command::Trust(pin.to_string()),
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
