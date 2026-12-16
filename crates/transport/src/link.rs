use super::{read_frame, write_frame};
use anyhow::{Context, Result, bail, ensure};
use inputshare_protocol::{Control, MAX_PACKET, Report, decode, encode, frame};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

pub enum Message {
    Control(Control),
    Input(Report),
}

struct Budget {
    start: Instant,
    controls: usize,
    events: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            controls: 256,
            events: 65536,
        }
    }

    fn charge(&mut self, message: &Message) -> Result<()> {
        if self.start.elapsed() >= Duration::from_secs(1) {
            *self = Self::new();
        }
        let (remaining, count) = match message {
            Message::Control(_) => (&mut self.controls, 1),
            Message::Input(report) => (&mut self.events, report.events.len().max(1)),
        };
        *remaining = remaining
            .checked_sub(count)
            .context("Peer exceeded session rate limit")?;
        Ok(())
    }
}

pub struct Link {
    connection: Connection,
    _endpoint: Option<Endpoint>,
    tasks: JoinSet<Result<()>>,
    control_out: mpsc::Sender<Control>,
    input_out: mpsc::Sender<(Instant, Report)>,
    control_in: mpsc::Receiver<Control>,
    input_in: mpsc::Receiver<Report>,
    budget: Budget,
}

impl Link {
    pub(super) fn new(
        endpoint: Option<Endpoint>,
        connection: Connection,
        tx: SendStream,
        rx: RecvStream,
    ) -> Self {
        let (control_out, control_cmds) = mpsc::channel(256);
        let (input_out, input_cmds) = mpsc::channel(1024);
        let (control_tx, control_in) = mpsc::channel(256);
        let (input_tx, input_in) = mpsc::channel(512);
        let mut tasks = JoinSet::new();
        tasks.spawn(writer(connection.clone(), tx, control_cmds, input_cmds));
        tasks.spawn(controls(rx, control_tx));
        tasks.spawn(inputs(connection.clone(), input_tx));
        Self {
            connection,
            _endpoint: endpoint,
            tasks,
            control_out,
            input_out,
            control_in,
            input_in,
            budget: Budget::new(),
        }
    }

    pub fn remote_address(&self) -> std::net::SocketAddr {
        self.connection.remote_address()
    }

    pub fn local_ip(&self) -> Option<std::net::IpAddr> {
        self.connection.local_ip()
    }

    pub fn send(&self, msg: Message) -> Result<()> {
        let ok = match msg {
            Message::Control(c) => self.control_out.try_send(c).is_ok(),
            Message::Input(r) => self.input_out.try_send((Instant::now(), r)).is_ok(),
        };
        ensure!(ok, "Peer queue full or closed");
        Ok(())
    }

    pub async fn next(&mut self) -> Result<Message> {
        let message = tokio::select! {
            biased;
            item = self.control_in.recv() => Message::Control(item.context("Peer disconnected")?),
            item = self.input_in.recv() => Message::Input(item.context("Peer disconnected")?),
            result = self.tasks.join_next() => {
                let joined = result.context("Transport closed")?;
                joined??;
                bail!("Peer closed the session")
            }
        };
        self.budget.charge(&message)?;
        Ok(message)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"stop");
        self.tasks.abort_all();
    }
}

async fn controls(mut rx: RecvStream, events: mpsc::Sender<Control>) -> Result<()> {
    loop {
        let message = decode(&read_frame(&mut rx, MAX_PACKET).await?)?;
        if events.send(message).await.is_err() {
            return Ok(());
        }
    }
}

async fn read_reports(mut stream: RecvStream, events: mpsc::Sender<Report>) -> Result<()> {
    let mut route = None;
    let mut buf = [0; 2048];
    loop {
        let mut size = [0; 4];
        if stream.read(&mut size[..1]).await?.is_none() {
            return Ok(());
        }
        stream.read_exact(&mut size[1..]).await?;
        let size = u32::from_be_bytes(size) as usize;
        ensure!(size <= buf.len(), "Oversized input report");
        stream.read_exact(&mut buf[..size]).await?;
        let report: Report = decode(&buf[..size])?;
        ensure!(
            *route.get_or_insert(report.route) == report.route,
            "Input stream changed route"
        );
        if events.send(report).await.is_err() {
            return Ok(());
        }
    }
}

async fn inputs(connection: Connection, events: mpsc::Sender<Report>) -> Result<()> {
    let mut readers = JoinSet::new();
    loop {
        tokio::select! {
            rx = connection.accept_uni() => {
                ensure!(readers.len() < 64, "Too many input streams");
                readers.spawn(read_reports(rx?, events.clone()));
            }
            Some(result) = readers.join_next(), if !readers.is_empty() => result??,
        }
    }
}

async fn writer(
    connection: Connection,
    mut ctrl: SendStream,
    mut controls: mpsc::Receiver<Control>,
    mut inputs: mpsc::Receiver<(Instant, Report)>,
) -> Result<()> {
    let mut streams: HashMap<u32, (u32, SendStream)> = HashMap::new();
    let mut closed = HashMap::new();
    let mut buf = [0; 1024];
    loop {
        let message = tokio::select! {
            biased;
            ctrl = controls.recv() => match ctrl {
                Some(c) => Message::Control(c),
                None => return Ok(()),
            },
            item = inputs.recv() => match item {
                Some((queued, report)) => {
                    ensure!(
                        queued.elapsed() < Duration::from_millis(500),
                        "Input backlog"
                    );
                    Message::Input(report)
                }
                None => return Ok(()),
            },
        };
        match message {
            Message::Control(c) => {
                if let Control::Home(route) = &c {
                    closed.insert(route.id, route.revision);
                    if let Some((_, mut tx)) = streams.remove(&route.id) {
                        tx.finish()?;
                    }
                }
                write_frame(&mut ctrl, &encode(&c)?).await?;
            }
            Message::Input(report) => {
                let route = report.route;
                // A prioritized Home can overtake the final motion reports.
                // Never reopen that stream after releasing its route.
                if closed
                    .get(&route.id)
                    .is_some_and(|&rev| rev >= route.revision)
                {
                    continue;
                }
                let (revision, tx) = match streams.entry(route.id) {
                    std::collections::hash_map::Entry::Occupied(s) => s.into_mut(),
                    std::collections::hash_map::Entry::Vacant(s) => {
                        s.insert((route.revision, connection.open_uni().await?))
                    }
                };
                ensure!(*revision == route.revision, "Stale outgoing route");
                tx.write_all(&frame(&report, &mut buf)?).await?;
            }
        }
    }
}
