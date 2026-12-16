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

type Queue = mpsc::Sender<Message>;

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
    _endpoint: Endpoint,
    tasks: JoinSet<Result<()>>,
    outgoing: mpsc::Sender<(Instant, Message)>,
    incoming: mpsc::Receiver<Message>,
    budget: Budget,
}

impl Link {
    pub(super) fn new(
        endpoint: Endpoint,
        connection: Connection,
        tx: SendStream,
        rx: RecvStream,
    ) -> Self {
        let (outgoing, commands) = mpsc::channel(256);
        let (events, incoming) = mpsc::channel(256);
        let mut tasks = JoinSet::new();
        tasks.spawn(writer(connection.clone(), tx, commands));
        tasks.spawn(controls(rx, events.clone()));
        tasks.spawn(inputs(connection.clone(), events));
        Self {
            connection,
            _endpoint: endpoint,
            tasks,
            outgoing,
            incoming,
            budget: Budget::new(),
        }
    }

    pub fn send(&self, msg: Message) -> Result<()> {
        self.outgoing
            .try_send((Instant::now(), msg))
            .map_err(|_| anyhow::anyhow!("Peer queue full or closed"))
    }

    pub async fn next(&mut self) -> Result<Message> {
        tokio::select! {
            item = self.incoming.recv() => {
                let message = item.context("Peer disconnected")?;
                self.budget.charge(&message)?;
                Ok(message)
            }
            result = self.tasks.join_next() => {
                let joined = result.context("Transport closed")?;
                joined??;
                bail!("Peer closed the session")
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"stop");
        self.tasks.abort_all();
    }
}

async fn controls(mut rx: RecvStream, events: Queue) -> Result<()> {
    loop {
        let message = decode(&read_frame(&mut rx, MAX_PACKET).await?)?;
        events
            .try_send(Message::Control(message))
            .map_err(|_| anyhow::anyhow!("Control queue overflow"))?;
    }
}

async fn read_reports(mut stream: RecvStream, events: Queue) -> Result<()> {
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
        events
            .try_send(Message::Input(report))
            .map_err(|_| anyhow::anyhow!("Input queue overflow"))?;
    }
}

async fn inputs(connection: Connection, events: Queue) -> Result<()> {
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
    mut commands: mpsc::Receiver<(Instant, Message)>,
) -> Result<()> {
    let mut streams: HashMap<u32, (u32, SendStream)> = HashMap::new();
    let mut buf = [0; 1024];
    while let Some((queued, message)) = commands.recv().await {
        match message {
            Message::Control(c) => {
                if let Control::Home(route) = &c
                    && let Some((_, mut tx)) = streams.remove(&route.id)
                {
                    tx.finish()?;
                }
                write_frame(&mut ctrl, &encode(&c)?).await?;
            }
            Message::Input(report) => {
                ensure!(
                    queued.elapsed() < Duration::from_millis(250),
                    "Input backlog"
                );
                let route = report.route;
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
    Ok(())
}
