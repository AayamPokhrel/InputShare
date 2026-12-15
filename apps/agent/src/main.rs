mod coordinator;
mod identity;
mod pool;
mod worker;

use anyhow::{Result, ensure};
use coordinator::Agent;
use inputshare_ipc::{self as ipc, Command, Response, Snapshot, State};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::{interval, timeout};

type Request = (Command, oneshot::Sender<Response>);

async fn client(
    mut stream: UnixStream,
    requests: mpsc::Sender<Request>,
    mut status: watch::Receiver<Snapshot>,
) -> Result<()> {
    ipc::authorize(&stream)?;
    let command = timeout(Duration::from_secs(3), ipc::read(&mut stream)).await??;
    if matches!(command, Command::Watch) {
        loop {
            let snapshot = status.borrow_and_update().clone();
            let mut closed = [0];
            timeout(
                Duration::from_secs(2),
                ipc::write(&mut stream, &Response::Ok(snapshot)),
            )
            .await??;
            tokio::select! {
                changed = status.changed() => changed?,
                _ = stream.read(&mut closed) => break,
            }
        }
    } else {
        drop(status);
        let (reply, result) = oneshot::channel();
        requests
            .try_send((command, reply))
            .map_err(|_| anyhow::anyhow!("Command queue full"))?;
        ipc::write(&mut stream, &result.await?).await?;
    }
    Ok(())
}

async fn serve(
    listener: UnixListener,
    requests: mpsc::Sender<Request>,
    status: watch::Receiver<Snapshot>,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(32));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let client = client(socket, requests.clone(), status.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let _ = client.await;
        });
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (listener, _lock) = ipc::listen()?;
    let mut agent = Agent::start(identity::Store::open()?).await?;
    let (publish, subscribe) = watch::channel(agent.snapshot());
    let (send, mut requests) = mpsc::channel(32);
    let mut server = tokio::spawn(serve(listener, send, subscribe));
    let mut timer = interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut idle = Instant::now();
    let stay = std::env::args_os().any(|arg| arg == "--stay");
    loop {
        let change = tokio::select! {
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            done = &mut server => return done?,
            Some((cmd, reply)) = requests.recv() => {
                idle = Instant::now();
                let quit = matches!(cmd, Command::Quit);
                let response = agent.command(cmd).map(|()|agent.snapshot()).map_err(|e|format!("{e:#}"));
                let _ = reply.send(response);
                if quit {
                    tokio::task::yield_now().await;
                    break;
                }
                Ok(true)
            }
            _ = timer.tick() => {
                if publish.receiver_count() > 1 || !agent.idle() { idle = Instant::now(); }
                if !stay && idle.elapsed() > Duration::from_secs(60) { break; }
                agent.check().map(|()| false)
            }
            event = agent.next() => event,
        };
        match change {
            Ok(false) => continue,
            Ok(true) => {}
            Err(e) => {
                ensure!(
                    publish.borrow().state != State::Starting,
                    "Cannot start input helper: {e:#}"
                );
                agent.reset(format!("{e:#}"))?;
            }
        }
        publish.send_if_modified(|last| {
            let next = agent.snapshot();
            if *last == next {
                false
            } else {
                *last = next;
                true
            }
        });
    }
    Ok(())
}
