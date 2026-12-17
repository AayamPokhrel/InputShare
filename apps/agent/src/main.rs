#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod coordinator;
mod cursor;
mod discovery;
mod identity;
mod platform;
mod pool;
mod worker;

use anyhow::Result;
use coordinator::Agent;
use inputshare_ipc::{self as ipc, Command, Listener, Response, Snapshot, State, Stream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::{interval, timeout};

type Request = (Command, oneshot::Sender<Response>, oneshot::Receiver<()>);

async fn client(
    mut stream: Stream,
    requests: mpsc::Sender<Request>,
    mut status: watch::Receiver<Snapshot>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    ipc::authorize(&stream)?;
    let command = timeout(Duration::from_secs(3), ipc::read(&mut stream)).await??;
    #[cfg(target_os = "windows")]
    ipc::authorize(&stream)?;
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
        let (completed, finished) = oneshot::channel();
        requests
            .try_send((command, reply, finished))
            .map_err(|_| anyhow::anyhow!("Command queue full"))?;
        ipc::write(&mut stream, &result.await?).await?;
        #[cfg(target_os = "windows")]
        {
            // Keep the pipe alive until the client has consumed the response.
            // Closing a server pipe immediately can discard unread output.
            let mut closed = [0];
            let _ = timeout(Duration::from_secs(2), stream.read(&mut closed)).await;
        }
        let _ = completed.send(());
    }
    Ok(())
}

async fn serve(
    listener: Listener,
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

async fn shutdown_signal() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(target_os = "windows")]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

fn publish_status(agent: &mut Agent, publish: &watch::Sender<Snapshot>) {
    agent.update_cursor();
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (listener, _lock) = ipc::listen()?;
    let mut agent = Agent::start(identity::Store::open()?).await?;
    let (publish, subscribe) = watch::channel(agent.snapshot());
    let (send, mut requests) = mpsc::channel(32);
    let mut server = tokio::spawn(serve(listener, send, subscribe));
    let mut timer = interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut idle = Instant::now();
    let stay = std::env::args_os().any(|arg| arg == "--stay");
    let result = loop {
        let change = tokio::select! {
            signal = &mut shutdown => break signal,
            done = &mut server => break done.unwrap_or_else(|error| Err(error.into())),
            Some((cmd, reply, finished)) = requests.recv() => {
                idle = Instant::now();
                let quit = matches!(cmd, Command::Quit);
                let outcome = agent.command(cmd).await;
                let response = outcome.map(|()| agent.snapshot()).map_err(|e| format!("{e:#}"));
                let _ = reply.send(response);
                if quit {
                    let _ = timeout(Duration::from_secs(3), finished).await;
                    break Ok(());
                }
                Ok(true)
            }
            _ = timer.tick() => {
                if publish.receiver_count() > 1
                    || !agent.idle()
                    || agent.has_active_reconnect_intent()
                {
                    idle = Instant::now();
                }
                if !stay && idle.elapsed() > Duration::from_secs(60) {
                    break Ok(());
                }
                // Compare against the last published state so a missed event
                // cannot leave an already-open window stale indefinitely.
                agent.tick().await.map(|()| agent.snapshot() != *publish.borrow())
            }
            event = agent.next() => event,
        };
        match change {
            Ok(false) => continue,
            Ok(true) => {}
            Err(e) => {
                if publish.borrow().state == State::Starting {
                    break Err(e.context("Cannot start input helper"));
                }
                break Err(e);
            }
        }
        publish_status(&mut agent, &publish);
    };
    let stopped = agent.shutdown().await;
    server.abort();
    result.and(stopped)
}
