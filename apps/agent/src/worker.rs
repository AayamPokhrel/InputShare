use anyhow::{Context, Result, ensure};
use inputshare_ipc::{Action, Event, read, write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

pub struct Worker {
    _pipes: JoinSet<Result<()>>,
    tx: mpsc::Sender<Action>,
    rx: mpsc::Receiver<Event>,
}

fn installed(path: &Path) -> bool {
    path.ancestors().all(|p| {
        p.symlink_metadata()
            .is_ok_and(|m| !m.is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}

impl Worker {
    pub fn launch(access: bool) -> Result<Self> {
        let path = inputshare_ipc::sibling("inputshare-helper")?;
        ensure!(path.is_file(), "Missing inputshare-helper");
        // Never present an admin prompt for a user-writable executable.
        let mut cmd = if access && installed(&path) {
            let mut pk = Command::new("/usr/bin/pkexec");
            pk.arg("--disable-internal-agent").arg(path);
            pk
        } else {
            Command::new(path)
        };
        if access {
            cmd.arg("--session");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("Could not launch input helper")?;
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
        let mut pipes = JoinSet::new();
        let (tx, mut commands) = mpsc::channel::<Action>(128);
        let (events, rx) = mpsc::channel(128);
        pipes.spawn(async move {
            while let Some(cmd) = commands.recv().await {
                write(&mut stdin, &cmd).await?;
            }
            Ok(())
        });
        pipes.spawn(async move {
            loop {
                let event = read(&mut stdout).await?;
                if events.send(event).await.is_err() {
                    return Ok(());
                }
            }
        });
        Ok(Self {
            _pipes: pipes,
            tx,
            rx,
        })
    }

    pub async fn next(&mut self) -> Result<Event> {
        self.rx
            .recv()
            .await
            .context("Helper closed or authorization cancelled")
    }

    pub fn send(&self, action: Action) -> Result<()> {
        self.tx
            .try_send(action)
            .map_err(|_| anyhow::anyhow!("Input helper busy or closed"))
    }

    #[cfg(test)]
    pub fn simulated() -> (Self, mpsc::Receiver<Action>, mpsc::Sender<Event>) {
        let (tx, commands) = mpsc::channel(128);
        let (events, rx) = mpsc::channel(128);
        (
            Self {
                _pipes: JoinSet::new(),
                tx,
                rx,
            },
            commands,
            events,
        )
    }
}
