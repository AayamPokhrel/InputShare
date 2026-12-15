use anyhow::{Context, Result, ensure};
use inputshare_ipc::{Action, Event, read, write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;

pub struct Worker {
    _pipes: JoinSet<Result<()>>,
    tx: mpsc::Sender<Action>,
    rx: mpsc::Receiver<Event>,
    child: Option<Child>,
    stop: Option<oneshot::Sender<()>>,
}

#[cfg(target_os = "linux")]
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
        #[cfg(target_os = "linux")]
        let mut cmd = if access && installed(&path) {
            let mut pk = Command::new("/usr/bin/pkexec");
            pk.arg("--disable-internal-agent").arg(path);
            pk
        } else {
            Command::new(path)
        };
        #[cfg(target_os = "windows")]
        let mut cmd = {
            // Input reception and the local recovery hotkey do not need elevation.
            let mut cmd = Command::new(path);
            cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
            cmd
        };
        if access {
            cmd.arg("--session");
        }
        let mut child = cmd
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("Could not launch input helper")?;
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut pipes = JoinSet::new();
        let (tx, mut commands) = mpsc::channel::<Action>(128);
        let (stop, mut stopping) = oneshot::channel();
        let (events, rx) = mpsc::channel(128);
        pipes.spawn(async move {
            loop {
                let cmd = tokio::select! {
                    biased;
                    _ = &mut stopping => break,
                    cmd = commands.recv() => match cmd {
                        Some(cmd) => cmd,
                        None => break,
                    },
                };
                write(&mut stdin, &cmd).await?;
            }
            write(&mut stdin, &Action::Stop).await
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
            child: Some(child),
            stop: Some(stop),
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

    pub async fn shutdown(&mut self) -> Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        // Stop takes priority over queued reports. Drain the other pipe while
        // waiting so a full event queue cannot prevent the helper from exiting.
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let status = timeout(Duration::from_secs(3), async {
            loop {
                tokio::select! {
                    status = child.wait() => break status,
                    event = self.rx.recv() => {
                        if event.is_none() { break child.wait().await; }
                    }
                }
            }
        })
        .await
        .context("Input helper did not stop in time")??;
        ensure!(
            status.success(),
            "Input helper exited without confirming release"
        );
        Ok(())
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
                child: None,
                stop: None,
            },
            commands,
            events,
        )
    }
}
