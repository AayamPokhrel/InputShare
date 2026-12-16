#[cfg(any(target_os = "linux", test))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use inputshare_core::ReleaseOutcome;
use inputshare_ipc::{Action, Event, HelperStopCause, SupervisorAction, read, write};
#[cfg(any(target_os = "linux", test))]
use inputshare_ipc::{SupervisorEvent, SupervisorInit};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::Stdio;
#[cfg(any(target_os = "linux", test))]
use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct WorkerExit {
    pub confirmed: bool,
    pub cause: HelperStopCause,
    pub detail: String,
}

pub enum WorkerEvent {
    Event(Event),
    Exited(WorkerExit),
}

pub struct Worker {
    _pipes: JoinSet<Result<()>>,
    ctrl_tx: mpsc::Sender<Action>,
    inject_tx: mpsc::Sender<Action>,
    rx: mpsc::Receiver<WorkerEvent>,
    child: Option<Child>,
    stop: Option<oneshot::Sender<()>>,
    supervised_stop: Option<mpsc::Sender<SupervisorAction>>,
    supervised_exit: Option<oneshot::Receiver<WorkerExit>>,
    last_stopped: Option<(HelperStopCause, bool, String)>,
}

#[cfg(target_os = "linux")]
pub fn is_installed_helper(path: &Path) -> bool {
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
        let mut cmd = if access && is_installed_helper(&path) {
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
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Action>(256);
        let (inject_tx, mut inject_rx) = mpsc::channel::<Action>(1024);
        let (stop, mut stopping) = oneshot::channel();
        let (events, rx) = mpsc::channel(256);
        pipes.spawn(async move {
            loop {
                let cmd = tokio::select! {
                    biased;
                    _ = &mut stopping => break,
                    cmd = ctrl_rx.recv() => match cmd {
                        Some(cmd) => cmd,
                        None => break,
                    },
                    cmd = inject_rx.recv() => match cmd {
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
                match read::<Event>(&mut stdout).await {
                    Ok(event) => {
                        if events.send(WorkerEvent::Event(event)).await.is_err() {
                            return Ok(());
                        }
                    }
                    Err(_) => return Ok(()),
                }
            }
        });
        Ok(Self {
            _pipes: pipes,
            ctrl_tx,
            inject_tx,
            rx,
            child: Some(child),
            stop: Some(stop),
            supervised_stop: None,
            supervised_exit: None,
            last_stopped: None,
        })
    }

    pub async fn next(&mut self) -> Result<WorkerEvent> {
        let item = self.rx.recv().await;
        match item {
            Some(WorkerEvent::Event(Event::Stopped {
                cause,
                released,
                detail,
            })) => {
                self.last_stopped = Some((cause, released, detail.clone()));
                Ok(WorkerEvent::Event(Event::Stopped {
                    cause,
                    released,
                    detail,
                }))
            }
            Some(ev) => Ok(ev),
            None => {
                if let Some((cause, released, detail)) = self.last_stopped.take() {
                    Ok(WorkerEvent::Exited(WorkerExit {
                        confirmed: released,
                        cause,
                        detail,
                    }))
                } else {
                    Err(anyhow::anyhow!("Helper closed or authorization cancelled"))
                }
            }
        }
    }

    pub fn send(&self, action: Action) -> Result<()> {
        let tx = if matches!(action, Action::Inject(..)) {
            &self.inject_tx
        } else {
            &self.ctrl_tx
        };
        tx.try_send(action)
            .map_err(|_| anyhow::anyhow!("Input helper busy or closed"))
    }

    pub async fn shutdown(&mut self) -> ReleaseOutcome {
        if let Some(sup_tx) = self.supervised_stop.take() {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            let _ = sup_tx.send(SupervisorAction::StopWorker).await;
            if let Some(exit_rx) = self.supervised_exit.take() {
                return match timeout(Duration::from_secs(4), exit_rx).await {
                    Ok(Ok(exit)) if exit.confirmed => ReleaseOutcome::Confirmed,
                    Ok(Ok(exit)) => ReleaseOutcome::Failed(exit.detail),
                    _ => ReleaseOutcome::Failed(
                        "Supervisor stopped without confirming release".into(),
                    ),
                };
            }
            return ReleaseOutcome::Confirmed;
        }
        let Some(mut child) = self.child.take() else {
            return ReleaseOutcome::Confirmed;
        };
        // Stop takes priority over queued reports. Drain the other pipe while
        // waiting so a full event queue cannot prevent the helper from exiting.
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let waited = timeout(Duration::from_secs(3), async {
            loop {
                tokio::select! {
                    status = child.wait() => break status,
                    event = self.rx.recv() => {
                        match event {
                            Some(WorkerEvent::Event(Event::Stopped { cause, released, detail })) => {
                                self.last_stopped = Some((cause, released, detail));
                            }
                            Some(WorkerEvent::Exited(exit)) => {
                                self.last_stopped = Some((exit.cause, exit.confirmed, exit.detail));
                            }
                            Some(WorkerEvent::Event(_)) => {}
                            None => break child.wait().await,
                        }
                    }
                }
            }
        })
        .await;
        match waited {
            Ok(Ok(status)) => {
                if status.success()
                    && self
                        .last_stopped
                        .as_ref()
                        .is_none_or(|(_, released, _)| *released)
                {
                    ReleaseOutcome::Confirmed
                } else {
                    let detail = self
                        .last_stopped
                        .as_ref()
                        .map(|(_, _, d)| d.clone())
                        .filter(|d| !d.is_empty())
                        .unwrap_or_else(|| "Input helper exited without confirming release".into());
                    ReleaseOutcome::Failed(detail)
                }
            }
            Ok(Err(e)) => ReleaseOutcome::Failed(format!("Could not wait for helper: {e}")),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                ReleaseOutcome::Failed("Input helper did not stop in time".into())
            }
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn simulated() -> (Self, mpsc::Receiver<Action>, mpsc::Sender<Event>) {
        let (ctrl_tx, commands) = mpsc::channel(1024);
        let (raw_events_tx, mut raw_events_rx) = mpsc::channel(256);
        let (events, rx) = mpsc::channel(256);
        let mut pipes = JoinSet::new();
        pipes.spawn(async move {
            while let Some(ev) = raw_events_rx.recv().await {
                if events.send(WorkerEvent::Event(ev)).await.is_err() {
                    break;
                }
            }
            Ok(())
        });
        (
            Self {
                _pipes: pipes,
                inject_tx: ctrl_tx.clone(),
                ctrl_tx,
                rx,
                child: None,
                stop: None,
                supervised_stop: None,
                supervised_exit: None,
                last_stopped: None,
            },
            commands,
            raw_events_tx,
        )
    }
}

/// Long-lived login-scoped supervisor client on Linux (or simulated in tests).
/// Never holds capture/injection descriptors; spawns fresh isolated workers on demand.
#[cfg(any(target_os = "linux", test))]
pub struct LoginSupervisor {
    action_tx: mpsc::Sender<SupervisorAction>,
    control_rx: mpsc::Receiver<SupCtl>,
    _tasks: JoinSet<()>,
    active_worker_events: Arc<std::sync::Mutex<Option<mpsc::Sender<WorkerEvent>>>>,
    active_worker_exit: Arc<std::sync::Mutex<Option<oneshot::Sender<WorkerExit>>>>,
}

#[cfg(any(target_os = "linux", test))]
enum SupCtl {
    WorkerStarted,
    WorkerExited(WorkerExit),
    Died(String),
}

#[cfg(any(target_os = "linux", test))]
impl LoginSupervisor {
    #[cfg(target_os = "linux")]
    pub async fn launch(init: SupervisorInit) -> Result<Self> {
        let path = inputshare_ipc::sibling("inputshare-helper")?;
        ensure!(path.is_file(), "Missing inputshare-helper");
        let mut cmd = if is_installed_helper(&path) {
            let mut pk = Command::new("/usr/bin/pkexec");
            pk.arg("--disable-internal-agent").arg(path);
            pk
        } else {
            Command::new(path)
        };
        cmd.arg("--supervise-login");
        let mut child = cmd
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("Could not launch input supervisor")?;
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();

        write(&mut stdin, &init).await?;
        let ready = timeout(
            Duration::from_secs(60),
            read::<SupervisorEvent>(&mut stdout),
        )
        .await
        .context("Authorization timed out")??;
        match ready {
            SupervisorEvent::Ready => {}
            SupervisorEvent::Shutdown { detail } => bail!("{detail}"),
            _ => bail!("Unexpected supervisor startup response"),
        }

        let (action_tx, mut action_rx) = mpsc::channel::<SupervisorAction>(256);
        let (ctl_tx, control_rx) = mpsc::channel::<SupCtl>(32);
        let active_worker_events: Arc<std::sync::Mutex<Option<mpsc::Sender<WorkerEvent>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let active_worker_exit: Arc<std::sync::Mutex<Option<oneshot::Sender<WorkerExit>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let ev_slot = active_worker_events.clone();
        let exit_slot = active_worker_exit.clone();

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Some(action) = action_rx.recv().await {
                let stop = matches!(action, SupervisorAction::Shutdown);
                if write(&mut stdin, &action).await.is_err() || stop {
                    break;
                }
            }
            let _ = write(&mut stdin, &SupervisorAction::Shutdown).await;
            let _ = child.wait().await;
        });
        tasks.spawn(async move {
            loop {
                match read::<SupervisorEvent>(&mut stdout).await {
                    Ok(SupervisorEvent::WorkerStarted) => {
                        let _ = ctl_tx.send(SupCtl::WorkerStarted).await;
                    }
                    Ok(SupervisorEvent::Event(ev)) => {
                        let tx = ev_slot.lock().unwrap().clone();
                        if let Some(tx) = tx {
                            let _ = tx.send(WorkerEvent::Event(ev)).await;
                        }
                    }
                    Ok(SupervisorEvent::WorkerExited {
                        confirmed,
                        cause,
                        detail,
                    }) => {
                        let exit = WorkerExit {
                            confirmed,
                            cause,
                            detail,
                        };
                        let oneshot = exit_slot.lock().unwrap().take();
                        if let Some(oneshot) = oneshot {
                            let _ = oneshot.send(exit.clone());
                        }
                        let tx = ev_slot.lock().unwrap().take();
                        if let Some(tx) = tx {
                            let _ = tx.send(WorkerEvent::Exited(exit.clone())).await;
                        }
                        let _ = ctl_tx.send(SupCtl::WorkerExited(exit)).await;
                    }
                    Ok(SupervisorEvent::Shutdown { detail }) => {
                        let oneshot = exit_slot.lock().unwrap().take();
                        if let Some(oneshot) = oneshot {
                            let _ = oneshot.send(WorkerExit {
                                confirmed: false,
                                cause: HelperStopCause::Fault,
                                detail: detail.clone(),
                            });
                        }
                        let _ = ctl_tx.send(SupCtl::Died(detail)).await;
                        break;
                    }
                    Ok(SupervisorEvent::Ready) => {}
                    Err(_) => {
                        let detail = "Input supervisor disconnected".to_string();
                        let oneshot = exit_slot.lock().unwrap().take();
                        if let Some(oneshot) = oneshot {
                            let _ = oneshot.send(WorkerExit {
                                confirmed: false,
                                cause: HelperStopCause::Fault,
                                detail: detail.clone(),
                            });
                        }
                        let _ = ctl_tx.send(SupCtl::Died(detail)).await;
                        break;
                    }
                }
            }
        });

        Ok(Self {
            action_tx,
            control_rx,
            _tasks: tasks,
            active_worker_events,
            active_worker_exit,
        })
    }

    pub async fn spawn_worker(&mut self) -> Result<Worker> {
        // Clear any leftover receiver before spawning.
        *self.active_worker_events.lock().unwrap() = None;
        *self.active_worker_exit.lock().unwrap() = None;
        self.action_tx
            .send(SupervisorAction::SpawnWorker)
            .await
            .context("Input supervisor closed")?;

        match timeout(Duration::from_secs(5), self.control_rx.recv()).await {
            Ok(Some(SupCtl::WorkerStarted)) => {}
            Ok(Some(SupCtl::WorkerExited(exit))) => bail!("{}", exit.detail),
            Ok(Some(SupCtl::Died(detail))) => bail!("{detail}"),
            Ok(None) => bail!("Input supervisor disconnected"),
            Err(_) => bail!("Timed out starting supervised worker"),
        }

        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Action>(256);
        let (inject_tx, mut inject_rx) = mpsc::channel::<Action>(1024);
        let (stop, mut stopping) = oneshot::channel();
        let (events_tx, rx) = mpsc::channel(256);
        let (exit_tx, exit_rx) = oneshot::channel();
        *self.active_worker_events.lock().unwrap() = Some(events_tx);
        *self.active_worker_exit.lock().unwrap() = Some(exit_tx);

        let sup_tx = self.action_tx.clone();
        let mut pipes = JoinSet::new();
        pipes.spawn(async move {
            loop {
                let cmd = tokio::select! {
                    biased;
                    _ = &mut stopping => break,
                    cmd = ctrl_rx.recv() => match cmd {
                        Some(cmd) => cmd,
                        None => break,
                    },
                    cmd = inject_rx.recv() => match cmd {
                        Some(cmd) => cmd,
                        None => break,
                    },
                };
                if sup_tx.send(SupervisorAction::Action(cmd)).await.is_err() {
                    break;
                }
            }
            Ok(())
        });

        Ok(Worker {
            _pipes: pipes,
            ctrl_tx,
            inject_tx,
            rx,
            child: None,
            stop: Some(stop),
            supervised_stop: Some(self.action_tx.clone()),
            supervised_exit: Some(exit_rx),
            last_stopped: None,
        })
    }

    pub async fn shutdown(self) {
        let _ = self.action_tx.send(SupervisorAction::Shutdown).await;
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn simulated(
        mut factory: impl FnMut() -> (mpsc::Sender<Action>, mpsc::Receiver<Event>) + Send + 'static,
    ) -> Self {
        let (action_tx, mut action_rx) = mpsc::channel::<SupervisorAction>(64);
        let (ctl_tx, control_rx) = mpsc::channel::<SupCtl>(32);
        let active_worker_events: Arc<std::sync::Mutex<Option<mpsc::Sender<WorkerEvent>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let active_worker_exit: Arc<std::sync::Mutex<Option<oneshot::Sender<WorkerExit>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let ev_slot = active_worker_events.clone();
        let exit_slot = active_worker_exit.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut current_tx: Option<mpsc::Sender<Action>> = None;
            let mut forward_task: Option<tokio::task::JoinHandle<()>> = None;
            while let Some(msg) = action_rx.recv().await {
                match msg {
                    SupervisorAction::SpawnWorker => {
                        if let Some(h) = forward_task.take() {
                            h.abort();
                        }
                        let (cmd_tx, mut ev_rx) = factory();
                        current_tx = Some(cmd_tx);
                        let ev_slot_c = ev_slot.clone();
                        let exit_slot_c = exit_slot.clone();
                        let ctl_c = ctl_tx.clone();
                        forward_task = Some(tokio::spawn(async move {
                            let mut last = None;
                            while let Some(ev) = ev_rx.recv().await {
                                if let Event::Stopped {
                                    cause,
                                    released,
                                    detail,
                                } = &ev
                                {
                                    last = Some((*cause, *released, detail.clone()));
                                }
                                let target = ev_slot_c.lock().unwrap().clone();
                                if let Some(tx) = target {
                                    let _ = tx.send(WorkerEvent::Event(ev)).await;
                                }
                            }
                            let (cause, confirmed, detail) =
                                last.unwrap_or((HelperStopCause::Orderly, true, String::new()));
                            let exit = WorkerExit {
                                confirmed,
                                cause,
                                detail,
                            };
                            let oneshot = exit_slot_c.lock().unwrap().take();
                            if let Some(oneshot) = oneshot {
                                let _ = oneshot.send(exit.clone());
                            }
                            let tx = ev_slot_c.lock().unwrap().take();
                            if let Some(tx) = tx {
                                let _ = tx.send(WorkerEvent::Exited(exit.clone())).await;
                            }
                            let _ = ctl_c.send(SupCtl::WorkerExited(exit)).await;
                        }));
                        let _ = ctl_tx.send(SupCtl::WorkerStarted).await;
                    }
                    SupervisorAction::StopWorker => {
                        if let Some(tx) = current_tx.take() {
                            let _ = tx.send(Action::Stop).await;
                        }
                        if let Some(h) = forward_task.take() {
                            h.abort();
                        }
                        if let Some(oneshot) = exit_slot.lock().unwrap().take() {
                            let _ = oneshot.send(WorkerExit {
                                confirmed: true,
                                cause: HelperStopCause::Orderly,
                                detail: String::new(),
                            });
                        }
                    }
                    SupervisorAction::Action(a) => {
                        if let Some(tx) = &current_tx {
                            let _ = tx.send(a).await;
                        }
                    }
                    SupervisorAction::Shutdown => {
                        if let Some(h) = forward_task.take() {
                            h.abort();
                        }
                        break;
                    }
                }
            }
        });
        Self {
            action_tx,
            control_rx,
            _tasks: tasks,
            active_worker_events,
            active_worker_exit,
        }
    }
}
