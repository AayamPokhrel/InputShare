use super::*;
use anyhow::{Context, bail};
use rustix::process::getuid;
use std::env;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{sleep, timeout};

pub type Listener = UnixListener;
pub type Stream = UnixStream;

pub fn private_directory(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "expected an absolute directory");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == getuid().as_raw() && meta.mode() & 0o077 == 0,
        "{} must be a private directory owned by this user",
        path.display()
    );
    Ok(())
}

fn runtime() -> Result<PathBuf> {
    ensure!(!getuid().is_root(), "run InputShare as your desktop user");
    let dir = PathBuf::from(env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is missing")?);
    private_directory(&dir)?;
    let dir = dir.join("inputshare");
    private_directory(&dir)?;
    Ok(dir)
}

pub fn listen() -> Result<(UnixListener, File)> {
    let dir = runtime()?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join("agent.lock"))?;
    lock.try_lock().context("InputShare is already running")?;
    let path = dir.join("agent.sock");
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    Ok((UnixListener::bind(path)?, lock))
}

pub fn authorize(stream: &UnixStream) -> Result<()> {
    ensure!(
        stream.peer_cred()?.uid() == getuid().as_raw(),
        "invalid IPC peer"
    );
    Ok(())
}

pub fn sibling(program: &str) -> Result<PathBuf> {
    Ok(env::current_exe()?.with_file_name(program))
}

async fn open(start: bool) -> Result<UnixStream> {
    let path = runtime()?.join("agent.sock");
    match UnixStream::connect(&path).await {
        Ok(s) => return Ok(s),
        Err(e)
            if start
                && matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) => {}
        Err(e) => return Err(e).context("InputShare agent is not running"),
    }
    let mut child = std::process::Command::new(sibling("inputshare-agent")?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("build or install the inputshare-agent binary alongside the client")?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    for _ in 0..100 {
        sleep(Duration::from_millis(30)).await;
        if let Ok(s) = UnixStream::connect(&path).await {
            return Ok(s);
        }
    }
    bail!("could not start inputshare-agent")
}

pub async fn subscribe() -> Result<UnixStream> {
    let mut stream = open(true).await?;
    authorize(&stream)?;
    write(&mut stream, &Command::Watch).await?;
    Ok(stream)
}

pub async fn request(command: Command) -> Result<Snapshot> {
    timeout(Duration::from_secs(8), async {
        let mut s = open(!matches!(command, Command::Stop | Command::Quit)).await?;
        authorize(&s)?;
        write(&mut s, &command).await?;
        read::<Response>(&mut s).await?.map_err(anyhow::Error::msg)
    })
    .await?
}
