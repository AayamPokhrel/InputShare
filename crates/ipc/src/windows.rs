use super::*;
use anyhow::{Context, bail};
use std::env;
use std::ffi::OsStr;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::pin::Pin;
use std::ptr::{null, null_mut};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, GetLastError, SetLastError,
};
use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientSessionId, GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
    ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CreateMutexW, CreateProcessW, GetCurrentThread,
    OpenProcess, OpenProcessToken, OpenThreadToken, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};

#[path = "windows_security.rs"]
mod security;
use security::{Security, User, check, owned, wide};
pub use security::{
    create_private_file, open_private_file, private_directory, reject_reparse_points,
};

#[derive(Clone)]
struct Endpoint {
    pipe: String,
    mutex: String,
    auto_start: bool,
}

impl Endpoint {
    fn current() -> Result<Self> {
        Self::for_user(&User::current()?, "agent")
    }

    fn for_user(user: &User, suffix: &str) -> Result<Self> {
        ensure!(
            suffix
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "Invalid pipe suffix"
        );
        let name = format!("InputShare-{}-{}-{suffix}", user.sid, user.session);
        Ok(Self {
            pipe: format!(r"\\.\pipe\{name}"),
            mutex: format!(r"Local\{name}"),
            auto_start: suffix == "agent",
        })
    }
}

pub struct InstanceLock {
    _handle: OwnedHandle,
}

pub struct Listener {
    endpoint: Endpoint,
    pending: Mutex<NamedPipeServer>,
}

pub enum Stream {
    Server(NamedPipeServer),
    Client(NamedPipeClient),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_read(cx, buf),
            Self::Client(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_write(cx, buf),
            Self::Client(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_flush(cx),
            Self::Client(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_shutdown(cx),
            Self::Client(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn server(endpoint: &Endpoint, first: bool) -> Result<NamedPipeServer> {
    let security = Security::new(&User::current()?, false)?;
    let mut attributes = security.attributes();
    let attributes_ptr: *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES = &mut attributes;
    // Never use Tokio's default (inherited) named-pipe security descriptor.
    Ok(unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(&endpoint.pipe, attributes_ptr.cast())?
    })
}

fn listen_at(endpoint: Endpoint) -> Result<(Listener, InstanceLock)> {
    let security = Security::new(&User::current()?, false)?;
    let attributes = security.attributes();
    let name = wide(&endpoint.mutex)?;
    let handle = unsafe {
        SetLastError(0);
        CreateMutexW(&attributes, 0, name.as_ptr())
    };
    let error = unsafe { GetLastError() };
    let handle = owned(handle)?;
    ensure!(
        error != ERROR_ALREADY_EXISTS,
        "InputShare is already running"
    );
    let pipe = server(&endpoint, true).context("Could not create private InputShare pipe")?;
    Ok((
        Listener {
            endpoint,
            pending: Mutex::new(pipe),
        },
        InstanceLock { _handle: handle },
    ))
}

pub fn listen() -> Result<(Listener, InstanceLock)> {
    listen_at(Endpoint::current()?)
}

impl Listener {
    pub async fn accept(&self) -> Result<(Stream, ())> {
        let mut pending = self.pending.lock().await;
        pending.connect().await?;
        // Keep a listening instance alive before handing off the connected one,
        // so there is no gap in which another process can take over this name.
        let replacement = server(&self.endpoint, false)?;
        let connected = std::mem::replace(&mut *pending, replacement);
        Ok((Stream::Server(connected), ()))
    }
}

struct Revert;

impl Drop for Revert {
    fn drop(&mut self) {
        // Continuing on a Tokio thread with a client's token is never safe.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

// Named-pipe impersonation requires the client's first write.
pub fn authorize(stream: &Stream) -> Result<()> {
    authorize_as(stream, &User::current()?)
}

fn authorize_as(stream: &Stream, expected: &User) -> Result<()> {
    let actual = match stream {
        Stream::Server(pipe) => {
            let handle = pipe.as_raw_handle();
            let mut session = 0;
            check(unsafe { GetNamedPipeClientSessionId(handle, &mut session) })?;
            ensure!(session == expected.session, "Invalid IPC peer session");
            check(unsafe { ImpersonateNamedPipeClient(handle) })?;
            let _revert = Revert;
            let mut token = null_mut();
            check(unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) })?;
            User::from_token(owned(token)?.as_raw_handle())?
        }
        Stream::Client(pipe) => {
            let handle = pipe.as_raw_handle();
            let mut session = 0;
            let mut pid = 0;
            check(unsafe { GetNamedPipeServerSessionId(handle, &mut session) })?;
            ensure!(session == expected.session, "Invalid IPC server session");
            check(unsafe { GetNamedPipeServerProcessId(handle, &mut pid) })?;
            let process = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
            let mut token = null_mut();
            check(unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) })?;
            let user = User::from_token(owned(token)?.as_raw_handle())?;
            let mut confirmed = 0;
            check(unsafe { GetNamedPipeServerProcessId(handle, &mut confirmed) })?;
            ensure!(pid == confirmed, "IPC server changed");
            user
        }
    };
    ensure!(actual == *expected, "Invalid IPC peer user or session");
    Ok(())
}

pub fn sibling(program: &str) -> Result<PathBuf> {
    let stem = program.strip_suffix(".exe").unwrap_or(program);
    ensure!(
        !stem.is_empty()
            && stem
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
        "Expected a sibling executable name"
    );
    let path = env::current_exe()?.with_file_name(format!("{stem}.exe"));
    reject_reparse_points(path.parent().context("Missing executable directory")?)?;
    match path.symlink_metadata() {
        Ok(meta) => ensure!(
            meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Sibling executable must be a regular file"
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(path)
}

fn connect(endpoint: &Endpoint) -> io::Result<Stream> {
    ClientOptions::new()
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(OsStr::new(&endpoint.pipe))
        .map(Stream::Client)
}

fn start_agent() -> Result<()> {
    let path = wide(sibling("inputshare-agent")?)?;
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // No inherited handles. In particular a CLI running in a pipeline must
    // not leave the shell waiting for the background agent to close stdout.
    check(unsafe {
        CreateProcessW(
            path.as_ptr(),
            null_mut(),
            null(),
            null(),
            0,
            CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
            null(),
            null(),
            &startup,
            &mut process,
        )
    })
    .context("Build or install inputshare-agent alongside the client")?;
    drop(owned(process.hThread)?);
    drop(owned(process.hProcess)?);
    Ok(())
}

async fn open_at(endpoint: &Endpoint, start: bool) -> Result<Stream> {
    let mut started = false;
    for attempt in 0..100 {
        match connect(endpoint) {
            Ok(stream) => {
                authorize(&stream)?;
                return Ok(stream);
            }
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                if !start || !endpoint.auto_start {
                    return Err(error).context("InputShare agent is not running");
                }
                if !started {
                    start_agent()?;
                    started = true;
                }
            }
            Err(error) => return Err(error).context("Could not open private InputShare pipe"),
        }
        if attempt < 99 {
            sleep(Duration::from_millis(30)).await;
        }
    }
    bail!("Could not connect to inputshare-agent")
}

async fn subscribe_at(endpoint: &Endpoint) -> Result<Stream> {
    let mut stream = timeout(Duration::from_secs(8), open_at(endpoint, true)).await??;
    write(&mut stream, &Command::Watch).await?;
    Ok(stream)
}

pub async fn subscribe() -> Result<Stream> {
    subscribe_at(&Endpoint::current()?).await
}

async fn request_at(endpoint: &Endpoint, command: Command) -> Result<Snapshot> {
    timeout(Duration::from_secs(8), async {
        let mut stream =
            open_at(endpoint, !matches!(command, Command::Stop | Command::Quit)).await?;
        write(&mut stream, &command).await?;
        read::<Response>(&mut stream)
            .await?
            .map_err(anyhow::Error::msg)
    })
    .await?
}

pub async fn request(command: Command) -> Result<Snapshot> {
    request_at(&Endpoint::current()?, command).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn endpoint() -> Result<Endpoint> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Endpoint::for_user(
            &User::current()?,
            &format!(
                "test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
        )
    }

    #[tokio::test]
    async fn private_request_and_watch() -> Result<()> {
        timeout(Duration::from_secs(5), async {
            let endpoint = endpoint()?;
            let (listener, _lock) = listen_at(endpoint.clone())?;
            assert!(listen_at(endpoint.clone()).is_err());
            security::file_security(&*listener.pending.lock().await, &User::current()?, true)?;
            let task = tokio::spawn(async move {
                for watch in [false, true] {
                    let (mut stream, _) = listener.accept().await?;
                    let command: Command = read(&mut stream).await?;
                    authorize(&stream)?;
                    assert!(matches!(
                        (&command, watch),
                        (Command::Status, false) | (Command::Watch, true)
                    ));
                    for name in if watch {
                        vec!["initial", "changed"]
                    } else {
                        vec!["status"]
                    } {
                        let snapshot = Snapshot {
                            name: name.into(),
                            ..Snapshot::default()
                        };
                        write(&mut stream, &Response::Ok(snapshot)).await?;
                    }
                    let mut closed = [0];
                    match stream.read(&mut closed).await {
                        Ok(0) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                            ) => {}
                        result => bail!("Unexpected watch/request client close: {result:?}"),
                    }
                }
                Ok::<_, anyhow::Error>(())
            });
            assert_eq!(request_at(&endpoint, Command::Status).await?.name, "status");
            let mut stream = subscribe_at(&endpoint).await?;
            assert_eq!(
                read::<Response>(&mut stream).await?.unwrap().name,
                "initial"
            );
            assert_eq!(
                read::<Response>(&mut stream).await?.unwrap().name,
                "changed"
            );
            drop(stream);
            task.await??;
            drop(_lock);
            let (_listener, _lock) = listen_at(endpoint)?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn refuses_preexisting_pipe_and_wrong_session() -> Result<()> {
        let endpoint = endpoint()?;
        let _squatter = server(&endpoint, true)?;
        assert!(listen_at(endpoint.clone()).is_err());
        drop(_squatter);
        let (listener, _lock) = listen_at(endpoint.clone())?;
        let mut wrong = User::current()?;
        wrong.session = wrong.session.wrapping_add(1);
        assert_ne!(
            Endpoint::for_user(&wrong, "agent")?.pipe,
            Endpoint::current()?.pipe
        );
        // The peer token/session, not the user-supplied endpoint name, is checked.
        let mut stream = connect(&endpoint)?;
        assert!(authorize_as(&stream, &wrong).is_err());
        let wrong_user = User {
            sid: "S-1-0-0".into(),
            session: User::current()?.session,
        };
        assert!(authorize_as(&stream, &wrong_user).is_err());
        authorize(&stream)?;
        write(&mut stream, &Command::Status).await?;
        let (mut peer, _) = listener.accept().await?;
        let _: Command = read(&mut peer).await?;
        assert!(authorize_as(&peer, &wrong).is_err());
        assert!(authorize_as(&peer, &wrong_user).is_err());
        // A failed impersonated-token check must still restore the server token.
        authorize(&peer)?;
        assert!(sibling("../inputshare-helper").is_err());
        assert!(sibling(r"other\inputshare-helper").is_err());
        assert_eq!(
            sibling("inputshare-helper")?.extension(),
            Some(OsStr::new("exe"))
        );
        Ok(())
    }

    #[test]
    fn reparse_directories_are_rejected() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("target");
        let link = temp.path().join("link");
        std::fs::create_dir(&target)?;
        match std::os::windows::fs::symlink_dir(&target, &link) {
            Ok(()) => {}
            // Creating symlinks requires Developer Mode or the symlink privilege.
            Err(error) if error.raw_os_error() == Some(1314) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        assert!(private_directory(&link).is_err());
        assert!(private_directory(&link.join("state")).is_err());
        assert!(!target.join("state").exists());
        Ok(())
    }

    #[test]
    fn private_storage_is_restricted_and_bounded() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("private");
        private_directory(&path)?;
        let file = path.join("key");
        let mut output = create_private_file(&file)?;
        std::io::Write::write_all(&mut output, b"private")?;
        drop(output);
        assert_eq!(open_private_file(&file, 7)?.metadata()?.len(), 7);
        assert!(open_private_file(&file, 6).is_err());
        assert!(create_private_file(&file).is_err());
        Ok(())
    }
}
