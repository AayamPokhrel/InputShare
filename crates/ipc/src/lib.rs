use anyhow::{Result, ensure};
use inputshare_core::{Device, DeviceId, DeviceKind, Input, Layout, Route, Row, Side};
use inputshare_protocol::{MAX_PACKET, decode, frame};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::*;

pub use inputshare_protocol::PORT;

/// Local user actions. No input injection or file paths on this socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Command {
    Status,
    Watch,
    Pair {
        addr: SocketAddr,
        listen: bool,
    },
    Trust(String),
    Forget,
    Unlock,
    Share(DeviceId, bool),
    Listen(SocketAddr),
    Connect(SocketAddr),
    Route {
        host: Side,
        route: Route,
        target: Side,
    },
    Stop,
    Quit,
    Configure(Preferences),
    SetLayout(Layout),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preferences {
    pub name: String,
    pub theme: Theme,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    #[default]
    Starting,
    Idle,
    Pairing,
    Verify,
    Unlocking,
    Unlocked,
    Listening,
    Connecting,
    Connected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub state: State,
    pub name: String,
    pub preferences: Preferences,
    pub identity: String,
    pub paired: Option<String>,
    pub candidate: Option<String>,
    pub peer: Option<String>,
    pub rows: Vec<Row>,
    pub notice: String,
    pub layout: Layout,
    pub handoff: String,
}

pub type Response = Result<Snapshot, String>;

/// Private helper pipe messages. An armed helper is single-use.
#[derive(Serialize, Deserialize)]
pub enum Action {
    Arm,
    Renew(u64),
    Prepare(Route, DeviceKind),
    Grab(Route),
    Release(Route),
    Remove(Route),
    Inject(Route, Vec<Input>),
    Stop,
    GrabGroup(Vec<Route>),
    WarmOutputs { pointer: bool, keyboard: bool },
}

#[derive(Serialize, Deserialize)]
pub enum Event {
    Inventory(Vec<Device>),
    Armed,
    Pulse(u64),
    Prepared(Route),
    Grabbed(Route),
    Released(Route),
    Busy(Route),
    Report(Route, Vec<Input>),
    Stopped(String),
    GroupBusy(DeviceKind),
}

pub fn read_sync<T: DeserializeOwned>(input: &mut impl Read) -> io::Result<T> {
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let n = u32::from_be_bytes(size) as usize;
    if n > MAX_PACKET {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut small = [0; 1024];
    let mut large;
    let bytes = if n <= small.len() {
        &mut small[..n]
    } else {
        large = vec![0; n];
        &mut large[..]
    };
    input.read_exact(bytes)?;
    decode(bytes).map_err(io::Error::other)
}

pub fn write_sync(output: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let mut buffer = [0; 1024];
    let data = frame(value, &mut buffer).map_err(io::Error::other)?;
    output.write_all(&data)?;
    output.flush()
}

pub async fn read<T: DeserializeOwned>(input: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let n = input.read_u32().await? as usize;
    ensure!(n <= MAX_PACKET, "IPC message too long");
    let mut small = [0; 1024];
    let mut large;
    let bytes = if n <= small.len() {
        &mut small[..n]
    } else {
        large = vec![0; n];
        &mut large[..]
    };
    input.read_exact(bytes).await?;
    decode(bytes)
}

pub async fn write(output: &mut (impl AsyncWrite + Unpin), value: &impl Serialize) -> Result<()> {
    let mut buffer = [0; 1024];
    let data = frame(value, &mut buffer)?;
    output.write_all(&data).await?;
    output.flush().await?;
    Ok(())
}

pub fn address(text: &str) -> Result<SocketAddr> {
    let text = text.trim();
    if let Ok(a) = text.parse() {
        return Ok(a);
    }
    Ok(SocketAddr::new(
        text.parse()
            .map_err(|_| anyhow::anyhow!("Enter an IP address, optionally with a port"))?,
        PORT,
    ))
}

pub fn row_id(row: &Row) -> String {
    format!(
        "{}{}",
        if row.host == Side::Local { 'L' } else { 'R' },
        row.device.id
    )
}

pub fn row_label(row: &Row) -> &'static str {
    use inputshare_core::{Access, Stage};
    match row.stage {
        Stage::Private => match row.device.access {
            Access::Restricted => "Locked",
            Access::Unsupported => "Local only",
            Access::Unconfirmed => "Interface",
            Access::Available => "Private",
        },
        Stage::Home => "Shared",
        Stage::Preparing | Stage::Ready => "Switching",
        Stage::Forwarding => "Forwarding",
        Stage::Returning => "Returning",
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn pipe_frames_are_interoperable() {
        let mut buf = vec![];
        write_sync(&mut buf, &Action::Renew(7)).unwrap();
        assert!(matches!(read(&mut &buf[..]).await, Ok(Action::Renew(7))));
        buf.clear();
        write(&mut buf, &Command::Stop).await.unwrap();
        assert!(matches!(read_sync(&mut &buf[..]), Ok(Command::Stop)));
        assert!(read_sync::<Action>(&mut &[255; 4][..]).is_err());
    }
}
