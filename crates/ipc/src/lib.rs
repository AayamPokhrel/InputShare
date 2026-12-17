use anyhow::{Result, ensure};
use inputshare_core::{
    ConnectivityState, Device, DeviceId, DeviceKind, DisconnectCause, Input, InputState, Layout,
    NetworkScope, Route, Row, Side, TransportPath,
};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSummary {
    pub id: String,
    pub name: String,
    pub source: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedOverlayInfo {
    pub local_node_id: String,
    pub peer_node_id: String,
    pub peer_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOverlayLink {
    pub local_node_id: String,
    pub peer_node_id: String,
    pub peer_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub can_start: bool,
    pub can_retry: bool,
    pub can_resume_input: bool,
    pub can_stop: bool,
    pub can_switch_to_local: bool,
    pub can_pair_tailscale: bool,
    pub can_link_tailscale: bool,
    pub can_unlink_tailscale: bool,
}

/// Local user actions. No input injection or file paths on this socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Command {
    Status,
    Watch,
    Pair {
        addr: SocketAddr,
        listen: bool,
    },
    PairDiscover(bool),
    PairSelect(String),
    PairTailscale {
        node_id: String,
        listen: bool,
    },
    CancelPair,
    Trust(String),
    Forget,
    Unlock,
    Start,
    RetryNow,
    ResumeInput {
        device_ids: Vec<DeviceId>,
        allow_receive: bool,
        remember_for_login: bool,
        allow_internet_input: bool,
    },
    SetScope(NetworkScope),
    SetAutoReconnect(bool),
    SwitchToLocal,
    LinkTailscale(bool),
    UnlinkTailscale,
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
    Authenticated,
    Connected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputRequest {
    pub device_count: usize,
    pub allow_receive: bool,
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
    pub strong_keys: Vec<DeviceId>,
    pub notice: String,
    pub layout: Layout,
    pub handoff: String,
    pub connectivity: ConnectivityState,
    pub path: TransportPath,
    pub input_state: InputState,
    pub scope: NetworkScope,
    pub auto_reconnect: bool,
    pub paused: bool,
    pub resume_for_login: bool,
    pub allow_receive: bool,
    pub allow_internet_input: bool,
    pub retry_in_secs: Option<u64>,
    pub disconnect_cause: Option<DisconnectCause>,
    pub release_unconfirmed: bool,
    pub needs_review: Vec<String>,
    pub provider_status: String,
    pub provider_available: bool,
    pub linked_overlay: Option<LinkedOverlayInfo>,
    pub pending_overlay_link: Option<PendingOverlayLink>,
    pub pair_candidates: Vec<CandidateSummary>,
    pub tailscale_peers: Vec<CandidateSummary>,
    pub lan_available_to_switch: bool,
    pub pair_remaining_secs: Option<u64>,
    pub settings_warning: Option<String>,
    pub capabilities: Capabilities,
    pub input_request: Option<InputRequest>,
}

impl Snapshot {
    pub fn has_shared_devices(&self) -> bool {
        self.rows
            .iter()
            .any(|row| row.stage != inputshare_core::Stage::Private)
    }
}

pub type Response = Result<Snapshot, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelperStopCause {
    Orderly,
    EmergencyStop,
    DesktopUnavailable,
    PeerTimeout,
    DeviceRemoved,
    PermissionDenied,
    ReleasePending,
    Fault,
}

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
    KeyQuality(Vec<(DeviceId, bool)>),
    Armed,
    Pulse(u64),
    Prepared(Route),
    Grabbed(Route),
    Released(Route),
    Busy(Route),
    Report(Route, Vec<Input>),
    Stopped {
        cause: HelperStopCause,
        released: bool,
        detail: String,
    },
    GroupBusy(DeviceKind),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisorInit {
    pub approved_devices: Vec<([u8; 16], DeviceKind)>,
    pub allow_receive: bool,
}

#[derive(Serialize, Deserialize)]
pub enum SupervisorAction {
    SpawnWorker,
    StopWorker,
    Action(Action),
    Shutdown,
}

#[derive(Serialize, Deserialize)]
pub enum SupervisorEvent {
    Ready,
    WorkerStarted,
    Event(Event),
    WorkerExited {
        confirmed: bool,
        cause: HelperStopCause,
        detail: String,
    },
    Shutdown {
        detail: String,
    },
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
