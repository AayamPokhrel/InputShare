use inputshare_core::NetworkSnapshot;
#[cfg(test)]
use tokio::sync::mpsc;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesktopStatus {
    pub active_unlocked: bool,
    pub sleeping: bool,
    pub locked: bool,
    pub display_off: bool,
    pub can_receive: bool,
    pub session_key: String,
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformEvent {
    Session(DesktopStatus),
    PrepareForSleep(bool),
    DisplayPower(bool),
    NetworkChanged,
}

pub fn boottime_ms() -> u64 {
    #[cfg(target_os = "linux")]
    {
        linux::boottime_ms()
    }
    #[cfg(target_os = "windows")]
    {
        windows::boottime_ms()
    }
}

pub enum PlatformWatcher {
    #[cfg(target_os = "linux")]
    Os(linux::Watcher),
    #[cfg(target_os = "windows")]
    Os(windows::Watcher),
    #[cfg(test)]
    Simulated {
        events: mpsc::Receiver<PlatformEvent>,
        desktop: std::sync::Arc<std::sync::Mutex<DesktopStatus>>,
        network: std::sync::Arc<std::sync::Mutex<NetworkSnapshot>>,
    },
}

#[cfg(test)]
pub type SimulatedPlatform = (
    PlatformWatcher,
    mpsc::Sender<PlatformEvent>,
    std::sync::Arc<std::sync::Mutex<DesktopStatus>>,
    std::sync::Arc<std::sync::Mutex<NetworkSnapshot>>,
);

impl PlatformWatcher {
    pub async fn start() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Os(linux::Watcher::start().await)
        }
        #[cfg(target_os = "windows")]
        {
            Self::Os(windows::Watcher::start())
        }
    }

    pub async fn next(&mut self) -> PlatformEvent {
        match self {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Os(w) => w.next().await,
            #[cfg(test)]
            Self::Simulated { events, .. } => match events.recv().await {
                Some(ev) => ev,
                None => std::future::pending().await,
            },
        }
    }

    pub fn desktop_status(&self) -> DesktopStatus {
        match self {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Os(w) => w.desktop_status(),
            #[cfg(test)]
            Self::Simulated { desktop, .. } => desktop.lock().unwrap().clone(),
        }
    }

    pub async fn refresh_desktop(&mut self) -> DesktopStatus {
        match self {
            #[cfg(target_os = "linux")]
            Self::Os(w) => w.refresh_desktop().await,
            #[cfg(target_os = "windows")]
            Self::Os(w) => w.refresh_desktop(),
            #[cfg(test)]
            Self::Simulated { desktop, .. } => desktop.lock().unwrap().clone(),
        }
    }

    pub fn network_snapshot(&self) -> NetworkSnapshot {
        match self {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Os(w) => w.network_snapshot(),
            #[cfg(test)]
            Self::Simulated { network, .. } => network.lock().unwrap().clone(),
        }
    }

    #[cfg(test)]
    pub fn simulated(
        initial_desktop: DesktopStatus,
        initial_network: NetworkSnapshot,
    ) -> SimulatedPlatform {
        let (tx, events) = mpsc::channel(32);
        let desktop = std::sync::Arc::new(std::sync::Mutex::new(initial_desktop));
        let network = std::sync::Arc::new(std::sync::Mutex::new(initial_network));
        (
            Self::Simulated {
                events,
                desktop: desktop.clone(),
                network: network.clone(),
            },
            tx,
            desktop,
            network,
        )
    }
}
