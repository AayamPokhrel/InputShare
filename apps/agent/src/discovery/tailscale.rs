use crate::platform::boottime_ms;
use anyhow::{Context, Result, bail, ensure};
use inputshare_core::{display_name, normalize_ip};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

const MAX_TAILSCALE_JSON: usize = 2 * 1024 * 1024;
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const CACHE_TTL_MS: u64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderState {
    Ready,
    NotInstalled,
    SignedOut(String),
    Offline(String),
    Unsupported(String),
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderPeer {
    pub node_id: String,
    pub name: String,
    pub ips: Vec<IpAddr>,
    pub online: bool,
    pub relayed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSnapshot {
    pub state: ProviderState,
    pub local_node_id: Option<String>,
    pub local_ips: Vec<IpAddr>,
    pub peers: Vec<ProviderPeer>,
}

impl ProviderSnapshot {
    pub fn not_installed() -> Self {
        Self {
            state: ProviderState::NotInstalled,
            local_node_id: None,
            local_ips: Vec::new(),
            peers: Vec::new(),
        }
    }

    pub fn peer_by_id(&self, id: &str) -> Option<&ProviderPeer> {
        self.peers.iter().find(|p| p.node_id == id)
    }
}

#[derive(Debug, Deserialize)]
struct JsonStatus {
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "Self", default)]
    self_node: Option<JsonNode>,
    #[serde(rename = "Peer", default)]
    peers: HashMap<String, JsonNode>,
}

#[derive(Debug, Default, Deserialize)]
struct JsonNode {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "Online", default)]
    online: bool,
    #[serde(rename = "CurAddr", default)]
    cur_addr: String,
    #[serde(rename = "Relay", default)]
    relay: String,
}

fn clean_node_name(node: &JsonNode) -> String {
    let raw = if !node.host_name.trim().is_empty() {
        node.host_name.as_str()
    } else {
        node.dns_name
            .split('.')
            .next()
            .unwrap_or("Tailscale device")
    };
    display_name(raw, "Tailscale device")
}

fn parse_ips(raw: &[String]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for text in raw.iter().take(16) {
        if let Ok(ip) = text.trim().parse::<IpAddr>() {
            let ip = normalize_ip(ip);
            if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

pub fn parse_tailscale_status(bytes: &[u8]) -> Result<ProviderSnapshot> {
    ensure!(
        bytes.len() <= MAX_TAILSCALE_JSON,
        "Tailscale status response exceeded limit"
    );
    let parsed: JsonStatus =
        serde_json::from_slice(bytes).context("Unsupported Tailscale status format")?;
    let state_name = parsed.backend_state.trim();
    match state_name {
        "NeedsLogin" | "NoState" => {
            return Ok(ProviderSnapshot {
                state: ProviderState::SignedOut("Sign in to Tailscale on this computer".into()),
                local_node_id: None,
                local_ips: Vec::new(),
                peers: Vec::new(),
            });
        }
        "Stopped" | "Starting" => {
            return Ok(ProviderSnapshot {
                state: ProviderState::Offline(format!("Tailscale is {state_name}")),
                local_node_id: None,
                local_ips: Vec::new(),
                peers: Vec::new(),
            });
        }
        "Running" => {}
        "" => {
            bail!("Missing Tailscale backend state");
        }
        other => {
            return Ok(ProviderSnapshot {
                state: ProviderState::Offline(format!("Tailscale state: {other}")),
                local_node_id: None,
                local_ips: Vec::new(),
                peers: Vec::new(),
            });
        }
    }

    let local = parsed
        .self_node
        .context("Tailscale status missing local node")?;
    let local_id = local.id.trim().to_string();
    ensure!(
        !local_id.is_empty() && local_id.len() <= 128,
        "Invalid local Tailscale node ID"
    );
    let local_ips = parse_ips(&local.tailscale_ips);
    ensure!(!local_ips.is_empty(), "No local Tailscale IP addresses");

    let mut peers = Vec::new();
    for node in parsed.peers.into_values() {
        let id = node.id.trim().to_string();
        if id.is_empty() || id.len() > 128 || id == local_id {
            continue;
        }
        let ips = parse_ips(&node.tailscale_ips);
        if ips.is_empty() {
            continue;
        }
        let relayed = if !node.cur_addr.trim().is_empty() {
            Some(false)
        } else if !node.relay.trim().is_empty() {
            Some(true)
        } else {
            None
        };
        peers.push(ProviderPeer {
            node_id: id,
            name: clean_node_name(&node),
            ips,
            online: node.online,
            relayed,
        });
    }
    peers.sort_by(|a, b| a.name.cmp(&b.name).then(a.node_id.cmp(&b.node_id)));

    Ok(ProviderSnapshot {
        state: ProviderState::Ready,
        local_node_id: Some(local_id),
        local_ips,
        peers,
    })
}

#[cfg(target_os = "linux")]
fn safe_tailscale_path() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    for candidate in ["/usr/bin/tailscale", "/usr/local/bin/tailscale"] {
        let path = PathBuf::from(candidate);
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            continue;
        }
        let safe_ancestors = path.ancestors().skip(1).all(|anc| {
            anc.symlink_metadata()
                .is_ok_and(|m| !m.is_symlink() && m.uid() == 0 && (m.mode() & 0o022) == 0)
        });
        if safe_ancestors {
            return Some(path);
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn safe_tailscale_path() -> Option<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath,
    };

    for folder in [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86] {
        let mut raw = null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&folder, 0, null_mut(), &mut raw) };
        if hr != 0 || raw.is_null() {
            continue;
        }
        let mut len = 0usize;
        unsafe {
            while *raw.add(len) != 0 && len < 1024 {
                len += 1;
            }
        }
        let base = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) });
        unsafe { CoTaskMemFree(raw.cast()) };
        let path = PathBuf::from(base).join("Tailscale").join("tailscale.exe");
        if inputshare_ipc::reject_reparse_points(&path).is_err() {
            continue;
        }
        if let Ok(meta) = path.symlink_metadata()
            && meta.is_file()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        {
            return Some(path);
        }
    }
    None
}

async fn query_cli() -> ProviderSnapshot {
    let Some(exe) = safe_tailscale_path() else {
        return ProviderSnapshot::not_installed();
    };
    let mut cmd = Command::new(exe);
    cmd.args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ProviderSnapshot {
                state: ProviderState::Error(format!("Could not run Tailscale: {e}")),
                local_node_id: None,
                local_ips: Vec::new(),
                peers: Vec::new(),
            };
        }
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill().await;
        return ProviderSnapshot {
            state: ProviderState::Error("Missing Tailscale output".into()),
            local_node_id: None,
            local_ips: Vec::new(),
            peers: Vec::new(),
        };
    };

    let read_res = timeout(QUERY_TIMEOUT, async {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stdout.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_TAILSCALE_JSON {
                bail!("Tailscale status response exceeded 2 MiB limit");
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let status = child.wait().await?;
        Ok::<_, anyhow::Error>((status, buf))
    })
    .await;

    match read_res {
        Ok(Ok((status, buf))) => {
            if !status.success() && buf.is_empty() {
                return ProviderSnapshot {
                    state: ProviderState::Offline("Tailscale daemon is unavailable".into()),
                    local_node_id: None,
                    local_ips: Vec::new(),
                    peers: Vec::new(),
                };
            }
            match parse_tailscale_status(&buf) {
                Ok(snap) => snap,
                Err(e) => {
                    if !status.success() {
                        ProviderSnapshot {
                            state: ProviderState::Offline(format!(
                                "Tailscale unavailable (exit {})",
                                status.code().unwrap_or(-1)
                            )),
                            local_node_id: None,
                            local_ips: Vec::new(),
                            peers: Vec::new(),
                        }
                    } else {
                        ProviderSnapshot {
                            state: ProviderState::Unsupported(format!("{e:#}")),
                            local_node_id: None,
                            local_ips: Vec::new(),
                            peers: Vec::new(),
                        }
                    }
                }
            }
        }
        Ok(Err(e)) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            ProviderSnapshot {
                state: ProviderState::Error(format!("{e:#}")),
                local_node_id: None,
                local_ips: Vec::new(),
                peers: Vec::new(),
            }
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            ProviderSnapshot {
                state: ProviderState::Error("Tailscale status check timed out".into()),
                local_node_id: None,
                local_ips: Vec::new(),
                peers: Vec::new(),
            }
        }
    }
}

pub enum TailscaleProvider {
    Cli {
        cache: Arc<Mutex<Option<(u64, ProviderSnapshot)>>>,
        in_flight: Arc<tokio::sync::Mutex<()>>,
    },
    #[cfg(test)]
    Fake(Arc<Mutex<ProviderSnapshot>>),
}

impl TailscaleProvider {
    pub fn new() -> Self {
        Self::Cli {
            cache: Arc::new(Mutex::new(None)),
            in_flight: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    #[cfg(test)]
    pub fn fake(snapshot: ProviderSnapshot) -> (Self, Arc<Mutex<ProviderSnapshot>>) {
        let cell = Arc::new(Mutex::new(snapshot));
        (Self::Fake(cell.clone()), cell)
    }

    pub fn cached(&self) -> Option<ProviderSnapshot> {
        match self {
            Self::Cli { cache, .. } => {
                let guard = cache.lock().unwrap();
                let (at, snap) = guard.as_ref()?;
                if boottime_ms().saturating_sub(*at) < CACHE_TTL_MS {
                    Some(snap.clone())
                } else {
                    None
                }
            }
            #[cfg(test)]
            Self::Fake(cell) => Some(cell.lock().unwrap().clone()),
        }
    }

    pub fn invalidate(&self) {
        #[allow(irrefutable_let_patterns)]
        if let Self::Cli { cache, .. } = self {
            *cache.lock().unwrap() = None;
        }
    }

    pub async fn query(&self, force: bool) -> ProviderSnapshot {
        match self {
            Self::Cli { cache, in_flight } => {
                if !force && let Some(hit) = self.cached() {
                    return hit;
                }
                let _guard = in_flight.lock().await;
                if !force && let Some(hit) = self.cached() {
                    return hit;
                }
                let snap = query_cli().await;
                *cache.lock().unwrap() = Some((boottime_ms(), snap.clone()));
                snap
            }
            #[cfg(test)]
            Self::Fake(cell) => cell.lock().unwrap().clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tailscale_json_and_ignores_allowed_ips() {
        let sample = br#"{
            "BackendState": "Running",
            "Self": {
                "ID": "node-self-1",
                "HostName": "archbook",
                "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::10"],
                "AllowedIPs": ["10.0.0.0/8"]
            },
            "Peer": {
                "nodekey:differentkey": {
                    "ID": "node-peer-2",
                    "HostName": "legion-win",
                    "DNSName": "legion-win.tailnet.ts.net.",
                    "TailscaleIPs": ["100.64.0.22"],
                    "AllowedIPs": ["192.168.50.0/24", "0.0.0.0/0"],
                    "Online": true,
                    "CurAddr": "203.0.113.5:41641"
                }
            }
        }"#;
        let snap = parse_tailscale_status(sample).unwrap();
        assert_eq!(snap.state, ProviderState::Ready);
        assert_eq!(snap.local_node_id.as_deref(), Some("node-self-1"));
        assert_eq!(snap.peers.len(), 1);
        assert_eq!(snap.peers[0].node_id, "node-peer-2");
        assert_eq!(
            snap.peers[0].ips,
            vec!["100.64.0.22".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(snap.peers[0].relayed, Some(false));
    }

    #[test]
    fn handles_signed_out_and_oversized_or_malformed_json() {
        let signed_out = br#"{"BackendState":"NeedsLogin"}"#;
        let snap = parse_tailscale_status(signed_out).unwrap();
        assert!(matches!(snap.state, ProviderState::SignedOut(_)));
        assert!(parse_tailscale_status(br#"{"BackendState":"Running"}"#).is_err());
        assert!(parse_tailscale_status(b"not-json").is_err());
        let big = vec![b' '; MAX_TAILSCALE_JSON + 1];
        assert!(parse_tailscale_status(&big).is_err());
    }
}
