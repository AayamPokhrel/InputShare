use anyhow::{Context, Result, ensure};
use inputshare_core::{Layout, NetworkScope, display_name};
use inputshare_ipc::{Preferences, private_directory};
use inputshare_transport::{Identity, fingerprint, fingerprint_bytes};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::{env, fs, path::PathBuf, sync::Arc};

#[cfg(target_os = "windows")]
#[path = "identity_windows.rs"]
mod windows;
#[cfg(target_os = "windows")]
use windows::{load, protect, save, unprotect};

pub const CONNECTION_SCHEMA_VERSION: u32 = 1;
const MAX_NODE_ID_LEN: usize = 128;
const MAX_PEER_NAME_LEN: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayBinding {
    pub peer_fingerprint: [u8; 32],
    pub local_node_id: String,
    pub peer_node_id: String,
    pub peer_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSettings {
    pub version: u32,
    pub peer_fingerprint: Option<[u8; 32]>,
    pub peer_name: Option<String>,
    pub scope: NetworkScope,
    pub auto_reconnect: bool,
    pub paused: bool,
    pub overlay: Option<OverlayBinding>,
}

impl Default for ConnectionSettings {
    fn default() -> Self {
        Self {
            version: CONNECTION_SCHEMA_VERSION,
            peer_fingerprint: None,
            peer_name: None,
            scope: NetworkScope::LanOnly,
            auto_reconnect: false,
            paused: false,
            overlay: None,
        }
    }
}

fn valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_NODE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_control())
}

fn valid_peer_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= MAX_PEER_NAME_LEN && name == display_name(name, "")
}

fn validate_connection(cfg: &ConnectionSettings, pin: Option<&[u8]>) -> Result<()> {
    ensure!(
        cfg.version == CONNECTION_SCHEMA_VERSION,
        "Unsupported connection settings version"
    );
    let expected = pin.map(fingerprint_bytes);
    match expected {
        None => {
            ensure!(
                cfg.peer_fingerprint.is_none()
                    && cfg.peer_name.is_none()
                    && cfg.overlay.is_none()
                    && !cfg.auto_reconnect,
                "Peer settings present without a paired computer"
            );
        }
        Some(digest) => {
            ensure!(
                cfg.peer_fingerprint.is_none_or(|fp| fp == digest),
                "Connection settings do not match the paired computer"
            );
            if let Some(name) = &cfg.peer_name {
                ensure!(valid_peer_name(name), "Invalid saved peer name");
            }
            if let Some(overlay) = &cfg.overlay {
                ensure!(
                    overlay.peer_fingerprint == digest
                        && valid_node_id(&overlay.local_node_id)
                        && valid_node_id(&overlay.peer_node_id)
                        && valid_peer_name(&overlay.peer_name),
                    "Invalid overlay binding"
                );
            }
        }
    }
    Ok(())
}

pub struct Store {
    path: PathBuf,
    pub identity: Arc<Identity>,
    pub pin: Option<Vec<u8>>,
    pub preferences: Preferences,
    pub layout: Layout,
    pub connection: ConnectionSettings,
    pub settings_warning: Option<String>,
}

#[cfg(target_os = "linux")]
fn save(path: &Path, data: &[u8]) -> Result<()> {
    ensure!(data.len() <= 8192, "Private file is too large");
    let tmp = path.with_extension("tmp");
    if tmp.exists() {
        fs::remove_file(&tmp)?;
    }
    let mut f = fs::OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(tmp, path)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn load(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        meta.is_file() && meta.mode() & 0o077 == 0 && meta.len() <= 8192,
        "Identity must be a private file"
    );
    let mut data = Vec::new();
    fs::File::open(path)?.take(8193).read_to_end(&mut data)?;
    ensure!(data.len() <= 8192, "Private file is too large");
    Ok(Some(data))
}

#[cfg(target_os = "linux")]
fn protect(secret: &[u8]) -> Result<Vec<u8>> {
    Ok(secret.to_vec())
}

#[cfg(target_os = "linux")]
fn unprotect(secret: Vec<u8>) -> Result<Vec<u8>> {
    Ok(secret)
}

impl Store {
    pub fn open() -> Result<Self> {
        #[cfg(target_os = "windows")]
        let base = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .context("LOCALAPPDATA is missing")?;
        #[cfg(target_os = "linux")]
        let base = env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .context("No user state directory")?;
        Self::at(base.join("inputshare"))
    }

    pub fn at(path: PathBuf) -> Result<Self> {
        private_directory(&path)?;
        let file = path.join("identity");
        let identity = if let Some(data) = load(&file)? {
            let (cert, secret): (Vec<u8>, Vec<u8>) = inputshare_protocol::decode(&data)?;
            Identity::load(cert, unprotect(secret)?)?
        } else {
            let identity = Identity::generate()?;
            save(
                &file,
                &inputshare_protocol::encode(&(&identity.cert, protect(identity.secret())?))?,
            )?;
            identity
        };
        let pin = load(&path.join("peer.der"))?;
        let preferences = load(&path.join("preferences"))?
            .map(|data| inputshare_protocol::decode(&data))
            .transpose()?
            .unwrap_or_default();
        let mut layout = Layout::default();
        if let Some(cert) = &pin
            && let Some(data) = load(&path.join("handoff"))?
        {
            let (peer, saved): (String, Layout) = inputshare_protocol::decode(&data)?;
            if peer == fingerprint(cert) && saved.valid() {
                layout = saved;
            }
        }
        let mut settings_warning = None;
        let connection = match load(&path.join("connection-v1")) {
            Ok(None) => ConnectionSettings {
                peer_fingerprint: pin.as_deref().map(fingerprint_bytes),
                ..ConnectionSettings::default()
            },
            Ok(Some(data)) => match inputshare_protocol::decode::<ConnectionSettings>(&data)
                .and_then(|cfg| {
                    validate_connection(&cfg, pin.as_deref())?;
                    Ok(cfg)
                }) {
                Ok(mut cfg) => {
                    if cfg.peer_fingerprint.is_none() {
                        cfg.peer_fingerprint = pin.as_deref().map(fingerprint_bytes);
                    }
                    cfg
                }
                Err(err) => {
                    settings_warning = Some(format!(
                        "Saved connection settings ignored ({err:#}); automatic reconnect disabled."
                    ));
                    ConnectionSettings {
                        peer_fingerprint: pin.as_deref().map(fingerprint_bytes),
                        scope: NetworkScope::LanOnly,
                        auto_reconnect: false,
                        paused: pin.is_some(),
                        ..ConnectionSettings::default()
                    }
                }
            },
            Err(err) => {
                settings_warning = Some(format!(
                    "Could not read connection settings ({err:#}); automatic reconnect disabled."
                ));
                ConnectionSettings {
                    peer_fingerprint: pin.as_deref().map(fingerprint_bytes),
                    scope: NetworkScope::LanOnly,
                    auto_reconnect: false,
                    paused: pin.is_some(),
                    ..ConnectionSettings::default()
                }
            }
        };
        Ok(Self {
            path,
            layout,
            identity: Arc::new(identity),
            pin,
            preferences,
            connection,
            settings_warning,
        })
    }

    pub fn configure(&mut self, mut preferences: Preferences) -> Result<()> {
        preferences.name = preferences.name.trim().to_owned();
        ensure!(
            preferences.name == display_name(&preferences.name, "")
                && preferences.name.chars().count() <= 48,
            "Use up to 48 printable characters for the computer name"
        );
        save(
            &self.path.join("preferences"),
            &inputshare_protocol::encode(&preferences)?,
        )?;
        self.preferences = preferences;
        Ok(())
    }

    pub fn save_connection(&mut self, mut connection: ConnectionSettings) -> Result<()> {
        connection.version = CONNECTION_SCHEMA_VERSION;
        connection.peer_fingerprint = self.pin.as_deref().map(fingerprint_bytes);
        if let Some(name) = connection.peer_name.take() {
            let sanitized = display_name(&name, "");
            if !sanitized.is_empty() {
                connection.peer_name = Some(sanitized);
            }
        }
        validate_connection(&connection, self.pin.as_deref())?;
        save(
            &self.path.join("connection-v1"),
            &inputshare_protocol::encode(&connection)?,
        )?;
        self.connection = connection;
        self.settings_warning = None;
        Ok(())
    }

    pub fn trust(&mut self, cert: Vec<u8>) -> Result<()> {
        ensure!(self.pin.is_none(), "Forget the existing peer first");
        let digest = fingerprint_bytes(&cert);
        save(&self.path.join("peer.der"), &cert)?;
        self.pin = Some(cert);
        let mut next = self.connection.clone();
        next.peer_fingerprint = Some(digest);
        next.peer_name = None;
        next.overlay = None;
        next.paused = false;
        self.save_connection(next)?;
        Ok(())
    }

    pub fn save_layout(&mut self, layout: Layout) -> Result<()> {
        let peer = self.pin.as_deref().context("Pair a computer first")?;
        save(
            &self.path.join("handoff"),
            &inputshare_protocol::encode(&(fingerprint(peer), &layout))?,
        )?;
        self.layout = layout;
        Ok(())
    }

    pub fn forget(&mut self) -> Result<()> {
        // Invalidate in-memory trust and peer-bound state BEFORE any file operation
        // so a failed deletion cannot leave the previous peer trusted.
        let had_pin = self.pin.take().is_some();
        self.layout = Layout::default();
        self.connection.peer_fingerprint = None;
        self.connection.peer_name = None;
        self.connection.overlay = None;
        self.connection.auto_reconnect = false;
        self.connection.paused = false;
        self.settings_warning = None;

        if had_pin {
            let handoff_file = self.path.join("handoff");
            if load(&handoff_file)?.is_some() {
                fs::remove_file(handoff_file)?;
            }
            let peer_file = self.path.join("peer.der");
            #[cfg(target_os = "windows")]
            let _ = load(&peer_file)?;
            if load(&peer_file)?.is_some() {
                fs::remove_file(peer_file)?;
            }
        }
        let conn_file = self.path.join("connection-v1");
        if load(&conn_file)?.is_some() {
            let clean = self.connection.clone();
            save(&conn_file, &inputshare_protocol::encode(&clean)?)?;
        }
        Ok(())
    }
}
