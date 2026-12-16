use anyhow::{Context, Result, ensure};
use inputshare_core::Layout;
use inputshare_ipc::{Preferences, private_directory};
use inputshare_transport::Identity;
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

pub struct Store {
    path: PathBuf,
    pub identity: Arc<Identity>,
    pub pin: Option<Vec<u8>>,
    pub preferences: Preferences,
    pub layout: Layout,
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
            if peer == inputshare_transport::fingerprint(cert) && saved.valid() {
                layout = saved;
            }
        }
        Ok(Self {
            path,
            layout,
            identity: Arc::new(identity),
            pin,
            preferences,
        })
    }

    pub fn configure(&mut self, mut preferences: Preferences) -> Result<()> {
        preferences.name = preferences.name.trim().to_owned();
        ensure!(
            preferences.name == inputshare_core::display_name(&preferences.name, "")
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

    pub fn trust(&mut self, cert: Vec<u8>) -> Result<()> {
        ensure!(self.pin.is_none(), "Forget the existing peer first");
        save(&self.path.join("peer.der"), &cert)?;
        self.pin = Some(cert);
        Ok(())
    }

    pub fn save_layout(&mut self, layout: Layout) -> Result<()> {
        let peer = self.pin.as_deref().context("Pair a computer first")?;
        save(
            &self.path.join("handoff"),
            &inputshare_protocol::encode(&(inputshare_transport::fingerprint(peer), &layout))?,
        )?;
        self.layout = layout;
        Ok(())
    }

    pub fn forget(&mut self) -> Result<()> {
        if self.pin.is_some() {
            let file = self.path.join("handoff");
            if load(&file)?.is_some() {
                fs::remove_file(file)?;
            }
            self.layout = Layout::default();
            #[cfg(target_os = "windows")]
            let _ = load(&self.path.join("peer.der"))?;
            fs::remove_file(self.path.join("peer.der"))?;
            self.pin = None;
        }
        Ok(())
    }
}
