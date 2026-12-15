use anyhow::{Context, Result, ensure};
use inputshare_ipc::private_directory;
use inputshare_transport::Identity;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct Store {
    path: PathBuf,
    pub identity: Arc<Identity>,
    pub pin: Option<Vec<u8>>,
}

fn save(path: &Path, data: &[u8]) -> Result<()> {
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

impl Store {
    pub fn open() -> Result<Self> {
        let base = env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .context("No user state directory")?;
        Self::at(base.join("inputshare"))
    }

    pub fn at(path: PathBuf) -> Result<Self> {
        private_directory(&path)?;
        let file = path.join("identity");
        let identity = if file.try_exists()? {
            let meta = fs::symlink_metadata(&file)?;
            ensure!(
                meta.is_file() && meta.mode() & 0o077 == 0 && meta.len() <= 8192,
                "Identity must be a private file"
            );
            let data = fs::read(&file)?;
            let (cert, secret): (Vec<u8>, Vec<u8>) = inputshare_protocol::decode(&data)?;
            Identity::load(cert, secret)?
        } else {
            let identity = Identity::generate()?;
            save(
                &file,
                &inputshare_protocol::encode(&(&identity.cert, identity.secret()))?,
            )?;
            identity
        };
        let pin = match fs::read(path.join("peer.der")) {
            Ok(pin) => Some(pin),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path,
            identity: Arc::new(identity),
            pin,
        })
    }

    pub fn trust(&mut self, cert: Vec<u8>) -> Result<()> {
        ensure!(self.pin.is_none(), "Forget the existing peer first");
        save(&self.path.join("peer.der"), &cert)?;
        self.pin = Some(cert);
        Ok(())
    }

    pub fn forget(&mut self) -> Result<()> {
        if self.pin.is_some() {
            fs::remove_file(self.path.join("peer.der"))?;
            self.pin = None;
        }
        Ok(())
    }
}
