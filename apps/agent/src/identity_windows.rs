use anyhow::{Context, Result, ensure};
use inputshare_ipc::{create_private_file, open_private_file, reject_reparse_points};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

const LIMIT: u64 = 8192;

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    }
}

fn crypt(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    ensure!(
        !data.is_empty() && data.len() <= LIMIT as usize,
        "Invalid private key size"
    );
    let input = blob(data);
    // A stable purpose binding, not a password. No machine-wide DPAPI flag.
    let entropy = blob(b"InputShare private identity v1");
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                null(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    ensure!(
        ok != 0,
        "DPAPI {} failed: {}",
        if protect { "protection" } else { "decryption" },
        io::Error::last_os_error()
    );
    struct Allocation(CRYPT_INTEGER_BLOB);
    impl Drop for Allocation {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
                unsafe {
                    std::ptr::write_bytes(self.0.pbData, 0, self.0.cbData as usize);
                    LocalFree(self.0.pbData.cast());
                }
            }
        }
    }
    let output = Allocation(output);
    ensure!(
        !output.0.pbData.is_null() && output.0.cbData as u64 <= LIMIT,
        "Invalid DPAPI output size"
    );
    Ok(unsafe { std::slice::from_raw_parts(output.0.pbData, output.0.cbData as usize) }.to_vec())
}

pub(super) fn protect(secret: &[u8]) -> Result<Vec<u8>> {
    crypt(secret, true)
}

pub(super) fn unprotect(secret: Vec<u8>) -> Result<Vec<u8>> {
    crypt(&secret, false)
}

pub(super) fn load(path: &Path) -> Result<Option<Vec<u8>>> {
    let file = match open_private_file(path, LIMIT) {
        Ok(file) => file,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let mut data = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= LIMIT as usize, "Private file is too large");
    Ok(Some(data))
}

fn wide(text: &OsStr) -> Result<Vec<u16>> {
    let mut text: Vec<_> = text.encode_wide().collect();
    ensure!(!text.contains(&0), "NUL in storage path");
    text.push(0);
    Ok(text)
}

pub(super) fn save(path: &Path, data: &[u8]) -> Result<()> {
    ensure!(data.len() <= LIMIT as usize, "Private file is too large");
    let parent = path.parent().context("Missing state directory")?;
    reject_reparse_points(parent)?;
    // Validate an existing destination rather than following a link or replacing
    // another user's file. MoveFileEx replaces it without a delete/rename gap.
    let _ = load(path)?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let tmp = parent.join(format!(
        ".inputshare-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = create_private_file(&tmp)?;
    struct Temporary(std::path::PathBuf);
    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _temporary = Temporary(tmp.clone());
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    reject_reparse_points(&tmp)?;
    let source = wide(tmp.as_os_str())?;
    let destination = wide(path.as_os_str())?;
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("Could not atomically save user state");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Store;

    #[test]
    fn dpapi_identity_and_peer_persist_privately() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("state");
        let mut store = Store::at(path.clone())?;
        let secret = store.identity.secret().to_vec();
        let data = load(&path.join("identity"))?.unwrap();
        let (cert, protected): (Vec<u8>, Vec<u8>) = inputshare_protocol::decode(&data)?;
        assert_eq!(cert, store.identity.cert);
        assert_ne!(protected, secret);
        assert_eq!(unprotect(protected.clone())?, secret);
        assert!(!data.windows(secret.len()).any(|window| window == secret));
        let mut corrupt = protected;
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x80;
        assert!(unprotect(corrupt).is_err());
        store.trust(cert.clone())?;
        let restored = Store::at(path.clone())?;
        assert_eq!(restored.identity.cert, cert);
        assert_eq!(restored.identity.secret(), secret);
        assert_eq!(restored.pin, Some(cert));
        drop(restored);
        store.forget()?;
        assert!(Store::at(path)?.pin.is_none());
        Ok(())
    }

    #[test]
    fn atomic_replace_and_limits() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("state");
        inputshare_ipc::private_directory(&path)?;
        let file = path.join("key");
        save(&file, b"first")?;
        save(&file, b"replacement")?;
        assert_eq!(load(&file)?.unwrap(), b"replacement");
        assert!(save(&file, &[0; 8193]).is_err());
        let mut oversized = create_private_file(&path.join("peer.der"))?;
        oversized.write_all(&[0; 8193])?;
        drop(oversized);
        assert!(Store::at(path.clone()).is_err());
        assert!(fs::read_dir(path)?.all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
        Ok(())
    }

    #[test]
    fn refuses_unprotected_or_linked_state() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("state");
        inputshare_ipc::private_directory(&path)?;
        fs::write(path.join("identity"), b"unprotected")?;
        assert!(Store::at(path.clone()).is_err());
        fs::remove_file(path.join("identity"))?;
        let store = Store::at(path.clone())?;
        fs::hard_link(path.join("identity"), path.join("linked"))?;
        assert!(Store::at(path).is_err());
        drop(store);
        Ok(())
    }
}
