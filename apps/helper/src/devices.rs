use anyhow::{Context, Result, ensure};
use inputshare_core::{Access, Device, DeviceId, DeviceKind, MAX_DEVICES};
#[cfg(target_os = "linux")]
use inputshare_native::Hotkey;
use inputshare_native::{Node, Session, enumerate};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub type KeyQuality = Vec<(DeviceId, bool)>;

pub struct Devices {
    pub nodes: BTreeMap<DeviceId, Node>,
    #[cfg(target_os = "linux")]
    shortcuts: Vec<Hotkey>,
    next: DeviceId,
}

impl Devices {
    pub fn new() -> Result<Self> {
        let start = getrandom::u32().map_err(|_| anyhow::anyhow!("random ID unavailable"))?;
        Ok(Self {
            nodes: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            shortcuts: Vec::new(),
            next: start % 800000 + 100000,
        })
    }

    pub fn refresh(&mut self, session: Option<&Session>) -> Result<(Vec<Device>, KeyQuality)> {
        let mut current = BTreeMap::new();
        let mut rows = Vec::new();
        let mut quality = Vec::new();
        for node in enumerate(session)? {
            let old = self
                .nodes
                .iter()
                .find(|(_, n)| n.token() == node.token() && n.kind() == node.kind());
            let id = match old {
                Some((&id, _)) => id,
                None => {
                    self.next = self.next.checked_add(1).context("device ID exhausted")?;
                    self.next
                }
            };
            // Keep hardware identifiers on this computer. A missing identifier
            // still permits manual sharing, but cannot identify a saved device.
            let mut key = [0; 16];
            if !node.attachment().is_empty() {
                let digest = Sha256::new()
                    .chain_update([node.kind() as u8, node.bus() as u8])
                    .chain_update(node.name().as_bytes())
                    .chain_update([0])
                    .chain_update(node.attachment())
                    .finalize();
                key.copy_from_slice(&digest[..16]);
            }
            let strong = key != [0; 16] && node.strong_key();
            rows.push(Device {
                key,
                id,
                name: node.name(),
                kind: node.kind(),
                bus: node.bus(),
                access: node.access(),
            });
            quality.push((id, strong));
            current.insert(id, node);
        }
        ensure!(current.len() <= MAX_DEVICES, "too many input devices");
        self.nodes = current;
        #[cfg(target_os = "linux")]
        if !self.shortcuts.is_empty() {
            self.arm_shortcuts()?;
        }
        #[cfg(target_os = "windows")]
        if session.is_some() {
            // The session owns a single desktop-wide hotkey and captured keyboards
            // enforce the same chord in the filter driver. Require at least one
            // physical keyboard across driver-backed or local-only devices.
            ensure!(
                rows.iter().any(|d| {
                    d.kind == DeviceKind::Keyboard
                        && matches!(d.access, Access::Available | Access::Unsupported)
                }),
                "A local physical keyboard is required for Ctrl+Alt+Esc"
            );
        }
        rows.sort_by_key(|d| d.id);
        quality.sort_by_key(|(id, _)| *id);
        Ok((rows, quality))
    }

    #[cfg(target_os = "linux")]
    pub fn arm_shortcuts(&mut self) -> Result<()> {
        self.shortcuts = self
            .nodes
            .values()
            .filter(|n| n.kind() == DeviceKind::Keyboard && n.access() == Access::Available)
            .filter_map(|n| Hotkey::open(n).ok())
            .collect();
        ensure!(
            !self.shortcuts.is_empty(),
            "A local physical keyboard is required for Ctrl+Alt+Esc"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn check_shortcuts(&self) -> Result<bool> {
        for key in &self.shortcuts {
            if key.pressed()? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
