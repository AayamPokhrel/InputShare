use anyhow::{Context, Result, ensure};
use inputshare_core::{Access, Device, DeviceId, DeviceKind, MAX_DEVICES};
use inputshare_native::{Hotkey, Node, Session, enumerate};
use std::collections::BTreeMap;

pub struct Devices {
    pub nodes: BTreeMap<DeviceId, Node>,
    shortcuts: Vec<Hotkey>,
    next: DeviceId,
}

impl Devices {
    pub fn new() -> Result<Self> {
        let start = getrandom::u32().map_err(|_| anyhow::anyhow!("random ID unavailable"))?;
        Ok(Self {
            nodes: BTreeMap::new(),
            shortcuts: Vec::new(),
            next: start % 800000 + 100000,
        })
    }

    pub fn refresh(&mut self, session: Option<&Session>) -> Result<Vec<Device>> {
        let mut current = BTreeMap::new();
        let mut rows = Vec::new();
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
            rows.push(Device {
                id,
                name: node.name(),
                kind: node.kind(),
                bus: node.bus(),
                access: node.access(),
            });
            current.insert(id, node);
        }
        ensure!(current.len() <= MAX_DEVICES, "too many input devices");
        self.nodes = current;
        if !self.shortcuts.is_empty() {
            self.arm_shortcuts()?;
        }
        rows.sort_by_key(|d| d.id);
        Ok(rows)
    }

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

    pub fn check_shortcuts(&self) -> Result<()> {
        for key in &self.shortcuts {
            ensure!(!key.pressed()?, "Emergency stop");
        }
        Ok(())
    }
}
