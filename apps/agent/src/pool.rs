use anyhow::{Context, Result, ensure};
use inputshare_core::{
    Access, Device, DeviceId, MAX_DEVICES, Route, Row, Side, Stage, display_name,
};
use inputshare_protocol::Control;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Pool {
    pub rows: Vec<Row>,
    transition: Option<Instant>,
}

impl Pool {
    pub fn inventory(&mut self, devices: Vec<Device>) -> Result<()> {
        self.rows
            .retain(|row| row.host == Side::Peer || row.stage != Stage::Private);
        for row in self.rows.iter().filter(|r| r.host == Side::Local) {
            ensure!(
                devices.contains(&row.device),
                "A shared peripheral disconnected or lost access"
            );
        }
        for device in devices {
            if !self
                .rows
                .iter()
                .any(|r| r.host == Side::Local && r.device.id == device.id)
            {
                self.rows.push(Row::new(device, Side::Local));
            }
        }
        self.rows
            .sort_by_key(|r| (r.host == Side::Peer, r.device.id));
        Ok(())
    }

    pub fn hello(&self, name: String) -> Control {
        Control::Hello {
            name,
            devices: self
                .rows
                .iter()
                .filter(|r| r.host == Side::Local && r.stage == Stage::Home)
                .map(|r| r.device.clone())
                .collect(),
        }
    }

    pub fn offer(&mut self, mut device: Device) -> Result<()> {
        ensure!(
            device.access == Access::Available,
            "Unavailable device offered"
        );
        ensure!(
            self.rows.iter().filter(|r| r.host == Side::Peer).count() < MAX_DEVICES,
            "Too many devices"
        );
        ensure!(
            !self
                .rows
                .iter()
                .any(|r| r.host == Side::Peer && r.device.id == device.id),
            "Duplicate device"
        );
        device.name = display_name(&device.name, &format!("{:?}", device.kind));
        self.rows.push(Row::new(device, Side::Peer));
        Ok(())
    }

    pub fn row(&mut self, host: Side, id: DeviceId) -> Result<&mut Row> {
        self.rows
            .iter_mut()
            .find(|r| r.host == host && r.device.id == id)
            .context("Unknown device")
    }

    pub fn exact(&mut self, host: Side, route: Route) -> Result<&mut Row> {
        let row = self.row(host, route.id)?;
        ensure!(
            row.stage != Stage::Private && row.revision == route.revision,
            "Stale or private route"
        );
        Ok(row)
    }

    pub fn check_pending(&mut self) -> Result<()> {
        if self.rows.iter().any(|r| r.stage.pending()) {
            ensure!(
                self.transition.get_or_insert_with(Instant::now).elapsed() < Duration::from_secs(4),
                "Route handoff timed out"
            );
        } else {
            self.transition = None;
        }
        Ok(())
    }
}
