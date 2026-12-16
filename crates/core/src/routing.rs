use crate::{Device, DeviceId};
use serde::{Deserialize, Serialize};

/// Local and peer device IDs occupy separate namespaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Local,
    Peer,
}

impl Side {
    pub fn opposite(self) -> Self {
        match self {
            Self::Local => Self::Peer,
            Self::Peer => Self::Local,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub id: DeviceId,
    pub revision: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    Private,
    Home,
    Preparing,
    Ready,
    Forwarding,
    Returning,
}

impl Stage {
    pub fn pending(self) -> bool {
        matches!(self, Self::Preparing | Self::Ready | Self::Returning)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub device: Device,
    pub host: Side,
    pub stage: Stage,
    pub revision: u32,
}

impl Row {
    pub fn new(device: Device, host: Side) -> Self {
        Self {
            device,
            host,
            stage: if host == Side::Local {
                Stage::Private
            } else {
                Stage::Home
            },
            revision: 0,
        }
    }

    pub fn route(&self) -> Route {
        Route {
            id: self.device.id,
            revision: self.revision,
        }
    }

    pub fn target(&self) -> Side {
        if self.stage != Stage::Forwarding {
            return self.host;
        }
        self.host.opposite()
    }

    pub fn prepare(&mut self) -> Option<Route> {
        if self.stage != Stage::Home {
            return None;
        }
        self.revision = self.revision.checked_add(1)?;
        self.stage = Stage::Preparing;
        Some(self.route())
    }

    pub fn accepts(&self, route: Route) -> bool {
        self.route() == route && self.stage == Stage::Forwarding
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Access, Bus, DeviceKind};

    #[test]
    fn old_reports_cannot_follow_a_new_assignment() {
        let mut row = Row::new(
            Device {
                key: [7; 16],
                id: 1,
                name: "Mouse".into(),
                kind: DeviceKind::Mouse,
                bus: Bus::Usb,
                access: Access::Available,
            },
            Side::Peer,
        );
        let first = row.prepare().unwrap();
        assert!(row.prepare().is_none());
        row.stage = Stage::Forwarding;
        assert!(row.accepts(first));
        assert_eq!(row.target(), Side::Local);
        row.stage = Stage::Home;
        assert!(!row.accepts(first));
        let second = row.prepare().unwrap();
        row.stage = Stage::Ready;
        assert!(!row.accepts(first));
        assert!(!row.accepts(second));
        row.stage = Stage::Forwarding;
        assert!(row.accepts(second));
    }
}
