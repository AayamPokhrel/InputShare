use crate::{DeviceKind, MAX_DEVICES, Row, Side, Stage};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Edge {
    Left,
    Right,
    Top,
    Bottom,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

impl Edge {
    pub const ALL: [Self; 8] = [
        Self::Left,
        Self::Right,
        Self::Top,
        Self::Bottom,
        Self::TopLeft,
        Self::TopRight,
        Self::BottomLeft,
        Self::BottomRight,
    ];

    pub fn opposite(self) -> Self {
        use Edge::*;
        match self {
            Left => Right,
            Right => Left,
            Top => Bottom,
            Bottom => Top,
            TopLeft => BottomRight,
            TopRight => BottomLeft,
            BottomLeft => TopRight,
            BottomRight => TopLeft,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub host: Side,
    pub key: [u8; 16],
}

impl Member {
    pub fn matches(self, row: &Row) -> bool {
        row.host == self.host && row.device.key == self.key && row.stage != Stage::Private
    }
}

/// One layout per pairing, expressed relative to the computer displaying it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    pub revision: u64,
    pub edge: Option<Edge>,
    pub members: Vec<Member>,
}

impl Layout {
    pub fn mirror(mut self) -> Self {
        self.edge = self.edge.map(Edge::opposite);
        for member in &mut self.members {
            member.host = member.host.opposite();
        }
        self
    }

    pub fn valid(&self) -> bool {
        self.members.len() <= 2 * MAX_DEVICES
            && self.edge.is_some() != self.members.is_empty()
            && self
                .members
                .iter()
                .enumerate()
                .all(|(i, member)| member.key != [0; 16] && !self.members[..i].contains(member))
    }

    pub fn resolve<'a>(&self, rows: &'a [Row]) -> Option<Vec<&'a Row>> {
        self.edge?;
        let mut group = Vec::with_capacity(self.members.len());
        for member in &self.members {
            let mut matches = rows.iter().filter(|row| member.matches(row));
            group.push(matches.next()?);
            if matches.next().is_some() {
                return None;
            }
        }
        group
            .iter()
            .any(|r| r.device.kind != DeviceKind::Keyboard)
            .then_some(group)
    }
}
