use crate::DeviceKind;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Button {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// Keyboard page 0x07. Scroll units are 1/120 of a wheel notch, positive right/up.
/// No Debug implementation: event payloads must stay out of logs.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Input {
    Key { usage: u16, down: bool },
    Button { button: Button, down: bool },
    Motion { x: i32, y: i32 },
    Scroll { x: i32, y: i32 },
}

impl Input {
    pub fn valid_for(self, kind: DeviceKind) -> bool {
        match (kind, self) {
            (DeviceKind::Keyboard, Self::Key { usage, .. }) => {
                matches!(usage, 4..=101 | 103..=115 | 133 | 135..=140 | 144..=148 | 224..=231)
            }
            (DeviceKind::Keyboard, _) | (_, Self::Key { .. }) => false,
            (_, Self::Button { .. }) => true,
            (_, Self::Motion { x, y } | Self::Scroll { x, y }) => {
                x.unsigned_abs() <= 32767 && y.unsigned_abs() <= 32767
            }
        }
    }
}

/// A report can contain both movement axes, wheel deltas and button edges.
pub const MAX_REPORT: usize = 64;

pub fn valid_report(events: &[Input], kind: DeviceKind) -> bool {
    (1..=MAX_REPORT).contains(&events.len()) && events.iter().all(|e| e.valid_for(kind))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enforce_device_capabilities() {
        let key = Input::Key {
            usage: 4,
            down: true,
        };
        assert!(key.valid_for(DeviceKind::Keyboard));
        assert!(!key.valid_for(DeviceKind::Mouse));
        assert!(!Input::Motion { x: i32::MIN, y: 0 }.valid_for(DeviceKind::Trackpad));
        assert!(
            !Input::Key {
                usage: 102,
                down: true
            }
            .valid_for(DeviceKind::Keyboard)
        );
        assert!(!valid_report(&[key; MAX_REPORT + 1], DeviceKind::Keyboard));
    }
}
