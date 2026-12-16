use serde::{Deserialize, Serialize};
use std::fmt;

pub type DeviceId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    Keyboard,
    Mouse,
    Trackpad,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bus {
    Internal,
    Usb,
    Bluetooth,
    Unknown,
}

impl fmt::Display for Bus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Internal => "Internal",
            Self::Usb => "USB",
            Self::Bluetooth => "Bluetooth",
            Self::Unknown => "Unknown",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Access {
    Available,
    Restricted,
    Unsupported,
    /// The interface may exist even when no peripheral is attached.
    Unconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub key: [u8; 16],
    pub name: String,
    pub kind: DeviceKind,
    pub bus: Bus,
    pub access: Access,
}

pub fn display_name(s: &str, fallback: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control() &&
        !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}'))
        .take(100).collect();
    if clean.trim().is_empty() {
        fallback.to_owned()
    } else {
        clean.trim().to_owned()
    }
}
