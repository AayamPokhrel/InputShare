mod connection;
mod device;
mod event;
mod handoff;
mod routing;

pub use connection::*;
pub use device::*;
pub use event::*;
pub use handoff::*;
pub use routing::*;

pub const MAX_DEVICES: usize = 64;
pub const HEARTBEAT: std::time::Duration = std::time::Duration::from_millis(250);
pub const LEASE: std::time::Duration = std::time::Duration::from_secs(3);
