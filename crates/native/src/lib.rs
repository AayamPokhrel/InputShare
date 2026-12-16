#![cfg(any(target_os = "linux", target_os = "windows"))]

#[cfg(target_os = "linux")]
mod ffi;
#[cfg(target_os = "linux")]
mod mapping;
#[cfg(target_os = "linux")]
mod output;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub use ffi::{Hotkey, Monitor, Node, Session, login_session_id, login_session_ready};
#[cfg(target_os = "linux")]
pub use mapping::Capture;
#[cfg(target_os = "linux")]
pub use output::Output;
#[cfg(target_os = "windows")]
pub use windows::{Capture, Monitor, Node, Output, Session, enumerate, monotonic_ms, supervise};

#[cfg(target_os = "linux")]
pub fn enumerate(session: Option<&Session>) -> std::io::Result<Vec<Node>> {
    let mut devices: Vec<Node> = Vec::new();
    for node in ffi::list(session)? {
        if let Some(prev) = devices
            .iter_mut()
            .find(|other| other.group() == node.group() && other.kind() == node.kind())
        {
            // Multiple indistinguishable event interfaces could leak a second
            // copy of a captured event to the host.
            prev.restrict();
        } else {
            devices.push(node);
        }
    }
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inputshare_core::Access;

    #[test]
    fn inventory_is_read_only() {
        let _watch = Monitor::open().unwrap();
        for node in enumerate(None).unwrap() {
            assert!(node.access() != Access::Available);
            assert!(!node.token().is_empty());
            assert!(!node.name().is_empty());
        }
    }
}
