use inputshare_core::{Access, Bus, DeviceKind, display_name};
use std::ffi::{CStr, c_char, c_void};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;

// The layouts below mirror c/include/inputshare.h. All strings in a Node
// are copied by discovery.c and remain valid for the life of the snapshot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Node {
    path: [u8; 512],
    node: [u8; 256],
    group: [u8; 512],
    name: [u8; 256],
    seat: [u8; 64],
    attachment: [u8; 512],
    kind: u32,
    bus: u32,
    access: u32,
    strong_key: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Event {
    pub typ: u32,
    pub code: u32,
    pub x: f64,
    pub y: f64,
}

type Handle = *mut c_void;
unsafe extern "C" {
    fn is_enumerate(nodes: *mut Node, capacity: u32, probe_seat: *const c_char) -> i32;
    fn is_monitor_open(out: *mut Handle) -> i32;
    fn is_monitor_fd(m: Handle) -> i32;
    fn is_monitor_drain(m: Handle) -> i32;
    fn is_monitor_close(m: Handle);
    fn is_session_open(uid: u32, out: *mut Handle) -> i32;
    fn is_session_check(s: Handle) -> i32;
    fn is_session_fd(s: Handle) -> i32;
    fn is_session_watchdog(s: Handle, deadline_ms: u64) -> i32;
    fn is_session_seat(s: Handle) -> *const c_char;
    fn is_session_close(s: Handle);
    fn is_login_session_id(uid: u32, out: *mut c_char, capacity: u32) -> i32;
    fn is_login_session_ready(uid: u32, expected_id: *const c_char) -> i32;
    fn is_hotkey_open(node: *const Node) -> i32;
    fn is_hotkey_pressed(fd: i32) -> i32;
    fn is_capture_open(node: *const Node, out: *mut Handle) -> i32;
    fn is_capture_fd(c: Handle) -> i32;
    fn is_capture_read(c: Handle, events: *mut Event, count: u32) -> i32;
    fn is_capture_close(c: Handle);
    fn is_output_open(keyboard: i32, codes: *const u16, count: u32, out: *mut Handle) -> i32;
    fn is_output_write(d: Handle, typ: u16, code: u16, value: i32) -> i32;
    fn is_output_close(d: Handle);
}

fn check(rc: i32) -> io::Result<i32> {
    if rc < 0 {
        Err(io::Error::from_raw_os_error(-rc))
    } else {
        Ok(rc)
    }
}

fn bytes(field: &[u8]) -> &[u8] {
    field.split(|&c| c == 0).next().unwrap_or_default()
}

impl Node {
    pub fn attachment(&self) -> &[u8] {
        bytes(&self.attachment)
    }
    pub fn strong_key(&self) -> bool {
        !self.attachment().is_empty() && self.strong_key != 0
    }
    pub fn token(&self) -> &[u8] {
        bytes(&self.path)
    }
    pub(super) fn group(&self) -> &[u8] {
        bytes(&self.group)
    }
    pub(super) fn restrict(&mut self) {
        self.access = 2;
    }
    pub fn kind(&self) -> DeviceKind {
        match self.kind {
            1 => DeviceKind::Keyboard,
            2 => DeviceKind::Mouse,
            3 => DeviceKind::Trackpad,
            _ => unreachable!(),
        }
    }
    pub fn name(&self) -> String {
        display_name(
            &String::from_utf8_lossy(bytes(&self.name)),
            &format!("{:?}", self.kind()),
        )
    }
    pub fn bus(&self) -> Bus {
        match self.bus {
            1 => Bus::Internal,
            2 => Bus::Usb,
            3 => Bus::Bluetooth,
            _ => Bus::Unknown,
        }
    }
    pub fn access(&self) -> Access {
        match self.access {
            0 => Access::Available,
            1 => Access::Restricted,
            _ => Access::Unsupported,
        }
    }
}

pub(super) fn list(session: Option<&Session>) -> io::Result<Vec<Node>> {
    let mut nodes = Vec::<Node>::with_capacity(256);
    let seat = session.map_or(ptr::null(), |s| unsafe { is_session_seat(s.0) });
    // C writes exactly the returned number of fully initialized entries.
    let n = check(unsafe { is_enumerate(nodes.as_mut_ptr(), 256, seat) })? as usize;
    if n > 256 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    unsafe { nodes.set_len(n) };
    nodes.retain(|d| (1..=3).contains(&d.kind) && d.path.contains(&0) && d.node.contains(&0));
    Ok(nodes)
}

// These types own exactly one handle, never cross threads, and release it once.
macro_rules! handle {
    ($name:ident, $close:ident) => {
        pub struct $name(Handle);
        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { $close(self.0) }
            }
        }
    };
}
handle!(Session, is_session_close);
handle!(Monitor, is_monitor_close);
handle!(Reader, is_capture_close);
handle!(Writer, is_output_close);

impl Session {
    pub fn signal_fd(&self) -> io::Result<BorrowedFd<'_>> {
        let fd = check(unsafe { is_session_fd(self.0) })?;
        Ok(unsafe { BorrowedFd::borrow_raw(fd) })
    }
    pub fn open(uid: u32) -> io::Result<Self> {
        let mut h = ptr::null_mut();
        check(unsafe { is_session_open(uid, &mut h) })?;
        Ok(Self(h))
    }
    pub fn check(&self) -> io::Result<()> {
        check(unsafe { is_session_check(self.0) })?;
        Ok(())
    }
    pub fn watchdog(&self, deadline_ms: u64) -> io::Result<()> {
        check(unsafe { is_session_watchdog(self.0, deadline_ms) })?;
        Ok(())
    }
    pub fn can_receive(&self) -> bool {
        // uinput is assigned to the default seat by udev.
        unsafe { CStr::from_ptr(is_session_seat(self.0)) }.to_bytes() == b"seat0"
    }
}

pub fn login_session_id(uid: u32) -> io::Result<String> {
    let mut buf = [0u8; 128];
    check(unsafe { is_login_session_id(uid, buf.as_mut_ptr().cast(), buf.len() as u32) })?;
    let cstr = CStr::from_bytes_until_nul(&buf)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok(cstr.to_string_lossy().into_owned())
}

pub fn login_session_ready(uid: u32, expected_id: &str) -> io::Result<()> {
    let cstr = std::ffi::CString::new(expected_id)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    check(unsafe { is_login_session_ready(uid, cstr.as_ptr()) })?;
    Ok(())
}

impl Monitor {
    pub fn open() -> io::Result<Self> {
        let mut h = ptr::null_mut();
        check(unsafe { is_monitor_open(&mut h) })?;
        Ok(Self(h))
    }
    pub fn changed(&mut self) -> io::Result<bool> {
        Ok(check(unsafe { is_monitor_drain(self.0) })? != 0)
    }
}

impl AsFd for Monitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        unsafe { BorrowedFd::borrow_raw(is_monitor_fd(self.0)) }
    }
}

pub struct Hotkey(OwnedFd);
impl Hotkey {
    pub fn open(node: &Node) -> io::Result<Self> {
        let fd = check(unsafe { is_hotkey_open(node) })?;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
    pub fn pressed(&self) -> io::Result<bool> {
        Ok(check(unsafe { is_hotkey_pressed(self.0.as_raw_fd()) })? != 0)
    }
}

impl Reader {
    pub fn open(node: &Node) -> io::Result<Self> {
        let mut h = ptr::null_mut();
        check(unsafe { is_capture_open(node, &mut h) })?;
        Ok(Self(h))
    }
    pub fn read(&mut self, events: &mut [Event; 128]) -> io::Result<usize> {
        Ok(
            check(unsafe { is_capture_read(self.0, events.as_mut_ptr(), events.len() as u32) })?
                as usize,
        )
    }
}

impl AsFd for Reader {
    fn as_fd(&self) -> BorrowedFd<'_> {
        unsafe { BorrowedFd::borrow_raw(is_capture_fd(self.0)) }
    }
}

impl Writer {
    pub fn open(keyboard: bool, codes: &[u16]) -> io::Result<Self> {
        let mut h = ptr::null_mut();
        check(unsafe {
            is_output_open(keyboard.into(), codes.as_ptr(), codes.len() as u32, &mut h)
        })?;
        Ok(Self(h))
    }
    pub fn write(&mut self, typ: u16, code: u16, value: i32) -> io::Result<()> {
        check(unsafe { is_output_write(self.0, typ, code, value) })?;
        Ok(())
    }
}
