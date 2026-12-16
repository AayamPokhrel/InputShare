use inputshare_core::{
    Access, Bus, Button, DeviceId, DeviceKind, Input, MAX_REPORT, display_name, valid_report,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, c_char, c_void};
use std::io;
use std::marker::PhantomData;
use std::ptr::{self, NonNull};
use std::rc::Rc;
use std::sync::Arc;
use std::thread::JoinHandle;

#[repr(C)]
#[derive(Clone, Copy)]
struct Interface {
    token: [u8; 640],
    name: [u8; 256],
    instance_id: [u8; 512],
    kind: u32,
    bus: u32,
    boot_kind: u32,
    internal_usb: u32,
    driver_available: u32,
}

impl Default for Interface {
    fn default() -> Self {
        Self {
            token: [0; 640],
            name: [0; 256],
            instance_id: [0; 512],
            kind: 0,
            bus: 0,
            boot_kind: 0,
            internal_usb: 0,
            driver_available: 0,
        }
    }
}

fn bytes(field: &[u8]) -> &[u8] {
    field.split(|&byte| byte == 0).next().unwrap_or_default()
}

impl Interface {
    fn valid(&self) -> bool {
        (1..=3).contains(&self.kind)
            && self.boot_kind <= 2
            && self.internal_usb <= 1
            && self.driver_available <= 1
            && self.bus <= 3
            && !bytes(&self.token).is_empty()
            && [&self.token[..], &self.name, &self.instance_id]
                .iter()
                .all(|field| field.contains(&0) && std::str::from_utf8(bytes(field)).is_ok())
    }

    fn primary(&self) -> bool {
        self.boot_kind == self.kind
    }
}

pub struct Node {
    interface: Interface,
    access: Access,
}

impl Node {
    pub fn attachment(&self) -> &[u8] {
        bytes(&self.interface.instance_id)
    }
    pub fn strong_key(&self) -> bool {
        let id = self.attachment();
        if id.is_empty() {
            return false;
        }
        let text = String::from_utf8_lossy(id);
        match self.bus() {
            Bus::Internal | Bus::Bluetooth => true,
            Bus::Usb => {
                // Windows port-derived USB instance IDs include '&' in the final
                // instance segment (e.g. 6&1234abcd&0&2); hardware serials do not.
                let tail = text.rsplit('\\').next().unwrap_or("");
                !tail.is_empty() && !tail.contains('&')
            }
            Bus::Unknown => false,
        }
    }
    pub fn token(&self) -> &[u8] {
        bytes(&self.interface.token)
    }
    pub fn kind(&self) -> DeviceKind {
        match self.interface.kind {
            1 => DeviceKind::Keyboard,
            2 => DeviceKind::Mouse,
            3 => DeviceKind::Trackpad,
            _ => unreachable!("validated native device kind"),
        }
    }
    pub fn name(&self) -> String {
        display_name(
            &String::from_utf8_lossy(bytes(&self.interface.name)),
            &format!("{:?}", self.kind()),
        )
    }
    pub fn bus(&self) -> Bus {
        match self.interface.bus {
            1 => Bus::Internal,
            2 => Bus::Usb,
            3 => Bus::Bluetooth,
            _ => Bus::Unknown,
        }
    }
    pub fn access(&self) -> Access {
        self.access
    }
}

fn group(interfaces: &[Interface], unlocked: bool) -> Vec<Node> {
    let mut groups: BTreeMap<&[u8], BTreeMap<u32, &Interface>> = BTreeMap::new();
    for interface in interfaces {
        let kinds = groups.entry(bytes(&interface.token)).or_default();
        let current = kinds.entry(interface.kind).or_insert(interface);
        if interface.primary() {
            *current = interface;
        }
    }
    // A laptop can expose both a built-in keyboard and an internal USB
    // controller for its function keys. Do not count that as a second keyboard.
    let internal_keyboard = interfaces
        .iter()
        .any(|i| i.bus == 1 && i.kind == 1 && i.internal_usb == 0);
    let mut devices = Vec::new();
    for kinds in groups.into_values() {
        let primary = kinds.values().filter(|i| i.primary()).count();
        for &interface in kinds.values() {
            // A precision pad's compatibility mouse, macro collections on a
            // composite keyboard or mouse, internal USB function controllers
            // alongside a built-in keyboard, and multi-protocol USB receivers
            // that cannot confirm an attached peripheral are excluded.
            if (interface.kind == 2 && kinds.contains_key(&3))
                || (interface.kind != 3 && primary != 0 && !interface.primary())
                || (internal_keyboard
                    && interface.bus == 1
                    && interface.kind == 1
                    && interface.internal_usb != 0)
                || (interface.bus == 2 && primary > 1 && interface.primary())
            {
                continue;
            }
            let node = Node {
                interface: *interface,
                access: if interface.driver_available != 0 {
                    if unlocked {
                        Access::Available
                    } else {
                        Access::Restricted
                    }
                } else {
                    Access::Unsupported
                },
            };
            devices.push(node);
        }
    }
    devices
}

type Handle = *mut c_void;

#[cfg(test)]
#[repr(C)]
#[derive(Default)]
struct KeyDescription {
    scan: u32,
    virtual_key: u32,
    flags: u32,
}

unsafe extern "C" {
    fn isw_enumerate(nodes: *mut Interface, capacity: u32, count: *mut u32) -> u32;
    fn isw_monitor_open(out: *mut Handle) -> u32;
    fn isw_monitor_changed(monitor: Handle, changed: *mut i32) -> u32;
    fn isw_monitor_wait(monitor: Handle, timeout_ms: u32) -> u32;
    fn isw_monitor_close(monitor: Handle);
    fn isw_session_open(ignored: u32, out: *mut Handle) -> u32;
    fn isw_session_check(session: Handle) -> u32;
    fn isw_session_watchdog(session: Handle, deadline_ms: u64) -> u32;
    fn isw_session_can_receive(session: Handle) -> i32;
    fn isw_session_wait(session: Handle, timeout_ms: u32) -> u32;
    fn isw_session_close(session: Handle);
    fn isw_now_ms() -> u64;
    fn isw_key_code(usage: u32) -> u32;
    #[cfg(test)]
    fn isw_describe_key(code: u32, description: *mut KeyDescription) -> u32;
    #[cfg(test)]
    fn isw_describe_button(button: u32, down: i32, flags: *mut u32, data: *mut u32) -> u32;
    #[cfg(test)]
    fn isw_describe_scroll(axis: u32, delta: i32, flags: *mut u32, data: *mut u32) -> u32;
    fn isw_output_open(keyboard: i32, out: *mut Handle) -> u32;
    fn isw_output_check(output: Handle) -> u32;
    fn isw_output_key(output: Handle, code: u32, down: i32) -> u32;
    fn isw_repeat_settings(delay_ms: *mut u32, interval_ms: *mut u32);
    fn isw_output_repeat(output: Handle, code: u32) -> u32;
    fn isw_output_button(output: Handle, button: u32, down: i32) -> u32;
    fn isw_output_motion(output: Handle, x: i32, y: i32) -> u32;
    fn isw_output_scroll(output: Handle, x: i32, y: i32) -> u32;
    fn isw_output_close(output: Handle);
    fn isw_supervise() -> u32;
    fn isw_scancode_to_usage(make_code: u32, flags: u32) -> u32;
    fn isw_capture_open(
        instance_id: *const c_char,
        kind: u32,
        lease_ms: u32,
        out: *mut Handle,
    ) -> u32;
    fn isw_capture_renew(capture: Handle, lease_ms: u32) -> u32;
    fn isw_capture_read(
        capture: Handle,
        events: *mut KernelEvent,
        capacity: u32,
        count: *mut u32,
        flags: *mut u32,
    ) -> u32;
    fn isw_capture_cancel(capture: Handle);
    fn isw_capture_close(capture: Handle);
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KernelEvent {
    kind: u32,
    flags: u16,
    code: u16,
    button_flags: u16,
    button_data: u16,
    dx: i32,
    dy: i32,
}

fn check(error: u32) -> io::Result<()> {
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error as i32))
    }
}

fn open_handle(open: impl FnOnce(*mut Handle) -> u32) -> io::Result<NonNull<c_void>> {
    let mut handle = ptr::null_mut();
    check(open(&mut handle))?;
    NonNull::new(handle).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

// Native windows and output state must stay on their creating thread.
macro_rules! owned_handle {
    ($name:ident, $close:ident) => {
        pub struct $name {
            handle: NonNull<c_void>,
            _thread: PhantomData<Rc<()>>,
        }
        impl $name {
            fn new(handle: NonNull<c_void>) -> Self {
                Self {
                    handle,
                    _thread: PhantomData,
                }
            }
            fn raw(&self) -> Handle {
                self.handle.as_ptr()
            }
        }
        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { $close(self.raw()) }
            }
        }
    };
}
owned_handle!(Session, isw_session_close);
owned_handle!(Monitor, isw_monitor_close);
owned_handle!(Writer, isw_output_close);

pub fn enumerate(session: Option<&Session>) -> io::Result<Vec<Node>> {
    let mut capacity = 64;
    loop {
        let mut nodes = vec![Interface::default(); capacity];
        let mut count = 0;
        let error = unsafe { isw_enumerate(nodes.as_mut_ptr(), capacity as u32, &mut count) };
        if error == 234 && capacity < 65536 {
            // ERROR_MORE_DATA: repeat a dynamic PnP/Raw Input snapshot.
            capacity *= 2;
            continue;
        }
        check(error)?;
        if count as usize > capacity {
            return Err(io::ErrorKind::InvalidData.into());
        }
        nodes.truncate(count as usize);
        if nodes.iter().any(|node| !node.valid()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        return Ok(group(&nodes, session.is_some()));
    }
}

pub fn monotonic_ms() -> u64 {
    unsafe { isw_now_ms() }
}

impl Session {
    pub fn open(ignored: u32) -> io::Result<Self> {
        open_handle(|out| unsafe { isw_session_open(ignored, out) })
            .map(Self::new)
            .map_err(|e| match e.raw_os_error() {
                Some(170) => {
                    io::Error::other("Another receiver is active or still releasing input")
                }
                Some(1349) => io::Error::other("Run InputShare without administrator privileges"),
                Some(1409) => io::Error::other("Ctrl+Alt+Esc is already in use"),
                Some(50) => io::Error::other(
                    "Start InputShare outside the process job so recovery can run independently",
                ),
                _ => e,
            })
    }
    pub fn check(&self) -> io::Result<()> {
        check(unsafe { isw_session_check(self.raw()) })
    }
    // Absolute GetTickCount64 milliseconds; must be in the future and no more
    // than 30 seconds away. No input is admitted before the first lease.
    pub fn watchdog(&self, deadline_ms: u64) -> io::Result<()> {
        check(unsafe { isw_session_watchdog(self.raw(), deadline_ms) })
    }
    pub fn can_receive(&self) -> bool {
        unsafe { isw_session_can_receive(self.raw()) != 0 }
    }
    pub fn pump(&self, timeout_ms: u32) -> io::Result<()> {
        check(unsafe { isw_session_wait(self.raw(), timeout_ms) })
    }
}

impl Monitor {
    pub fn open() -> io::Result<Self> {
        open_handle(|out| unsafe { isw_monitor_open(out) }).map(Self::new)
    }
    pub fn changed(&mut self) -> io::Result<bool> {
        let mut changed = 0;
        check(unsafe { isw_monitor_changed(self.raw(), &mut changed) })?;
        Ok(changed != 0)
    }
    pub fn wait(&mut self, timeout_ms: u32) -> io::Result<()> {
        check(unsafe { isw_monitor_wait(self.raw(), timeout_ms) })
    }
}

const FILTER_MAX_EVENTS: usize = 64;
const FILTER_BATCH_EMERGENCY: u32 = 0x0001;
const FILTER_BATCH_EXPIRED: u32 = 0x0002;
const FILTER_BATCH_OVERFLOW: u32 = 0x0004;
const DEFAULT_CAPTURE_LEASE_MS: u32 = 1000;

#[derive(Clone)]
struct RawCapture(NonNull<c_void>);

// The capture handle is strictly partitioned across two threads:
// the reader thread invokes isw_capture_read (using read_event), while the
// owning helper thread invokes isw_capture_renew and isw_capture_cancel.
// Drop cancels and joins the reader thread before calling isw_capture_close.
unsafe impl Send for RawCapture {}
unsafe impl Sync for RawCapture {}

pub struct Capture {
    raw: Arc<RawCapture>,
    kind: DeviceKind,
    reader: Option<JoinHandle<()>>,
}

fn push_mouse_motion(out: &mut Vec<Input>, mut dx: i32, mut dy: i32) {
    while dx != 0 || dy != 0 {
        let sx = dx.clamp(-32767, 32767);
        let sy = dy.clamp(-32767, 32767);
        out.push(Input::Motion { x: sx, y: sy });
        dx -= sx;
        dy -= sy;
    }
}

fn decode_kernel_events(kind: DeviceKind, events: &[KernelEvent]) -> io::Result<Vec<Input>> {
    let mut out = Vec::with_capacity(events.len());
    for &ev in events {
        match (kind, ev.kind) {
            (DeviceKind::Keyboard, 1) => {
                let usage =
                    unsafe { isw_scancode_to_usage(u32::from(ev.code), u32::from(ev.flags)) };
                if usage != 0 {
                    let down = (ev.flags & 1) == 0;
                    out.push(Input::Key {
                        usage: usage as u16,
                        down,
                    });
                }
            }
            (DeviceKind::Mouse, 2) => {
                if (ev.flags & 1) != 0 {
                    // Skip absolute-coordinate pointer frames.
                    continue;
                }
                push_mouse_motion(&mut out, ev.dx, ev.dy);
                const BUTTON_FLAGS: [(u16, Button, bool); 10] = [
                    (0x0001, Button::Left, true),
                    (0x0002, Button::Left, false),
                    (0x0004, Button::Right, true),
                    (0x0008, Button::Right, false),
                    (0x0010, Button::Middle, true),
                    (0x0020, Button::Middle, false),
                    (0x0040, Button::Back, true),
                    (0x0080, Button::Back, false),
                    (0x0100, Button::Forward, true),
                    (0x0200, Button::Forward, false),
                ];
                for &(mask, button, down) in &BUTTON_FLAGS {
                    if (ev.button_flags & mask) != 0 {
                        out.push(Input::Button { button, down });
                    }
                }
                if (ev.button_flags & 0x0400) != 0 {
                    let delta = i32::from(ev.button_data as i16).clamp(-32767, 32767);
                    if delta != 0 {
                        out.push(Input::Scroll { x: 0, y: delta });
                    }
                }
                if (ev.button_flags & 0x0800) != 0 {
                    let delta = i32::from(ev.button_data as i16).clamp(-32767, 32767);
                    if delta != 0 {
                        out.push(Input::Scroll { x: delta, y: 0 });
                    }
                }
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
    Ok(out)
}

impl Capture {
    pub fn open(node: &Node) -> io::Result<Self> {
        if node.access() != Access::Available || node.interface.driver_available == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows per-device exclusive capture requires the InputShare filter driver",
            ));
        }
        let kind = match node.kind() {
            DeviceKind::Keyboard => 1,
            DeviceKind::Mouse => 2,
            DeviceKind::Trackpad => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Trackpad exclusive capture is unavailable on Windows",
                ));
            }
        };
        let id = CString::new(bytes(&node.interface.instance_id))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let raw = open_handle(|out| unsafe {
            isw_capture_open(id.as_ptr(), kind, DEFAULT_CAPTURE_LEASE_MS, out)
        })
        .map_err(|e| match e.raw_os_error() {
            Some(2) => io::Error::new(
                io::ErrorKind::Unsupported,
                "InputShare filter driver is not loaded",
            ),
            Some(170) => io::Error::new(io::ErrorKind::ResourceBusy, "Device is busy"),
            _ => e,
        })?;
        Ok(Self {
            raw: Arc::new(RawCapture(raw)),
            kind: node.kind(),
            reader: None,
        })
    }

    pub fn renew(&self, lease_ms: u32) -> io::Result<()> {
        check(unsafe { isw_capture_renew(self.raw.0.as_ptr(), lease_ms) })
    }

    pub fn start_reader(
        &mut self,
        mut emit: impl FnMut(io::Result<Vec<Input>>) -> bool + Send + 'static,
    ) {
        if self.reader.is_some() {
            return;
        }
        let raw = Arc::clone(&self.raw);
        let kind = self.kind;
        self.reader = Some(std::thread::spawn(move || {
            let mut events = [KernelEvent::default(); FILTER_MAX_EVENTS];
            loop {
                let mut count = 0u32;
                let mut flags = 0u32;
                let err = unsafe {
                    isw_capture_read(
                        raw.0.as_ptr(),
                        events.as_mut_ptr(),
                        events.len() as u32,
                        &mut count,
                        &mut flags,
                    )
                };
                if err != 0 {
                    let e = io::Error::from_raw_os_error(err as i32);
                    let _ = emit(Err(e));
                    break;
                }
                let n = count as usize;
                if n > events.len() {
                    let _ = emit(Err(io::ErrorKind::InvalidData.into()));
                    break;
                }
                if n > 0 {
                    match decode_kernel_events(kind, &events[..n]) {
                        Ok(inputs) => {
                            for chunk in inputs.chunks(MAX_REPORT) {
                                if !emit(Ok(chunk.to_vec())) {
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            let _ = emit(Err(e));
                            break;
                        }
                    }
                }
                if (flags & FILTER_BATCH_EMERGENCY) != 0 {
                    let _ = emit(Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Emergency stop",
                    )));
                    break;
                }
                if (flags & FILTER_BATCH_EXPIRED) != 0 {
                    let _ = emit(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Capture lease expired",
                    )));
                    break;
                }
                if (flags & FILTER_BATCH_OVERFLOW) != 0 {
                    let _ = emit(Err(io::Error::other("Input capture buffer overflowed")));
                    break;
                }
            }
        }));
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        unsafe { isw_capture_cancel(self.raw.0.as_ptr()) };
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        unsafe { isw_capture_close(self.raw.0.as_ptr()) };
    }
}

// The helper must forward its --supervise invocation here before any normal
// initialization. The C backend validates the narrowly inherited handles.
// Recovery cannot inject on secure desktops or through UIPI. It retains the
// ledger and retries on the original unlocked console desktop instead.
pub fn supervise() -> io::Result<()> {
    check(unsafe { isw_supervise() })
}

fn key_code(usage: u16) -> u16 {
    unsafe { isw_key_code(u32::from(usage)) as u16 }
}

#[derive(Default)]
struct Presses(BTreeMap<u16, BTreeSet<DeviceId>>);

impl Presses {
    fn change(
        &mut self,
        code: u16,
        id: DeviceId,
        down: bool,
        send: impl FnOnce(bool) -> io::Result<()>,
    ) -> io::Result<()> {
        let owners = self.0.get(&code);
        let owned = owners.is_some_and(|owners| owners.contains(&id));
        if owned == down {
            return Ok(());
        }
        let emit = if down {
            owners.is_none_or(BTreeSet::is_empty)
        } else {
            owners.is_some_and(|owners| owners.len() == 1)
        };
        if emit {
            send(down)?;
        }
        // Commit ownership only after native success. Native also retains a
        // conservative ledger if the helper dies during a SendInput call.
        if down {
            self.0.entry(code).or_default().insert(id);
        } else if let Some(owners) = self.0.get_mut(&code) {
            owners.remove(&id);
            if owners.is_empty() {
                self.0.remove(&code);
            }
        }
        Ok(())
    }
}

pub struct Output {
    writer: Writer,
    keyboard: bool,
    held: Presses,
    repeat: Repeat,
}

#[derive(Default)]
struct Repeat {
    delay: u32,
    interval: u32,
    key: Option<(u16, u64)>,
}

impl Repeat {
    fn edge(&mut self, usage: u16, code: u16, down: bool, now: u64) {
        if !down {
            if self.key.is_some_and(|(held, _)| held == code) {
                self.key = None;
            }
        } else if self.interval != 0
            && matches!(usage, 4..=40 | 42..=56 | 73..=82 | 84..=100 | 103 | 133 | 135..=140)
        {
            self.key = Some((code, now + u64::from(self.delay)));
        }
    }

    fn tick(&mut self, now: u64) -> Option<u16> {
        let (key, due) = self.key.as_mut()?;
        if now < *due {
            return None;
        }
        *due = now + u64::from(self.interval);
        Some(*key)
    }
}

impl Output {
    pub fn open(keyboard: bool) -> io::Result<Self> {
        let writer = Writer::new(open_handle(|out| unsafe {
            isw_output_open(keyboard.into(), out)
        })?);
        let mut repeat = Repeat::default();
        if keyboard {
            unsafe { isw_repeat_settings(&mut repeat.delay, &mut repeat.interval) }
        }
        Ok(Self {
            writer,
            keyboard,
            held: Presses::default(),
            repeat,
        })
    }
    pub fn repeat(&mut self, now: u64) -> io::Result<Option<u64>> {
        if let Some(code) = self.repeat.tick(now) {
            check(unsafe { isw_output_repeat(self.writer.raw(), u32::from(code)) })?;
        }
        Ok(self.repeat.key.map(|(_, due)| due.saturating_sub(now)))
    }
    fn press(&mut self, id: DeviceId, code: u16, usage: u16, down: bool) -> io::Result<()> {
        let writer = self.writer.raw();
        let keyboard = self.keyboard;
        self.held.change(code, id, down, |down| {
            check(unsafe {
                if keyboard {
                    isw_output_key(writer, u32::from(code), down.into())
                } else {
                    isw_output_button(writer, u32::from(code), down.into())
                }
            })?;
            if keyboard {
                self.repeat.edge(usage, code, down, monotonic_ms());
            }
            Ok(())
        })
    }
    pub fn inject(&mut self, id: DeviceId, events: &[Input]) -> io::Result<()> {
        let kind = if self.keyboard {
            DeviceKind::Keyboard
        } else {
            DeviceKind::Mouse
        };
        if !valid_report(events, kind)
            || events
                .iter()
                .any(|event| matches!(event, Input::Key { usage, .. } if key_code(*usage) == 0))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        check(unsafe { isw_output_check(self.writer.raw()) })?;
        for &event in events {
            match event {
                Input::Key { usage, down } => self.press(id, key_code(usage), usage, down)?,
                Input::Button { button, down } => {
                    let code = match button {
                        Button::Left => 0,
                        Button::Right => 1,
                        Button::Middle => 2,
                        Button::Back => 3,
                        Button::Forward => 4,
                    };
                    self.press(id, code, 0, down)?;
                }
                Input::Motion { x, y } => {
                    check(unsafe { isw_output_motion(self.writer.raw(), x, y) })?;
                }
                Input::Scroll { x, y } => {
                    check(unsafe { isw_output_scroll(self.writer.raw(), x, y) })?;
                }
            }
        }
        Ok(())
    }
    pub fn release(&mut self, id: DeviceId) -> io::Result<()> {
        let codes: Vec<_> = self
            .held
            .0
            .iter()
            .filter_map(|(&code, owners)| owners.contains(&id).then_some(code))
            .collect();
        for code in codes {
            self.press(id, code, 0, false)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_and_snapshot_validation() {
        assert_eq!(std::mem::size_of::<Interface>(), 1428);
        assert_eq!(std::mem::align_of::<Interface>(), 4);
        assert_eq!(std::mem::offset_of!(Interface, instance_id), 896);
        assert_eq!(std::mem::offset_of!(Interface, kind), 1408);
        assert_eq!(std::mem::offset_of!(Interface, bus), 1412);
        assert_eq!(std::mem::offset_of!(Interface, boot_kind), 1416);
        assert_eq!(std::mem::offset_of!(Interface, internal_usb), 1420);
        assert_eq!(std::mem::offset_of!(Interface, driver_available), 1424);
        assert_eq!(std::mem::size_of::<KernelEvent>(), 20);
        let mut node = Interface::default();
        assert!(!node.valid());
        node.kind = 1;
        node.token[..2].copy_from_slice(b"a\0");
        assert!(node.valid());
        node.kind = 4;
        assert!(!node.valid());
        node.driver_available = 2;
        node.kind = 1;
        assert!(!node.valid());
        node.driver_available = 1;
        assert!(node.valid());
        node.kind = 2;
        node.token.fill(b'x');
        assert!(!node.valid());
    }

    fn interface(token: u8, kind: u32, boot_kind: u32) -> Interface {
        let mut i = Interface {
            kind,
            boot_kind,
            bus: 2,
            ..Interface::default()
        };
        i.token[0] = token;
        i
    }

    #[test]
    fn composite_devices_and_an_idle_receiver() {
        let internal = |mut i: Interface, usb| {
            i.bus = 1;
            i.internal_usb = usb;
            i
        };
        let mut devices = [
            internal(interface(1, 1, 0), 0),
            internal(interface(2, 1, 1), 1),
            internal(interface(3, 2, 0), 0),
            internal(interface(3, 3, 0), 0),
            interface(4, 1, 0),
            interface(4, 1, 1),
            interface(4, 2, 0),
            interface(5, 2, 2),
            interface(5, 1, 0),
            interface(6, 1, 1),
            interface(6, 1, 2),
            interface(6, 2, 2),
        ];
        for _ in 0..2 {
            let rows = group(&devices, false);
            let physical: Vec<_> = rows
                .iter()
                .filter(|n| n.access() == Access::Unsupported)
                .map(|n| (n.bus(), n.kind()))
                .collect();
            assert_eq!(
                physical,
                [
                    (Bus::Internal, DeviceKind::Keyboard),
                    (Bus::Internal, DeviceKind::Trackpad),
                    (Bus::Usb, DeviceKind::Keyboard),
                    (Bus::Usb, DeviceKind::Mouse),
                ]
            );
            assert_eq!(rows.len(), 4);
            assert!(rows.iter().all(|n| n.access() != Access::Unconfirmed));
            devices.reverse();
        }
    }

    #[test]
    fn identical_mice_and_usb_only_internal_keyboard_are_preserved() {
        let mut internal = interface(1, 1, 1);
        internal.bus = 1;
        internal.internal_usb = 1;
        let devices = group(&[internal, interface(2, 2, 2), interface(3, 2, 2)], false);
        assert_eq!(devices.len(), 3);
        assert!(devices.iter().all(|n| n.access() == Access::Unsupported));
        let mut with_driver = interface(4, 2, 2);
        with_driver.driver_available = 1;
        assert_eq!(group(&[with_driver], false)[0].access(), Access::Restricted);
        assert_eq!(group(&[with_driver], true)[0].access(), Access::Available);
    }

    #[test]
    fn repeat_follows_the_latest_key_and_stops_on_release() {
        let mut repeat = Repeat {
            delay: 250,
            interval: 33,
            key: None,
        };
        repeat.edge(4, key_code(4), true, 0);
        repeat.edge(225, key_code(225), true, 100);
        assert_eq!(repeat.tick(249), None);
        assert_eq!(repeat.tick(250), Some(key_code(4)));
        assert_eq!(repeat.tick(251), None);
        repeat.edge(5, key_code(5), true, 270);
        repeat.edge(4, key_code(4), false, 272);
        assert_eq!(repeat.tick(283), None);
        assert_eq!(repeat.tick(520), Some(key_code(5)));
        repeat.edge(5, key_code(5), false, 521);
        assert_eq!(repeat.tick(700), None);
    }

    #[test]
    fn physical_key_mapping_without_injection() {
        let describe = |usage| {
            let mut description = KeyDescription::default();
            check(unsafe { isw_describe_key(u32::from(key_code(usage)), &mut description) })
                .unwrap();
            description
        };
        assert_eq!(key_code(4), 0x1e);
        assert_eq!(key_code(40), 0x1c);
        assert_eq!(key_code(49), key_code(50));
        assert_eq!(key_code(224), 0x1d);
        assert_eq!(key_code(228), 0x11d);
        assert_eq!(describe(228).flags, 0x0008 | 0x0001);
        assert_eq!(describe(88).scan, 0x1c);
        assert_eq!(describe(88).flags, 0x0008 | 0x0001);
        assert_eq!(describe(70).scan, 0x37);
        assert_eq!(describe(70).flags, 0x0008 | 0x0001);
        assert_eq!(describe(72).virtual_key, 0x13);
        assert_eq!(describe(72).scan, 0);
        assert_eq!(describe(72).flags, 0);
        assert_eq!(describe(83).scan, 0x45);
        assert_eq!(describe(83).flags, 0x0008 | 0x0001);
        assert_eq!(key_code(115), 0x76);
        for usage in 0..=u16::MAX {
            let input = Input::Key { usage, down: true };
            assert_eq!(input.valid_for(DeviceKind::Keyboard), key_code(usage) != 0);
        }
    }

    #[test]
    fn five_buttons_and_both_wheels_without_injection() {
        for (button, up, down, expected_data) in [
            (0, 0x0004, 0x0002, 0),
            (1, 0x0010, 0x0008, 0),
            (2, 0x0040, 0x0020, 0),
            (3, 0x0100, 0x0080, 1),
            (4, 0x0100, 0x0080, 2),
        ] {
            for (pressed, expected_flags) in [(0, up), (1, down)] {
                let (mut flags, mut data) = (0, 0);
                check(unsafe { isw_describe_button(button, pressed, &mut flags, &mut data) })
                    .unwrap();
                assert_eq!(flags, expected_flags);
                assert_eq!(data, expected_data);
            }
        }
        for (axis, expected_flags) in [(0, 0x1000), (1, 0x0800)] {
            for delta in [-32767, -120, -1, 1, 120, 32767] {
                let (mut flags, mut data) = (0, 0);
                check(unsafe { isw_describe_scroll(axis, delta, &mut flags, &mut data) }).unwrap();
                assert_eq!(flags, expected_flags);
                assert_eq!(data as i32, delta);
            }
        }
        let (mut flags, mut data) = (0, 0);
        assert_ne!(
            unsafe { isw_describe_button(5, 1, &mut flags, &mut data) },
            0
        );
        assert_ne!(
            unsafe { isw_describe_button(0, 2, &mut flags, &mut data) },
            0
        );
        assert_ne!(
            unsafe { isw_describe_scroll(2, 120, &mut flags, &mut data) },
            0
        );
        assert_ne!(
            unsafe { isw_describe_scroll(0, i32::MIN, &mut flags, &mut data) },
            0
        );
    }

    #[test]
    fn overlapping_modifiers_buttons_and_aliases() {
        let mut held = Presses::default();
        for code in [key_code(224), key_code(228), key_code(49), 0, 4] {
            let mut edges = Vec::new();
            for (id, down) in [
                (1, true),
                (2, true),
                (1, true),
                (1, false),
                (2, false),
                (2, false),
            ] {
                held.change(code, id, down, |down| {
                    edges.push(down);
                    Ok(())
                })
                .unwrap();
            }
            assert_eq!(edges, [true, false]);
        }
        assert!(held.0.is_empty());
    }

    #[test]
    fn failed_edges_do_not_commit_ownership() {
        let mut held = Presses::default();
        assert!(
            held.change(0x1d, 1, true, |_| Err(
                io::ErrorKind::PermissionDenied.into()
            ))
            .is_err()
        );
        assert!(held.0.is_empty());
        held.change(0x1d, 1, true, |_| Ok(())).unwrap();
        assert!(
            held.change(0x1d, 1, false, |_| Err(
                io::ErrorKind::PermissionDenied.into()
            ))
            .is_err()
        );
        assert!(held.0[&0x1d].contains(&1));
    }

    #[test]
    fn bounded_reports_and_capture_are_honest() {
        assert!(!valid_report(&[], DeviceKind::Mouse));
        assert!(!valid_report(
            &[Input::Motion { x: 32768, y: 0 }],
            DeviceKind::Mouse
        ));
        assert!(!valid_report(
            &[Input::Scroll { x: 0, y: i32::MIN }],
            DeviceKind::Mouse
        ));
        assert!(!valid_report(
            &[Input::Key {
                usage: 4,
                down: true
            }; 65],
            DeviceKind::Keyboard
        ));
        assert!(
            matches!(Capture::open(&group(&[interface(1, 1, 1)], false)[0]), Err(error) if error.kind() == io::ErrorKind::Unsupported)
        );
    }

    #[test]
    fn kernel_events_decode_to_portable_input() {
        let keys = [
            KernelEvent {
                kind: 1,
                flags: 0,
                code: 0x1e,
                ..Default::default()
            },
            KernelEvent {
                kind: 1,
                flags: 1,
                code: 0x1e,
                ..Default::default()
            },
            KernelEvent {
                kind: 1,
                flags: 2,
                code: 0x1d,
                ..Default::default()
            },
            KernelEvent {
                kind: 1,
                flags: 2,
                code: 0x2a,
                ..Default::default()
            },
            KernelEvent {
                kind: 1,
                flags: 4,
                code: 0x1d,
                ..Default::default()
            },
            KernelEvent {
                kind: 1,
                flags: 4,
                code: 0x45,
                ..Default::default()
            },
            KernelEvent {
                kind: 1,
                flags: 2,
                code: 0x37,
                ..Default::default()
            },
        ];
        let decoded = decode_kernel_events(DeviceKind::Keyboard, &keys).unwrap();
        assert!(
            decoded
                == [
                    Input::Key {
                        usage: 4,
                        down: true
                    },
                    Input::Key {
                        usage: 4,
                        down: false
                    },
                    Input::Key {
                        usage: 228,
                        down: true
                    },
                    Input::Key {
                        usage: 72,
                        down: true
                    },
                    Input::Key {
                        usage: 70,
                        down: true
                    },
                ]
        );
        assert!(valid_report(&decoded, DeviceKind::Keyboard));

        let mouse = [
            KernelEvent {
                kind: 2,
                flags: 0,
                button_flags: 0x0001 | 0x0400,
                button_data: 120,
                dx: 5,
                dy: -3,
                ..Default::default()
            },
            KernelEvent {
                kind: 2,
                flags: 1,
                dx: 100,
                dy: 200,
                ..Default::default()
            },
            KernelEvent {
                kind: 2,
                flags: 0,
                button_flags: 0x0100 | 0x0800,
                button_data: (-120i16) as u16,
                dx: 0,
                dy: 0,
                ..Default::default()
            },
            KernelEvent {
                kind: 2,
                flags: 0,
                button_flags: 0x0002,
                button_data: 0,
                dx: 40000,
                dy: 0,
                ..Default::default()
            },
        ];
        let decoded = decode_kernel_events(DeviceKind::Mouse, &mouse).unwrap();
        assert!(
            decoded
                == [
                    Input::Motion { x: 5, y: -3 },
                    Input::Button {
                        button: Button::Left,
                        down: true
                    },
                    Input::Scroll { x: 0, y: 120 },
                    Input::Button {
                        button: Button::Forward,
                        down: true
                    },
                    Input::Scroll { x: -120, y: 0 },
                    Input::Motion { x: 32767, y: 0 },
                    Input::Motion { x: 7233, y: 0 },
                    Input::Button {
                        button: Button::Left,
                        down: false
                    },
                ]
        );
        assert!(valid_report(&decoded, DeviceKind::Mouse));
        assert!(decode_kernel_events(DeviceKind::Mouse, &keys[..1]).is_err());
    }

    #[test]
    fn inventory_and_monitor_never_inject() {
        let mut monitor = Monitor::open().unwrap();
        monitor.wait(0).unwrap();
        let _ = monitor.changed().unwrap();
        for node in enumerate(None).unwrap() {
            assert!(node.interface.valid());
            assert_ne!(node.access(), Access::Available);
            assert!(!node.name().is_empty());
        }
    }
}
