use crate::ffi::Writer;
use crate::mapping::{BUTTONS, KEYS};
use inputshare_core::{Button, DeviceId, DeviceKind, Input, valid_report};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

#[derive(Default)]
struct Presses(BTreeMap<u16, BTreeSet<DeviceId>>);

impl Presses {
    // A release from one remote keyboard must not cancel another's modifier.
    fn change(&mut self, code: u16, id: DeviceId, down: bool) -> bool {
        let owners = self.0.entry(code).or_default();
        if down {
            owners.insert(id) && owners.len() == 1
        } else {
            owners.remove(&id) && owners.is_empty()
        }
    }
}

pub struct Output {
    writer: Writer,
    keyboard: bool,
    held: Presses,
    wheel: [i32; 2],
}

impl Output {
    pub fn open(keyboard: bool) -> io::Result<Self> {
        let mut keys: Vec<_> = KEYS.into_iter().filter(|&k| k != 0).collect();
        keys.sort_unstable();
        keys.dedup();
        let writer = Writer::open(keyboard, if keyboard { &keys } else { &BUTTONS })?;
        Ok(Self {
            writer,
            keyboard,
            held: Presses::default(),
            wheel: [0; 2],
        })
    }

    fn press(&mut self, id: DeviceId, code: u16, down: bool) -> io::Result<()> {
        if code != 0 && self.held.change(code, id, down) {
            self.writer.write(1, code, down.into())?;
        }
        Ok(())
    }

    fn scroll(&mut self, i: usize, delta: i32) -> io::Result<()> {
        if delta == 0 {
            return Ok(());
        }
        self.writer.write(2, [12, 11][i], delta)?;
        self.wheel[i] += delta;
        let ticks = self.wheel[i] / 120;
        self.wheel[i] %= 120;
        if ticks != 0 {
            self.writer.write(2, [6, 8][i], ticks)?;
        }
        Ok(())
    }

    pub fn inject(&mut self, id: DeviceId, events: &[Input]) -> io::Result<()> {
        let kind = if self.keyboard {
            DeviceKind::Keyboard
        } else {
            DeviceKind::Mouse
        };
        if !valid_report(events, kind) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        for &event in events {
            match event {
                Input::Key { usage, down } => self.press(id, KEYS[usage as usize], down)?,
                Input::Button { button, down } => {
                    let idx = match button {
                        Button::Left => 0,
                        Button::Right => 1,
                        Button::Middle => 2,
                        Button::Back => 3,
                        Button::Forward => 4,
                    };
                    self.press(id, BUTTONS[idx], down)?;
                }
                Input::Motion { x, y } => {
                    if x != 0 {
                        self.writer.write(2, 0, x)?;
                    }
                    if y != 0 {
                        self.writer.write(2, 1, y)?;
                    }
                }
                Input::Scroll { x, y } => {
                    self.scroll(0, x)?;
                    self.scroll(1, y)?;
                }
            }
        }
        self.writer.write(0, 0, 0)
    }

    pub fn release(&mut self, id: DeviceId) -> io::Result<()> {
        for (&code, owners) in self.held.0.iter_mut() {
            if owners.remove(&id) && owners.is_empty() {
                self.writer.write(1, code, 0)?;
            }
        }
        self.writer.write(0, 0, 0)
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        for (&code, owners) in &self.held.0 {
            if !owners.is_empty() {
                let _ = self.writer.write(1, code, 0);
            }
        }
        let _ = self.writer.write(0, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlapping_modifiers() {
        let mut p = Presses::default();
        assert!(p.change(29, 1, true));
        assert!(!p.change(29, 2, true));
        assert!(!p.change(29, 1, false));
        assert!(p.change(29, 2, false));
        assert!(!p.change(29, 2, false));
    }
}
