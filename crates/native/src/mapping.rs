use crate::ffi::{Event, Node, Reader};
use inputshare_core::{Button, DeviceKind, Input, MAX_REPORT};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};

// evdev codes indexed by keyboard-page HID usage. Zero means unsupported.
pub(crate) const KEYS: [u16; 232] = {
    let mut table = [0; 232];
    let standard = [
        30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17,
        45, 21, 44, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 28, 1, 14, 15, 57, 12, 13, 26, 27, 43, 43, 39,
        40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 87, 88, 99, 70, 119, 110,
        102, 104, 111, 107, 109, 106, 105, 108, 103, 69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76,
        77, 71, 72, 73, 82, 83, 86, 127,
    ];
    let mut i = 0;
    while i < standard.len() {
        table[i + 4] = standard[i];
        i += 1;
    }
    table[103] = 117;
    i = 0;
    while i < 12 {
        table[104 + i] = 183 + i as u16;
        i += 1;
    }
    table[133] = 121;
    let intl = [89, 93, 124, 92, 94, 95, 0, 0, 0, 122, 123, 90, 91, 85];
    i = 0;
    while i < intl.len() {
        table[135 + i] = intl[i];
        i += 1;
    }
    let modifiers = [29, 42, 56, 125, 97, 54, 100, 126];
    i = 0;
    while i < modifiers.len() {
        table[224 + i] = modifiers[i];
        i += 1;
    }
    table
};

pub(crate) const BUTTONS: [u16; 5] = [272, 273, 274, 275, 276];

#[derive(Default)]
struct Decoder {
    report: Vec<Input>,
    fraction: [f64; 4],
    modifiers: u8,
}

impl Decoder {
    fn key(&mut self, code: u32, down: bool, keyboard: bool) -> io::Result<Option<Input>> {
        if !keyboard {
            let button = match code {
                272 => Button::Left,
                273 => Button::Right,
                274 => Button::Middle,
                275 | 278 => Button::Back,
                276 | 277 => Button::Forward,
                _ => return Ok(None),
            };
            return Ok(Some(Input::Button { button, down }));
        }
        let Some(usage) = KEYS.iter().position(|&k| k != 0 && u32::from(k) == code) else {
            return Ok(None);
        };
        let bit = match usage {
            224 => 1,
            228 => 2,
            226 => 4,
            230 => 8,
            41 => 16,
            _ => 0,
        };
        if down {
            self.modifiers |= bit;
        } else {
            self.modifiers &= !bit;
        }
        if self.modifiers & 3 != 0 && self.modifiers & 12 != 0 && self.modifiers & 16 != 0 {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Emergency stop"));
        }
        Ok(Some(Input::Key {
            usage: usage as u16,
            down,
        }))
    }

    fn axis(&mut self, index: usize, value: f64) -> i32 {
        self.fraction[index] += value;
        let delta = self.fraction[index].trunc() as i32;
        self.fraction[index] -= f64::from(delta);
        delta
    }

    fn push(&mut self, kind: DeviceKind, ev: Event) -> io::Result<Option<Vec<Input>>> {
        let value = ev.x as i32;
        let next = match ev.typ {
            1 => self.key(ev.code, value != 0, kind == DeviceKind::Keyboard)?,
            2 => match ev.code {
                0 => Some(Input::Motion { x: value, y: 0 }),
                1 => Some(Input::Motion { x: 0, y: value }),
                6 => Some(Input::Scroll {
                    x: value.saturating_mul(120),
                    y: 0,
                }),
                8 => Some(Input::Scroll {
                    x: 0,
                    y: value.saturating_mul(120),
                }),
                11 => Some(Input::Scroll { x: 0, y: value }),
                12 => Some(Input::Scroll { x: value, y: 0 }),
                _ => None,
            },
            3 => Some(Input::Motion {
                x: self.axis(0, ev.x),
                y: self.axis(1, ev.y),
            }),
            // A libinput finger movement of 15 units corresponds to one notch.
            4 => Some(Input::Scroll {
                x: self.axis(2, ev.x * 8.),
                y: self.axis(3, ev.y * 8.),
            }),
            _ => None,
        };
        if let Some(input) = next {
            if !input.valid_for(kind) || self.report.len() >= MAX_REPORT {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if !matches!(
                input,
                Input::Motion { x: 0, y: 0 } | Input::Scroll { x: 0, y: 0 }
            ) {
                self.report.push(input);
            }
        }
        if (kind == DeviceKind::Trackpad || ev.typ == 5) && !self.report.is_empty() {
            Ok(Some(std::mem::take(&mut self.report)))
        } else {
            Ok(None)
        }
    }
}

pub struct Capture {
    reader: Reader,
    kind: DeviceKind,
    decoder: Decoder,
}

impl AsFd for Capture {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.reader.as_fd()
    }
}

impl Capture {
    pub fn open(node: &Node) -> io::Result<Self> {
        Ok(Self {
            reader: Reader::open(node)?,
            kind: node.kind(),
            decoder: Decoder::default(),
        })
    }

    pub fn read(&mut self, mut report: impl FnMut(Vec<Input>) -> io::Result<()>) -> io::Result<()> {
        let mut events = [Event::default(); 128];
        loop {
            let n = self.reader.read(&mut events)?;
            for &ev in &events[..n] {
                if let Some(batch) = self.decoder.push(self.kind, ev)? {
                    report(batch)?;
                }
            }
            if n < events.len() {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_key_and_emergency_chord() {
        let mut d = Decoder::default();
        assert!(
            d.key(30, true, true).unwrap()
                == Some(Input::Key {
                    usage: 4,
                    down: true
                })
        );
        assert_eq!(KEYS[101], 127);
        assert_eq!(KEYS[40], 28);
        assert_eq!(KEYS[79], 106);
        d.key(29, true, true).unwrap();
        d.key(56, true, true).unwrap();
        assert!(d.key(1, true, true).is_err());
    }

    #[test]
    fn frame_and_subpixel_motion() {
        let mut d = Decoder::default();
        let mut ev = Event {
            typ: 2,
            code: 0,
            x: 1.,
            y: 0.,
        };
        assert!(d.push(DeviceKind::Mouse, ev).unwrap().is_none());
        ev.code = 1;
        d.push(DeviceKind::Mouse, ev).unwrap();
        ev.typ = 5;
        assert_eq!(d.push(DeviceKind::Mouse, ev).unwrap().unwrap().len(), 2);
        ev.typ = 3;
        ev.x = 0.5;
        assert!(d.push(DeviceKind::Trackpad, ev).unwrap().is_none());
        assert!(
            d.push(DeviceKind::Trackpad, ev).unwrap().unwrap() == [Input::Motion { x: 1, y: 0 }]
        );
    }
}
