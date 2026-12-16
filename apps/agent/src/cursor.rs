use anyhow::{Context, Result, ensure};
use inputshare_core::Edge;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

#[cfg(target_os = "linux")]
#[path = "cursor/linux.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "cursor/windows.rs"]
mod platform;

#[derive(Clone, Copy)]
struct Screen {
    width: i32,
    height: i32,
    x: i32,
    y: i32,
    pressed: bool,
}

impl Screen {
    fn validate(self) -> Result<Self> {
        ensure!(
            self.width > 48
                && self.height > 48
                && (0..self.width).contains(&self.x)
                && (0..self.height).contains(&self.y),
            "Invalid desktop coordinates"
        );
        Ok(self)
    }

    // Encode only the position along the edge. No stream of cursor positions
    // leaves the desktop. The receiving screen may have a different scale.
    fn hit(self, edge: Edge) -> Option<u16> {
        use Edge::*;
        let right = self.width - 1 - self.x;
        let bottom = self.height - 1 - self.y;
        let fraction =
            |value: i32, size: i32| (i64::from(value) * 65535 / i64::from(size - 1)) as u16;
        match edge {
            Left if self.x == 0 => Some(fraction(self.y, self.height)),
            Right if right == 0 => Some(fraction(self.y, self.height)),
            Top if self.y == 0 => Some(fraction(self.x, self.width)),
            Bottom if bottom == 0 => Some(fraction(self.x, self.width)),
            TopLeft if self.x < 6 && self.y < 6 => Some(0),
            TopRight if right < 6 && self.y < 6 => Some(0),
            BottomLeft if self.x < 6 && bottom < 6 => Some(0),
            BottomRight if right < 6 && bottom < 6 => Some(0),
            _ => None,
        }
    }

    fn entry(self, edge: Edge, position: u16) -> (i32, i32) {
        use Edge::*;
        let along =
            |size: i32| ((i64::from(size - 1) * i64::from(position) + 32767) / 65535) as i32;
        let inset = 18;
        let right = self.width - 1 - inset;
        let bottom = self.height - 1 - inset;
        match edge {
            Left => (inset, along(self.height)),
            Right => (right, along(self.height)),
            Top => (along(self.width), inset),
            Bottom => (along(self.width), bottom),
            TopLeft => (inset, inset),
            TopRight => (right, inset),
            BottomLeft => (inset, bottom),
            BottomRight => (right, bottom),
        }
    }
}

#[derive(Default)]
struct Detector {
    size: (i32, i32),
    armed: bool,
}

impl Detector {
    fn sample(&mut self, screen: Screen, edge: Edge) -> Option<u16> {
        let size = (screen.width, screen.height);
        let hit = screen.hit(edge);
        let crossed = self.armed && size == self.size && !screen.pressed;
        self.size = size;
        self.armed = hit.is_none() && !screen.pressed;
        hit.filter(|_| crossed)
    }
}

pub enum Event {
    Ready,
    Placed,
    Unavailable(String),
    Cross(u16),
}

enum Command {
    Watch(bool),
    Enter(u16),
}

pub struct Monitor {
    tx: mpsc::Sender<Command>,
    events: tokio::sync::mpsc::Receiver<Event>,
    watching: bool,
}

impl Monitor {
    pub fn start(edge: Edge) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let (out, events) = tokio::sync::mpsc::channel(4);
        std::thread::Builder::new()
            .name("cursor".into())
            .spawn(move || {
                if let Err(e) = run(edge, rx, &out) {
                    let _ = out.blocking_send(Event::Unavailable(e.to_string()));
                }
            })?;
        Ok(Self {
            tx,
            events,
            watching: false,
        })
    }

    pub fn watch(&mut self, enabled: bool) {
        if self.watching != enabled {
            self.watching = enabled;
            let _ = self.tx.send(Command::Watch(enabled));
        }
    }

    pub fn enter(&self, position: u16) -> Result<()> {
        self.tx
            .send(Command::Enter(position))
            .context("Cursor unavailable")
    }

    pub async fn next(monitor: &mut Option<Self>) -> Event {
        match monitor {
            Some(m) => m
                .events
                .recv()
                .await
                .unwrap_or_else(|| Event::Unavailable("Cursor stopped".into())),
            None => std::future::pending().await,
        }
    }
}

// Keep compositor calls off the agent's heartbeat and input thread. Dropping
// the monitor disconnects the channel and stops the worker, even when idle.
fn run(
    edge: Edge,
    commands: mpsc::Receiver<Command>,
    out: &tokio::sync::mpsc::Sender<Event>,
) -> Result<()> {
    let mut cursor = platform::Cursor::open()?;
    cursor.read()?.validate()?;
    out.blocking_send(Event::Ready).ok();
    let mut watching = false;
    let mut detector = Detector::default();
    loop {
        let interval = if watching {
            Duration::from_millis(12)
        } else {
            Duration::from_secs(2)
        };
        match commands.recv_timeout(interval) {
            Ok(Command::Watch(enabled)) => {
                watching = enabled;
                detector = Detector::default();
            }
            Ok(Command::Enter(position)) => {
                let screen = cursor.read()?.validate()?;
                if out.is_closed() {
                    break;
                }
                let (x, y) = screen.entry(edge, position);
                cursor.place(x, y)?;
                if out.blocking_send(Event::Placed).is_err() {
                    break;
                }
                detector = Detector::default();
            }
            Err(RecvTimeoutError::Timeout) => {
                let screen = cursor.read()?.validate()?;
                if watching && let Some(position) = detector.sample(screen, edge) {
                    let _ = out.try_send(Event::Cross(position));
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

#[cfg(test)]
impl Monitor {
    pub fn simulated() -> (
        Self,
        impl Fn() -> Option<u16>,
        tokio::sync::mpsc::Sender<Event>,
    ) {
        let (tx, rx) = mpsc::channel();
        let (out, events) = tokio::sync::mpsc::channel(4);
        let read = move || {
            rx.try_iter().find_map(|c| match c {
                Command::Enter(value) => Some(value),
                _ => None,
            })
        };
        (
            Self {
                tx,
                events,
                watching: false,
            },
            read,
            out,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Edge::*;

    const SCREEN: Screen = Screen {
        width: 1920,
        height: 1080,
        x: 960,
        y: 540,
        pressed: false,
    };

    #[test]
    fn all_boundaries_land_inside_the_opposite_screen() {
        let other = Screen {
            width: 1366,
            height: 768,
            ..SCREEN
        };
        for (edge, x, y, expected) in [
            (Left, 0, 540, (1347, 384)),
            (Right, 1919, 540, (18, 384)),
            (Top, 960, 0, (683, 749)),
            (Bottom, 960, 1079, (683, 18)),
            (TopLeft, 0, 0, (1347, 749)),
            (TopRight, 1919, 0, (18, 749)),
            (BottomLeft, 0, 1079, (1347, 18)),
            (BottomRight, 1919, 1079, (18, 18)),
        ] {
            assert_eq!(edge.opposite().opposite(), edge);
            let position = Screen { x, y, ..SCREEN }.hit(edge).unwrap();
            let (x, y) = other.entry(edge.opposite(), position);
            assert_eq!((x, y), expected);
            assert_eq!(Screen { x, y, ..other }.hit(edge.opposite()), None);
        }
    }

    #[test]
    fn requires_a_fresh_crossing_and_ignores_drag_and_resize() {
        let mut d = Detector::default();
        let edge = Screen { x: 0, ..SCREEN };
        assert_eq!(d.sample(edge, Left), None);
        assert_eq!(d.sample(SCREEN, Left), None);
        assert!(d.sample(edge, Left).is_some());
        assert_eq!(d.sample(edge, Left), None);
        d.sample(SCREEN, Left);
        assert_eq!(
            d.sample(
                Screen {
                    pressed: true,
                    ..edge
                },
                Left
            ),
            None
        );
        assert_eq!(d.sample(edge, Left), None);
        d.sample(SCREEN, Left);
        assert_eq!(d.sample(Screen { width: 800, ..edge }, Left), None);
        assert_eq!(edge.hit(TopLeft), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a disposable display"]
    fn isolated_display_round_trip() -> Result<()> {
        let mut cursor = platform::Cursor::open()?;
        let s = cursor.read()?.validate()?;
        let (x, y) = s.entry(Left, 32768);
        cursor.place(x, y)?;
        let p = cursor.read()?;
        assert_eq!((p.x, p.y), (x, y));
        cursor.place(p.width - 1, y)?;
        assert!(cursor.read()?.hit(Right).is_some());
        Ok(())
    }
}
