use super::Screen;
use anyhow::{Context, Result, ensure};
use std::{env, time::Duration};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt, KeyButMask};
use x11rb::rust_connection::RustConnection;

const PATH: &str = "/io/github/aayampokhrel/InputShare/Cursor";
const INTERFACE: &str = "io.github.aayampokhrel.InputShare.Cursor";
const EXTENSION: &str = "Enable InputShare in GNOME Extensions, then retry";

pub enum Cursor {
    X11(Box<RustConnection>, u32),
    Gnome(zbus::blocking::Connection),
}

impl Cursor {
    pub fn open() -> Result<Self> {
        if env::var_os("WAYLAND_DISPLAY").is_some()
            || env::var("XDG_SESSION_TYPE").as_deref() == Ok("wayland")
        {
            let desktop = env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
            ensure!(
                desktop.is_empty() || desktop.to_uppercase().contains("GNOME"),
                "Edge switching needs GNOME Shell on Wayland or an X11 session"
            );
            let bus = zbus::blocking::connection::Builder::session()?
                .name(INTERFACE)?
                .method_timeout(Duration::from_millis(500))
                .build()?;
            Ok(Self::Gnome(bus))
        } else {
            let (conn, index) = x11rb::connect(None).context("No X11 display")?;
            let root = conn.setup().roots[index].root;
            Ok(Self::X11(Box::new(conn), root))
        }
    }

    pub fn read(&mut self) -> Result<Screen> {
        match self {
            Self::X11(conn, root) => {
                let p = conn.query_pointer(*root)?;
                let size = conn.get_geometry(*root)?;
                let p = p.reply()?;
                let size = size.reply()?;
                ensure!(p.same_screen, "Cursor is on another X11 screen");
                Ok(Screen {
                    width: size.width.into(),
                    height: size.height.into(),
                    x: p.root_x.into(),
                    y: p.root_y.into(),
                    pressed: p.mask.intersects(
                        KeyButMask::BUTTON1 | KeyButMask::BUTTON2 | KeyButMask::BUTTON3,
                    ),
                })
            }
            Self::Gnome(bus) => {
                let reply = bus
                    .call_method(Some("org.gnome.Shell"), PATH, Some(INTERFACE), "Read", &())
                    .context(EXTENSION)?;
                let (width, height, x, y, pressed) = reply.body().deserialize()?;
                Ok(Screen {
                    width,
                    height,
                    x,
                    y,
                    pressed,
                })
            }
        }
    }

    pub fn place(&self, x: i32, y: i32) -> Result<()> {
        match self {
            Self::X11(conn, root) => conn
                .warp_pointer(x11rb::NONE, *root, 0, 0, 0, 0, x.try_into()?, y.try_into()?)?
                .check()?,
            Self::Gnome(bus) => {
                bus.call_method(
                    Some("org.gnome.Shell"),
                    PATH,
                    Some(INTERFACE),
                    "Place",
                    &(x, y),
                )
                .context(EXTENSION)?;
            }
        }
        Ok(())
    }
}
