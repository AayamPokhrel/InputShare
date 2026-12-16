use super::Screen;
use anyhow::{Result, ensure};
use windows_sys::Win32::Foundation::POINT;
use windows_sys::Win32::UI::{
    HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetThreadDpiAwarenessContext},
    Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON, VK_XBUTTON1, VK_XBUTTON2,
    },
    WindowsAndMessaging::{
        GetCursorPos, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN, SetCursorPos,
    },
};

pub struct Cursor {
    origin: POINT,
}

impl Cursor {
    pub fn open() -> Result<Self> {
        // Only this worker thread uses physical virtual-desktop coordinates.
        unsafe {
            SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
        Ok(Self {
            origin: POINT::default(),
        })
    }

    pub fn read(&mut self) -> Result<Screen> {
        unsafe {
            let mut point = POINT::default();
            ensure!(GetCursorPos(&mut point) != 0, "Windows cursor unavailable");
            self.origin.x = GetSystemMetrics(SM_XVIRTUALSCREEN);
            self.origin.y = GetSystemMetrics(SM_YVIRTUALSCREEN);
            Ok(Screen {
                width: GetSystemMetrics(SM_CXVIRTUALSCREEN),
                height: GetSystemMetrics(SM_CYVIRTUALSCREEN),
                x: point.x - self.origin.x,
                y: point.y - self.origin.y,
                pressed: [VK_LBUTTON, VK_MBUTTON, VK_RBUTTON, VK_XBUTTON1, VK_XBUTTON2]
                    .iter()
                    .any(|&key| GetAsyncKeyState(i32::from(key)) < 0),
            })
        }
    }

    pub fn place(&self, x: i32, y: i32) -> Result<()> {
        ensure!(
            unsafe { SetCursorPos(x + self.origin.x, y + self.origin.y) } != 0,
            "Windows could not position the cursor"
        );
        Ok(())
    }
}
