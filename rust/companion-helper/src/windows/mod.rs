//! The helper on Windows: a service that has the adapter, as SYSTEM.

pub(crate) mod log;
pub(crate) mod names;
pub(crate) mod net;
pub mod pipe;
pub mod service;
pub(crate) mod wintun;

use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::time::Instant;

use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD,
    REG_OPEN_CREATE_OPTIONS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE,
};

/// What Windows takes for a string.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// `done` is what a call answered that gives an error code, 0 being none.
fn check(done: u32) -> io::Result<()> {
    match done {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

/// Something to wait for. Once it has happened, it stays so.
pub(crate) struct Event(OwnedHandle);

impl Event {
    fn new() -> io::Result<Self> {
        // SAFETY: neither security nor a name is given, which it allows.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: it was just made, and nobody else has it.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(event) }))
    }

    fn handle(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    fn set(&self) {
        // SAFETY: an event that is open.
        unsafe { SetEvent(self.handle()) };
    }

    fn is_set(&self) -> bool {
        // SAFETY: see `wait`.
        let now = unsafe { wait(&[self.handle()], Some(Instant::now())) };
        matches!(now, Ok(Some(_)))
    }
}

/// Which of `handles` was first, or none of them `until` then.
///
/// # Safety
///
/// They have to be open, and to be what can be waited for.
unsafe fn wait(handles: &[HANDLE], until: Option<Instant>) -> io::Result<Option<usize>> {
    let left = until.map_or(INFINITE, |until| {
        let left = until.saturating_duration_since(Instant::now());
        // Rounded up, so as not to be back just before.
        u32::try_from(left.as_micros().div_ceil(1000)).unwrap_or(INFINITE - 1)
    });
    let first = WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, left);
    if first == WAIT_TIMEOUT {
        return Ok(None);
    }
    let first = first.wrapping_sub(WAIT_OBJECT_0) as usize;
    if first < handles.len() {
        return Ok(Some(first));
    }
    Err(io::Error::last_os_error())
}

/// A key of the registry's, to write to.
struct Key(HKEY);

impl Key {
    /// `path` in what is the machine's, made if it is not there: with
    /// `options`, as are those above it that are missing.
    fn make(path: &str, options: REG_OPEN_CREATE_OPTIONS) -> io::Result<Self> {
        let mut key = std::ptr::null_mut();
        // SAFETY: the strings end in zero, and `key` has room for the answer.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(path).as_ptr(),
                0,
                std::ptr::null(),
                options,
                KEY_WRITE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        })?;
        Ok(Self(key))
    }

    fn set(&self, name: &str, kind: u32, value: &[u8]) -> io::Result<()> {
        // SAFETY: the name ends in zero, and the value is as long as it says.
        check(unsafe {
            RegSetValueExW(
                self.0,
                wide(name).as_ptr(),
                0,
                kind,
                value.as_ptr(),
                value.len() as u32,
            )
        })
    }

    fn set_number(&self, name: &str, value: u32) -> io::Result<()> {
        self.set(name, REG_DWORD, &value.to_le_bytes())
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: open, and not used after this.
        unsafe { RegCloseKey(self.0) };
    }
}
