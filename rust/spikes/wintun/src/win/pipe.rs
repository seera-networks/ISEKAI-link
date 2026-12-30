//! The named pipe between the two processes, and who is allowed on it.

use super::{last, wait_any, wide, Event};
use anyhow::{bail, Context, Result};
use std::sync::Arc;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// **Under a prefix only administrators and SYSTEM may create names in.** On an
/// ordinary name any user could stand first while the service is stopped, and
/// `FIRST_PIPE_INSTANCE` then keeps the service from starting at all.
const NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\isekai-companion-spike";
/// What one read or write moves at most, and the pipe's own buffer each way.
pub const CHUNK: usize = 256 * 1024;
/// Read and write, **without `FILE_CREATE_PIPE_INSTANCE`**: the user may use
/// the pipe, not stand up a second server on its name.
const ACCESS: u32 = (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_APPEND_DATA;

pub struct Pipe {
    h: HANDLE,
    /// Set to abandon whatever is being waited for.
    stop: Arc<Event>,
}
unsafe impl Send for Pipe {}
unsafe impl Sync for Pipe {}
impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.h) };
    }
}

impl Pipe {
    /// The service's end, for `sid` and nobody else -- not even an administrator.
    pub fn listen(sid: &str, stop: Arc<Event>) -> Result<Self> {
        let sddl = format!("O:SYG:SYD:P(A;;GA;;;SY)(A;;{ACCESS:#x};;;{sid})");
        unsafe {
            let mut sd = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(&sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(last()).context(sddl);
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let h = CreateNamedPipeW(
                wide(NAME).as_ptr(),
                // FIRST_PIPE_INSTANCE: fail rather than join a name somebody took first.
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                CHUNK as u32,
                CHUNK as u32,
                0,
                &sa,
            );
            let e = last();
            LocalFree(sd);
            if h == INVALID_HANDLE_VALUE {
                return Err(e).context("CreateNamedPipe");
            }
            Ok(Self { h, stop })
        }
    }

    /// `false` when told to stop first.
    pub fn accept(&self) -> Result<bool> {
        loop {
            let Err(e) = self.io(|o| unsafe { ConnectNamedPipe(self.h, o) }) else {
                return Ok(true);
            };
            match e.raw_os_error().map(|e| e as u32) {
                Some(ERROR_PIPE_CONNECTED) => return Ok(true),
                Some(ERROR_OPERATION_ABORTED) => return Ok(false),
                // Somebody came and went before this was called.
                Some(ERROR_NO_DATA) => self.disconnect(),
                _ => return Err(e).context("ConnectNamedPipe"),
            }
        }
    }

    /// Drops the client, and what either side had not read.
    pub fn disconnect(&self) {
        unsafe { DisconnectNamedPipe(self.h) };
    }
    /// Waits for the client to leave, so that it can read what it was sent.
    ///
    /// **Not `FlushFileBuffers`**: nothing ends that but the client, and one
    /// that never reads would keep the service from stopping.
    pub fn wait_gone(&self) {
        while self.read(&mut [0; 256]).is_ok() {}
    }

    fn io(&self, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> std::io::Result<usize> {
        // Asked first: a peer that always has something ready is never waited
        // for below, and would otherwise outlast every request to stop.
        if super::is_set(&self.stop) {
            return Err(std::io::Error::from_raw_os_error(
                ERROR_OPERATION_ABORTED as i32,
            ));
        }
        let done = Event::new().map_err(std::io::Error::other)?;
        unsafe {
            let mut o: OVERLAPPED = std::mem::zeroed();
            o.hEvent = done.0;
            if start(&mut o) == 0 {
                let e = last();
                if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    return Err(e);
                }
                if !matches!(wait_any(&[done.0, self.stop.0]), Ok(0)) {
                    CancelIoEx(self.h, &o);
                }
            }
            // Waits: the kernel still writes to `o` until the cancel lands.
            let mut n = 0;
            if GetOverlappedResult(self.h, &o, &mut n, 1) == 0 {
                return Err(last());
            }
            Ok(n as usize)
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.io(|o| unsafe {
            ReadFile(
                self.h,
                buf.as_mut_ptr(),
                buf.len() as u32,
                std::ptr::null_mut(),
                o,
            )
        })
    }
    pub fn write_all(&self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let part = &data[..data.len().min(CHUNK)];
            let n = self.io(|o| unsafe {
                WriteFile(
                    self.h,
                    part.as_ptr(),
                    part.len() as u32,
                    std::ptr::null_mut(),
                    o,
                )
            })?;
            data = &data[n..];
        }
        Ok(())
    }
    pub fn send_text(&self, text: &str) -> Result<()> {
        let mut b = Vec::new();
        crate::push_frame(&mut b, text.as_bytes());
        self.write_all(&b)
    }
    /// Reads one frame and not a byte more: packets may be right behind it.
    pub fn read_text(&self) -> Result<String> {
        let mut head = [0; 2];
        self.read_exact(&mut head)?;
        let mut b = vec![0; u16::from_le_bytes(head) as usize];
        if b.len() > 4096 {
            bail!("a greeting of {} bytes", b.len());
        }
        self.read_exact(&mut b)?;
        Ok(String::from_utf8(b)?)
    }
    fn read_exact(&self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.read(buf)?;
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

/// The user's end.
pub fn connect() -> Result<Pipe> {
    unsafe {
        let h = CreateFileW(
            wide(NAME).as_ptr(),
            ACCESS,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            // The helper may see who is calling, not act as them.
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(last()).context("opening the helper's pipe");
        }
        let pipe = Pipe {
            h,
            stop: Arc::new(Event::new()?),
        };
        // **Is it the helper?** Any program can create the name while the
        // service is not running; only SYSTEM can own it as SYSTEM.
        let (mut owner, mut sd) = (std::ptr::null_mut(), std::ptr::null_mut());
        let e = GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        let ours = e == 0 && IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(sd);
        if !ours {
            bail!("the pipe is not the helper's (owner check: {e})");
        }
        Ok(pipe)
    }
}
