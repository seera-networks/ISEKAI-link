//! The pipe the tunnel is asked for on, and then goes through. And who may.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context as _};
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, LookupAccountNameW, SetKernelObjectSecurity, SidTypeAlias, SidTypeGroup,
    SidTypeUser, SidTypeWellKnownGroup, WinLocalSystemSid, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_APPEND_DATA, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, WRITE_DAC,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use super::{check, wait, wide, Event};

/// What one read or write moves at most, and what the pipe holds each way.
pub(crate) const CHUNK: usize = 256 * 1024;

/// Reading and writing. **Not `FILE_CREATE_PIPE_INSTANCE`**, which is the same
/// bit as appending to a file: a user may use the pipe, and not stand up a
/// second one of its name.
const ACCESS: u32 = (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_APPEND_DATA;

/// How long to wait for the one before to be gone. Companion started again at
/// once finds the helper still taking its last tunnel down.
const TO_BE_FREE: Duration = Duration::from_secs(5);

/// The user's end, at `path`.
///
/// It is opened for overlapped I/O.
pub fn connect(path: &Path) -> anyhow::Result<File> {
    let since = Instant::now();
    let is = |e: &io::Error, code| e.raw_os_error() == Some(code as i32);
    let pipe = loop {
        let opened = OpenOptions::new()
            .access_mode(ACCESS)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            // The helper may see who this is, and not act as them.
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path);
        match opened {
            Err(e) if is(&e, ERROR_PIPE_BUSY) => {
                ensure!(
                    since.elapsed() < TO_BE_FREE,
                    "there is a tunnel already: is Companion running?"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            opened => break opened,
        }
    };
    let pipe = pipe.map_err(|e| {
        let why = match e.kind() {
            io::ErrorKind::PermissionDenied => {
                ". The administrator has not named you in its configuration, or has not \
                 restarted the service IsekaiCompanionHelper since"
            }
            io::ErrorKind::NotFound => {
                ". Is the service IsekaiCompanionHelper installed and running?"
            }
            _ => "",
        };
        let what = format!(
            "reach the helper that opens the tunnel, at {}{why}",
            path.display()
        );
        anyhow::Error::new(e).context(what)
    })?;
    // **Is it the helper?** Whoever may make a pipe of this name can have done so
    // while the service was not running. Only SYSTEM's are SYSTEM's.
    ensure!(
        is_systems(&pipe).context("see whose pipe it is")?,
        "{} is not the helper's",
        path.display()
    );
    Ok(pipe)
}

fn is_systems(pipe: &File) -> io::Result<bool> {
    let (mut owner, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: the pipe is open, and there is room for the two answers asked for.
    // The first points into the second, which is freed after it has been read.
    unsafe {
        check(GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        ))?;
        let systems = IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(descriptor);
        Ok(systems)
    }
}

/// What Windows is told of who may use the pipe.
struct Rights(PSECURITY_DESCRIPTOR);

impl Rights {
    /// SYSTEM's, for the users in `sids`, and nothing in it from anywhere else.
    fn of(sids: &[String]) -> anyhow::Result<Self> {
        let users: String = sids
            .iter()
            .map(|sid| format!("(A;;{ACCESS:#x};;;{sid})"))
            .collect();
        let rights = format!("O:SYG:SYD:P(A;;GA;;;SY){users}");
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: the string ends in zero, and there is room for the answer.
        let done = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(&rights).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(io::Error::last_os_error()).context(rights);
        }
        Ok(Self(descriptor))
    }
}

impl Drop for Rights {
    fn drop(&mut self) {
        // SAFETY: it was allocated for this, and is not used after it.
        unsafe { LocalFree(self.0) };
    }
}

/// The helper's end. One reads and one writes, each from a thread of its own.
pub(crate) struct Pipe {
    pipe: OwnedHandle,
    /// Ends whatever is being waited for.
    stop: Arc<Event>,
}

impl Pipe {
    /// Make the pipe `path`, for the users in `sids` and nobody else: not even
    /// an administrator.
    pub fn listen(path: &str, sids: &[String], stop: Arc<Event>) -> anyhow::Result<Self> {
        let rights = Rights::of(sids)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: rights.0,
            bInheritHandle: 0,
        };
        // SAFETY: the name ends in zero, and the attributes are there until it
        // returns.
        let pipe = unsafe {
            CreateNamedPipeW(
                wide(path).as_ptr(),
                // The first of its name or none: never one more of somebody
                // else's.
                PIPE_ACCESS_DUPLEX
                    | FILE_FLAG_OVERLAPPED
                    | FILE_FLAG_FIRST_PIPE_INSTANCE
                    // For `allow`.
                    | WRITE_DAC,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                // **And the only one, as there is one tunnel.**
                1,
                CHUNK as u32,
                CHUNK as u32,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("make the pipe {path}"));
        }
        // SAFETY: it was just made, and nobody else has it.
        let pipe = unsafe { OwnedHandle::from_raw_handle(pipe) };
        Ok(Self { pipe, stop })
    }

    /// From now on it is for the users in `sids`.
    pub fn allow(&self, sids: &[String]) -> anyhow::Result<()> {
        let rights = Rights::of(sids)?;
        // SAFETY: the pipe is open, and the descriptor is one.
        let done =
            unsafe { SetKernelObjectSecurity(self.handle(), DACL_SECURITY_INFORMATION, rights.0) };
        if done == 0 {
            return Err(io::Error::last_os_error()).context("change who may use the pipe");
        }
        Ok(())
    }

    /// Wait for somebody. `false` if told to stop first, and `TimedOut` after
    /// `until`.
    pub fn accept(&self, until: Option<Instant>) -> io::Result<bool> {
        loop {
            // SAFETY: see `io`.
            let done = self.io(until, |at| unsafe { ConnectNamedPipe(self.handle(), at) });
            let Err(e) = done else {
                return Ok(true);
            };
            match e.raw_os_error().map(|code| code as u32) {
                Some(ERROR_PIPE_CONNECTED) => return Ok(true),
                Some(ERROR_OPERATION_ABORTED) => return Ok(false),
                // Somebody came and went before this was called.
                Some(ERROR_NO_DATA) => self.disconnect(),
                _ => return Err(e),
            }
        }
    }

    /// Which process is at the other end, as far as Windows remembers.
    pub fn client(&self) -> u32 {
        let mut process = 0;
        // SAFETY: the pipe is open, and there is room for the answer.
        unsafe { GetNamedPipeClientProcessId(self.handle(), &mut process) };
        process
    }

    /// Whether what is waited for ends because the service does.
    pub fn is_stopping(&self) -> bool {
        self.stop.is_set()
    }

    /// Be rid of whoever is there, and of what either has not read.
    pub fn disconnect(&self) {
        // SAFETY: the pipe is open.
        unsafe { DisconnectNamedPipe(self.handle()) };
    }

    /// Wait for the other end to leave, so that it can read what it was sent.
    ///
    /// **Not `FlushFileBuffers`**: nothing but the other end finishes that, and
    /// one that never reads would keep the service from stopping.
    pub fn wait_gone(&self, until: Instant) {
        // The time is looked at here too: one that never stops sending is never
        // waited for.
        while Instant::now() < until && self.read(&mut [0; 4096], Some(until)).is_ok() {}
    }

    /// Read what is there, or wait for something. `TimedOut` after `until`.
    pub fn read(&self, into: &mut [u8], until: Option<Instant>) -> io::Result<usize> {
        let (start, len) = (into.as_mut_ptr(), into.len() as u32);
        // SAFETY: see `io`. `into` is borrowed until it returns.
        let read = self.io(until, |at| unsafe {
            ReadFile(self.handle(), start, len, std::ptr::null_mut(), at)
        })?;
        match read {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            len => Ok(len),
        }
    }

    pub fn write_all(&self, mut bytes: &[u8], until: Option<Instant>) -> io::Result<()> {
        while !bytes.is_empty() {
            let part = &bytes[..bytes.len().min(CHUNK)];
            // SAFETY: see `io`. `part` is borrowed until it returns.
            let written = self.io(until, |at| unsafe {
                WriteFile(
                    self.handle(),
                    part.as_ptr(),
                    part.len() as u32,
                    std::ptr::null_mut(),
                    at,
                )
            })?;
            bytes = &bytes[written..];
        }
        Ok(())
    }

    fn handle(&self) -> HANDLE {
        self.pipe.as_raw_handle()
    }

    /// Start something, and wait for it to finish: until then, or until told to
    /// stop.
    ///
    /// `start` gets an `OVERLAPPED` that is there until this returns, and by
    /// then Windows is done with it and with whatever `start` gave it.
    fn io(
        &self,
        until: Option<Instant>,
        start: impl FnOnce(*mut OVERLAPPED) -> i32,
    ) -> io::Result<usize> {
        // Asked first: another end that always has something ready is never
        // waited for below, and would outlast being told to stop.
        if self.is_stopping() {
            return Err(io::Error::from_raw_os_error(ERROR_OPERATION_ABORTED as i32));
        }
        let done = Event::new()?;
        // SAFETY: it is numbers and pointers, of which all zeroes is one.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = done.handle();
        let at = &raw mut overlapped;
        let mut late = false;
        if start(at) == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(e);
            }
            // SAFETY: both are events, and open.
            let first = unsafe { wait(&[done.handle(), self.stop.handle()], until) };
            if !matches!(first, Ok(Some(0))) {
                late = matches!(first, Ok(None));
                // SAFETY: the pipe is open, and it was started on it.
                unsafe { CancelIoEx(self.handle(), at) };
            }
        }
        let mut moved = 0;
        // **This waits**, for the end of what has been cancelled too: until then
        // Windows writes to `overlapped`, and to what is being read into.
        // SAFETY: it was started on this pipe with this `overlapped`.
        if unsafe { GetOverlappedResult(self.handle(), at, &mut moved, 1) } == 0 {
            return Err(match late {
                true => io::ErrorKind::TimedOut.into(),
                false => io::Error::last_os_error(),
            });
        }
        Ok(moved as usize)
    }
}

/// The SID of `user`, who is named, or given by it already.
pub(crate) fn sid_of(user: &str) -> anyhow::Result<String> {
    if user.starts_with("S-1-") {
        let mut sid = std::ptr::null_mut();
        // SAFETY: the string ends in zero, and there is room for the answer.
        unsafe {
            if ConvertStringSidToSidW(wide(user).as_ptr(), &mut sid) == 0 {
                bail!("`{user}` is not a SID");
            }
            LocalFree(sid);
        }
        return Ok(user.to_owned());
    }
    // As aligned as a SID has to be.
    let mut sid = [0_u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut domain = [0; 256];
    let (mut sid_len, mut domain_len) = (SECURITY_MAX_SID_SIZE, domain.len() as u32);
    let mut kind = 0;
    let mut text = std::ptr::null_mut();
    // SAFETY: the name ends in zero, there is as much room as is said, and what
    // `text` is made to point to ends in zero and is freed once it is copied.
    unsafe {
        let known = LookupAccountNameW(
            std::ptr::null(),
            wide(user).as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        );
        if known == 0 || ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut text) == 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("find `{user}`"));
        }
        let len = (0..).take_while(|&at| *text.add(at) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        // A machine and a domain have names as well, and none at all is one.
        let who = [
            SidTypeUser,
            SidTypeGroup,
            SidTypeAlias,
            SidTypeWellKnownGroup,
        ];
        ensure!(who.contains(&kind), "`{user}` is no user");
        Ok(sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_are_found_by_name_and_by_sid() {
        assert_eq!(sid_of("SYSTEM").unwrap(), "S-1-5-18");
        assert_eq!(sid_of("S-1-5-18").unwrap(), "S-1-5-18");
        let machine = std::env::var("COMPUTERNAME").unwrap();
        for nobody in [
            "",
            &machine,
            "S-1-",
            "S-1-5-18)(A;;GA;;;WD",
            "nobody-has-this-name",
        ] {
            assert!(sid_of(nobody).is_err(), "{nobody}");
        }
    }

    #[test]
    fn a_helper_that_is_not_there_is_said_to_be_missing() {
        let error = connect(Path::new(r"\\.\pipe\isekai-companion-not-there")).unwrap_err();
        assert!(
            error.to_string().contains("installed and running"),
            "{error}"
        );
    }

    /// A pipe of anybody's but SYSTEM's, which a test can make.
    #[test]
    fn somebody_elses_pipe_is_not_the_helpers() {
        let name = format!(r"\\.\pipe\isekai-companion-test-{}", std::process::id());
        // SAFETY: the name ends in zero, and the pipe is closed by its owner.
        let _theirs = unsafe {
            let pipe = CreateNamedPipeW(
                wide(&name).as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                4096,
                4096,
                0,
                std::ptr::null(),
            );
            assert_ne!(pipe, INVALID_HANDLE_VALUE);
            OwnedHandle::from_raw_handle(pipe)
        };
        let error = connect(Path::new(&name)).unwrap_err().to_string();
        assert!(error.contains("not the helper's"), "{error}");
        let error = connect(Path::new(&name)).unwrap_err().to_string();
        assert!(error.contains("a tunnel already"), "{error}");
    }
}
