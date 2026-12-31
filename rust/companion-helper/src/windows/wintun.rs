//! `wintun.dll`, by the functions in its `wintun.h` and nothing else, which is
//! what its licence lets a program that comes with it use.

use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::Context as _;
use windows_sys::core::{GUID, PCWSTR};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CMP_WaitNoPendingInstallEvents;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
};

use super::{log, wait, wide, Event};
use crate::INTERFACE;

/// **The same each time**: Windows then takes it for the network it has seen
/// before, rather than asking about a new one and remembering that as well.
pub const ADAPTER: GUID = GUID::from_u128(0x3d7f2eb2_a889_4ea0_8941_354b184fb23d);

/// How much waits in either direction. More than the pipe holds.
const RING: u32 = 8 << 20;

/// How long Windows has to be done with an adapter that was just made.
const TO_SETTLE: Duration = Duration::from_secs(5);

type Ptr = *mut c_void;

struct Api {
    create: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Ptr,
    close: unsafe extern "system" fn(Ptr),
    luid: unsafe extern "system" fn(Ptr, *mut NET_LUID_LH),
    delete_driver: unsafe extern "system" fn() -> i32,
    set_logger: unsafe extern "system" fn(unsafe extern "system" fn(i32, u64, PCWSTR)),
    start: unsafe extern "system" fn(Ptr, u32) -> Ptr,
    end: unsafe extern "system" fn(Ptr),
    wait_event: unsafe extern "system" fn(Ptr) -> HANDLE,
    receive: unsafe extern "system" fn(Ptr, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Ptr, *const u8),
    allocate: unsafe extern "system" fn(Ptr, u32) -> *mut u8,
    send: unsafe extern "system" fn(Ptr, *const u8),
}

/// What it says while it works, which is most of it of no interest.
unsafe extern "system" fn logger(level: i32, _when: u64, text: PCWSTR) {
    let len = (0..).take_while(|&at| *text.add(at) != 0).count();
    let text = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
    match level {
        1 => log::warning(&format!("wintun: {text}")),
        2 => log::error(&format!("wintun: {text}")),
        _ => {}
    }
}

// The types are the ones in `Api`, which is where they can be read.
#[allow(clippy::missing_transmute_annotations)]
fn api() -> anyhow::Result<&'static Api> {
    static API: OnceLock<Api> = OnceLock::new();
    if let Some(api) = API.get() {
        return Ok(api);
    }
    // SAFETY: the names end in zero, and each function is of the type that
    // `wintun.h` says it is of.
    let api = unsafe {
        // **Beside the helper and nowhere else.** This runs as SYSTEM: a library
        // found by way of the working directory or `PATH` would be anybody's
        // code, and run as SYSTEM.
        let library = LoadLibraryExW(
            wide("wintun.dll").as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
        );
        if library.is_null() {
            return Err(io::Error::last_os_error())
                .context("load wintun.dll, which has to be beside the helper");
        }
        macro_rules! function {
            ($name:literal) => {
                std::mem::transmute(
                    GetProcAddress(library, $name.as_ptr().cast())
                        .with_context(|| format!("there is no {:?} in wintun.dll", $name))?,
                )
            };
        }
        let api = Api {
            create: function!(c"WintunCreateAdapter"),
            close: function!(c"WintunCloseAdapter"),
            luid: function!(c"WintunGetAdapterLUID"),
            delete_driver: function!(c"WintunDeleteDriver"),
            set_logger: function!(c"WintunSetLogger"),
            start: function!(c"WintunStartSession"),
            end: function!(c"WintunEndSession"),
            wait_event: function!(c"WintunGetReadWaitEvent"),
            receive: function!(c"WintunReceivePacket"),
            release: function!(c"WintunReleaseReceivePacket"),
            allocate: function!(c"WintunAllocateSendPacket"),
            send: function!(c"WintunSendPacket"),
        };
        (api.set_logger)(logger);
        api
    };
    Ok(API.get_or_init(|| api))
}

/// Remove the driver from this machine, if nobody else uses it.
pub fn delete_driver() -> anyhow::Result<()> {
    // SAFETY: it takes nothing.
    if unsafe { (api()?.delete_driver)() } == 0 {
        return Err(io::Error::last_os_error()).context("remove Wintun's driver");
    }
    Ok(())
}

/// The adapter, which is there for as long as this is, or this process.
pub struct Adapter {
    adapter: Ptr,
    api: &'static Api,
}

impl Adapter {
    pub fn create() -> anyhow::Result<Self> {
        let api = api()?;
        // SAFETY: the names end in zero.
        let adapter =
            unsafe { (api.create)(wide(INTERFACE).as_ptr(), wide("ISEKAI").as_ptr(), &ADAPTER) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error()).context("make the tunnel's adapter");
        }
        let adapter = Self { adapter, api };
        // **It is there, and Windows may not be done with it.** Made again soon
        // after the one before, about one in a hundred has its driver installed
        // once more. That restarts it, and ends whatever goes through it by then.
        // SAFETY: it takes a number.
        let settled = unsafe { CMP_WaitNoPendingInstallEvents(TO_SETTLE.as_millis() as u32) };
        if settled != WAIT_OBJECT_0 {
            log::warning("Windows is still installing devices, which may end the tunnel.");
        }
        Ok(adapter)
    }

    pub fn luid(&self) -> NET_LUID_LH {
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: the adapter is open, and there is room for the answer.
        unsafe { (self.api.luid)(self.adapter, &mut luid) };
        luid
    }

    /// Have packets come and go.
    pub fn start(self) -> anyhow::Result<Session> {
        // SAFETY: the adapter is open, and has no session yet.
        let session = unsafe { (self.api.start)(self.adapter, RING) };
        if session.is_null() {
            return Err(io::Error::last_os_error()).context("start the tunnel's adapter");
        }
        Ok(Session {
            session,
            adapter: self,
            dropped: AtomicU64::new(0),
        })
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: open, and not used after this.
        unsafe { (self.api.close)(self.adapter) };
    }
}

pub struct Session {
    session: Ptr,
    adapter: Adapter,
    /// How many packets there was no room for on their way in.
    dropped: AtomicU64,
}

// SAFETY: `wintun.h` says of each function used on a session that threads may
// share it.
unsafe impl Sync for Session {}

impl Session {
    /// Add packets to `into`, each with its length before it: what is there, up
    /// to `most` bytes and a packet, or the first to come. `false` if `stop`
    /// was first.
    pub fn receive(&self, into: &mut Vec<u8>, most: usize, stop: &Event) -> io::Result<bool> {
        let api = self.adapter.api;
        while into.len() < most {
            let mut len = 0;
            // SAFETY: the session is open, and there is room for the length.
            let packet = unsafe { (api.receive)(self.session, &mut len) };
            if !packet.is_null() {
                // No packet of Wintun's is longer than two bytes can say.
                into.extend((len as u16).to_le_bytes());
                // SAFETY: that many bytes are there until it is released, which
                // is once.
                unsafe {
                    into.extend(std::slice::from_raw_parts(packet, len as usize));
                    (api.release)(self.session, packet);
                }
                continue;
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_NO_MORE_ITEMS as i32) {
                return Err(e);
            }
            if !into.is_empty() {
                break;
            }
            // SAFETY: both are events, and there for as long as these are.
            let first = unsafe { wait(&[stop.handle(), (api.wait_event)(self.session)], None) }?;
            if first == Some(0) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Send one packet. It is lost if there is no room, as on any network.
    pub fn send(&self, packet: &[u8]) {
        let api = self.adapter.api;
        if packet.is_empty() {
            return;
        }
        // SAFETY: there is room for as many bytes as were asked for, which are
        // written before it is sent, which is once.
        unsafe {
            let room = (api.allocate)(self.session, packet.len() as u32);
            if room.is_null() {
                self.dropped.fetch_add(1, Relaxed);
                return;
            }
            std::ptr::copy_nonoverlapping(packet.as_ptr(), room, packet.len());
            (api.send)(self.session, room);
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: open, and not used after this. The adapter is closed next.
        unsafe { (self.adapter.api.end)(self.session) };
    }
}
