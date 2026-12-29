//! `wintun.dll`, by the API in its `wintun.h` and nothing else -- which is what
//! its licence allows software that ships it to use.

use super::{last, wait_any, wide, Event};
use crate::{frames, log, push_frame};
use anyhow::{bail, Context, Result};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use windows_sys::core::{GUID, PCWSTR};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_ITEMS, HANDLE};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};

type Ptr = *mut c_void;
struct Api {
    create: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Ptr,
    close: unsafe extern "system" fn(Ptr),
    luid: unsafe extern "system" fn(Ptr, *mut NET_LUID_LH),
    version: unsafe extern "system" fn() -> u32,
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

unsafe extern "system" fn logger(level: i32, _: u64, text: PCWSTR) {
    let len = (0..).take_while(|&i| *text.add(i) != 0).count();
    log(&format!(
        "wintun[{level}]: {}",
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    ));
}

fn api() -> Result<&'static Api> {
    static API: OnceLock<Api> = OnceLock::new();
    if let Some(a) = API.get() {
        return Ok(a);
    }
    unsafe {
        // **Beside the program or in System32, and nowhere else**: this runs as
        // SYSTEM, so a DLL found through the working directory or `PATH` would
        // be somebody else's code running as SYSTEM.
        let dll = LoadLibraryExW(
            wide("wintun.dll").as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if dll.is_null() {
            return Err(last()).context("wintun.dll");
        }
        macro_rules! f {
            ($name:literal) => {
                std::mem::transmute(
                    GetProcAddress(dll, concat!($name, "\0").as_ptr()).context($name)?,
                )
            };
        }
        let a = Api {
            create: f!("WintunCreateAdapter"),
            close: f!("WintunCloseAdapter"),
            luid: f!("WintunGetAdapterLUID"),
            version: f!("WintunGetRunningDriverVersion"),
            delete_driver: f!("WintunDeleteDriver"),
            set_logger: f!("WintunSetLogger"),
            start: f!("WintunStartSession"),
            end: f!("WintunEndSession"),
            wait_event: f!("WintunGetReadWaitEvent"),
            receive: f!("WintunReceivePacket"),
            release: f!("WintunReleaseReceivePacket"),
            allocate: f!("WintunAllocateSendPacket"),
            send: f!("WintunSendPacket"),
        };
        (a.set_logger)(logger);
        Ok(API.get_or_init(|| a))
    }
}

pub fn delete_driver() -> Result<()> {
    if unsafe { (api()?.delete_driver)() } == 0 {
        return Err(last()).context("WintunDeleteDriver");
    }
    println!("the driver is gone");
    Ok(())
}

/// Closing it removes the adapter, and so does the end of the process.
pub struct Adapter(Ptr, &'static Api);
unsafe impl Send for Adapter {}
unsafe impl Sync for Adapter {}

impl Adapter {
    pub fn create() -> Result<Self> {
        let a = api()?;
        // The same GUID each time: Windows then sees the network it saw before,
        // rather than asking about, and remembering, a new one per start.
        let guid = GUID::from_u128(0x7d1c9a52_3f0e_4a61_9c6b_15e7a1000001);
        let h = unsafe {
            (a.create)(
                wide("ISEKAI Companion spike").as_ptr(),
                wide("ISEKAI").as_ptr(),
                &guid,
            )
        };
        if h.is_null() {
            return Err(last()).context("WintunCreateAdapter");
        }
        let v = unsafe { (a.version)() };
        log(&format!("wintun driver {}.{}", v >> 16, v & 0xffff));
        Ok(Self(h, a))
    }
    pub fn luid(&self) -> NET_LUID_LH {
        let mut l = NET_LUID_LH { Value: 0 };
        unsafe { (self.1.luid)(self.0, &mut l) };
        l
    }
    pub fn start(self) -> Result<Session> {
        let h = unsafe { (self.1.start)(self.0, 8 << 20) };
        if h.is_null() {
            return Err(last()).context("WintunStartSession");
        }
        Ok(Session {
            h,
            adapter: self,
            dropped: AtomicU64::new(0),
        })
    }
}
impl Drop for Adapter {
    fn drop(&mut self) {
        unsafe { (self.1.close)(self.0) };
    }
}

pub struct Session {
    h: Ptr,
    adapter: Adapter,
    /// Packets there was no room in the ring for.
    pub dropped: AtomicU64,
}
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

impl Session {
    /// Everything waiting, up to a pipe's worth; `None` once `stop` is set.
    pub fn batch(&self, stop: &Event) -> Result<Option<Vec<u8>>> {
        let a = self.adapter.1;
        let mut batch = Vec::new();
        loop {
            let mut len = 0;
            let p = unsafe { (a.receive)(self.h, &mut len) };
            if !p.is_null() {
                push_frame(&mut batch, unsafe {
                    std::slice::from_raw_parts(p, len as usize)
                });
                unsafe { (a.release)(self.h, p) };
                if batch.len() < super::pipe::CHUNK - 65537 {
                    continue;
                }
            } else {
                let e = unsafe { GetLastError() };
                if e != ERROR_NO_MORE_ITEMS {
                    bail!(
                        "WintunReceivePacket: {}",
                        std::io::Error::from_raw_os_error(e as i32)
                    );
                }
            }
            if !batch.is_empty() {
                return Ok(Some(batch));
            }
            if wait_any(&[stop.0, unsafe { (a.wait_event)(self.h) }])? == 0 {
                return Ok(None);
            }
        }
    }
    /// Sends the whole frames of `batch`, and says how many bytes those were.
    pub fn send_batch(&self, batch: &[u8]) -> usize {
        let a = self.adapter.1;
        let (ranges, whole) = frames(batch);
        for r in ranges.into_iter().filter(|r| !r.is_empty()) {
            unsafe {
                let p = (a.allocate)(self.h, r.len() as u32);
                if p.is_null() {
                    self.dropped.fetch_add(1, Relaxed);
                    continue;
                }
                std::ptr::copy_nonoverlapping(batch[r.clone()].as_ptr(), p, r.len());
                (a.send)(self.h, p);
            }
        }
        whole
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { (self.adapter.1.end)(self.h) };
    }
}
