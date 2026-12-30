pub mod net;
pub mod pipe;
pub mod service;
pub mod wintun;

use crate::stack::{Stack, DNS, TUN};
use crate::{frames, log};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::Write;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn last() -> std::io::Error {
    std::io::Error::last_os_error()
}

static LOG: OnceLock<std::sync::Mutex<std::fs::File>> = OnceLock::new();

/// A service has no console. Only it calls this with a path.
pub fn open_log(path: &str) {
    if let Ok(f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = LOG.set(f.into());
    }
}
pub fn log_to_file(line: &str) {
    if let Some(f) = LOG.get() {
        let _ = f.lock().unwrap().write_all(line.as_bytes());
    }
}

/// A manual-reset event: once set, everything waiting on it stays woken.
pub struct Event(pub HANDLE);
unsafe impl Send for Event {}
unsafe impl Sync for Event {}
impl Event {
    pub fn new() -> Result<Self> {
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if h.is_null() {
            return Err(last()).context("CreateEvent");
        }
        Ok(Self(h))
    }
    pub fn set(&self) {
        unsafe { SetEvent(self.0) };
    }
}
impl Drop for Event {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub fn is_set(e: &Event) -> bool {
    unsafe { WaitForSingleObject(e.0, 0) == WAIT_OBJECT_0 }
}

/// Which of these was signalled first, in order.
pub fn wait_any(handles: &[HANDLE]) -> Result<usize> {
    let r = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE) };
    let i = r.wrapping_sub(WAIT_OBJECT_0) as usize;
    if i >= handles.len() {
        return Err(last()).context("WaitForMultipleObjects");
    }
    Ok(i)
}

struct Args {
    mtu: usize,
    names: HashMap<String, std::net::Ipv4Addr>,
}
fn parse(args: &[&str]) -> Result<Args> {
    let mut a = Args {
        mtu: 1500,
        names: HashMap::new(),
    };
    for arg in args {
        match arg.split_once('=') {
            Some((name, ip)) => drop(a.names.insert(name.to_ascii_lowercase(), ip.parse()?)),
            None => a.mtu = arg.parse()?,
        }
    }
    Ok(a)
}

/// The unprivileged end.
pub fn body(args: &[&str]) -> Result<()> {
    let a = parse(args)?;
    let t = std::time::Instant::now();
    let pipe = pipe::connect()?;
    let names = a.names.keys().cloned().collect::<Vec<_>>().join(",");
    pipe.send_text(&format!("v1 mtu={} names={names}", a.mtu))?;
    let answer = pipe.read_text()?;
    log(&format!(
        "helper: {answer} ({:?} since connecting)",
        t.elapsed()
    ));
    if !answer.starts_with("ok") {
        bail!("the helper refused");
    }
    let pipe = Arc::new(pipe);
    let (batches, rx) = sync_channel(16);
    let reader = pipe.clone();
    // **Blocking when the stack is behind, rather than queueing.** The pipe then
    // fills, the helper stops reading the ring, and Wintun drops at the far end:
    // no queue on this side grows with what an application sends.
    std::thread::spawn(move || {
        let mut tail: Vec<u8> = Vec::new();
        let mut buf = vec![0; pipe::CHUNK];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(n) if n > 0 => n,
                other => return log(&format!("the pipe ended: {other:?}")),
            };
            let mut batch = std::mem::take(&mut tail);
            batch.extend_from_slice(&buf[..n]);
            let whole = frames(&batch).1;
            tail = batch.split_off(whole);
            if !batch.is_empty() && batches.send(batch).is_err() {
                return;
            }
        }
    });
    Stack::new(a.mtu, a.names).run(rx, |out| pipe.write_all(out))
}

/// Everything in one elevated process: what the pipe is measured against.
pub fn direct(args: &[&str]) -> Result<()> {
    let a = parse(args)?;
    let adapter = wintun::Adapter::create()?;
    net::configure(adapter.luid(), TUN, a.mtu as u32)?;
    let session = Arc::new(adapter.start()?);
    log(&format!(
        "direct: up, names are answered at {DNS} only when asked there"
    ));
    let (batches, rx) = sync_channel(16);
    let (reader, never) = (session.clone(), Event::new()?);
    std::thread::spawn(move || loop {
        let batch = match reader.batch(&never) {
            Ok(Some(batch)) => batch,
            other => return log(&format!("the adapter ended: {:?}", other.err())),
        };
        if batches.send(batch).is_err() {
            return;
        }
    });
    Stack::new(a.mtu, a.names).run(rx, |out| {
        session.send_batch(out);
        Ok(())
    })
}
