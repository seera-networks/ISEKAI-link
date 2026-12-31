//! See `README.md`. One binary, several roles:
//!
//! - `service`: what the service control manager starts. Owns the adapter.
//! - `body`: the unprivileged end. Reaches the adapter through the pipe only.
//! - `direct`: both in one elevated process, no pipe -- the baseline the pipe's
//!   cost is measured against.
//! - `bench`: an ordinary application on the machine, using ordinary sockets.

mod bench;
#[cfg_attr(not(windows), allow(dead_code))]
mod stack;
#[cfg(windows)]
mod win;

use anyhow::{bail, Result};

/// `[len: u16 LE][packet]`, repeated: how packets travel over the pipe, and how
/// they are handed around inside a process too, so that the two paths differ
/// only in the pipe.
pub fn push_frame(batch: &mut Vec<u8>, packet: &[u8]) {
    batch.extend_from_slice(&(packet.len() as u16).to_le_bytes());
    batch.extend_from_slice(packet);
}

/// The packets of a batch, and how many bytes of it were whole frames.
pub fn frames(batch: &[u8]) -> (Vec<std::ops::Range<usize>>, usize) {
    let (mut at, mut out) = (0, Vec::new());
    while let Some(head) = batch.get(at..at + 2) {
        let len = u16::from_le_bytes([head[0], head[1]]) as usize;
        if batch.len() < at + 2 + len {
            break;
        }
        out.push(at + 2..at + 2 + len);
        at += 2 + len;
    }
    (out, at)
}

pub fn log(text: &str) {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let t = START.get_or_init(std::time::Instant::now).elapsed();
    let line = format!("{:9.3} {text}\n", t.as_secs_f64());
    eprint!("{line}");
    #[cfg(windows)]
    win::log_to_file(&line);
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["bench", rest @ ..] => bench::run(rest),
        #[cfg(windows)]
        ["service", ..] => win::service::run(),
        #[cfg(windows)]
        ["body", rest @ ..] => win::body(rest),
        #[cfg(windows)]
        ["direct", rest @ ..] => win::direct(rest),
        #[cfg(windows)]
        ["delete-driver"] => win::wintun::delete_driver(),
        _ => bail!("roles: service | body [mtu] [name=ip ...] | direct [mtu] [name=ip ...] | bench ... | delete-driver"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_batch_cut_anywhere_keeps_its_whole_frames() {
        let mut batch = Vec::new();
        push_frame(&mut batch, b"one");
        push_frame(&mut batch, b"");
        push_frame(&mut batch, b"three");
        assert_eq!(frames(&batch).0.len(), 3);
        for cut in 0..batch.len() {
            let (f, whole) = frames(&batch[..cut]);
            assert!(whole <= cut);
            assert_eq!(
                f.len(),
                if cut < 5 {
                    0
                } else if cut < 7 {
                    1
                } else {
                    2
                }
            );
        }
    }
}
