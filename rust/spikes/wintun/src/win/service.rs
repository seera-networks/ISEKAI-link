//! The helper: `service --user <SID> [--name <host>]...`, as SYSTEM.
//!
//! **The adapter exists only while the user's process is connected.** When that
//! process ends, however it ends, the pipe breaks and everything it asked for
//! is undone here.

use super::{
    net,
    pipe::Pipe,
    wintun::{Adapter, Session},
    Event,
};
use crate::log;
use crate::stack::{DNS, TUN};
use anyhow::{bail, Result};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

pub const NAME: &str = "IsekaiCompanionSpike";
const SUFFIX: &str = ".isekai.internal";
static STOP: OnceLock<Arc<Event>> = OnceLock::new();

define_windows_service!(ffi_main, service_main);

pub fn run() -> Result<()> {
    Ok(service_dispatcher::start(NAME, ffi_main)?)
}

fn service_main(_: Vec<std::ffi::OsString>) {
    super::open_log(r"C:\ProgramData\IsekaiCompanionSpike\helper.log");
    let stop = STOP.get_or_init(|| Arc::new(Event::new().unwrap())).clone();
    let on_control = |c| match c {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            STOP.get().unwrap().set();
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(NAME, on_control).unwrap();
    let tell = |state, code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    };
    tell(ServiceState::Running, 0);
    let r = serve(&stop);
    log(&format!("the service ends: {r:?}"));
    tell(ServiceState::Stopped, r.is_err() as u32);
}

fn serve(stop: &Arc<Event>) -> Result<()> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let (mut user, mut allowed) = (None, Vec::new());
    for pair in args.chunks(2) {
        match pair {
            [k, v] if k == "--user" => user = Some(v.clone()),
            [k, v] if k == "--name" => allowed.push(v.to_ascii_lowercase()),
            other => bail!("what is {other:?}?"),
        }
    }
    let Some(user) = user else {
        bail!("--user <SID> is missing")
    };
    log(&format!(
        "started for {user}; names it may take besides *{SUFFIX}: {allowed:?}"
    ));
    if net::clear_names() {
        log("removed the name rules an earlier run left behind");
    }
    // `stop` ends every wait on the pipe, and so the client that is on it.
    let pipe = Arc::new(Pipe::listen(&user, stop.clone())?);
    while pipe.accept()? {
        log("a client");
        let r = client(&pipe, &allowed);
        log(&format!("the client is gone: {r:?}"));
        pipe.disconnect();
        if super::is_set(stop) {
            break;
        }
    }
    Ok(())
}

/// The names asked for, as rules -- or why not.
///
/// **A rule is for the whole machine, other users and SYSTEM included.** So an
/// ordinary user gets the suffix, which is nobody's, and beyond it only what an
/// administrator allowed when the service was installed.
fn rules(asked: &str, allowed: &[String]) -> Result<Vec<String>> {
    let mut rules = vec![SUFFIX.to_string()];
    for name in asked.split(',').filter(|n| !n.is_empty()) {
        if allowed.iter().any(|a| a == name) {
            rules.push(name.to_string());
        } else if !name.ends_with(SUFFIX) {
            bail!("{name} has not been allowed by an administrator");
        }
    }
    Ok(rules)
}

/// The adapter and the names. **Dropping them is the clean-up**, on every way
/// out of `client`: the names first, so that none points at an adapter gone.
fn bring_up(rules: &[String], mtu: u32) -> Result<(Session, net::Names, String)> {
    let t = Instant::now();
    let adapter = Adapter::create()?;
    let created = t.elapsed();
    net::configure(adapter.luid(), TUN, mtu)?;
    let session = adapter.start()?;
    let names = net::Names::set(rules, DNS)?;
    let took = format!("ok adapter={created:?} all={:?}", t.elapsed());
    Ok((session, names, took))
}

fn client(pipe: &Arc<Pipe>, allowed: &[String]) -> Result<()> {
    let hello = pipe.read_text()?;
    let mut mtu = 0;
    let mut names = "";
    for word in hello.split(' ') {
        match word.split_once('=') {
            Some(("mtu", v)) => mtu = v.parse()?,
            Some(("names", v)) => names = v,
            _ if word == "v1" => {}
            _ => bail!("greeting {hello:?}"),
        }
    }
    let up = if (576..=65535).contains(&mtu) {
        rules(names, allowed).and_then(|rules| bring_up(&rules, mtu))
    } else {
        Err(anyhow::anyhow!("mtu {mtu}"))
    };
    let (session, names) = match up {
        Ok((session, names, took)) => {
            log(&took);
            pipe.send_text(&took)?;
            (session, names)
        }
        Err(e) => {
            pipe.send_text(&format!("refused: {e:#}"))?;
            // Closing the pipe would throw away what was not read yet.
            pipe.wait_gone();
            return Err(e);
        }
    };

    let gone = Event::new()?;
    let r = std::thread::scope(|s| {
        let out = s.spawn(|| -> Result<()> {
            let r = (|| {
                while let Some(batch) = session.batch(&gone)? {
                    pipe.write_all(&batch)?;
                }
                Ok(())
            })();
            // Without this direction the tunnel is dead. This ends the read
            // below, and tells the client by breaking its pipe.
            pipe.disconnect();
            r
        });
        // Ends when the client does, or when the service is told to stop.
        let r = (|| -> Result<()> {
            let (mut buf, mut have) = (vec![0; super::pipe::CHUNK + 65537], 0);
            loop {
                let n = pipe.read(&mut buf[have..])?;
                have += n;
                let whole = session.send_batch(&buf[..have]);
                buf.copy_within(whole..have, 0);
                have -= whole;
            }
        })();
        gone.set();
        // It may be inside a write nobody will read.
        pipe.disconnect();
        if let Ok(Err(e)) = out.join() {
            log(&format!("from the adapter to the client: {e:#}"));
        }
        r
    });
    log(&format!(
        "{} packets found no room in the ring",
        session.dropped.load(Relaxed)
    ));
    drop(names);
    let t = Instant::now();
    drop(session);
    log(&format!("adapter closed in {:?}", t.elapsed()));
    r
}
