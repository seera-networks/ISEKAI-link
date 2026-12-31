//! The service: one tunnel after another, for whoever may have one.
//!
//! **The adapter is there while somebody is at the other end of the pipe.** When
//! their process ends, however it ends, the pipe breaks, and what it asked for
//! is undone here.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context as _};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_NOT_CONNECTED,
};

use super::names::{self, Names};
use super::pipe::{self, Pipe, CHUNK};
use super::wintun::{self, Adapter, Session};
use super::{log, net, Event};
use crate::config::Config;
use crate::protocol::{Reply, Request, MAX_LINE, PATIENCE, TO_ASK};
use crate::{routes, ASKED_AT, INTERFACE};

/// What it is installed as.
pub const NAME: &str = "IsekaiCompanionHelper";

/// How long Windows has for what has just been given to the adapter, before that
/// is taken away: the resets that tell applications their connections are over.
const LAST_WORDS: Duration = Duration::from_millis(100);

/// What `run` was told, and what Windows then starts cannot be.
static CONFIG: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(started, main);

/// Be the service, until Windows stops it. Only Windows can start one.
pub fn run(config: PathBuf) -> anyhow::Result<()> {
    CONFIG.get_or_init(|| config);
    service_dispatcher::start(NAME, started)
        .context("run as the service: only Windows can start this, as Start-Service has it do")
}

fn main(_: Vec<OsString>) {
    if let Err(e) = serve() {
        log::error(&format!("The helper is no service: {e:#}"));
    }
}

fn serve() -> anyhow::Result<()> {
    let stop = Arc::new(Event::new()?);
    let told = stop.clone();
    let status = service_control_handler::register(NAME, move |what| match what {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            told.set();
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let tell = |state, exit_code| {
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: match state {
                ServiceState::Running => {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                }
                _ => ServiceControlAccept::empty(),
            },
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        })
    };
    let well = ServiceExitCode::NO_ERROR;
    tell(ServiceState::StartPending, well)?;
    let served = listen(stop).and_then(|(pipe, config)| {
        // Now it can be asked, which is what "running" is taken to mean.
        tell(ServiceState::Running, well)?;
        answer(&pipe, &config)
    });
    let ended = match served {
        Ok(()) => well,
        // **Said before Windows is told**, which may end the process at once.
        Err(e) => {
            log::error(&format!("The helper stops: {e:#}"));
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    tell(ServiceState::Stopped, ended)?;
    Ok(())
}

fn listen(stop: Arc<Event>) -> anyhow::Result<(Pipe, Config)> {
    if names::clear() {
        log::warning("Removed the rules for names that a run before this one had left.");
    }
    let config = Config::load(CONFIG.get().context("no configuration was named")?)?;
    let find = |user: &String| {
        // One who is gone is nobody, and no reason to refuse the others.
        let sid = pipe::sid_of(user);
        sid.inspect_err(|e| log::warning(&format!("One of `users` can have no tunnel: {e:#}")))
            .ok()
    };
    let sids: Vec<_> = config.users.iter().filter_map(find).collect();
    let pipe = Pipe::listen(ASKED_AT, &sids, stop)?;
    match sids.is_empty() {
        true => log::warning("Nobody may have a tunnel: the configuration names no user."),
        false => log::info(&format!(
            "Ready to open a tunnel for {}.",
            config.users.join(", ")
        )),
    }
    Ok((pipe, config))
}

fn answer(pipe: &Pipe, config: &Config) -> anyhow::Result<()> {
    while pipe.accept().context("wait for somebody to ask")? {
        let who = pipe.client();
        match open(pipe, config) {
            Ok((tunnel, request, without_names)) => {
                let names = match without_names {
                    None => request.names.join(", "),
                    Some(why) => format!("no names: {why}"),
                };
                log::info(&format!(
                    "A tunnel at {} for process {who}, with {names}.",
                    request.address
                ));
                let ended = carry(pipe, &tunnel.session);
                let lost = tunnel.session.dropped();
                drop(tunnel);
                log::info(&format!(
                    "The tunnel for process {who} is closed: {ended}. {lost} packets were lost on \
                     the way to it."
                ));
            }
            Err(e) => log::warning(&format!("Process {who} was refused a tunnel: {e:#}")),
        }
        pipe.disconnect();
    }
    Ok(())
}

/// **Dropping it undoes it**: the names first, so that none leads to an adapter
/// that is gone.
struct Tunnel {
    _names: Option<Names>,
    session: Session,
}

/// Do what is asked, and say so. An error has been told to whoever asked.
fn open(pipe: &Pipe, config: &Config) -> anyhow::Result<(Tunnel, Request, Option<String>)> {
    let opened = read_request(pipe).and_then(|request| {
        let (tunnel, without_names) = set_up(&request, config)?;
        Ok((tunnel, request, without_names))
    });
    let reply = match &opened {
        Ok((_, _, without_names)) => Reply::Opened {
            interface: INTERFACE.to_owned(),
            without_names: without_names.clone(),
        },
        Err(e) => Reply::Refused(format!("{e:#}")),
    };
    let mut line = serde_json::to_vec(&reply)?;
    line.push(b'\n');
    let told = pipe.write_all(&line, Some(Instant::now() + PATIENCE));
    if opened.is_ok() {
        told.context("answer")?;
    } else {
        // What is not read by the time it is disconnected is lost.
        pipe.wait_gone(Instant::now() + TO_ASK);
    }
    opened
}

fn read_request(pipe: &Pipe) -> anyhow::Result<Request> {
    // One allowed to ask is still not allowed to keep others from it, and so has
    // this long for all of it.
    let deadline = Instant::now() + TO_ASK;
    let (mut line, mut some) = (Vec::new(), [0; 4096]);
    while !line.ends_with(b"\n") {
        ensure!(line.len() < MAX_LINE, "the request is too long");
        let len = pipe
            .read(&mut some, Some(deadline))
            .context("no whole request came")?;
        line.extend_from_slice(&some[..len]);
    }
    serde_json::from_slice(&line).context("not a request this helper knows")
}

fn set_up(request: &Request, config: &Config) -> anyhow::Result<(Tunnel, Option<String>)> {
    config.check(request)?;
    let table = routes::table().context("read this machine's routes")?;
    if let Some(other) = routes::in_the_way(&table, request.address, Some(INTERFACE)) {
        bail!("{} is in use here already, by {other}", request.address);
    }
    let session = start(request).or_else(|e| {
        // Windows may have restarted it meanwhile: see `Adapter::create`.
        log::warning(&format!("Making the adapter again: {e:#}"));
        start(request)
    })?;
    let (names, without_names) = match Names::take(&request.names, request.name_server) {
        Ok(names) => (Some(names), None),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    let tunnel = Tunnel {
        _names: names,
        session,
    };
    Ok((tunnel, without_names))
}

fn start(request: &Request) -> anyhow::Result<Session> {
    let adapter = Adapter::create()?;
    net::configure(adapter.luid(), &wintun::ADAPTER, request)
        .with_context(|| format!("set up {INTERFACE}"))?;
    adapter.start()
}

/// Carry packets both ways, until either end is gone. Says which.
fn carry(pipe: &Pipe, session: &Session) -> String {
    let gone = match Event::new() {
        Ok(gone) => gone,
        Err(e) => return e.to_string(),
    };
    std::thread::scope(|scope| {
        let from_adapter = scope.spawn(|| {
            let ended = to_pipe(pipe, session, &gone);
            // Without this direction there is no tunnel. It ends the other one,
            // and is how whoever has it is told.
            pipe.disconnect();
            ended
        });
        let ended = to_adapter(pipe, session);
        // Not until Windows has had what came last.
        std::thread::sleep(LAST_WORDS);
        gone.set();
        // It may be waiting for somebody to read who never will.
        pipe.disconnect();
        match from_adapter.join() {
            Ok(Err(e)) if !is_over(&e) => format!("its adapter failed: {e}"),
            Err(_) => "it failed".to_owned(),
            Ok(_) if pipe.is_stopping() => "the service was told to stop".to_owned(),
            Ok(_) if is_over(&ended) => "its process has closed it".to_owned(),
            Ok(_) => ended.to_string(),
        }
    })
}

/// Whether that is what reading and writing end with when nobody is at the
/// other end any more.
fn is_over(e: &io::Error) -> bool {
    let codes = [
        ERROR_BROKEN_PIPE,
        ERROR_NO_DATA,
        ERROR_OPERATION_ABORTED,
        ERROR_PIPE_NOT_CONNECTED,
    ];
    codes
        .iter()
        .any(|&code| e.raw_os_error() == Some(code as i32))
}

fn to_pipe(pipe: &Pipe, session: &Session, gone: &Event) -> io::Result<()> {
    let mut batch = Vec::with_capacity(2 * CHUNK);
    while session.receive(&mut batch, CHUNK, gone)? {
        pipe.write_all(&batch, None)?;
        batch.clear();
    }
    Ok(())
}

/// Until there is no more to read, and why.
fn to_adapter(pipe: &Pipe, session: &Session) -> io::Error {
    let (mut arrived, mut len) = (vec![0; 2 * CHUNK], 0);
    loop {
        match pipe.read(&mut arrived[len..], None) {
            Ok(more) => len += more,
            Err(e) => return e,
        }
        let mut at = 0;
        while let Some((size, rest)) = arrived[at..len].split_first_chunk() {
            let size = usize::from(u16::from_le_bytes(*size));
            let Some(packet) = rest.get(..size) else {
                break;
            };
            session.send(packet);
            at += 2 + size;
        }
        // Less than one packet, which leaves room to read more.
        arrived.copy_within(at..len, 0);
        len -= at;
    }
}

/// Remove what the service may have left on this machine. For when it is
/// uninstalled.
pub fn clean_up() -> anyhow::Result<()> {
    names::clear();
    wintun::delete_driver()
}
