//! A connection that is made when something asks for it, and put away when
//! nothing has used it for a while (`docs/companion_tunnel_plan.md` §4).
//!
//! ```text
//!  Idle ──lease()──▶ Connecting ──up──▶ Connected ──unused for `idle`──▶ Idle
//!    ▲                   │failed            │lost soon after it came up
//!    └── Waiting (1, 2, 4, 8, 15 s) ◀───────┘
//!                        │failed, and only a person can fix it
//!                        ▼
//!                   NeedsAction (asked again after a minute)
//! ```
//!
//! **One connection, however many ask.** Whoever asks while it is being made
//! waits for that one. While it is waiting out a failure, asking is refused at
//! once: the answer would not change, and an application retrying on its own
//! would otherwise send Identity and the proxy a request each time.
//!
//! This module knows nothing of what the connection is; [`Dial`] and [`Link`]
//! say that, and [`server`] is the one that reaches a portal server.

use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::pin::pin;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

pub mod server;

/// Makes the connection.
pub trait Dial: Send + 'static {
    /// What a successful dial produces.
    type Link: Link;

    /// Connect, or say why not.
    ///
    /// **Has to end by itself**, when it takes too long and when whatever owns
    /// this is stopping: everyone waiting for the connection waits for this.
    fn dial(&mut self) -> impl Future<Output = Result<Self::Link, Failure>> + Send;
}

/// A connection that is up.
pub trait Link: Send + 'static {
    /// What a [`Lease`] gives access to. It has to stop being usable, rather
    /// than keep the connection open, once [`close`](Self::close) starts.
    type Handle: Clone + Send + Sync + 'static;

    /// Another handle on this connection.
    fn handle(&self) -> Self::Handle;

    /// Wait until the connection is lost, and say how.
    fn ended(&mut self) -> impl Future<Output = String> + Send;

    /// Take the connection down, and wait for it to be gone.
    fn close(self) -> impl Future<Output = ()> + Send;
}

/// Why a dial failed, as what is to be done about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// It may work later.
    Transient(String),
    /// It will not work until a person does something: signs in, pairs again.
    NeedsAction(String),
}

/// What the connection is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// There is none, and nothing has asked for one.
    Idle,
    Connecting,
    Connected,
    /// The last attempt failed; asking is refused until `until`.
    Waiting {
        why: String,
        until: Instant,
    },
    /// The last attempt failed in a way only a person can fix. Asking is
    /// refused until `until`, and then tried again: nothing here is told when
    /// the person has done it.
    NeedsAction {
        why: String,
        until: Instant,
    },
    /// Shut down, with everything it had open closed.
    Stopped,
}

/// Why there is no connection to be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// The waits after a failure, in seconds: the first, the second, and so on,
/// with the last one repeated. What the Android share service has used.
const BACKOFF: [u64; 5] = [1, 2, 4, 8, 15];

/// How long after a [`Failure::NeedsAction`] the next request tries again.
///
/// A person who has just signed in should not have to wait long, and an
/// application that keeps retrying should not have each one sent on.
const ACTION_RETRY: Duration = Duration::from_secs(60);

/// A connection lost sooner than this counts as another failed attempt.
///
/// One that lasted longer was working, and is replaced as soon as something
/// asks. Without the distinction, a server that accepts and then drops every
/// connection would be dialed as fast as an application can retry.
const SETTLED: Duration = Duration::from_secs(15);

/// How long [`Dial::dial`] is waited for once this is stopping.
const DIAL_STOP: Duration = Duration::from_secs(5);

/// The default for how long a connection nothing uses is kept.
pub const IDLE: Duration = Duration::from_secs(300);

type Reply<H> = oneshot::Sender<Result<Lease<H>, Refused>>;

/// A connection made on demand. Cloning it gives another way to ask for the
/// same one.
pub struct OnDemand<H> {
    requests: mpsc::Sender<Reply<H>>,
    state: watch::Receiver<State>,
}

impl<H> Clone for OnDemand<H> {
    fn clone(&self) -> Self {
        Self {
            requests: self.requests.clone(),
            state: self.state.clone(),
        }
    }
}

impl<H: Clone + Send + Sync + 'static> OnDemand<H> {
    /// Nothing is dialed until the first [`lease`](Self::lease).
    ///
    /// `idle` is how long the connection is kept with no [`Lease`] out.
    /// Cancelling `shutdown` closes it; wait for [`stopped`](Self::stopped).
    ///
    /// What it logs is in the span this is called in, which can say which
    /// connection it is about.
    pub fn start<D>(dialer: D, idle: Duration, shutdown: CancellationToken) -> Self
    where
        D: Dial,
        D::Link: Link<Handle = H>,
    {
        let (requests, asked) = mpsc::channel(64);
        let (publish, state) = watch::channel(State::Idle);
        tokio::spawn(
            Keeper {
                dialer,
                idle,
                asked,
                state: publish,
                shutdown,
                closing: JoinSet::new(),
                failures: 0,
            }
            .run()
            .instrument(tracing::Span::current()),
        );
        Self { requests, state }
    }

    /// Use the connection, making it first if there is none.
    ///
    /// It is kept for at least as long as the lease is held. Waits for a dial
    /// in progress, and is refused at once while a failed one is waited out.
    pub async fn lease(&self) -> Result<Lease<H>, Refused> {
        let (reply, answer) = oneshot::channel();
        let stopping = || Refused("shutting down".to_owned());
        self.requests.send(reply).await.map_err(|_| stopping())?;
        answer.await.map_err(|_| stopping())?
    }

    /// What the connection is doing, and every change to it.
    pub fn state(&self) -> watch::Receiver<State> {
        self.state.clone()
    }

    /// Wait until `shutdown` has been acted on and everything is closed.
    pub async fn stopped(&self) {
        // An error is the keeper having gone, which is as stopped as it gets.
        let _ = self
            .state
            .clone()
            .wait_for(|state| *state == State::Stopped)
            .await;
    }
}

/// The connection, for as long as this is held.
///
/// Holding one is what "in use" means. **Dropping the handle inside it is the
/// holder's job when the connection ends**; the lease does not do it.
pub struct Lease<H> {
    handle: H,
    _held: Held,
}

impl<H> Deref for Lease<H> {
    type Target = H;

    fn deref(&self) -> &H {
        &self.handle
    }
}

/// One count on a connection's leases.
struct Held(watch::Sender<usize>);

impl Held {
    fn new(count: &watch::Sender<usize>) -> Self {
        count.send_modify(|held| *held += 1);
        Self(count.clone())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.send_modify(|held| *held -= 1);
    }
}

/// How a connection that was up stopped being used.
enum Ending {
    Lost(String),
    Unused,
    Stopping,
}

/// The one task that owns the connection.
struct Keeper<D: Dial> {
    dialer: D,
    idle: Duration,
    asked: mpsc::Receiver<Reply<<D::Link as Link>::Handle>>,
    state: watch::Sender<State>,
    shutdown: CancellationToken,
    /// Connections being taken down. Beside the next one, not before it: a
    /// close can take seconds on a network that has just gone.
    closing: JoinSet<()>,
    /// Failures in a row.
    failures: usize,
}

impl<D: Dial> Keeper<D> {
    async fn run(mut self) {
        while self.once().await {
            while self.closing.try_join_next().is_some() {}
        }
        // Whoever asks from here on is told rather than left waiting.
        self.asked.close();
        while self.asked.try_recv().is_ok() {}
        while self.closing.join_next().await.is_some() {}
        self.state.send_replace(State::Stopped);
    }

    /// One connection, from the first request to its end. `false` to stop.
    async fn once(&mut self) -> bool {
        self.state.send_replace(State::Idle);
        let first = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => return false,
            asked = self.asked.recv() => match asked {
                Some(reply) => reply,
                None => return false,
            },
        };

        self.state.send_replace(State::Connecting);
        let mut waiting = vec![first];
        let dialed = {
            let mut dial = pin!(self.dialer.dial());
            loop {
                tokio::select! {
                    biased;
                    _ = self.shutdown.cancelled() => {
                        // It is stopping too. A connection it had just made
                        // still has to be closed.
                        if let Ok(Ok(link)) = tokio::time::timeout(DIAL_STOP, dial).await {
                            link.close().await;
                        }
                        return false;
                    }
                    dialed = &mut dial => break dialed,
                    Some(reply) = self.asked.recv() => waiting.push(reply),
                }
            }
        };
        let link = match dialed {
            Ok(link) => link,
            Err(failure) => {
                let refused = Refused(match &failure {
                    Failure::Transient(why) | Failure::NeedsAction(why) => why.clone(),
                });
                for reply in waiting {
                    let _ = reply.send(Err(refused.clone()));
                }
                return self.hold_off(failure).await;
            }
        };

        let up = Instant::now();
        self.state.send_replace(State::Connected);
        match self.connected(link, waiting).await {
            Ending::Stopping => false,
            Ending::Unused => {
                tracing::info!(
                    "nothing has used the connection for {:?}; closing it",
                    self.idle
                );
                self.failures = 0;
                true
            }
            Ending::Lost(why) if up.elapsed() >= SETTLED => {
                tracing::info!("the connection ended ({why}); the next request makes another");
                self.failures = 0;
                true
            }
            Ending::Lost(why) => {
                self.hold_off(Failure::Transient(format!(
                    "the connection ended as soon as it was up: {why}"
                )))
                .await
            }
        }
    }

    /// Hand the connection to whoever asks, until it ends or goes unused, and
    /// start closing it.
    async fn connected(
        &mut self,
        mut link: D::Link,
        waiting: Vec<Reply<<D::Link as Link>::Handle>>,
    ) -> Ending {
        let (count, mut held) = watch::channel(0_usize);
        let ending = {
            let handle = link.handle();
            // A reply nobody is waiting for any more drops the lease with it.
            let hand_out = |reply: Reply<_>| {
                let _ = reply.send(Ok(Lease {
                    handle: handle.clone(),
                    _held: Held::new(&count),
                }));
            };
            for reply in waiting {
                hand_out(reply);
            }
            let mut ended = pin!(link.ended());
            let mut unused_since = Instant::now();
            loop {
                let unused = {
                    let held = held.borrow_and_update();
                    // One that came and went while another arm ran.
                    if held.has_changed() {
                        unused_since = Instant::now();
                    }
                    *held == 0
                };
                tokio::select! {
                    biased;
                    _ = self.shutdown.cancelled() => break Ending::Stopping,
                    why = &mut ended => break Ending::Lost(why),
                    Some(reply) = self.asked.recv() => hand_out(reply),
                    // Never an error: `count` is right here.
                    _ = held.changed() => unused_since = Instant::now(),
                    _ = unused_for(unused_since, self.idle), if unused => break Ending::Unused,
                }
            }
        };
        self.closing
            .spawn(link.close().instrument(tracing::Span::current()));
        ending
    }

    /// Refuse everyone until it is time to try again. `false` to stop.
    async fn hold_off(&mut self, failure: Failure) -> bool {
        let wait = match &failure {
            Failure::Transient(_) => {
                Duration::from_secs(BACKOFF[self.failures.min(BACKOFF.len() - 1)])
            }
            Failure::NeedsAction(_) => ACTION_RETRY,
        };
        self.failures += 1;
        let until = Instant::now() + wait;
        let refused = match failure {
            Failure::Transient(why) => {
                tracing::warn!("could not connect, and not trying again for {wait:?}: {why}");
                self.state.send_replace(State::Waiting {
                    why: why.clone(),
                    until,
                });
                Refused(why)
            }
            Failure::NeedsAction(why) => {
                tracing::error!("could not connect, and trying again will not fix it: {why}");
                self.state.send_replace(State::NeedsAction {
                    why: why.clone(),
                    until,
                });
                Refused(why)
            }
        };
        loop {
            tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => return false,
                _ = tokio::time::sleep_until(until) => return true,
                asked = self.asked.recv() => match asked {
                    Some(reply) => { let _ = reply.send(Err(refused.clone())); }
                    None => return false,
                },
            }
        }
    }
}

/// Wait until `idle` has passed since `since`: never, if that is further off
/// than a clock can say.
async fn unused_for(since: Instant, idle: Duration) {
    match since.checked_add(idle) {
        Some(until) => tokio::time::sleep_until(until).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;
