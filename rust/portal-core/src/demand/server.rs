//! The connection to a portal server, as [`OnDemand`](super::OnDemand) makes it.

use std::sync::Arc;
use std::time::Duration;

use isekai_p2p::agent::{reading, Outcome, ProxyError};
use isekai_p2p::auth0::RefreshError;
use isekai_p2p::peer::PinRefused;
use isekai_p2p::peer_store::PeerStore;
use isekai_p2p::{P2pConfig, SessionError, TokenError};
use msquic_async::Connection;
use tokio_util::sync::CancellationToken;

use super::{Dial, Failure, Link};
use crate::path::PathReports;
use crate::session::{connect_with, Connected, NameTheServer, Reach, Routing, TokenCache};
use crate::udp::Sessions;

/// How long a connect may take. What the phone app allows for its own.
const CONNECT_DEADLINE: Duration = Duration::from_secs(60);

/// How long a connect that was told to stop has to clean up after itself.
///
/// Less than what the keeper waits for a dial once it is stopping.
const CONNECT_STOP: Duration = Duration::from_secs(3);

/// Connects to a portal server on a standing grant.
///
/// **A grant and never a capability**, which is good for one connection, and
/// this makes one after another.
pub struct ServerDialer {
    cfg: P2pConfig,
    /// Which server, by its Endpoint ID, when there could be more than one.
    peer: Option<String>,
    routing: Routing,
    peers: Option<PeerStore>,
    tokens: TokenCache,
    shutdown: CancellationToken,
}

impl ServerDialer {
    /// `peers` is [`session::connect`](crate::session::connect)'s. Cancelling
    /// `shutdown` ends a connect in progress; pass the one given to
    /// [`OnDemand::start`](super::OnDemand::start).
    pub fn new(
        cfg: P2pConfig,
        peer: Option<String>,
        routing: Routing,
        peers: Option<PeerStore>,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            cfg,
            peer,
            routing,
            peers,
            tokens: TokenCache::default(),
            shutdown,
        }
    }

    async fn connect(&mut self) -> anyhow::Result<Connected> {
        // This connection's own: closing it cancels its forwards and nobody
        // else's.
        let ending = self.shutdown.child_token();
        let mut connecting = std::pin::pin!(connect_with(
            &self.cfg,
            Reach::Grant {
                peer: self.peer.as_deref(),
                // A client paired before is what this is for, and its grant
                // has stood since then.
                wait: None,
            },
            self.routing,
            self.peers.as_ref(),
            Some(&mut self.tokens),
            &ending,
        ));
        let why = tokio::select! {
            connected = &mut connecting => return connected,
            _ = self.shutdown.cancelled() => "stopped before it was up".to_owned(),
            _ = tokio::time::sleep(CONNECT_DEADLINE) => {
                format!("no answer from the server within {CONNECT_DEADLINE:?}")
            }
        };
        // **Told to stop before it is dropped**: a connect that returns has
        // reported its session closed, and one dropped has only asked to.
        ending.cancel();
        if let Ok(Ok(connected)) = tokio::time::timeout(CONNECT_STOP, connecting).await {
            connected.close().await;
        }
        anyhow::bail!(why)
    }
}

impl Dial for ServerDialer {
    type Link = ServerLink;

    async fn dial(&mut self) -> Result<ServerLink, Failure> {
        tracing::info!("connecting to the portal server");
        let reused = self.tokens.has_one();
        let mut connected = self.connect().await;
        if let Err(e) = &connected {
            // **A refusal of a token issued earlier may be about the token**:
            // one from before a permission was granted, or before the key was
            // replaced. Asked once more with a new one before it is believed.
            if reused && needs_a_person(e) {
                tracing::debug!("refused with a token issued before; asking for a new one: {e:#}");
                self.tokens.forget();
                connected = self.connect().await;
            }
        }
        match connected {
            Ok(connected) => {
                tracing::info!(
                    connection = %connected.session.connection_id(),
                    "connected to the portal server",
                );
                Ok(ServerLink(connected))
            }
            Err(e) if needs_a_person(&e) => Err(Failure::NeedsAction(format!("{e:#}"))),
            Err(e) => Err(Failure::Transient(format!("{e:#}"))),
        }
    }
}

/// Whether only a person can do something about `error`: sign in, pair again,
/// or grant what was refused.
fn needs_a_person(error: &anyhow::Error) -> bool {
    if let Some(refused) = PinRefused::find(error) {
        // A record that cannot be read is nothing about the server, and
        // pairing again does not mend it.
        return !matches!(refused, PinRefused::Store(_));
    }
    let settled = |outcome| {
        matches!(
            outcome,
            Outcome::Refused { .. } | Outcome::Reauthenticate { .. }
        )
    };
    error.chain().any(|e| {
        if let Some(e) = e.downcast_ref::<TokenError>() {
            !sign_in_unreachable(e) && settled(e.outcome())
        } else if let Some(SessionError::Token(e)) = e.downcast_ref::<SessionError>() {
            !sign_in_unreachable(e) && settled(e.outcome())
        } else if let Some(e) = e.downcast_ref::<SessionError>() {
            settled(e.outcome())
        } else if let Some(e) = e.downcast_ref::<ProxyError>() {
            // The one call a connect makes that is not wrapped: the listing.
            settled(Outcome::of_proxy(e, &reading::LISTENER_LIST))
        } else {
            e.is::<NameTheServer>()
        }
    })
}

/// Whether this is Auth0 not being reached, which
/// [`TokenError::outcome`] reports as "sign in again".
///
/// A laptop that wakes with no network is the ordinary case, and it is over
/// as soon as the network is back.
fn sign_in_unreachable(error: &TokenError) -> bool {
    let TokenError::Credential { source, .. } = error else {
        return false;
    };
    matches!(
        source.downcast_ref::<RefreshError>(),
        Some(RefreshError::Transient(_))
    )
}

/// A connection to a portal server.
pub struct ServerLink(Connected);

/// What a forward needs of the connection to a server.
#[derive(Clone)]
pub struct Server {
    /// Where TCP forwards open their streams.
    pub connection: Connection,
    /// Where UDP forwards open theirs.
    pub sessions: Arc<Sessions>,
    /// Cancelled when the connection is being closed. **Whoever holds this
    /// lets go of it then**: closing waits for msquic, and msquic waits for
    /// every handle.
    pub closing: CancellationToken,
}

impl Link for ServerLink {
    type Handle = Server;

    fn handle(&self) -> Server {
        Server {
            connection: self.0.peer.connection().clone(),
            sessions: Arc::clone(&self.0.sessions),
            closing: self.0.closing(),
        }
    }

    async fn ended(&mut self) -> String {
        // The proxy withdrawing the session, and the connection closing:
        // either can happen without the other.
        let withdrawn = self.0.session.ended();
        tokio::select! {
            _ = withdrawn.cancelled() => "the proxy withdrew the session".to_owned(),
            // Moves the connection onto a direct path when one turns up, and
            // returns when the connection is no longer usable.
            _ = crate::path::keep_on_the_best_path(
                self.0.peer.connection().clone(),
                self.0.closing(),
                self.0.session.relay_leg(),
                PathReports::default(),
            ) => "the connection to the server closed".to_owned(),
        }
    }

    async fn close(self) {
        self.0.close().await;
    }
}

#[cfg(test)]
mod tests;
