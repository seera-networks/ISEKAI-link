//! A portal server in this process, and connections to it that are made as they
//! are needed. `companion`'s tests use it too.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

use isekai_p2p::peer::PeerSession;
use msquic_async::{msquic, Registration};
use portal_core::demand;
use portal_core::demand::server::Server;
use portal_core::server::Catalogue;
use portal_core::udp::Sessions;
use portal_core::{server, transport};
use tokio_util::sync::CancellationToken;

/// Makes a portal server, and a connection to it, every time.
pub struct Dialer {
    pub catalogue: Catalogue,
    /// The server leaves the first stream of a connection without an answer,
    /// as one from before oversize datagrams does with an open that asks
    /// whether it takes them.
    pub old: bool,
    pub clean_closes: Arc<AtomicUsize>,
    pub lose: CancellationToken,
}

pub struct Link {
    reg: Arc<Registration>,
    session: PeerSession,
    server: Server,
    clean_closes: Arc<AtomicUsize>,
    lose: CancellationToken,
}

impl demand::Dial for Dialer {
    type Link = Link;

    async fn dial(&mut self) -> Result<Link, demand::Failure> {
        let reg = Arc::new(Registration::new(&msquic::RegistrationConfig::default()).unwrap());
        let (_, listener, bound) =
            transport::bind(Some(reg.clone()), "127.0.0.1:0".parse().unwrap(), None).unwrap();
        let closing = CancellationToken::new();
        let (catalogue, serving, old) = (self.catalogue.clone(), closing.clone(), self.old);
        tokio::spawn(async move {
            let conn = tokio::select! {
                _ = serving.cancelled() => return,
                conn = listener.accept() => conn.unwrap(),
            };
            if old {
                drop(conn.accept_inbound_stream().await.unwrap());
            }
            let _ = server::serve(conn, catalogue, serving).await;
        });
        let session = transport::connect(
            Some(reg.clone()),
            "127.0.0.1",
            bound.port(),
            transport::ConnectOptions::default(),
            &closing,
        )
        .await
        .map_err(|e| demand::Failure::Transient(e.to_string()))?;
        let connection = session.connection().clone();
        let sessions = Sessions::start(connection.clone(), closing.clone());
        Ok(Link {
            reg,
            session,
            server: Server {
                connection,
                sessions,
                closing,
            },
            clean_closes: self.clean_closes.clone(),
            lose: self.lose.clone(),
        })
    }
}

impl demand::Link for Link {
    type Handle = Server;

    fn handle(&self) -> Server {
        self.server.clone()
    }

    async fn ended(&mut self) -> String {
        self.lose.cancelled().await;
        "lost".to_owned()
    }

    /// Counted only if nothing was left holding it.
    async fn close(self) {
        self.server.closing.cancel();
        drop(self.server);
        drop(self.reg);
        if self.session.drain(Duration::from_secs(5)).await {
            self.clean_closes.fetch_add(1, SeqCst);
        }
    }
}
