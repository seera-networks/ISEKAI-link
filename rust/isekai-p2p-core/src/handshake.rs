//! What TLS negotiated, for the connections whose events somebody polls
//! (feature `msquic`).
//!
//! **Three connections, and the two outer ones matter more.** The inner QUIC
//! carries the application's own traffic and is the one a reader meets first,
//! but it runs *inside* a MASQUE tunnel: the relay leg's QUIC to the proxy and
//! the control-plane connection are what actually face the network, and their
//! key exchange is what a deployment changes or a middlebox objects to. All
//! three poll `ConnectionEvent`, in three different loops, so the reporting
//! lives here rather than in any of them:
//!
//! | connection | the loop that drains its events |
//! |---|---|
//! | the relay leg, to the proxy | [`crate::observed`] |
//! | the control plane -- the proxy's routes, and Identity when `identity_http3` | [`crate::path_preference`] |
//! | the inner QUIC | `isekai_p2p::path` |
//!
//! **Two connections are not here**, and the absence of a line is not the
//! absence of a connection:
//!
//! - **Identity over TCP.** With `identity_http3` false -- the default every
//!   binary in this repository ships -- it is reached through `HttpsTransport`
//!   on h1/h2, which is rustls rather than msquic and raises no
//!   `ConnectionEvent` at all. Reporting it means asking rustls instead.
//! - **The address-family measuring connection**
//!   (`MasqueH3Transport::connect_unconnected`, one per relay in a selection
//!   round). It takes the other arm of `transport`'s `match measuring`, so it
//!   never reaches `path_preference`, and the only thing that reads its events
//!   is `landing()` -- which wants the connection's first path and nothing
//!   else. It exists for one request and is gone, which is why it was left
//!   alone rather than given a line.
//!
//! What `whose` is on each line is a label the caller chose, and the addresses
//! beside it are read from the connection -- because one label covers more
//! than one connection: every `MasqueH3Transport::connect` is "control plane",
//! which is Identity, the proxy, relay lease renewal and one probe per relay.

use h3_util::msquic_async::h3_msquic_async::msquic_async::{Connection, ConnectionEvent};

/// What a `tls_group` value from msquic means.
///
/// **Zero is "not reported", not "none negotiated"**, and the difference is
/// most of why this is a type. msquic fills the field from the TLS provider:
/// Schannel does, and quictls only when built against OpenSSL 3
/// (`tls_quictls.c`, under `IS_OPENSSL_3`), so on the builds this repository
/// makes for Linux and macOS it is usually absent -- measured as 0 there. A
/// line reading `tls_group=0` would be read as a group by anyone who saw it.
///
/// The rest of why is that the number alone says nothing: 4588 is
/// `X25519MLKEM768`, and nobody reading a log should have to know that.
#[derive(Debug, PartialEq, Eq)]
enum KeyExchangeGroup {
    /// A group these bindings have a name for.
    Named(&'static str),
    /// Non-zero, and not one of the names.
    ///
    /// **Reached when the list below is stale, not when the bindings are.**
    /// msquic is built from the submodule and its bindings are generated from
    /// that same vendored `msquic.h`, so library and constants always move
    /// together; what lags is `GROUPS`, which is written by hand. So a group
    /// msquic knows and this list does not shows up here -- with its number,
    /// rather than being dropped for not being recognised.
    Unnamed(u32),
    /// Zero: the provider did not fill the field in.
    NotReported,
}

impl std::fmt::Display for KeyExchangeGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyExchangeGroup::Named(name) => f.write_str(name),
            // Said as a number *and* as "unnamed", so it is not mistaken for a
            // name this build happens to spell oddly. One word with no space,
            // like the other two: a `tracing` field whose value contains a
            // space reads as though the field ended at it.
            KeyExchangeGroup::Unnamed(raw) => write!(f, "unnamed({raw})"),
            KeyExchangeGroup::NotReported => f.write_str("unreported"),
        }
    }
}

/// Read `QUIC_TLS_GROUP` as a name where there is one.
///
/// **Compared against `msquic::ffi`'s constants rather than literals**, which
/// is what `HandshakeInfo`'s own documentation asks for: bindgen's integer type
/// for a C enum is not the same on every platform, so the constants are widened
/// to `u32` here. The values agree across the Linux and Windows bindings today;
/// taking them from the FFI is what keeps that from being an assumption.
fn key_exchange_group(raw: u32) -> KeyExchangeGroup {
    use h3_util::msquic_async::h3_msquic_async::msquic::ffi as q;

    // The names msquic gives, in its own order.
    const GROUPS: &[(u32, &str)] = &[
        (
            q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_SECP256R1 as u32,
            "secp256r1",
        ),
        (
            q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_SECP384R1 as u32,
            "secp384r1",
        ),
        (q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_X25519 as u32, "x25519"),
        (q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_MLKEM512 as u32, "mlkem512"),
        (q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_MLKEM768 as u32, "mlkem768"),
        (
            q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_MLKEM1024 as u32,
            "mlkem1024",
        ),
        (
            q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_SECP256R1MLKEM768 as u32,
            "secp256r1mlkem768",
        ),
        (
            q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_X25519MLKEM768 as u32,
            "x25519mlkem768",
        ),
        (
            q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_SECP384R1MLKEM1024 as u32,
            "secp384r1mlkem1024",
        ),
    ];

    if raw == q::QUIC_TLS_GROUP_QUIC_TLS_GROUP_UNKNOWN as u32 {
        return KeyExchangeGroup::NotReported;
    }
    match GROUPS.iter().find(|(value, _)| *value == raw) {
        Some((_, name)) => KeyExchangeGroup::Named(name),
        None => KeyExchangeGroup::Unnamed(raw),
    }
}

/// The line itself, which exists so a test can reach it.
///
/// **`%` is the whole reason this is a function.** It renders `Display`;
/// without it `tracing` renders `Debug`, so the field would read
/// `tls_group=Named("x25519")` and still compile. A test cannot drive
/// [`say_what_tls_negotiated`] -- `HandshakeInfo` is `#[non_exhaustive]`, so the
/// event cannot be constructed outside `msquic-async` -- and a test that writes
/// its own `info!` guards its own copy of the sigil rather than this one, which
/// is what `the_field_is_written_as_the_name` did until it was checked by
/// removing the `%` here and watching the suite stay green.
fn report_handshake(
    whose: &str,
    addresses: &Addresses,
    group: KeyExchangeGroup,
    cipher_suite: u32,
) {
    tracing::info!(
        whose,
        local = %addresses.local,
        peer = %addresses.peer,
        tls_group = %group,
        cipher_suite,
        "TLS handshake done",
    );
}

/// The two ends of a connection, as far as they can be read.
///
/// **A connection that cannot say where it is still gets a line.** Both calls
/// can fail -- the connection may be shutting down by the time this runs -- and
/// losing the handshake report over a missing address would be the wrong trade:
/// the group is the thing being reported, and `?` is a readable stand-in for an
/// address nobody can supply.
struct Addresses {
    local: String,
    peer: String,
}

impl Addresses {
    fn of(conn: &Connection) -> Self {
        let show = |addr: Result<std::net::SocketAddr, _>| {
            addr.map(|a| a.to_string())
                .unwrap_or_else(|_| "?".to_owned())
        };
        Addresses {
            local: show(conn.get_local_addr()),
            peer: show(conn.get_remote_addr()),
        }
    }
}

/// Report what TLS negotiated, once per connection.
///
/// `whose` names which connection it was -- "relay leg", "control plane", the
/// inner QUIC. **Not optional**, because three loops call this and a line that
/// does not say which one it came from is worse than no line: a reader would
/// take the first one they saw for all of them.
///
/// **`tls_group` is the field worth watching**, because it names the key
/// exchange group -- where a post-quantum hybrid would show up, and the one
/// property of the handshake a deployment can change without this repository
/// changing at all.
///
/// `cipher_suite` goes beside it, because the IANA number of the suite is the
/// other half of "what did this handshake agree to" and quictls does fill it in.
///
/// The rest goes in at `debug`, and three of those fields are zero on quictls
/// and OpenSSL whatever they negotiated: `hash_strength`,
/// `key_exchange_algorithm` and `key_exchange_strength`. That is not the
/// group's reason -- `CxPlatMapCipherSuite` leaves them at 0 unconditionally,
/// where `tls_group` is merely gated on `IS_OPENSSL_3`. `cipher_strength` and
/// `hash` *are* set there, so they are worth reading.
pub fn say_what_tls_negotiated(whose: &str, conn: &Connection, event: &ConnectionEvent) {
    let ConnectionEvent::TlsHandshakeInfo { info } = event else {
        return;
    };
    // **`whose` alone is not enough to tell two of these apart.** One label
    // covers every `MasqueH3Transport::connect` -- Identity, the proxy, relay
    // lease renewal, and one probe per relay in a selection round, which is a
    // handful of these lines at once with nothing to separate them. And a
    // listener serving several peers runs a leg watcher each. The addresses are
    // what says which connection this was, and the connection has them.
    report_handshake(
        whose,
        &Addresses::of(conn),
        key_exchange_group(info.tls_group),
        info.cipher_suite,
    );
    tracing::debug!(
        whose,
        tls_protocol_version = info.tls_protocol_version,
        cipher_algorithm = info.cipher_algorithm,
        cipher_strength = info.cipher_strength,
        hash = info.hash,
        hash_strength = info.hash_strength,
        key_exchange_algorithm = info.key_exchange_algorithm,
        key_exchange_strength = info.key_exchange_strength,
        "the rest of what TLS reported",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Zero is not a group.** msquic leaves `tls_group` at 0 where the TLS
    /// provider does not fill it in -- which is most of this repository's own
    /// builds, measured -- and a line saying `tls_group=0` would be read as one.
    #[test]
    fn a_zero_group_is_not_reported_rather_than_named() {
        assert_eq!(key_exchange_group(0), KeyExchangeGroup::NotReported);
        assert_eq!(key_exchange_group(0).to_string(), "unreported");
    }

    /// The numbers that have names, and the ones that do not.
    ///
    /// **The values are asserted as literals on purpose.** They come from
    /// `msquic::ffi` in the code, which is what keeps the mapping right across
    /// platforms; naming them again here is what would catch the mapping being
    /// wired to the wrong constant -- a `secp384r1` reported as `x25519` is
    /// worse than a number.
    #[test]
    fn the_groups_msquic_names_are_named() {
        for (raw, name) in [
            (23, "secp256r1"),
            (24, "secp384r1"),
            (29, "x25519"),
            (512, "mlkem512"),
            (513, "mlkem768"),
            (514, "mlkem1024"),
            (4587, "secp256r1mlkem768"),
            (4588, "x25519mlkem768"),
            (4589, "secp384r1mlkem1024"),
        ] {
            assert_eq!(
                key_exchange_group(raw),
                KeyExchangeGroup::Named(name),
                "{raw}"
            );
            assert_eq!(key_exchange_group(raw).to_string(), name);
        }
    }

    /// **The field as it is actually written**, which is the one thing the
    /// assertions above cannot see.
    ///
    /// `tracing::info!(tls_group = %..)` renders `Display`; drop the `%` and it
    /// renders `Debug`, so the line would read `tls_group=Named("x25519")` and
    /// still compile. Capturing the output is the only way that shows up -- and
    /// it has to be *this* line's output, which is why there is a
    /// [`report_handshake`] to call rather than an `info!` written here.
    #[test]
    fn the_field_is_written_as_the_name() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let sink = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .finish();
        // **Through `report_handshake`, not through an `info!` of its own.**
        // The point is the sigil at the one place that writes this line.
        tracing::subscriber::with_default(subscriber, || {
            let addresses = Addresses {
                local: "127.0.0.1:50001".to_owned(),
                peer: "203.0.113.7:6443".to_owned(),
            };
            report_handshake("relay leg", &addresses, key_exchange_group(29), 4866);
        });
        let line = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(line.contains("tls_group=x25519"), "{line}");
        // **And which connection it was.** Three loops write this line; one
        // that does not say whose handshake it reports gets read as all of them.
        assert!(line.contains("relay leg"), "no label: {line}");
        // **And which connection of that kind.** One label covers Identity,
        // the proxy, lease renewal and a probe per relay, so the addresses are
        // what tell two of those lines apart.
        assert!(line.contains("peer=203.0.113.7:6443"), "no peer: {line}");
        assert!(line.contains("local=127.0.0.1:50001"), "no local: {line}");
        assert!(
            !line.contains("Named"),
            "rendered Debug rather than Display: {line}"
        );
    }

    /// A group a newer msquic reports and these bindings have no name for.
    ///
    /// The submodule moves on its own, so this is reachable without anybody
    /// here deciding to make it so: the number has to survive.
    #[test]
    fn an_unnamed_group_keeps_its_number() {
        assert_eq!(key_exchange_group(31), KeyExchangeGroup::Unnamed(31));
        assert_eq!(key_exchange_group(31).to_string(), "unnamed(31)");
    }
}
