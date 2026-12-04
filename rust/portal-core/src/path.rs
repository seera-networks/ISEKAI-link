//! `isekai_p2p::path`, told how big a portal datagram is.
//!
//! **The loop itself moved down** in the §3.25 lift: watching a connection's
//! paths and keeping it on the best one needs nothing portal knows, and an
//! application outside this repository could not reach it here. What stayed is
//! the one input that is portal's -- the size of the datagrams it sends -- and
//! the test that ties that number to the encoder which produces them.
//!
//! Every call site is unchanged, which is the point of the shim: the generic
//! loop gained a parameter, and portal's answer to it lives next to the
//! constant it is made of rather than at four call sites.

pub use isekai_p2p::path::{LargestDatagram, PathReports, PathSnapshot, Stalled};

/// The largest thing portal hands to `send_datagram`.
///
/// **Not [`crate::datagram::MAX_PAYLOAD`]**, which is the *payload* bound:
/// [`crate::datagram::encode`] prepends the session id, so a full-size payload
/// reaches the connection four bytes longer. Comparing the connection's limit
/// against the payload figure would leave a connection reporting 1163..=1166 as
/// fine while every maximum-size datagram came back `TooBig` and was counted as
/// a loss.
pub const LARGEST_DATAGRAM: usize = crate::datagram::HEADER + crate::datagram::MAX_PAYLOAD;

/// [`isekai_p2p::path::keep_on_the_best_path`] with portal's datagram size.
///
/// See that function for everything about what it does; the only thing added
/// here is [`LARGEST_DATAGRAM`], so a connection that takes smaller datagrams
/// than portal sends is warned about.
pub async fn keep_on_the_best_path(
    conn: msquic_async::Connection,
    shutdown: tokio_util::sync::CancellationToken,
    relay_leg: isekai_p2p::RelayLegWatch,
    reports: PathReports,
) {
    isekai_p2p::path::keep_on_the_best_path(
        conn,
        shutdown,
        relay_leg,
        reports,
        Some(LARGEST_DATAGRAM),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The event that carries the limit describes the whole datagram, and what
    /// portal hands over is the payload plus the session id.
    ///
    /// **This is why the number did not move down with the loop.** The loop
    /// compares what it is given; what makes the comparison right is that the
    /// number matches the encoder two modules away, and only portal can say so.
    #[test]
    fn the_limit_is_compared_against_what_is_actually_sent() {
        assert_eq!(
            LARGEST_DATAGRAM,
            crate::datagram::MAX_PAYLOAD + crate::datagram::HEADER,
        );
        assert!(
            crate::datagram::encode(1, &vec![0; crate::datagram::MAX_PAYLOAD])
                .expect("a payload at the limit")
                .len()
                == LARGEST_DATAGRAM,
            "and that is the length that reaches send_datagram",
        );
    }
}
