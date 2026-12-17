//! Following one connection's path, for the `path` group.
//!
//! **Two loops decide paths, and both count through this.** Portal's is
//! `isekai_p2p::path::keep_on_the_best_path`; the camera apps' is the receive
//! loop in `camera_core::video`, which does not go through the first (plan
//! §4.1, D10). Each tells [`PathTally`] where traffic now goes, and this is
//! what decides which value that moves, so the two cannot count differently.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::labels::Family;

/// What a move of the traffic was, as the `path` group counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathChange {
    /// Nothing moved.
    None,
    /// Onto a direct path for the first time on this connection.
    BecameDirect {
        /// The family of the direct path.
        family: Family,
        /// How long after the tally began.
        after: Duration,
    },
    /// Back onto a direct path after having fallen back. Not counted: the
    /// connection was already counted as having become direct.
    DirectAgain,
    /// From one direct path to another.
    Switched,
    /// From a direct path back to the relay.
    FellBack,
}

/// A path, as `(local, remote)`.
///
/// **The whole pair, not the remote alone**: a move from Wi-Fi to Ethernet
/// keeps the peer's address and changes this side's, and is a switch all the
/// same.
pub type Pair = (SocketAddr, SocketAddr);

/// Where one connection's traffic goes.
///
/// Made when the connection comes up on the relay, told every move with
/// [`moved`](PathTally::moved) and every loss of the path carrying traffic with
/// [`lost`](PathTally::lost), and dropped when the connection ends -- which is
/// when a connection that never moved is counted as `relay_only`.
#[derive(Debug)]
pub struct PathTally {
    started: Instant,
    /// The direct path carrying traffic. `None` is the relay.
    carrying: Option<Pair>,
    went_direct: bool,
}

impl PathTally {
    /// A connection on the relay, starting now.
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            carrying: None,
            went_direct: false,
        }
    }

    /// Traffic now goes over `to`: a direct path, or `None` for the relay.
    /// Counts the move, and says what it was.
    pub fn moved(&mut self, to: Option<Pair>) -> PathChange {
        let change = self.classify(to);
        let group = crate::path();
        match change {
            PathChange::BecameDirect { family, after } => {
                group.became_direct.inc(family);
                group.time_to_direct_ms.observe_duration((), after);
            }
            PathChange::Switched => group.switched.inc(()),
            PathChange::FellBack => group.fell_back_to_relay.inc(()),
            PathChange::None | PathChange::DirectAgain => {}
        }
        change
    }

    /// `pair` has gone. If it was carrying traffic, the traffic is back on the
    /// relay, and that is counted as falling back; any other path going is
    /// nothing to count.
    ///
    /// **For a loop that learns of the loss rather than making the move** --
    /// msquic sends what a removed path carried over what is left, so nothing
    /// else would tell this.
    pub fn lost(&mut self, pair: Pair) -> PathChange {
        match self.carrying == Some(pair) {
            true => self.moved(None),
            false => PathChange::None,
        }
    }

    fn classify(&mut self, to: Option<Pair>) -> PathChange {
        let from = std::mem::replace(&mut self.carrying, to);
        match (from, to) {
            (a, b) if a == b => PathChange::None,
            (None, Some((_, remote))) if !self.went_direct => {
                self.went_direct = true;
                PathChange::BecameDirect {
                    family: Family::of(remote),
                    after: self.started.elapsed(),
                }
            }
            (None, Some(_)) => PathChange::DirectAgain,
            (Some(_), Some(_)) => PathChange::Switched,
            (Some(_), None) => PathChange::FellBack,
            (None, None) => PathChange::None,
        }
    }
}

impl Default for PathTally {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PathTally {
    fn drop(&mut self) {
        if !self.went_direct {
            crate::path().relay_only.inc(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(local: &str, remote: &str) -> Option<Pair> {
        Some((local.parse().unwrap(), remote.parse().unwrap()))
    }

    #[test]
    fn each_move_is_read_the_same_way_whichever_loop_reports_it() {
        let wifi = pair("[::ffff:192.168.1.5]:50000", "[::ffff:192.0.2.1]:4433");
        let v6 = pair("[2001:db8::5]:50000", "[2001:db8::1]:4433");
        let mut tally = PathTally::new();
        assert_eq!(tally.classify(None), PathChange::None);
        assert!(matches!(
            tally.classify(wifi),
            PathChange::BecameDirect {
                family: Family::Ipv4,
                ..
            }
        ));
        assert_eq!(tally.classify(wifi), PathChange::None);
        assert_eq!(tally.classify(v6), PathChange::Switched);
        assert_eq!(tally.classify(None), PathChange::FellBack);
        assert_eq!(tally.classify(v6), PathChange::DirectAgain);
        assert!(tally.went_direct);
    }

    #[test]
    fn a_new_local_address_to_the_same_peer_is_a_switch() {
        let wifi = pair("192.168.1.5:50000", "192.0.2.1:4433");
        let ethernet = pair("10.0.0.7:50000", "192.0.2.1:4433");
        let mut tally = PathTally::new();
        tally.classify(wifi);
        assert_eq!(tally.classify(ethernet), PathChange::Switched);
    }

    #[test]
    fn losing_the_path_carrying_traffic_is_falling_back_and_no_other_is() {
        let a = pair("192.168.1.5:50000", "192.0.2.1:4433");
        let b = pair("192.168.1.5:50001", "192.0.2.2:4433");
        let mut tally = PathTally::new();
        tally.classify(a);
        assert_eq!(tally.lost(b.unwrap()), PathChange::None);
        assert_eq!(tally.lost(a.unwrap()), PathChange::FellBack);
        assert_eq!(tally.carrying, None);
        // Back on a direct path after the loss: already counted as direct.
        assert_eq!(tally.classify(b), PathChange::DirectAgain);
    }
}
