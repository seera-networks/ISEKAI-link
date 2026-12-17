//! The labels a value can carry, each a fixed set.
//!
//! **An `enum`, never a string**, so nothing that grows without bound -- a host
//! name, an ID, the text of an error -- can become a label by accident (plan
//! §4.1). Adding a value here adds it to every report that uses the label, which
//! is why the set is written out rather than derived.

/// A label: a fixed set of values, each with its index in that set.
///
/// A value with no label uses `()`, and one with two uses a pair `(A, B)`, whose
/// values are every combination of the two.
pub trait Label: Copy + 'static {
    /// How many values the label has.
    const COUNT: usize;
    /// Where this value is in the set, below [`COUNT`](Label::COUNT).
    fn index(self) -> usize;
    /// The `(name, value)` pairs of the value at `index`, in the order they
    /// are written out.
    fn pairs(index: usize) -> Vec<(&'static str, &'static str)>;
}

impl Label for () {
    const COUNT: usize = 1;
    fn index(self) -> usize {
        0
    }
    fn pairs(_: usize) -> Vec<(&'static str, &'static str)> {
        Vec::new()
    }
}

impl<A: Label, B: Label> Label for (A, B) {
    const COUNT: usize = A::COUNT * B::COUNT;
    fn index(self) -> usize {
        self.0.index() * B::COUNT + self.1.index()
    }
    fn pairs(index: usize) -> Vec<(&'static str, &'static str)> {
        let mut pairs = A::pairs(index / B::COUNT);
        pairs.extend(B::pairs(index % B::COUNT));
        pairs
    }
}

macro_rules! label {
    (
        $(#[$meta:meta])*
        $name:ident as $key:literal {
            $( $(#[$vmeta:meta])* $variant:ident = $value:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
        }

        impl $name {
            /// Every value, in index order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            /// The label's name in a report.
            pub const KEY: &'static str = $key;

            /// The value as it is written in a report.
            pub fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $value,)+
                }
            }
        }

        impl Label for $name {
            const COUNT: usize = Self::ALL.len();
            fn index(self) -> usize {
                self as usize
            }
            fn pairs(index: usize) -> Vec<(&'static str, &'static str)> {
                vec![($key, Self::ALL[index].as_str())]
            }
        }
    };
}

label! {
    /// Which end of a connection this side is.
    Role as "role" {
        /// The side that connects.
        Initiator = "initiator",
        /// The side that is connected to.
        Listener = "listener",
    }
}

label! {
    /// The address family of a path.
    Family as "family" {
        /// IPv4, including an IPv4 address mapped into IPv6.
        Ipv4 = "ipv4",
        /// IPv6.
        Ipv6 = "ipv6",
    }
}

impl Family {
    /// The family of `addr`, reading an IPv4-mapped IPv6 address as IPv4.
    pub fn of(addr: std::net::SocketAddr) -> Self {
        match addr.ip().to_canonical() {
            std::net::IpAddr::V4(_) => Family::Ipv4,
            std::net::IpAddr::V6(_) => Family::Ipv6,
        }
    }
}

label! {
    /// Why a call failed, as `isekai_p2p_core::Outcome` reads it: by what the
    /// caller can do, not by what went wrong.
    ///
    /// **Only the arm's name.** The arms deliberately do not separate what the
    /// protocol folds together (an expired credential from a revoked one, for
    /// one), so counting them leaks none of it; the `explain` sentence beside
    /// each arm is never kept.
    Outcome as "outcome" {
        /// What was to be removed was already gone.
        AlreadyGone = "already_gone",
        /// Authorization refused it.
        Refused = "refused",
        /// A new credential is needed.
        Reauthenticate = "reauthenticate",
        /// The request did not stand up.
        Rejected = "rejected",
        /// Capacity or availability: come back later.
        Busy = "busy",
        /// What was named is no longer there.
        Vanished = "vanished",
        /// No answer came back.
        Unreachable = "unreachable",
        /// The answer could not be read.
        Malformed = "malformed",
    }
}

label! {
    /// Why a handshake with the peer failed, where no `Outcome` says.
    ConnectFailure as "reason" {
        /// It did not complete before the deadline.
        TimedOut = "timed_out",
        /// The transport refused it, the same way on every attempt.
        Handshake = "handshake",
        /// The peer's certificate was refused: its name did not match, or it
        /// did not carry the key the peer had signed for.
        CertificateRefused = "certificate_refused",
    }
}

label! {
    /// Why a relay leg's lease ended without being renewed.
    LeaseEnd as "reason" {
        /// Permission is gone: the connection closed, the grant withdrawn, or
        /// the Endpoint revoked.
        Refused = "refused",
        /// The relay no longer holds the leg; the connection may go on over a
        /// direct path.
        LegGone = "leg_gone",
        /// The session moved to another relay.
        Elsewhere = "elsewhere",
        /// The proxy or the relay does not lease legs.
        NotLeased = "not_leased",
        /// Renewing kept failing until the lease ran out.
        Lapsed = "lapsed",
    }
}

label! {
    /// What was redeemed.
    Redemption as "reason" {
        /// A pairing code, typed, pasted or scanned.
        PairingCode = "pairing_code",
        /// A ticket, bare or as a transfer link.
        Ticket = "ticket",
        /// A provisioning key.
        ProvisioningKey = "provisioning_key",
    }
}

label! {
    /// What checking a peer's key history on connecting found.
    PeerCheck as "reason" {
        /// The peer signed for its key, and its history had not moved.
        Unchanged = "unchanged",
        /// The peer signed for its key, and its history had moved on.
        Advanced = "advanced",
        /// The history has two different statements for one step.
        Fork = "fork",
        /// The history does not verify.
        BadHistory = "bad_history",
        /// The peer did not sign for its key, and was never pinned, so it is
        /// validated by name.
        Unpinnable = "unpinnable",
        /// A peer pinned before came without what pins it.
        Stripped = "stripped",
        /// The proxy answered with another Endpoint than the one named.
        WrongPeer = "wrong_peer",
    }
}

label! {
    /// A step of this device's own key rotation.
    RotationStep as "reason" {
        /// The new key is signed for and kept here.
        Signed = "signed",
        /// The proxy serves the statement.
        Published = "published",
        /// Identity was asked, and its answer is not known yet.
        Unconfirmed = "unconfirmed",
        /// Identity holds the new key.
        Rotated = "rotated",
        /// Identity refused for good.
        Stuck = "stuck",
    }
}
