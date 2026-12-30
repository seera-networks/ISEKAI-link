//! The names the tunnel answers for.

use crate::hosts::Name;

const HEADER: usize = 12;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
/// The longest a name may be: each label with its length, and the end.
const MAX_NAME: usize = 255;
/// How long an answer may be kept. An address is the same for as long as its
/// host is configured, so this is how soon a host taken out is forgotten.
const TTL: u32 = 60;

/// Answer `query`, or `None` if it is not one question.
///
/// A host has its address, and nothing under any other type:
/// **AAAA is answered "no such record"**, so that an application goes on with
/// IPv4 at once. A name with hosts under it has no records and does exist, as
/// "it does not" would say the same of all under it (RFC 8020). Any other does
/// not exist: only the names configured are sent here.
pub(crate) fn answer(query: &[u8], look_up: impl Fn(&str) -> Name) -> Option<Vec<u8>> {
    let word = |at: usize| Some(u16::from_be_bytes([*query.get(at)?, *query.get(at + 1)?]));
    // A question, of the ordinary kind, and one.
    if query.len() < HEADER || query[2] & 0xf8 != 0 || word(4)? != 1 {
        return None;
    }
    let (mut at, mut name) = (HEADER, String::new());
    loop {
        let len = usize::from(*query.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        // Longer is a pointer, which a question has nothing to point at.
        if len > 63 || at + len >= HEADER + MAX_NAME {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        // A byte that is not ASCII is in no name this has, and neither is what
        // it becomes here.
        name.extend(
            query
                .get(at..at + len)?
                .iter()
                .map(|&b| char::from(b.to_ascii_lowercase())),
        );
        at += len;
    }
    let (kind, class) = (word(at)?, word(at + 2)?);

    let found = look_up(&name);
    // The question comes back as it was asked, its case included: a resolver
    // may have chosen that to know its answer by.
    let mut reply = query[..at + 4].to_vec();
    // A reply, with authority, and with the asker's wish for recursion.
    reply[2] = 0x84 | (query[2] & 1);
    // Recursion there is none of, but a stub resolver wants to hear otherwise.
    // Then no error, or no such name.
    reply[3] = 0x80 | if found == Name::Unknown { 3 } else { 0 };
    reply[6..HEADER].fill(0);
    if let (Name::Host(address), TYPE_A, CLASS_IN) = (found, kind, class) {
        reply[7] = 1;
        // The name is the one in the question.
        reply.extend_from_slice(&[0xc0, HEADER as u8]);
        reply.extend_from_slice(&TYPE_A.to_be_bytes());
        reply.extend_from_slice(&CLASS_IN.to_be_bytes());
        reply.extend_from_slice(&TTL.to_be_bytes());
        reply.extend_from_slice(&4_u16.to_be_bytes());
        reply.extend_from_slice(&address.octets());
    }
    Some(reply)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const HOME: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 10);

    pub(crate) fn question(name: &str, kind: u16) -> Vec<u8> {
        let mut query = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&kind.to_be_bytes());
        query.extend_from_slice(&[0, 1]);
        query
    }

    fn ask(query: &[u8]) -> Option<Vec<u8>> {
        answer(query, |name| match name {
            "home.isekai.internal" => Name::Host(HOME),
            "isekai.internal" => Name::Above,
            _ => Name::Unknown,
        })
    }

    /// The status, how many answers, and the end of the message.
    fn read(reply: &[u8]) -> (u8, u8, &[u8]) {
        (reply[3] & 15, reply[7], &reply[reply.len() - 4..])
    }

    #[test]
    fn a_name_configured_has_its_address() {
        let query = question("Home.ISEKAI.internal", 1);
        let reply = ask(&query).unwrap();
        assert_eq!(read(&reply), (0, 1, &HOME.octets()[..]));
        assert_eq!(reply[..2], query[..2], "the asker's id");
        assert_eq!(reply[12..query.len()], query[12..], "the asker's case");
    }

    #[test]
    fn a_reply_says_that_it_is_one() {
        // With the wish for recursion, and without.
        for (wish, says) in [(1, 0x85), (0, 0x84)] {
            let mut query = question("home.isekai.internal", 1);
            query[2] = wish;
            assert_eq!(ask(&query).unwrap()[2..4], [says, 0x80]);
            let mut query = question("example.com", 1);
            query[2] = wish;
            assert_eq!(ask(&query).unwrap()[2..4], [says, 0x83]);
        }
    }

    /// 63 bytes to a label, and 255 to a name.
    #[test]
    fn a_name_is_as_long_as_one_may_be_and_no_longer() {
        let name = |last: usize| {
            let label = "a".repeat(63);
            question(&format!("{label}.{label}.{label}.{}", "a".repeat(last)), 1)
        };
        assert_eq!(name(61).len(), HEADER + 255 + 4);
        assert_eq!(read(&ask(&name(61)).unwrap()).0, 3);
        assert_eq!(ask(&name(62)), None);
        assert_eq!(ask(&question(&"a".repeat(64), 1)), None);
    }

    #[test]
    fn it_has_nothing_else() {
        // AAAA, HTTPS, ANY.
        for kind in [28, 65, 255] {
            let reply = ask(&question("home.isekai.internal", kind)).unwrap();
            assert_eq!((read(&reply).0, read(&reply).1), (0, 0), "type {kind}");
        }
    }

    #[test]
    fn another_name_does_not_exist() {
        let above = ask(&question("isekai.internal", 1)).unwrap();
        assert_eq!((read(&above).0, read(&above).1), (0, 0));
        for name in ["example.com", "a.home.isekai.internal"] {
            let reply = ask(&question(name, 1)).unwrap();
            assert_eq!((read(&reply).0, read(&reply).1), (3, 0), "{name}");
        }
    }

    /// What a resolver adds after the question is not sent back as if it were
    /// part of the answer.
    #[test]
    fn what_follows_the_question_is_left_out() {
        let mut query = question("home.isekai.internal", 1);
        query[11] = 1;
        let plain = ask(&question("home.isekai.internal", 1)).unwrap();
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        assert_eq!(ask(&query).unwrap(), plain);
    }

    #[test]
    fn what_is_not_a_question_is_not_answered() {
        let good = question("home.isekai.internal", 1);
        for len in 0..good.len() {
            assert_eq!(ask(&good[..len]), None, "{len} bytes");
        }
        let with = |at: usize, value: u8| {
            let mut bad = good.clone();
            bad[at] = value;
            ask(&bad)
        };
        assert_eq!(with(2, 0x80), None, "a reply");
        assert_eq!(with(2, 0x28), None, "an update");
        assert_eq!(with(5, 2), None, "two questions");
        assert_eq!(with(12, 0xc0), None, "a pointer");
        assert_eq!(ask(&question(&["a"; 200].join("."), 1)), None, "too long");
    }
}
