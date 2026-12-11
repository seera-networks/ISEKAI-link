//! The byte strings of key continuity (Proxy spec §8.6.6, #470): what a
//! rotation statement signs, what `next_digest` hashes, and what a sealed next
//! key is bound to.
//!
//! **Only the encodings, for now.** Applying a history, sealing a key and the
//! rotation itself come later (`docs/pqc_key_continuity_plan.md`, P2 and P4).
//! These come first because every party has to produce the same bytes: the
//! Endpoint that signs, the Proxy and Identity that carry and check, and every
//! initiator that verifies. A difference anywhere reads, at the initiator, as a
//! forged or forked history. `tests/vectors/key_continuity_v1.json` pins them,
//! computed independently of this code, for the Proxy to check against too.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// First line of the text a rotation statement signs.
///
/// PoP, the certificate attestation and this may all be signed by the same
/// key, so each starts with its own line.
pub const ROTATION_CONTEXT: &str = "isekai-endpoint-key-rotation-v1";

/// Prefix hashed in front of the next key's thumbprint.
///
/// Without it, `SHA-256(thumbprint)` *is* the Endpoint ID derivation: the
/// commitment would publish the ID the next key would carry.
pub const NEXT_KEY_CONTEXT: &[u8] = b"isekai-endpoint-next-key-v1\n";

/// First line of the associated data a sealed next key is encrypted under.
pub const SEAL_CONTEXT: &str = "isekai-endpoint-next-key-seal-v1";

/// The text a rotation statement signs: six lines, **no trailing newline**.
///
/// ```text
/// isekai-endpoint-key-rotation-v1
/// <endpoint_id>    full form, ep: and 64 hex
/// <seq>            decimal, no leading zeros
/// <prev_jkt>       thumbprint of the previous head key, base64url
/// <new_jkt>        recomputed from new_jwk, never taken from the sender
/// <next_digest>
/// ```
///
/// One function for both sides, so that signing and verifying cannot drift
/// apart — the rule [`crate::attestation`] follows for its own text.
pub fn signing_input(
    endpoint_id: &str,
    seq: u64,
    prev_jkt: &str,
    new_jkt: &str,
    next_digest: &str,
) -> String {
    format!("{ROTATION_CONTEXT}\n{endpoint_id}\n{seq}\n{prev_jkt}\n{new_jkt}\n{next_digest}")
}

/// `next_digest` for a key, from its RFC 7638 thumbprint (the 32 raw bytes):
/// `base64url(SHA-256("isekai-endpoint-next-key-v1\n" || thumbprint))`.
pub fn next_digest(thumbprint: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(NEXT_KEY_CONTEXT);
    hasher.update(thumbprint);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// The associated data a next key is sealed under: three lines, no trailing
/// newline.
///
/// `seq` is the statement whose `next_digest` commits to the sealed key. The
/// bytes are fixed because a sealed file is exported and opened by other
/// builds; any difference makes it unopenable rather than wrong.
pub fn seal_associated_data(endpoint_id: &str, seq: u64) -> Vec<u8> {
    format!("{SEAL_CONTEXT}\n{endpoint_id}\n{seq}").into_bytes()
}
