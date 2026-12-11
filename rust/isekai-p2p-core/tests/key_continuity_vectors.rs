//! The key-continuity byte strings against vectors computed elsewhere.
//!
//! `vectors/key_continuity_v1.json` was produced by an independent Python
//! implementation (hashlib and `cryptography`), not by this crate, so a
//! mistake common to the code and its own tests cannot hide here. It is also
//! the file to hand the Proxy: the same inputs must give the same bytes there.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use isekai_p2p_core::endpoint::{endpoint_id_from_jwk, jwk_thumbprint};
use isekai_p2p_core::key_log::{next_digest, seal_associated_data, signing_input};
use p256::elliptic_curve::sec1::ToSec1Point;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/key_continuity_v1.json"))
        .expect("the vector file is JSON")
}

fn s(v: &Value) -> &str {
    v.as_str().expect("a string")
}

/// RFC 9964's AKP thumbprint: `alg`, `kty`, `pub`, in that order.
///
/// **Written out here, not taken from the crate**, because the crate cannot
/// compute one yet: `jwk_thumbprint` is EC-only until P1. This fixes the bytes
/// that implementation has to reproduce.
fn akp_thumbprint(jwk: &Value) -> [u8; 32] {
    let member = |k: &str| serde_json::to_string(s(&jwk[k])).unwrap();
    let canonical = format!(
        "{{\"alg\":{},\"kty\":{},\"pub\":{}}}",
        member("alg"),
        member("kty"),
        member("pub")
    );
    Sha256::digest(canonical.as_bytes()).into()
}

fn thumbprint(jwk: &Value) -> [u8; 32] {
    match s(&jwk["kty"]) {
        "EC" => jwk_thumbprint(jwk),
        "AKP" => akp_thumbprint(jwk),
        other => panic!("no thumbprint for kty {other}"),
    }
}

/// Each EC key's JWK is the public half of the scalar beside it, so the file
/// cannot carry a JWK nobody holds the key for.
#[test]
fn the_ec_keys_are_the_scalars_given() {
    let v = vectors();
    for name in ["k0", "k1", "k2"] {
        let key = &v["keys"][name];
        let mut scalar = [0u8; 32];
        for (i, byte) in scalar.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s(&key["scalar_hex"])[2 * i..2 * i + 2], 16).unwrap();
        }
        let secret = p256::SecretKey::from_bytes(&scalar.into()).expect("a valid scalar");
        let point = secret.public_key().to_sec1_point(false);
        let x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
        let y = URL_SAFE_NO_PAD.encode(point.y().unwrap());
        assert_eq!(s(&key["jwk"]["x"]), x, "{name}");
        assert_eq!(s(&key["jwk"]["y"]), y, "{name}");
    }
}

#[test]
fn thumbprints_endpoint_id_and_next_digests_match() {
    let v = vectors();
    let keys = v["keys"].as_object().unwrap();
    for (name, key) in keys {
        let t = thumbprint(&key["jwk"]);
        assert_eq!(URL_SAFE_NO_PAD.encode(t), s(&key["jkt"]), "{name} jkt");
        assert_eq!(
            next_digest(&t),
            s(&key["next_digest"]),
            "{name} next_digest"
        );
    }
    // The commitment is not the ID the key would derive to — the reason the
    // context line exists.
    let k0 = &v["keys"]["k0"];
    assert_eq!(endpoint_id_from_jwk(&k0["jwk"]), s(&k0["endpoint_id"]));
    assert_ne!(
        s(&k0["next_digest"]),
        URL_SAFE_NO_PAD.encode(Sha256::digest(thumbprint(&k0["jwk"])))
    );
}

#[test]
fn rotation_signing_inputs_match() {
    let v = vectors();
    for case in v["rotation_signing_input"].as_array().unwrap() {
        let jkt = |role: &str| s(&v["keys"][s(&case[role])]["jkt"]).to_owned();
        let text = signing_input(
            s(&case["endpoint_id"]),
            case["seq"].as_u64().unwrap(),
            &jkt("prev"),
            &jkt("new"),
            s(&v["keys"][s(&case["next"])]["next_digest"]),
        );
        assert_eq!(text, s(&case["text"]), "{}", s(&case["case"]));
        assert!(!text.ends_with('\n'));
        assert_eq!(text.lines().count(), 6);
    }
}

#[test]
fn seal_associated_data_matches() {
    let v = vectors();
    for case in v["seal_associated_data"].as_array().unwrap() {
        let ad = seal_associated_data(s(&case["endpoint_id"]), case["seq"].as_u64().unwrap());
        assert_eq!(ad, s(&case["text"]).as_bytes());
    }
}
