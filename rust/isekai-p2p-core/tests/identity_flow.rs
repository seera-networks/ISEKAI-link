//! Integration test: drive the Identity API client against a local axum mock
//! that captures each request, verifying paths, auth, PoP headers and the DER
//! challenge/PoP signatures the client sends.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Json;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use isekai_p2p_core::endpoint::EndpointIdentity;
use isekai_p2p_core::https::HttpsTransport;
use isekai_p2p_core::identity::IdentityClient;
use isekai_p2p_core::identity::Narrowing;
use p256::ecdsa::Signature;
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<(String, HeaderMap, Value)>>>);

async fn record(state: &Captured, path: &str, headers: HeaderMap, body: Bytes) {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    state
        .0
        .lock()
        .unwrap()
        .push((path.to_owned(), headers, value));
}

async fn challenge(State(s): State<Captured>, h: HeaderMap, b: Bytes) -> Json<Value> {
    record(&s, "/v1/endpoints/register/challenge", h, b).await;
    Json(json!({
        "challenge_id": "chl_1",
        "challenge": "CHALLENGE_VALUE",
        "expires_at": "2026-07-13T00:02:00Z",
    }))
}

async fn register(State(s): State<Captured>, h: HeaderMap, b: Bytes) -> Json<Value> {
    record(&s, "/v1/endpoints/register", h, b).await;
    Json(json!({
        "endpoint_id": "ep:abc",
        "device_id": "dev_1",
        "user_id": "auth0|u",
        "status": "active",
        "registered_at": "2026-07-13T00:00:01Z",
    }))
}

async fn issue_token(State(s): State<Captured>, h: HeaderMap, b: Bytes) -> Json<Value> {
    record(&s, "/v1/tokens/endpoint", h, b).await;
    Json(json!({
        "endpoint_token": "TOKEN.JWT.VALUE",
        "token_type": "Bearer",
        "expires_in": 900,
        "endpoint_id": "ep:abc",
        "permissions": ["peer-connect:initiate"],
        "protocols": ["isekai-camera-v1"],
    }))
}

#[tokio::test]
async fn register_and_issue_sends_correct_requests() {
    let captured = Captured::default();
    let app = Router::new()
        .route("/v1/endpoints/register/challenge", post(challenge))
        .route("/v1/endpoints/register", post(register))
        .route("/v1/tokens/endpoint", post(issue_token))
        .with_state(captured.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let key = EndpointIdentity::generate();
    // The mock speaks cleartext h1; the transport is the same one that talks
    // h1/h2 over TLS to the real Identity API.
    let client = IdentityClient::new(
        HttpsTransport::connect(&format!("http://{addr}")).expect("transport builds"),
    );
    let challenge = client
        .register_challenge("AUTH0_AT", &key)
        .await
        .expect("a challenge");
    client
        .register("AUTH0_AT", &key, &challenge, Some("test-device"))
        .await
        .expect("registered");
    let token = client
        .issue_token("AUTH0_AT", &key, &Narrowing::default(), Some(900))
        .await
        .expect("a token");
    assert_eq!(token.endpoint_token, "TOKEN.JWT.VALUE");
    assert_eq!(token.expires_in, 900);

    let reqs = captured.0.lock().unwrap();
    assert_eq!(reqs.len(), 3, "challenge + register + token");

    // 1) challenge: Auth0 bearer, carries endpoint_id + public JWK.
    let (path, headers, body) = &reqs[0];
    assert_eq!(path, "/v1/endpoints/register/challenge");
    assert_eq!(headers.get("authorization").unwrap(), "Bearer AUTH0_AT");
    assert_eq!(body["endpoint_id"], key.endpoint_id());
    assert_eq!(body["public_key"]["kty"], "EC");

    // 2) register: signs the challenge (DER) with a timestamp.
    let (path, _h, body) = &reqs[1];
    assert_eq!(path, "/v1/endpoints/register");
    assert_eq!(body["challenge_id"], "chl_1");
    assert_eq!(body["device_name"], "test-device");
    assert!(body["timestamp"].is_string());
    let sig = URL_SAFE_NO_PAD
        .decode(body["signature"].as_str().unwrap())
        .unwrap();
    Signature::from_der(&sig).expect("challenge signature is DER");

    // 3) token: Auth0 bearer + PoP headers, endpoint_id in body.
    let (path, headers, body) = &reqs[2];
    assert_eq!(path, "/v1/tokens/endpoint");
    assert_eq!(headers.get("authorization").unwrap(), "Bearer AUTH0_AT");
    assert_eq!(headers.get("x-endpoint-id").unwrap(), &key.endpoint_id());
    assert!(headers.get("x-pop-nonce").is_some());
    assert!(headers.get("x-pop-timestamp").is_some());
    let pop_sig = URL_SAFE_NO_PAD
        .decode(headers.get("x-pop-signature").unwrap().to_str().unwrap())
        .unwrap();
    Signature::from_der(&pop_sig).expect("PoP signature is DER");
    assert_eq!(body["endpoint_id"], key.endpoint_id());
}

/// **The narrowing has to reach the issue that follows a registration.**
///
/// The convenience call this used to go through ended in
/// `issue_token(.., None, None, ..)`, so a caller registering a fresh key —
/// which an agent runtime does for every task — got its first token at the full
/// ceiling however carefully it had asked. That is the one path agent mode
/// always takes, so it was the one where the request was furthest from reaching
/// the wire. (The call itself is gone now: it hid a registration's outcome
/// behind the issue's.)
#[tokio::test]
async fn registering_carries_the_narrowing_to_the_issue() {
    let captured = Captured::default();
    let app = Router::new()
        .route("/v1/endpoints/register/challenge", post(challenge))
        .route("/v1/endpoints/register", post(register))
        .route("/v1/tokens/endpoint", post(issue_token))
        .with_state(captured.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let key = EndpointIdentity::generate();
    let client = IdentityClient::new(
        HttpsTransport::connect(&format!("http://{addr}")).expect("transport builds"),
    );
    let narrowing = Narrowing {
        protocols: Some(vec!["pg-sales-ro-v1".to_owned()]),
        gateways: Some(vec!["ep:r1".to_owned()]),
        ..Default::default()
    };
    let challenge = client
        .register_challenge("AUTH0_AT", &key)
        .await
        .expect("a challenge");
    client
        .register("AUTH0_AT", &key, &challenge, Some("test-device"))
        .await
        .expect("registered");
    client
        .issue_token("AUTH0_AT", &key, &narrowing, Some(900))
        .await
        .expect("a token");

    let calls = captured.0.lock().unwrap();
    let (_, body) = calls
        .iter()
        .find_map(|(path, _, body)| (path == "/v1/tokens/endpoint").then_some((path, body)))
        .expect("the issue was made");
    assert_eq!(body["requested_protocols"], json!(["pg-sales-ro-v1"]));
    // **The selector, not a claim.** It decides which Gateways hear about this
    // Endpoint; omitting it starts a lease at every one offering the class.
    assert_eq!(body["requested_gateways"], json!(["ep:r1"]));
    // Untouched axes stay absent rather than becoming empty, which would be a
    // different request.
    assert!(body["requested_permissions"].is_null());
}
