use super::*;
use isekai_p2p::agent::IdentityError;

fn no_token(source: anyhow::Error) -> anyhow::Error {
    TokenError::Credential {
        explain: "could not sign in",
        source,
    }
    .into()
}

fn identity(status: u16) -> TokenError {
    TokenError::Identity {
        explain: "could not issue".to_owned(),
        source: IdentityError::Api {
            status,
            body: String::new(),
            retry_after: None,
        },
    }
}

/// What stops the retrying is what a person has to do something about, wherever
/// in the connect it came from and whatever was said around it.
#[test]
fn a_refusal_needs_a_person_and_a_failure_does_not() {
    for error in [
        identity(403).into(),
        anyhow::Error::from(identity(401)).context("open the proxy control plane"),
        SessionError::from(identity(403)).into(),
        no_token(RefreshError::SignInRequired("revoked".to_owned()).into()),
        no_token(anyhow::anyhow!("the Auth0 session has ended")),
        PinRefused::NameThePeer { pinned: Vec::new() }.into(),
        NameTheServer(vec!["ep:a".to_owned(), "ep:b".to_owned()]).into(),
    ] {
        assert!(needs_a_person(&error), "{error:#}");
    }
    for error in [
        identity(503).into(),
        identity(429).into(),
        TokenError::Identity {
            explain: "could not connect".to_owned(),
            source: IdentityError::Transport(anyhow::anyhow!("refused")),
        }
        .into(),
        ProxyError::Transport(anyhow::anyhow!("refused")).into(),
        PinRefused::Store("cannot be read".to_owned()).into(),
        anyhow::anyhow!("no portal server is reachable"),
    ] {
        assert!(!needs_a_person(&error), "{error:#}");
    }
}

/// `TokenError::outcome` cannot tell these two apart; a laptop with no network
/// yet has to be able to.
#[test]
fn auth0_out_of_reach_is_not_a_sign_in_that_ended() {
    let error = no_token(RefreshError::Transient(anyhow::anyhow!("no route")).into());
    assert!(!needs_a_person(&error));
}
