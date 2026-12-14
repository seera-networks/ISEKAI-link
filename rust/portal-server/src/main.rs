//! The side with the services.
//!
//! Declares what exists, waits for a client the proxy says is authorised, and
//! forwards each requested service to its target. Phase 1c-iii-c-ii of
//! `docs/portal_plan.md`.
//!
//! ```text
//! portal-server --auth0-token … --key ep.pem \
//!               --config portal-server.toml --allow ep:abc…
//! ```
//!
//! # The target never crosses the wire
//!
//! Services are named here and asked for **by name** (plan §4.3). A client that
//! could name a host and port would turn this into an open proxy into whatever
//! network it sits on — every device on that LAN, every link-local metadata
//! endpoint, every `127.0.0.1` service the operator never meant to expose. A
//! Grant says *these two Endpoints may talk*; it says nothing about what may be
//! reached, and it was never meant to.
//!
//! The catalogue is that file, and reading it is `portal_core::config`, which
//! is where the format and the reasoning live.
//!
//! # UDP services carry a size limit the file cannot raise
//!
//! `protocol = "udp"` is forwarded as of phase 3b, up to 1163 bytes per
//! datagram; anything larger is dropped and counted rather than split.
//! `portal_core::datagram::MAX_PAYLOAD` has the arithmetic and the case to know
//! about, which is a large DNS response.

use std::path::PathBuf;

use anyhow::Context as _;
use argh::FromArgs;
use isekai_p2p::agent::{
    bound_to, BindingView, Bound, Made, Outcome, ProvisioningBinding, ProvisioningBounds,
    TicketBounds,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use isekai_p2p::agent::{set_excluded_local_prefixes, ExcludedPrefixes};
use isekai_p2p::agent::{MasqueH3Transport, ProxyClient};
use isekai_p2p::{load_or_generate_endpoint, AcceptPolicy, P2pConfig};
use tokio_util::sync::CancellationToken;

/// Forward local TCP and UDP services to authorised peers over ISEKAI link.
///
/// A peer asks for a service **by name**. What each name means is this file's
/// business and never crosses the wire, so a caller cannot reach anything the
/// catalogue does not offer.
#[derive(FromArgs)]
#[argh(
    example = "\
portal-server --login

portal-server --key ./portal-server.pem --register --pair

portal-server --key ./portal-server.pem --config ./portal-server.toml

portal-server --grant ep:1a2b... --grants

portal-server --grants",
    note = "\
Sign in once with --login. It runs the Auth0 device flow -- a code and a URL to
open -- and saves tokens beside the Endpoint key that refresh from then on, so
nothing else here needs a token.

--auth0-token still works and cannot be refreshed: when it expires the Endpoint
Token renewal stops being authorised and the session ends a few minutes later.
For a server meant to be left running that is the thing --login exists to fix.
",
    note = "\
The catalogue (--config), which is the whole of what may be reached:

  [service.db]
  protocol = \"tcp\"
  target   = \"10.0.0.5:5432\"

  [service.dns]
  protocol = \"udp\"
  target   = \"10.0.0.1:53\"

`target` is an address, never a hostname: resolving one would put a DNS answer
in charge of where forwarded traffic goes. `--example-config` writes a starter
file to stdout.

UDP payloads over 1163 bytes are dropped rather than split, and counted.
The case to know is a large DNS response; docs/portal.md has the arithmetic.
",
    note = "\
The proxy will not let two Endpoints talk until this side has authorised them,
and there are three ways to do it. They are not alternatives of equal standing.

--pair shows a code. Whoever redeems it gets a GRANT, which is reusable, has no
expiry unless one is set, and -- because a Grant's key does not name a listener
(spec 8.8) -- keeps working when this server restarts onto a new listener id.
That is what an installation should run on. Use --grants to see who is in and
--revoke to take it away.

--grant is the same standing access when you already know the peer's Endpoint ID
-- nothing to hand over and nothing to redeem. It stands until revoked, and a
--gateway-config run leaves it alone: that loop only takes away grants it made
itself.

Everything to do with authorising somebody answers and exits without serving:
--pair, --ticket, --tickets, --revoke-ticket, --grant, --grants and --revoke
all act on the Endpoint rather than on a listener, so a code can be issued
while a server
is already running rather than only by starting one. --allow is the exception;
a capability is issued against the listener it is for.

--ticket also ends in a grant, but one that EXPIRES ON ITS OWN, and you can
have several outstanding at once -- a pairing code is one per protocol because
a person is reading it off a screen. So this is the one for work that ends: a
CI job, an agent sandbox, anywhere there is no screen and nobody to read a code
aloud. It prints one string to send; --tickets shows who spent which, which is
the only record of where a ticket went. --revoke-ticket stops an unused one.

--allow issues a CAPABILITY for one Endpoint. It is one-shot and lasts 300
seconds at most, so it is for letting a guest in once. A peer that reconnects
on one needs another.",
    note = "\
A PROVISIONING KEY is the fourth way, and it is not a ticket you can use twice.
A ticket is a piece of paper you hand over; this is an arrangement you install,
so it lives in a secret store rather than in a chat window, and everything
about it is shaped by that being a standing power somebody holds.

  --provisioning-key       issue one, printing the secret once
  --provisioning-keys      list them, with how full each one is
  --provisioning-redemptions <id>   who came in on one, and how often
  --revoke-provisioning-key <id>    stop it

Use it where the same automation connects over and over and nobody is there to
hand out a ticket per run -- CI being the case it exists for. Bind it with
--binding-oidc and --binding-subject so the key alone is not enough to get in;
without a binding it is a bearer secret, which is fine on a build machine you
own and wrong for a public repository.

Two things differ from --ticket and both matter. Redeeming again EXTENDS the
grant rather than being refused, which is how a job longer than --grant-ttl
keeps working. And revoking DELETES the grants it made, so running jobs stop --
the opposite of --revoke-ticket, and deliberately: you cannot see who came in
on a key without asking, so stopping one has to close the door it opened.

The peer spends it with portal-client, which reads it from
ISEKAI_PROVISIONING_KEY -- see 'Letting a CI job in' in docs/portal.md, and note
that the job also needs an Enrollment Key from the Identity side."
)]
struct Args {
    // **A `//` comment, not a `///` one.** argh_derive joins every doc line
    // into the description it prints, so a rationale written above this field
    // as documentation ends up in `--help` as a paragraph about a macro the
    // reader cannot see. This file learned that the hard way.
    //
    // `version_if_asked!` at the top of `main` is what answers, before argh
    // runs and before anything with a side effect. The switch is declared here
    // only so `--help` lists it, which is why nothing reads it.
    /// print the version and exit. Must be the first argument; -V also works
    #[argh(switch)]
    #[allow(dead_code)]
    version: bool,
    /// agree to the privacy policy and carry on. It is recorded, so this is
    /// asked once rather than on every run -- and again when the policy changes
    #[argh(switch)]
    accept_privacy_policy: bool,
    /// print the privacy policy and exit
    #[argh(switch)]
    show_privacy_policy: bool,
    /// forget this program's recorded agreement to the privacy policy and exit
    #[argh(switch)]
    withdraw_privacy_consent: bool,
    /// identity API base URL (HTTPS). Defaults to the deployment the camera
    /// apps use
    #[argh(
        option,
        default = "String::from(\"https://identity.isekai.tools:9443\")"
    )]
    identity_url: String,
    /// reach the Identity API over HTTP/3 instead of HTTP/1.1 + HTTP/2
    #[argh(switch)]
    identity_http3: bool,
    /// proxy base URL. Defaults to the deployment the camera apps use
    #[argh(option, default = "String::from(\"https://link.isekai.tools:6443\")")]
    proxy_url: String,
    /// auth0 access token, used only to obtain the Endpoint Token. Cannot be
    /// refreshed -- `--login` is what keeps a long-running server working.
    /// Not needed with --example-config
    #[argh(option)]
    auth0_token: Option<String>,
    /// sign in to Auth0 once, saving tokens that refresh from then on, and
    /// exit. This is what lets a server be left running: an --auth0-token
    /// expires and takes the session with it
    #[argh(switch)]
    login: bool,
    /// where the saved sign-in lives. Defaults to the Endpoint key's name with
    /// `-auth0.json` in place of its extension
    #[argh(option)]
    auth0_tokens: Option<PathBuf>,
    /// P2P protocol string
    #[argh(option, default = "String::from(\"isekai-portal-v1\")")]
    protocol: String,
    /// the Auth0 Organization to sign in to, as an `org_…` id. **This decides
    /// which tenant an Endpoint is registered under**: without one, Identity
    /// files it personally. Only meaningful with --login
    #[argh(option)]
    organization: Option<String>,
    /// sign in by typing a code into a browser somewhere else, for a host
    /// whose browser is not on it. Cannot carry --organization
    #[argh(switch)]
    device_code: bool,
    /// register the Endpoint before issuing a token (needed on first use of a
    /// freshly generated key)
    #[argh(switch)]
    register: bool,
    /// device display name recorded at registration
    #[argh(option)]
    device_name: Option<String>,
    /// path to this Endpoint's signing key. Generated on first use, with the
    /// Endpoint ID stored beside it as `<path>.id`; keep both, because a new
    /// key is a new Endpoint ID and every capability issued for the old one
    /// stops meaning anything. Not needed with --example-config
    #[argh(option, default = "PathBuf::from(\"portal-server.pem\")")]
    key: PathBuf,
    /// path to the certificate key this device keeps. Defaults to the Endpoint
    /// key's name with `-portal-cert` appended -- a separate key on purpose,
    /// since the Endpoint key is a signing identity and should never be handed
    /// to a QUIC stack
    #[argh(option)]
    cert_key: Option<PathBuf>,
    /// this Endpoint's key history, and exit: `status`; `init` to issue it
    /// (asks for a password, twice, from the terminal -- it seals the next
    /// key and is never stored; lose it and continuing means pairing again);
    /// `check` that the password opens the sealed next key; `export-next`
    /// to copy that sealed key to --key-log-out, for keeping off this device;
    /// `send` to hand it again to every carrier without it, including one
    /// that refused it for good, and to settle a key rotation whose answer
    /// was lost (signed in as the owner, without --enroll); `rotate` to move this Endpoint to the sealed
    /// next key (asks for its password; sends nothing -- the next start of
    /// the server hands it to the proxy, then Identity, and once the old key
    /// may go, puts the new one in its place)
    #[argh(option)]
    key_log: Option<KeyLogAction>,
    /// where --key-log export-next writes the sealed next key
    #[argh(option)]
    key_log_out: Option<PathBuf>,
    /// path to the service catalogue: what may be reached, and under what
    /// name. See the note below, or --example-config
    #[argh(option, default = "PathBuf::from(DEFAULT_CONFIG)")]
    config: PathBuf,
    /// stay on the relay: advertise no direct-path candidate, so no peer
    /// probes this end and every byte crosses the relay. The client has the
    /// same switch, and both ends need it -- one side advertising is enough to
    /// get a direct path
    #[argh(switch)]
    relay_only: bool,
    /// print a starter catalogue on stdout and exit
    #[argh(switch)]
    example_config: bool,
    /// an address and prefix this host must not open its own connections from,
    /// as `172.17.0.0/16`, or a bare address for a single one. Repeatable, and
    /// **added to** the `[network]` section of --config rather than replacing
    /// it. For interfaces the proxy and the relay cannot answer on -- a
    /// container bridge, a VPN that does not route to them
    #[argh(option)]
    exclude_local: Vec<String>,
    /// path to the gateway policy: which protocol classes this server serves
    /// as a Gateway, and what the control plane may say about them. Checked at
    /// startup; nothing is enforced yet. See --example-gateway-config
    #[argh(option)]
    gateway_config: Option<PathBuf>,
    /// print a starter gateway policy on stdout and exit
    #[argh(switch)]
    example_gateway_config: bool,
    /// print a pairing code and exit, letting whoever redeems it in for good.
    /// This is the one to use: a redeemed code is a Grant, which is reusable
    /// and survives this server restarting. Needs no server running, so a
    /// code can be issued while one already is
    #[argh(switch)]
    pair: bool,
    /// how long the pairing code lasts, in seconds. Clamped to 60..=300
    #[argh(option)]
    pairing_ttl: Option<u64>,
    /// an Endpoint ID to let in, as a GRANT, and exit. Standing access that
    /// survives this server restarting -- `--pair` and `--ticket` are the same
    /// thing arranged by handing something over, and this is for when you
    /// already know the ID. IT IS GRANTED OVER --protocol, because a grant is
    /// the pair AND the protocol -- one for a protocol this server does not
    /// serve reaches nothing. Take it away with --revoke
    #[argh(option)]
    grant: Option<String>,
    /// what a --grant is for. Shown in --grants. The proxy's own length limit
    /// applies
    #[argh(option)]
    grant_label: Option<String>,
    /// how long a --grant lasts, in seconds. Omitted means until revoked,
    /// which is what standing access usually wants. NOT --grant-ttl, which is
    /// the life of the grant a redeemed --ticket or --provisioning-key makes.
    /// The proxy clamps this and the line printed shows what it decided, not
    /// what was asked for
    #[argh(option)]
    grant_expires_in: Option<u64>,
    /// print who may reach this Endpoint, and exit
    #[argh(switch)]
    grants: bool,
    /// take a grant away, by the id --grants prints
    #[argh(option)]
    revoke: Option<String>,
    /// an Endpoint ID to issue a one-shot capability for at startup, printed
    /// on stdout. For letting a guest in once; --pair is what standing access
    /// wants. Repeatable
    #[argh(option)]
    allow: Vec<String>,
    /// how long an issued capability lasts, in seconds. The proxy clamps this
    /// to 30..=300 and defaults to 30, which is not long enough to send one to
    /// a person -- pass 300 unless the peer is already waiting
    #[argh(option)]
    capability_ttl: Option<u64>,
    /// issue a TICKET and print the one string to hand over, then exit.
    /// Unlike --pair, several can be outstanding at once -- run this again for
    /// each -- and what redeeming one makes expires on its own
    #[argh(switch)]
    ticket: bool,
    /// how long a --ticket stays redeemable, in seconds. Clamped to
    /// 60..=86400, default 900. This is the life of the paper, not of the
    /// access it grants
    #[argh(option)]
    ticket_ttl: Option<u64>,
    /// how long the grant made by redeeming a --ticket or a
    /// --provisioning-key lasts, in seconds. Never unlimited. THE TWO CLAMP
    /// DIFFERENTLY: a ticket to 60..=86400 (default 3600), a provisioning
    /// key to 60..=3600 (default 1800), because that one is meant to be
    /// extended by redeeming again rather than set long
    #[argh(option)]
    grant_ttl: Option<u64>,
    /// what a --ticket is for. Shown only to you, in --tickets, and carried
    /// onto the grant whoever redeems it gets. 128 bytes at most
    #[argh(option)]
    ticket_label: Option<String>,
    /// print the tickets this Endpoint has issued and who redeemed them, and
    /// exit
    #[argh(switch)]
    tickets: bool,
    /// stop a ticket being redeemable, by the id --tickets prints. One already
    /// redeemed is left as it is, record and all; the grant it made stays
    /// either way -- use --revoke for that
    #[argh(option)]
    revoke_ticket: Option<String>,
    /// issue a PROVISIONING KEY and print the secret once, then exit. For
    /// automation that connects again and again -- redeeming it repeatedly
    /// extends the grant rather than being refused. Bind it with
    /// --binding-oidc unless the machine holding it is yours
    #[argh(switch)]
    provisioning_key: bool,
    /// how long a --provisioning-key stays redeemable, in seconds. Clamped to
    /// 60..=2592000 (30 days), default 604800. There is no unlimited: rotate
    /// instead, which needs no downtime because four can be live at once
    #[argh(option)]
    provisioning_ttl: Option<u64>,
    /// how many grants a --provisioning-key may have alive at once. Clamped to
    /// 1..=32, default 4. Match it to how many jobs run in parallel, not to
    /// how many run in a day: re-redeeming does not take a second slot
    #[argh(option)]
    max_live_grants: Option<u64>,
    /// bind a --provisioning-key to a workload identity issuer, so the key
    /// alone will not let anyone in. Needs --binding-subject. The issuer must
    /// be one the proxy's operator allowed
    #[argh(option)]
    binding_oidc: Option<String>,
    /// the exact `sub` the bound workload must present. No wildcards and no
    /// prefixes -- issue another key to cover another branch or repository
    #[argh(option)]
    binding_subject: Option<String>,
    /// what a --provisioning-key is for. Shown only to you, and carried onto
    /// the grants it makes unless the peer names its own. 128 bytes at most
    #[argh(option)]
    provisioning_label: Option<String>,
    /// print the provisioning keys this Endpoint has issued, with how many
    /// grants each one is holding open, and exit
    #[argh(switch)]
    provisioning_keys: bool,
    /// print who came in on a provisioning key and how often, by the id
    /// --provisioning-keys prints, and exit. This is the only record of where
    /// a key went
    #[argh(option)]
    provisioning_redemptions: Option<String>,
    /// stop a provisioning key, by the id --provisioning-keys prints. THIS
    /// ALSO DELETES THE GRANTS IT MADE, so anything connected on one stops
    /// being authorised -- unlike --revoke-ticket, which leaves them
    #[argh(option)]
    revoke_provisioning_key: Option<String>,
    /// register this Endpoint with an ENROLLMENT KEY instead of signing in, so
    /// a server can run where nobody can sign one in -- a self-contained CI
    /// job being the case. The key comes from ISEKAI_SERVER_ENROLLMENT_KEY or
    /// --enrollment-key-file, never from an argument
    #[argh(switch)]
    enroll: bool,
    /// read the Enrollment Key from this file rather than
    /// ISEKAI_SERVER_ENROLLMENT_KEY
    #[argh(option)]
    enrollment_key_file: Option<PathBuf>,
    /// where to get the workload identity token a bound key needs: `github`
    /// (GitHub Actions), `files` (one per audience, see --oidc-token-file) or
    /// `none`. Default `none`
    #[argh(option, default = "String::from(\"none\")")]
    oidc: String,
    /// an `audience=path` pair for --oidc files. Repeatable
    #[argh(option)]
    oidc_token_file: Vec<String>,
}

/// The lines a `--grant` prints after the first: when it ends, how to end it
/// early, and whether it was this run that made it.
///
/// **A function so the decisions can be tested.** Two of them are the kind a
/// `println!` in `main` hides. The first is which of two things to believe —
/// `expires_at`, which the proxy decided, or `--grant-expires-in`, which is
/// only what was asked for; the proxy clamps, so echoing the request can print
/// a time that is not when this grant ends. The second is
/// [`isekai_p2p::grants::already_existed`]:
/// claiming a grant "stands until revoked" when the create merely updated the
/// Gateway's would promise access that `settle_grants` takes away when the
/// lease ends — and the create will have overwritten its label and expiry on
/// the way past.
///
/// `asked` is carried only to notice the proxy ignoring it: a `ttl` that
/// produced no `expires_at` would otherwise look honoured, and the operator
/// learns of it when the access does not lapse.
fn grant_lifetime_lines(
    grant: &isekai_p2p::agent::Grant,
    made: Made,
    asked: Option<u64>,
) -> Vec<String> {
    let mut lines = vec![match &grant.expires_at {
        Some(at) => format!("              until {at}  (--revoke {})", grant.grant_id),
        None => format!(
            "              stands until revoked (--revoke {})",
            grant.grant_id
        ),
    }];
    if asked.is_some() && grant.expires_at.is_none() {
        lines.push("              NOTE: asked for an expiry and the proxy named none".to_owned());
    }
    // **The same reading the ledger uses, from the same function.** An operator
    // is being told which of two things their run did, and the ledger is
    // deciding whether it may remove this later; the two disagreeing about one
    // create is the confusion neither would survive. `existed_before` also
    // carries why a `201` is believed and a `200` is not.
    if isekai_p2p::grants::existed_before(made, grant.created_at.as_deref()) {
        lines.push(
            "              NOTE: this pair already had a grant -- the create UPDATED it, \
             label and expiry included. If something else made it (a --gateway-config run, \
             a redeemed ticket) that owner may still revoke it"
                .to_owned(),
        );
    }
    lines
}

/// Refuse `--grant-expires-in` and `--grant-label` where there is no `--grant`.
///
/// **A run that dropped them quietly would leave the operator believing they
/// had dated an access that in fact stands until revoked** — the direction that
/// matters, because that mistake is discovered by nothing happening. Same
/// reason the binding flags are refused without `--provisioning-key`.
///
/// Its own function so it can be tested: the sibling guard for the binding
/// flags is inline in `main`, which is why nothing pins it.
fn check_grant_options(args: &Args) -> anyhow::Result<()> {
    if args.grant.is_none() && (args.grant_expires_in.is_some() || args.grant_label.is_some()) {
        anyhow::bail!(
            "--grant-expires-in and --grant-label describe a --grant, and this run is not \
             making one"
        );
    }
    // **The mirror, and the help predicts the mistake it catches.** `--grant`'s
    // own text says "NOT --grant-ttl", which is where an operator learns the
    // two exist -- and `--grant-ttl` is read only on the `--ticket` and
    // `--provisioning-key` paths, so passing it with `--grant` made an undated
    // grant and said nothing. Use `--grant-expires-in` there.
    if args.grant.is_some() && args.grant_ttl.is_some() && !args.ticket && !args.provisioning_key {
        anyhow::bail!(
            "--grant-ttl is the life of the grant a redeemed --ticket or --provisioning-key \
             makes, and this run is making neither. --grant-expires-in is what dates a --grant"
        );
    }
    Ok(())
}

/// The Endpoint a `--grant` names, refused here if it cannot be one.
///
/// **Checked on the arguments, before anything authenticates** — the same
/// reason `provisioning_binding` is: a mistyped ID is a typo, and finding out
/// after a sign-in and an Identity round trip tells the operator nothing the
/// shape of the string did not already say.
///
/// Only the shape. Whether that Endpoint exists, is revoked, or is one this
/// deployment knows is the control plane's answer to give, and it gives the
/// same one for all three (§8.13.6) — so guessing here would be inventing a
/// distinction the server refuses to make.
fn grant_target(args: &Args) -> anyhow::Result<Option<&str>> {
    let Some(id) = args.grant.as_deref() else {
        return Ok(None);
    };
    let rest = id
        .strip_prefix(isekai_p2p::agent::ENDPOINT_ID_PREFIX)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "--grant takes an Endpoint ID, which begins `{}` -- got {id:?}. \
                 `--grants` prints the ones already let in, and a peer's own \
                 `--whoami` prints theirs",
                isekai_p2p::agent::ENDPOINT_ID_PREFIX,
            )
        })?;
    // **Exactly 64 lowercase hex.** An Endpoint ID is `"ep:" + hex(SHA-256(…))`
    // (spec §4.2, pinned by `endpoint_id_is_prefixed_hex_and_stable`), so a
    // half-copied id -- the likeliest paste error there is -- has to be caught
    // here. Accepting any length let `ep:63e2433a` through to the control
    // plane, whose answer is the deliberately uniform refusal (§8.13.6) that
    // says nothing about what went wrong.
    const HEX: usize = 64;
    if rest.len() != HEX || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!(
            "--grant takes an Endpoint ID: `{}` followed by {HEX} hex digits (spec §4.2) \
             -- got {id:?}, which has {}",
            isekai_p2p::agent::ENDPOINT_ID_PREFIX,
            rest.len(),
        );
    }
    if rest.bytes().any(|b| b.is_ascii_uppercase()) {
        anyhow::bail!(
            "--grant takes an Endpoint ID in lowercase hex -- got {id:?}. The ID is \
             compared as text, so an uppercase copy names nothing"
        );
    }
    Ok(Some(id))
}

/// Answer `--grants` and `--revoke`, which need no listener.
///
/// **Its own path, and it exits.** These are questions about who may reach this
/// Endpoint, and the answer lives on the proxy — a Peer Listener is what a peer
/// connects *through*, and standing one up to ask would put a second row under
/// this Endpoint for every client that then looks one up.
async fn administer_grants(args: &Args, tokens: &std::path::Path) -> anyhow::Result<()> {
    // **Settled on the arguments, before anything authenticates.** A half-given
    // binding is a typo, and finding it out after a sign-in and an Identity
    // round trip tells the operator nothing extra. `portal-client` checks a
    // ticket's authority the same way and for the same reason.
    let binding = provisioning_binding(args)?;
    // Same pass, same reason: a `--grant` that cannot name an Endpoint is
    // refused before the sign-in rather than after it.
    grant_target(args)?;
    let cfg = config(args, tokens).await?;
    // **These enrol, and still must not give the slot back.** `grant_admin`
    // issues an Endpoint Token, which on the unattended path is what registers,
    // so it does spend a slot. But what these runs make — a Provisioning Key —
    // **belongs to the Endpoint and outlives the process**: revoking on the way
    // out makes the key invalid the moment it is handed over, because §8.13.6
    // counts a revoked owner among the uniform refusals.
    //
    // So the slot stays taken, and it is not leaked: it is held by the Endpoint
    // that owns the key. Retiring it means revoking the key and then the
    // Endpoint, which is a decision rather than a process exiting.
    grant_admin(args, &cfg, binding.as_ref()).await
}

/// The P2P configuration these arguments describe, authenticated however this
/// installation is.
/// Read what the control plane says is in force, and build the table from it.
///
/// **This one makes no grant.** It reads, checks every row against the
/// operator's envelope, and says what it found; `settle_grants` is what acts on
/// the table afterwards. Keeping the two apart is what lets the read be the
/// correctness guarantee — a pass that granted as it went could not tell a row
/// it had just learnt from one it had held all along.
///
/// Reconciling is also the correctness guarantee rather than the stream, which
/// is why this runs at startup and (in a later phase) once per token lifetime.
async fn reconcile_policies(
    cfg: &P2pConfig,
    policy: &portal_core::gateway::GatewayPolicy,
    table: &mut portal_core::gateway::Table,
) -> anyhow::Result<i64> {
    let token = isekai_p2p::issue_endpoint_token(cfg).await?.endpoint_token;

    // **Propagated, never rendered as an empty snapshot.** An empty list is an
    // instruction to drop every row, so turning a failed read into one would
    // delete a live policy over one bad moment -- which is the failure
    // Identity's own spec warns about by name.
    let snapshot = isekai_p2p::list_policies(cfg, &token)
        .await
        .context("read the policies in force")?;

    // **The one field that is confirmation rather than content.** There is no
    // way to ask for another Gateway's rows, so a mismatch is not a permission
    // problem -- it means this is not the answer to the question that was
    // asked, and applying it would hold to somebody else's policy.
    let me = cfg.endpoint_id();
    anyhow::ensure!(
        snapshot.gateway == me,
        "the control plane answered with policy for {}, not for this endpoint ({me})",
        snapshot.gateway,
    );

    let outcome = table.reconcile(&snapshot, policy);

    tracing::info!(
        gateway = %snapshot.gateway,
        cursor = snapshot.cursor,
        offered = snapshot.items.len(),
        applied = outcome.applied,
        refused = outcome.refused.len(),
        "policy: reconciled with the control plane"
    );
    // **Each refusal named, not just counted.** A row the centre believes is in
    // force and this Gateway will not apply is a disagreement between two
    // configurations, and it is the number worth knowing before enforcement is
    // switched on.
    for (lease, why) in &outcome.refused {
        tracing::warn!(lease, "policy: not applied: {why}");
    }
    Ok(snapshot.cursor)
}

/// Keep the table in step with the control plane, for as long as the process
/// runs.
///
/// ```text
/// reconcile  ->  stream from its cursor  ->  the stream ends  ->  reconcile
/// ```
///
/// **The stream ending is the normal case, not a fault.** Identity closes it at
/// the expiry of the token that opened it, which is what forces the PoP to be
/// checked again and bounds how much can be missed to one token lifetime. A
/// loop that logged an error each time would print one every fifteen minutes
/// and teach whoever reads it to ignore the line.
///
/// Reconciling is also what makes the table right: the stream is the fast path
/// and replays nothing, so a dropped line is repaired by the next read rather
/// than by anything in here.
///
/// **The table is what the grants are settled against**, on every pass and
/// every event, and what the connection side is matched against. Enforcement of
/// the policy's own limits is not in yet: a connection over `max_concurrent` is
/// counted and logged rather than refused, so that a deployment can see how
/// many would be turned away before that is switched on.
async fn follow_policies(
    cfg: P2pConfig,
    policy: portal_core::gateway::GatewayPolicy,
    limits: tokio::sync::watch::Sender<PolicyLimits>,
    shutdown: CancellationToken,
) {
    let mut table = portal_core::gateway::Table::new();
    let mut ledger = portal_core::gateway::Ledger::new();
    // **Outlives a pass, for the reason [`Reported`] gives.**
    let mut reported = Reported::default();
    let mut backoff = POLICY_RETRY_MIN;
    loop {
        let began = tokio::time::Instant::now();
        match follow_once(
            &cfg,
            &policy,
            &mut table,
            &mut ledger,
            &mut reported,
            &limits,
            &shutdown,
        )
        .await
        {
            Ok(()) => {
                backoff = POLICY_RETRY_MIN;
                // **A floor even on success.** The reader turns a mid-stream
                // transport error into a closed channel, which arrives here as
                // an ordinary end -- so a stream that dies immediately would
                // spin, and each turn costs two Endpoint Tokens.
                let held_for = began.elapsed();
                if held_for < POLICY_MIN_STREAM {
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(POLICY_MIN_STREAM - held_for) => {}
                    }
                }
            }
            Err(e) => {
                // **The table is left alone.** A read that failed says nothing
                // about what is in force, and an empty answer is what says
                // "drop everything" -- so a failure must not be allowed to
                // resemble one.
                tracing::warn!(
                    retry_in = ?backoff,
                    held = table.len(),
                    "policy: could not follow the control plane: {e:#}",
                );
                // **Swept while waiting, too.** The sweep used to live only
                // inside the stream loop, so an outage -- exactly when the
                // control plane cannot tell us anything -- was when lapsed
                // leases were held longest. This is the only mechanism that
                // ever notices expiry.
                let deadline = tokio::time::Instant::now() + backoff;
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep_until(deadline) => break,
                        _ = tokio::time::sleep(POLICY_EXPIRY_SWEEP) => {
                            let gone = table.expire_now();
                            if gone > 0 {
                                tracing::info!(gone, held = table.len(), "policy: leases lapsed");
                                // **Here too.** During an outage this is the
                                // only sweep running, and a lapsed row still
                                // reading as covered errs in the one direction
                                // that matters.
                                publish_limits(&limits, &table);
                            }
                        }
                    }
                }
                backoff = policy_retry_after(backoff);
                continue;
            }
        }
        if shutdown.is_cancelled() {
            return;
        }
    }
}

/// One pass: reconcile, then read the stream until it ends.
async fn follow_once(
    cfg: &P2pConfig,
    policy: &portal_core::gateway::GatewayPolicy,
    table: &mut portal_core::gateway::Table,
    ledger: &mut portal_core::gateway::Ledger,
    reported: &mut Reported,
    limits: &tokio::sync::watch::Sender<PolicyLimits>,
    shutdown: &CancellationToken,
) -> anyhow::Result<()> {
    let cursor = reconcile_policies(cfg, policy, table).await?;
    let token = isekai_p2p::issue_endpoint_token(cfg).await?.endpoint_token;

    // **One client for the pass.** `proxy_client`'s own documentation says it
    // is handed out rather than built per call so that a caller making several
    // requests does not open a connection for each -- and settling runs on
    // every policy event.
    let proxy = isekai_p2p::proxy_client(cfg, &token)?;
    // Learnt before the first create, because creating a grant for a pair that
    // already has one is an update that answers with the operator's grant id.
    note_existing_grants(&proxy, ledger).await;

    settle_grants(&proxy, table, ledger, reported).await;
    publish_limits(limits, table);
    let mut stream = isekai_p2p::policy_stream(cfg, &token, Some(cursor)).await?;

    // **Its own clock, because expiry is never streamed.** A lease that simply
    // runs out writes no row at Identity, so nothing arrives to say so; waiting
    // to be told means holding a policy the centre stopped counting on.
    let mut sweep = tokio::time::interval(POLICY_EXPIRY_SWEEP);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            // **Answered here, not only between passes.** Without it, Ctrl+C
            // left this holding the stream for up to a token lifetime -- and on
            // H3 that keeps a QUIC connection alive for `drain_msquic` to time
            // out on.
            _ = shutdown.cancelled() => return Ok(()),
            _ = sweep.tick() => {
                let gone = table.expire_now();
                if gone > 0 {
                    tracing::info!(gone, held = table.len(), "policy: leases lapsed");
                    // **And the grants go with them.** Expiry is the only way a
                    // lapsed lease is ever noticed, so leaving the grant to the
                    // next stream event would let it stand for up to a token
                    // lifetime with nothing behind it.
                    settle_grants(&proxy, table, ledger, reported).await;
                    publish_limits(limits, table);
                }
            }
            event = stream.recv() => match event {
                Some(event) => {
                    apply_policy_event(table, policy, &event);
                    // **After the table, never before it.** Identity fixes the
                    // order -- validate, write the table, then the grant --
                    // because the other way round leaves a grant live with no
                    // scope describing it.
                    settle_grants(&proxy, table, ledger, reported).await;
                    // **The path that carries almost everything.** Without
                    // this, a lease granted over the stream did not reach the
                    // connection side until something else happened to expire
                    // or the token ran out -- so an agent connecting a minute
                    // later read as uncovered, which is the false count this
                    // phase exists to avoid producing.
                    publish_limits(limits, table);
                }
                // The stream is over. Identity closes it at the token's expiry,
                // so this is the ordinary way round the loop.
                None => {
                    tracing::debug!("policy: the stream ended; reconciling again");
                    return Ok(());
                }
            },
        }
    }
}

/// What the connection side needs to know, kept apart from the table itself.
///
/// **A copy rather than a lock.** The two sides run at different rates — the
/// follower changes the table on policy events, the signaling loop reads on
/// connections — and what the reader needs is a handful of names, not the rows.
/// `None` until the first successful read.
///
/// **Not an empty map.** Empty means the control plane covers nobody, which is
/// a real answer; not having read it yet is not one, and logging every
/// connection in that window as would-be-refused inflates the very count this
/// phase exists to produce — indefinitely, if the first reconcile keeps
/// failing.
pub type PolicyLimits = Option<std::sync::Arc<std::collections::BTreeMap<String, Option<u32>>>>;

/// Say what enforcement *would* have done to this connection.
///
/// **Nothing is refused.** The PEP is a later phase; the point of doing the
/// matching now is that a deployment can see how many connections would be
/// turned away before that is switched on — which is not a number anyone can
/// guess, and the wrong moment to find it out is after enforcement is live.
///
/// The peer comes from the connection listing rather than from the event
/// stream, so it is what the control plane says rather than a best-effort
/// notification — and it is a name rather than an `Option`, with one exception
/// handled below.
fn check_against_policy(
    limits: &tokio::sync::watch::Receiver<PolicyLimits>,
    event: &isekai_p2p::SignalingEvent,
    live: &mut BTreeMap<String, BTreeSet<String>>,
) {
    use isekai_p2p::SignalingEvent as Ev;
    let (connection_id, peer) = match event {
        Ev::Bound {
            connection_id,
            peer_endpoint,
        }
        | Ev::AtCapacity {
            connection_id,
            peer_endpoint,
        }
        | Ev::Waiting {
            connection_id,
            peer_endpoint,
        } => (connection_id, peer_endpoint),
        _ => return,
    };

    // **A third answer, counted apart.** The listing names both parties, but a
    // row that names neither leaves this as the literal `unknown`. Folding it
    // into "no policy" would inflate what enforcement is about to refuse;
    // folding it into "allowed" would understate it. When the PEP lands this is
    // the case that must fail closed.
    if peer == "unknown" {
        tracing::warn!(
            connection_id,
            "policy: the connection names no peer; enforcement would have to refuse it",
        );
        return;
    }

    // **Counted here rather than asked of the session.** `max_concurrent` is a
    // per-policy limit on one agent, and the listener's own `MAX_CONCURRENT_PEERS`
    // is a different cap on everyone at once; reading that number would answer
    // the wrong question.
    // **Only a bound connection is held**, and only that inserts — the other
    // two would otherwise leave empty sets behind that nothing sweeps.
    let open = match event {
        Ev::Bound { .. } => {
            let held = live.entry(peer.clone()).or_default();
            held.insert(connection_id.clone());
            held.len()
        }
        // **Plus this one.** A connection still waiting is not held yet, so the
        // question is what the count *would become* if it were — otherwise one
        // arriving exactly at the limit reads as covered when enforcement would
        // refuse it.
        _ => live.get(peer.as_str()).map_or(0, BTreeSet::len) + 1,
    };

    let limits = limits.borrow();
    let Some(limits) = limits.as_ref() else {
        tracing::info!(
            connection_id,
            peer,
            "policy: not read yet; nothing can be said about this connection",
        );
        return;
    };
    match limits.get(peer.as_str()) {
        Some(Some(max)) if open > *max as usize => tracing::warn!(
            connection_id,
            peer,
            open,
            max_concurrent = max,
            "policy: over the concurrent limit; enforcement would refuse it",
        ),
        Some(max) => tracing::info!(
            connection_id,
            peer,
            open,
            max_concurrent = ?max,
            "policy: a connection the policy covers",
        ),
        // The count worth having before enforcement exists.
        None => tracing::warn!(
            connection_id,
            peer,
            covered = limits.len(),
            "policy: no policy covers this peer; enforcement would refuse it",
        ),
    }
}

/// Forget a connection that has ended, so the concurrent count is of what is
/// actually open.
fn forget_connection(live: &mut BTreeMap<String, BTreeSet<String>>, connection_id: &str) {
    live.retain(|_, held| {
        held.remove(connection_id);
        !held.is_empty()
    });
}

/// Answer the privacy-policy flags, and refuse a run that has not agreed.
///
/// `Ok(None)` carries on; `Ok(Some(code))` is a run that did what it was asked
/// and should now stop.
fn privacy_gate(args: &Args) -> anyhow::Result<Option<i32>> {
    if prints_a_template_only(args) {
        return Ok(None);
    }
    if args.withdraw_privacy_consent {
        portal_core::consent::withdraw(APP)?;
        eprintln!("forgot this machine's agreement to the privacy policy for {APP}");
        return Ok(Some(0));
    }
    match portal_core::consent::gate(APP, args.accept_privacy_policy, args.show_privacy_policy)? {
        portal_core::consent::Decision::Proceed => Ok(None),
        portal_core::consent::Decision::Printed => Ok(Some(0)),
    }
}

/// Whether this run does nothing but write a starter file.
///
/// **Not a use of the service, so not something to ask about.** These two print
/// a template and exit, touching no network, no key and no personal
/// information. `portal-server --example-config > portal-server.toml` is the
/// first line of the guide, and a gate in front of it truncates that file to
/// zero bytes and fails the *next* step on an empty catalogue — a refusal
/// arriving as a different error, one step later.
fn prints_a_template_only(args: &Args) -> bool {
    args.example_config || args.example_gateway_config
}

/// The name this program's agreement is recorded under.
///
/// **Its own, not shared with `portal-client`.** Two programs on one machine
/// are two installations to the person running them, which is the same reason
/// the two camera applications are recorded apart.
const APP: &str = "portal-server";

/// Refuse a policy whose classes this server does not serve.
///
/// **A grant names a protocol, and so does a Peer Listener.** The Gateway's
/// grants are for its own Endpoint, so the agent that holds one looks for a
/// listener of this server under that same string — and this process opens
/// exactly one, under `--protocol`. Name a class here that `--protocol` does
/// not, and every grant it produces is for something nobody is listening on.
///
/// **It fails silently and expensively.** The Gateway logs `policy: granted`,
/// the agent logs `no Grant yet`, and thirty seconds later the agent reports
/// that nothing is reachable — which is also what a server that is not running
/// looks like. The two logs agree that everything worked and the connection
/// does not happen.
///
/// A file may declare several classes and this serves one of them; the rest are
/// named as unreachable rather than refused, because a deployment that runs one
/// process per class has one file and a different `--protocol` each time.
fn check_serves_its_own_classes(
    policy: &portal_core::gateway::GatewayPolicy,
    protocol: &str,
) -> anyhow::Result<()> {
    let mut served = false;
    for class in policy.protocols() {
        if class == protocol {
            served = true;
        } else {
            tracing::warn!(
                protocol = class,
                serving = protocol,
                "gateway policy: no listener for this class here; its grants reach nothing \
                 from this process",
            );
        }
    }
    anyhow::ensure!(
        served,
        "this server listens on `{protocol}` and the gateway policy declares {}. A grant \
         this Gateway makes is for its own Endpoint under the policy's protocol, and an \
         agent holding one looks for a listener of exactly that -- so none of these grants \
         would reach anything. Pass --protocol with the class you mean",
        policy
            .protocols()
            .map(|p| format!("`{p}`"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    Ok(())
}

/// Publish what the table now allows, for the signaling loop to match against.
fn publish_limits(
    limits: &tokio::sync::watch::Sender<PolicyLimits>,
    table: &portal_core::gateway::Table,
) {
    // A failed send means nobody is listening, which is the case when no
    // gateway policy was given at all.
    let _ = limits.send(Some(std::sync::Arc::new(table.limits())));
}

/// What this process has already said about the policy.
///
/// **Both halves stand for as long as the policy does, and each is worth one
/// line when it appears.** A row that can never be served and a pair served by
/// a grant this process did not make are both invisible in the pass's other
/// output; saying either on every policy event teaches whoever reads the log to
/// skip the line.
///
/// **Held by [`follow_policies`], not by a pass.** `follow_once` returns every
/// time the stream ends, which Identity does at each token expiry — and a
/// stream that dies on connect is only throttled to `POLICY_MIN_STREAM`, not
/// prevented. Built per pass, this would re-emit every standing line once a
/// token lifetime at best and every five seconds at worst, which is the exact
/// failure it exists to prevent. `table` and `ledger` are threaded in for the
/// same reason.
///
/// **Keyed on what would be said, not on what it is about.** A lease whose
/// refusal changes reason — gaining an `expires_at` too short to use turns
/// `NoDeadline` into `LeaseTooShort` — and a pair whose lease count grows are
/// both news, and keying on the id alone would leave the log stating something
/// that has stopped being true.
#[derive(Default)]
struct Reported {
    /// Access-lease id and the refusal as it reads.
    refused: BTreeSet<(String, String)>,
    /// Endpoint, protocol, and how many leases ride on the operator's grant.
    served: BTreeSet<(String, String, usize)>,
}

/// Which of `now` has not been said yet, remembering the whole set.
///
/// **The once-only rule, in one place**, because it has two callers that must
/// not drift apart. Note what happens when something leaves `now` and comes
/// back: `said` shrinks with it, so it is said again — which is right, since a
/// refusal that cleared and returned is news.
fn newly<T: Ord + Clone>(said: &mut BTreeSet<T>, now: BTreeSet<T>) -> BTreeSet<T> {
    if now == *said {
        return BTreeSet::new();
    }
    let fresh = now.difference(said).cloned().collect();
    *said = now;
    fresh
}

/// Bring the proxy's grants into line with the table.
///
/// **Never fatal, and never optimistic.** A grant that could not be made is
/// reported and tried again on the next pass; one that could not be removed
/// stays in the ledger so that it *is* tried again. Reporting either as done
/// would leave the ledger describing a proxy that does not exist.
async fn settle_grants(
    proxy: &ProxyClient<MasqueH3Transport>,
    table: &portal_core::gateway::Table,
    ledger: &mut portal_core::gateway::Ledger,
    reported: &mut Reported,
) {
    let changes = portal_core::gateway::grants::plan_now(ledger, table);

    // **Before anything else, and before any chance of returning early.** A row
    // that can never be served is the one thing that must not go unsaid, and
    // making no grant looks exactly like making one from the outside.
    //
    // Only when the set changes, though -- see [`newly`].
    let fresh = newly(
        &mut reported.refused,
        changes
            .refused
            .iter()
            .map(|(id, why)| (id.clone(), why.to_string()))
            .collect(),
    );
    for (lease, why) in &changes.refused {
        if fresh.contains(&(lease.clone(), why.to_string())) {
            tracing::warn!(lease, "policy: no grant made: {why}");
        }
    }

    // **A pair somebody else's grant already serves is invisible otherwise.**
    // It is in neither `create` nor `remove`, so the pass says nothing about
    // it -- and what an operator cannot discover any other way is that their
    // own grant is what the policy is leaning on: revoke it and the access
    // goes, with the table still listing the lease that wanted it.
    //
    // `info`, not `warn`: this is the ledger working as intended (see
    // `isekai_p2p::grants`), not a problem to fix.
    let fresh = newly(
        &mut reported.served,
        changes
            .served
            .iter()
            .map(|w| {
                (
                    w.allowed_endpoint.clone(),
                    w.protocol.clone(),
                    w.leases.len(),
                )
            })
            .collect(),
    );
    for wanted in &changes.served {
        let said = (
            wanted.allowed_endpoint.clone(),
            wanted.protocol.clone(),
            wanted.leases.len(),
        );
        if fresh.contains(&said) {
            tracing::info!(
                allowed = %wanted.allowed_endpoint,
                protocol = %wanted.protocol,
                leases = wanted.leases.len(),
                "policy: served by a grant this process did not make; \
                 it is neither refreshed nor removed here",
            );
        }
    }

    // **Removals first.** At the per-Endpoint quota a pass that drops one pair
    // and adds another would take `429` on the create although the delete right
    // behind it frees the slot.
    for (key, grant_id) in &changes.remove {
        match proxy.revoke_grant(grant_id).await {
            Ok(()) => {
                tracing::info!(grant = %grant_id, allowed = %key.0, protocol = %key.1, "policy: grant removed");
                ledger.removed(key);
            }
            // **Already gone counts as removed.** A grant that lapsed on its
            // own TTL answers `404`, and keeping the key would retry the same
            // doomed delete — and log the same warning — for the life of the
            // process.
            Err(e) if is_already_gone(&e) => {
                tracing::debug!(grant = %grant_id, "policy: the grant had already gone");
                ledger.removed(key);
            }
            // Kept in the ledger deliberately: forgetting it means never trying
            // again, and the grant would stand until its own TTL with nothing
            // tracking it.
            Err(e) => tracing::warn!(grant = %grant_id, "policy: could not remove a grant: {e}"),
        }
    }

    for wanted in &changes.create {
        let key = wanted.key();
        let label = wanted.label();
        match proxy
            .create_grant(
                &wanted.allowed_endpoint,
                &wanted.protocol,
                Some(wanted.ttl),
                Some(&label),
            )
            .await
        {
            Ok((grant, made)) => {
                // **The ledger decides whether this is ours to remove later.**
                // Creating over a pair the operator already had succeeds and
                // answers with *their* id, so recording the result blindly is
                // how their grant ends up in a later removal.
                // **Decided from what came back, not from a listing that may
                // be a quarter of an hour old.** A grant the operator created
                // since that read is invisible to `note_existing`. The status
                // says which happened; `created_at`'s age is the fallback for a
                // success status that does not.
                let ours = ledger.record(
                    key,
                    grant.grant_id.clone(),
                    made,
                    grant.created_at.as_deref(),
                );
                tracing::info!(
                    grant = %grant.grant_id,
                    allowed = %wanted.allowed_endpoint,
                    protocol = %wanted.protocol,
                    ttl = wanted.ttl,
                    leases = wanted.leases.len(),
                    ours,
                    "policy: granted",
                );
            }
            // **A quota refusal is not a grant.** The proxy caps grants per
            // Endpoint and answers `429` per row with the others untouched, so
            // treating it as success would record a grant nobody has and leave
            // the policy half applied without saying so.
            Err(e) => tracing::warn!(
                allowed = %wanted.allowed_endpoint,
                protocol = %wanted.protocol,
                kind = e.kind().unwrap_or("unknown"),
                "policy: could not grant: {e}",
            ),
        }
    }
}

/// Whether a failed delete means the grant had already gone.
///
/// A grant that lapsed on its own TTL is not there to delete, and retrying that
/// forever would log the same warning for the life of the process.
fn is_already_gone(e: &isekai_p2p::agent::ProxyError) -> bool {
    // **The reading moved to the route** (`p2p_sdk_design.md` D5, D15), saying
    // the same thing this file used to say for itself: by slug rather than by
    // status, because a `404` whose body is not problem+json — an
    // intermediary's page, a wrong base path, a proxy without this route —
    // arrives with `problem: None`, and reading *that* as "already gone" would
    // call [`Ledger::removed`] on a grant still standing at the proxy. It would
    // keep its TTL with nothing tracking it, and the `warn!` that would have
    // surfaced the misconfiguration would stop; removing too much is the
    // direction `isekai_p2p::grants` exists to avoid.
    //
    // Shared so that this server and the facade cannot drift apart on what a
    // missing grant is — which is what `p2p_sdk_surface_from_portal.md` §4.3
    // counted when it found the three revokes read differently.
    matches!(
        Outcome::of_proxy(e, &isekai_p2p::agent::reading::GRANT_REVOKE),
        Outcome::AlreadyGone { .. }
    )
}

/// Note which pairs already carry a grant this process did not make.
///
/// **Creating one for such a pair is an update, not a refusal**: the proxy
/// answers `200` with the operator's own grant id and overwrites its label. So
/// the pairs have to be learnt before the first create, or the ledger adopts a
/// grant it did not make and revokes it when the last lease ends — the accident
/// plan §3.1 names, which counting leases alone does not prevent.
async fn note_existing_grants(
    proxy: &ProxyClient<MasqueH3Transport>,
    ledger: &mut portal_core::gateway::Ledger,
) {
    let grants = match proxy.list_grants().await {
        Ok(grants) => grants,
        // **Nothing is adopted on a failed read.** Not knowing is not the same
        // as there being none, and guessing "none" here is what would take an
        // operator's grant away.
        Err(e) => {
            tracing::warn!("policy: could not read the existing grants: {e}");
            return;
        }
    };
    let mut present = BTreeSet::new();
    for grant in grants {
        // **Both optional on the wire**, and a grant that names neither cannot
        // collide with a pair this Gateway would serve -- there is nothing to
        // compare it against.
        let (Some(endpoint), Some(protocol)) = (&grant.allowed_endpoint, &grant.protocol) else {
            continue;
        };
        let key = (endpoint.clone(), protocol.clone());
        present.insert(key.clone());
        if ledger.note_existing(key) {
            tracing::debug!(
                grant = %grant.grant_id,
                allowed = %endpoint,
                protocol = %protocol,
                "policy: a grant that was here first; it will be served but never removed",
            );
        }
    }
    // **Only from a listing that succeeded.** A mark that outlived the grant it
    // described would refuse to record a later grant of ours for that pair --
    // which `plan` could then never remove, leaving it untracked with nothing
    // able to revoke it.
    let forgotten = ledger.prune_theirs(&present);
    if forgotten > 0 {
        tracing::debug!(forgotten, "policy: grants that were here first have gone");
    }
}

fn apply_policy_event(
    table: &mut portal_core::gateway::Table,
    policy: &portal_core::gateway::GatewayPolicy,
    event: &isekai_p2p::agent::PolicyEvent,
) {
    let lease = event.access_lease_id.as_str();
    if event.is_granted() {
        match table.apply(event, policy) {
            Ok(()) => tracing::info!(lease, held = table.len(), "policy: applied"),
            Err(why) => tracing::warn!(lease, "policy: not applied: {why}"),
        }
        return;
    }
    // **A revocation is obeyed without being checked.** Validation decides
    // whether a row may be *applied*; refusing to withdraw one because its
    // attributes no longer parse would keep a policy the centre has withdrawn.
    // `was_held` rather than `held`: the applied log reports a count, and the
    // same name meaning a bool here reads as "held=false" for a lease that was
    // never there.
    let was_held = table.withdraw(lease, event.version);
    tracing::info!(
        lease,
        was_held,
        held = table.len(),
        reason = event.reason.as_deref().unwrap_or("unstated"),
        "policy: withdrawn"
    );
}

/// How often the table is swept for leases that have run out.
///
/// Expiry is never streamed, so this is the detection. A minute is far finer
/// than the lease TTLs involved and costs a walk of a table with tens of rows.
const POLICY_EXPIRY_SWEEP: Duration = Duration::from_secs(60);

/// How soon to try the control plane again after a failure, doubling to
/// [`POLICY_RETRY_MAX`].
///
/// Backed off rather than fixed for the reason the relay measurements are: a
/// control plane that cannot be reached does not improve by being asked every
/// few seconds, and the log fills with the same line.
/// The shortest a pass may take before another is started.
///
/// A mid-stream transport error reaches the follower as an ordinary end, so
/// without a floor a stream that dies at once would spin -- and each turn costs
/// an `/v1/policies` read and an Endpoint Token.
const POLICY_MIN_STREAM: Duration = Duration::from_secs(5);

const POLICY_RETRY_MIN: Duration = Duration::from_secs(5);
const POLICY_RETRY_MAX: Duration = Duration::from_secs(300);

/// The next wait after one of `previous`.
///
/// Saturating rather than wrapping: doubling must never come back round to a
/// short wait, which would turn a long outage into the tight loop the backoff
/// exists to avoid.
fn policy_retry_after(previous: Duration) -> Duration {
    previous
        .saturating_mul(2)
        .clamp(POLICY_RETRY_MIN, POLICY_RETRY_MAX)
}

async fn config(args: &Args, tokens: &std::path::Path) -> anyhow::Result<P2pConfig> {
    // **Authentication first, then the key.** The struct literal this replaced
    // evaluated the token before the key, so a run with neither a sign-in nor a
    // token bailed without writing anything; passing the key in as an argument
    // quietly reversed that and left a new Endpoint identity on disk before
    // failing.
    let credential = if args.enroll {
        // **A different variable from the client's**, because it is a different
        // key: a server has to create a listener and accept connections, so its
        // permissions differ, and one key carrying both roles' would be the
        // ceiling problem §8.8.2 exists to avoid.
        portal_core::ci::enrollment_credential(
            args.enrollment_key_file.as_deref(),
            portal_core::ci::SERVER_ENROLLMENT_KEY_VAR,
            &args.oidc,
            &args.oidc_token_file,
        )?
    } else {
        // **Authentication first, then the key.** The struct literal this
        // replaced evaluated the token before the key, so a run with neither a
        // sign-in nor a token bailed without writing anything.
        let auth = portal_core::login::authenticate(tokens, args.auth0_token.as_deref()).await?;
        // **The whole point of the source.** With it the Endpoint Token
        // renewal, which runs every few minutes for the life of the session,
        // asks for a current Auth0 token instead of reusing one that expired.
        isekai_p2p::Credential::auth0(auth.token, auth.source, args.register)
    };
    let endpoint = load_or_generate_endpoint(&args.key)?;
    Ok(P2pConfig {
        narrowing: Default::default(),
        identity_url: args.identity_url.clone(),
        identity_http3: args.identity_http3,
        proxy_url: args.proxy_url.clone(),
        credential,
        protocol: args.protocol.clone(),
        device_name: args.device_name.clone(),
        token_ttl: None,
        endpoint,
    })
}

/// The binding these arguments describe, refused before anything authenticates.
///
/// **Both halves or neither.** `--binding-oidc` alone would be a key bound to
/// an issuer and no subject, which the proxy refuses — and a run that got that
/// far has already signed in and asked Identity for a token to learn what the
/// arguments said on their own. A `sub` with no issuer is the same mistake from
/// the other side.
///
/// `None` means an unbound key, which the proxy accepts. It is the right shape
/// for a build machine whose secret store is yours, and the wrong one for a
/// public repository's CI: the key alone is then enough to reach this Endpoint.
fn provisioning_binding(args: &Args) -> anyhow::Result<Option<ProvisioningBinding>> {
    match (&args.binding_oidc, &args.binding_subject) {
        (Some(issuer), Some(subject)) => Ok(Some(ProvisioningBinding::Oidc {
            issuer: issuer.clone(),
            subject: subject.clone(),
        })),
        (None, None) => Ok(None),
        (Some(_), None) => anyhow::bail!(
            "--binding-oidc needs --binding-subject: an issuer without a subject would let \
             any workload that issuer knows about in"
        ),
        (None, Some(_)) => anyhow::bail!(
            "--binding-subject needs --binding-oidc, which says who vouches for that subject"
        ),
    }
}

/// Show a key's binding, including the audience the peer has to mint for.
///
/// **The audience is the half an operator cannot guess.** It is not settable
/// here — the proxy takes it from its own configuration, because a key naming
/// another service's audience would accept the tokens that service is holding —
/// so echoing it is the only way the person configuring CI learns the value.
fn print_binding(binding: Option<&BindingView>) {
    let Some(binding) = binding else {
        // **Not silence.** An operator who passed `--binding-oidc` reads the
        // absence of a line as "nothing to report", not as "I cannot tell you
        // whether it took" — and the difference is whether the string alone is
        // enough to reach this Endpoint.
        println!("bound to    : not reported -- check with --provisioning-keys");
        return;
    };
    // **The reading is [`bound_to`]'s**, and before it was not: this matched
    // `"none"` alone, so a `binding` object that arrived without a `type` --
    // the case `BindingView::kind`'s `#[serde(default)]` exists for, on exactly
    // this issue response -- fell through to the last arm and printed
    // `bound to    : ` with nothing after it. An empty name where the answer is
    // "nothing is holding this key" is the wrong direction to be wrong in, and
    // `portal-client`'s twin of this function already read it correctly.
    match bound_to(Some(binding)) {
        Bound::Oidc { .. } => {
            println!(
                "bound to    : {} / {}",
                binding.issuer.as_deref().unwrap_or("?"),
                binding.subject.as_deref().unwrap_or("?"),
            );
            match binding.audience.as_deref() {
                Some(audience) => {
                    println!("audience    : {audience}  (the peer mints its token for this)")
                }
                // Worth saying rather than printing nothing: without it the
                // peer cannot know what to ask its issuer for.
                None => println!("audience    : not reported -- ask the proxy's operator"),
            }
        }
        Bound::Nothing => {
            println!("bound to    : nothing -- the key alone is enough to get in.");
            println!("              Use --binding-oidc for a public repository's CI.");
        }
        Bound::Other(kind) => println!("bound to    : {kind}"),
    }
}

async fn grant_admin(
    args: &Args,
    cfg: &P2pConfig,
    binding: Option<&ProvisioningBinding>,
) -> anyhow::Result<()> {
    let token = isekai_p2p::issue_endpoint_token(cfg).await?.endpoint_token;
    let proxy = isekai_p2p::proxy_client(cfg, &token)?;

    if let Some(grant_id) = &args.revoke {
        match proxy.revoke_grant(grant_id).await {
            Ok(()) => println!("revoked     : {grant_id}"),
            // **The same reading the serve path uses** (D5). A grant that
            // lapsed on its own TTL is not there to delete, and that is the
            // state the operator asked for -- so saying it plainly beats
            // exiting non-zero on the one answer that means the job is done.
            // By slug and not by status, so a wrong base path still fails:
            // `is_already_gone` is where that is written down.
            //
            // Until this, the same `404 grant-not-found` was success inside
            // `settle_grants` and a failure here, which is the inconsistency
            // `p2p_sdk_surface_from_portal.md` §4.3 counted.
            // **A different word, because it is a different outcome.** The
            // proxy answers this for a grant that lapsed on its own TTL, for
            // an id that never existed, and for one belonging to another
            // Endpoint -- and nothing here can tell them apart. Printing
            // `revoked` would tell an operator who mistyped an id that the job
            // was done, and a script grepping for it the same.
            Err(e) if is_already_gone(&e) => {
                println!("not there   : {grant_id}  (nothing to revoke -- it may have lapsed on");
                println!("              its own TTL, or the id may not be this Endpoint's)");
            }
            Err(e) => {
                return Err(anyhow::Error::from(e).context(format!("revoke {grant_id}")));
            }
        }
    }
    if let Some(allowed) = grant_target(args)? {
        // **Omitted means until revoked**, which `create_grant`'s own doc calls
        // the usual case for standing access. `--grant-expires-in` is the way
        // to date one; the `--grant-ttl` flag next to it is *not* it -- that is
        // the life of the grant a redeemed `--ticket` or `--provisioning-key`
        // makes, which clamps differently and is set in a different flow.
        let (grant, made) = proxy
            .create_grant(
                allowed,
                &args.protocol,
                args.grant_expires_in,
                args.grant_label.as_deref(),
            )
            .await
            .with_context(|| format!("grant {allowed} access over {}", args.protocol))?;
        // **The protocol and the label are both in the line**, because a grant
        // is the pair *and* the protocol: a run that printed only the id and
        // the Endpoint would leave the half an operator is most likely to have
        // got wrong -- the protocol comes from `--protocol`, whose default is
        // easy not to notice -- needing a second call to see.
        println!(
            "granted     : {}  {}  ({}{})",
            grant.grant_id,
            allowed,
            args.protocol,
            args.grant_label
                .as_deref()
                .map(|l| format!(", {l}"))
                .unwrap_or_default(),
        );
        // **The server's answer, not the request.** The proxy clamps a grant's
        // lifetime, so echoing `--grant-expires-in` could print a number that
        // is not when this grant ends. `expires_at` is what it decided; absent
        // means nothing dates it.
        //
        // And either way the second half is worth saying, because the policy
        // loop revokes grants: a Gateway run settles the proxy's grants against
        // its table and takes away what is not in it -- but only what *it*
        // made. `note_existing` marks anything it finds as "served but never
        // removed", so this survives a `--gateway-config` run and `--revoke` is
        // how it goes.
        for line in grant_lifetime_lines(&grant, made, args.grant_expires_in) {
            println!("{line}");
        }
    }
    if args.grants {
        let grants = proxy.list_grants().await.context("list grants")?;
        if grants.is_empty() {
            println!("Nobody is paired with this Endpoint.");
        }
        for grant in &grants {
            println!(
                "grant       : {}  {}  ({}{}{})",
                grant.grant_id,
                grant.allowed_endpoint.as_deref().unwrap_or("?"),
                grant.origin.as_deref().unwrap_or("origin unknown"),
                grant
                    .label
                    .as_deref()
                    .map(|l| format!(", {l}"))
                    .unwrap_or_default(),
                // **The expiry belongs here, now that one can be set.** This is
                // the only command for reading back who is in, and without it a
                // grant dated by `--grant-expires-in` is indistinguishable from
                // standing access -- the same "the operator believes access is
                // standing when it is not" failure the new guard and the
                // lifetime line were added to prevent.
                grant
                    .expires_at
                    .as_deref()
                    .map(|at| format!(", until {at}"))
                    .unwrap_or_default(),
            );
        }
    }

    if let Some(ticket_id) = &args.revoke_ticket {
        proxy
            .revoke_ticket(ticket_id)
            .await
            .with_context(|| format!("revoke ticket {ticket_id}"))?;
        // **`204` says almost nothing**, and deliberately: the id may never have
        // existed, or may name a ticket already spent -- which §8.12.6 leaves
        // alone, because revoking one would stop nothing and erase the only
        // record of who came in on it. So this reports the one thing true in
        // every case rather than announcing a deletion that may not have
        // happened.
        println!("not redeemable now: {ticket_id}");
        println!("If it had already been redeemed, the record of that stays in --tickets,");
        println!("and the grant it made is untouched -- --revoke is what takes those away.");
    }

    if args.pair {
        // **Nothing here needs the listener**, however much it looks like it
        // should: `POST /v1/peer/pairing-codes` names a protocol and a ttl and
        // no listener at all (§8.9.1), because what a redeemed code makes is a
        // Grant, whose key has no listener in it either (§8.8). That is the
        // same reason `--ticket` sits on this path.
        //
        // It used to be minted by the running server, which meant a code could
        // only be had by starting one -- so an installation with a server
        // already up could not issue a code without standing a second one
        // beside it, adding a row under this Endpoint for every client that
        // then looks one up.
        let code = proxy
            .create_pairing_code(&cfg.protocol, args.pairing_ttl)
            .await
            .context("mint a pairing code")?;
        // **This server's Endpoint ID goes with the code**, and the client
        // holds the pairing to it (Proxy spec §8.6.6). As `--peer` and not as
        // the URI on a command line: a URI's `&` ends the command in cmd.exe
        // and in an unquoted paste, and what survives is a bare code that
        // pairs without the check and says nothing. The URI is for a QR.
        let me = cfg.endpoint_id();
        println!("\npairing code: {}", code.code);
        println!("    endpoint: {me}");
        println!(
            "  or the URI: {}",
            isekai_p2p::agent::pairing_uri(&code.code, me)
        );
        println!("  expires at: {}", code.expires_at);
        println!(
            "\nThe peer runs: portal-client --pair {} --peer {me}",
            code.code
        );
        println!(
            "(--pair {} alone also pairs, but then which server the code",
            code.code
        );
        println!("belongs to is the proxy's word)");
        println!("Once redeemed they can reconnect without asking again, and this");
        println!("server can restart without breaking it.");
    }

    if args.ticket {
        let ticket = proxy
            .create_ticket(
                &cfg.protocol,
                TicketBounds {
                    ticket_ttl: args.ticket_ttl,
                    grant_ttl: args.grant_ttl,
                },
                args.ticket_label.as_deref(),
            )
            .await
            .context("issue a ticket")?;
        // **The secret first.** Everything else here is optional, and the
        // reason is that it is shown once: a response missing `created_at`
        // must not cost the operator the one string they came for.
        println!("\nHand over this one string:\n");
        println!(
            "  {}",
            isekai_p2p::agent::ticket_transfer(
                isekai_p2p::agent::proxy_authority(&args.proxy_url),
                &ticket.ticket,
            )
        );
        println!();
        match &ticket.ticket_id {
            Some(id) => println!("ticket id   : {id}  (--revoke-ticket takes this)"),
            None => println!("ticket id   : not reported -- --tickets will list it"),
        }
        if let Some(at) = &ticket.expires_at {
            println!("expires at  : {at}");
        }
        if let Some(ttl) = ticket.grant_ttl {
            println!("grant ttl   : {ttl}s");
        }
        println!("\nThe peer runs: portal-client --redeem <that string>");
        println!("\nIt works once, it is not shown again, and it is a secret until");
        println!("it is spent -- send it the way you would send a password.");
    }

    // **Revocation before issuance**, as with tickets: a run that rotates a key
    // does both, and the old one should stop before the new one is printed.
    if let Some(key_id) = &args.revoke_provisioning_key {
        proxy
            .revoke_provisioning_key(key_id)
            .await
            .with_context(|| format!("revoke provisioning key {key_id}"))?;
        // **This says the opposite of `--revoke-ticket`, and has to.** Tearing
        // up a ticket leaves whoever already walked in; revoking one of these
        // deletes the grants it made. The asymmetry is deliberate on the
        // proxy's side (§8.13.7): an owner cannot see who came in on a key
        // without asking, so "stop this key" that left the door open would
        // leave them watching a door they cannot shut.
        println!("revoked     : {key_id}");
        println!("The grants it made are gone with it, so anything running on one has");
        println!("stopped being authorised. Established connections are not cut, but");
        println!("nothing new is let in. The record of who came in stays -- ask for it");
        println!("with --provisioning-redemptions {key_id}.");
    }

    if args.provisioning_key {
        let key = proxy
            .create_provisioning_key(
                &cfg.protocol,
                ProvisioningBounds {
                    key_ttl: args.provisioning_ttl,
                    grant_ttl: args.grant_ttl,
                    max_live_grants: args.max_live_grants,
                },
                binding,
                args.provisioning_label.as_deref(),
            )
            .await
            .context("issue a provisioning key")?;
        // **The secret first**, for the same reason `--ticket` prints it
        // first: everything else is optional in the response, and a missing
        // `created_at` must not cost the operator the one string they came for.
        println!("\nPut this in the automation's secret store:\n");
        println!("  {}", key.key);
        println!();
        match &key.key_id {
            Some(id) => println!("key id      : {id}  (--revoke-provisioning-key takes this)"),
            None => println!("key id      : not reported -- --provisioning-keys will list it"),
        }
        if let Some(at) = &key.expires_at {
            println!("expires at  : {at}");
        }
        if let Some(ttl) = key.grant_ttl {
            println!("grant ttl   : {ttl}s  (redeeming again extends it)");
        }
        if let Some(slots) = key.max_live_grants {
            println!("slots       : {slots} grants alive at once");
        }
        print_binding(key.binding.as_ref());
        println!("\nThe peer redeems it with its own Endpoint Token; it does not need");
        println!("--pair or a ticket as well.");
        println!("\nThe job reads it from ISEKAI_PROVISIONING_KEY. It also needs an");
        println!("Enrollment Key from the Identity side -- portal-client");
        println!("--issue-enrollment-key -- because a runner has no Endpoint of its own");
        println!("until something gives it one.");
        println!("\nIt is shown once and it is a standing power: whoever holds it can");
        println!("reach this Endpoint until the key expires or is revoked.");
    }

    if args.provisioning_keys {
        let keys = proxy
            .list_provisioning_keys()
            .await
            .context("list provisioning keys")?;
        if keys.is_empty() {
            println!("No provisioning keys issued.");
        }
        for key in &keys {
            let label = key
                .label
                .as_deref()
                .map(|l| format!(", {l}"))
                .unwrap_or_default();
            // **Both halves of the slot count.** The ceiling alone does not say
            // whether a key is turning jobs away, which is the question an
            // operator has when a run fails with `provisioning-slots-exhausted`.
            let slots = match (key.live_grants, key.max_live_grants) {
                (Some(live), Some(max)) => format!("{live}/{max} slots"),
                (Some(live), None) => format!("{live} grants"),
                _ => "slots unknown".to_owned(),
            };
            // **Which of these is a bare bearer secret** is the question this
            // listing has to answer — the whole framing of these keys is that
            // an unbound one is fine on a machine you own and wrong for a
            // public repository, and an operator cannot act on that without
            // being told which is which.
            //
            // Which inputs mean "unbound" is [`bound_to`]'s to know: it is the
            // same answer `portal-client` needs over the same `BindingView`,
            // and the two had it written out separately. What stays here is
            // how to say it, which differs -- this listing names the subject.
            let bound = match bound_to(key.binding.as_ref()) {
                Bound::Nothing => "UNBOUND".to_owned(),
                Bound::Oidc { subject: Some(s) } => format!("oidc {s}"),
                Bound::Oidc { subject: None } => "oidc".to_owned(),
                Bound::Other(kind) => kind.to_owned(),
            };
            println!(
                "key         : {}  {bound}, {slots}, {} redemptions, expires {}{label}",
                key.key_id,
                key.redemption_count.unwrap_or(0),
                key.expires_at.as_deref().unwrap_or("?"),
            );
        }
    }

    if let Some(key_id) = &args.provisioning_redemptions {
        let rows = proxy
            .provisioning_redemptions(key_id)
            .await
            .with_context(|| format!("list redemptions of {key_id}"))?;
        if rows.is_empty() {
            println!("Nobody has come in on {key_id}.");
        }
        for row in &rows {
            // **`redeem_count` is visits, and the row is an Endpoint.** One
            // long-lived runner re-redeeming all day is one row and many
            // visits, so printing only the row would answer a question nobody
            // asked.
            let subject = row
                .binding_subject
                .as_deref()
                .map(|s| format!("  as {s}"))
                .unwrap_or_default();
            println!(
                "redeemed by : {}  {} time(s), last {}{subject}",
                row.endpoint_id,
                row.redeem_count.unwrap_or(1),
                row.redeemed_at.as_deref().unwrap_or("?"),
            );
        }
    }

    if args.tickets {
        let tickets = proxy.list_tickets().await.context("list tickets")?;
        if tickets.is_empty() {
            println!("No tickets outstanding.");
        }
        for ticket in &tickets {
            let label = ticket
                .label
                .as_deref()
                .map(|l| format!(", {l}"))
                .unwrap_or_default();
            match &ticket.redemption {
                Some(r) => println!(
                    "ticket      : {}  redeemed by {} as {} at {}{}",
                    ticket.ticket_id, r.endpoint_id, r.grant_id, r.redeemed_at, label,
                ),
                None => println!(
                    "ticket      : {}  unredeemed, expires {}{}",
                    ticket.ticket_id, ticket.expires_at, label,
                ),
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    isekai_link_utils::version_if_asked!();
    // **stderr, and `info` unless `RUST_LOG` says otherwise.**
    //
    // Two fixes in one. `fmt()` writes to *stdout* by default, which puts log
    // lines in among the ids this program prints for the operator to copy —
    // every other binary in this workspace sets stderr and this one did not.
    //
    // And `from_default_env()` defaults to `ERROR`, so `warn!` and below were
    // dropped: a service refused, a target that would not answer, a datagram
    // too large to send. `from_env_lossy` rather than `try_from_default_env`
    // keeps the old leniency — one bad directive in `RUST_LOG` skips that
    // directive rather than throwing the whole variable away, which matters
    // because reaching for `RUST_LOG` is what somebody does when confused
    // already.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();
    let args: Args = argh::from_env();
    // **Before `run`, and before anything `run` would do.** Standing a listener
    // up and then asking whether personal information may be collected is
    // asking after the fact. Nothing here opens a transport, so it costs a
    // process that has not agreed nothing but the reading.
    match privacy_gate(&args) {
        // `leave` never returns, so these are the end of `main` rather than a
        // value it produces; `return leave(..).await` makes the `.await`
        // unreachable and says so at every build.
        Ok(Some(code)) => portal_core::shutdown::leave(code).await,
        Ok(None) => {}
        Err(e) => {
            eprintln!("Error: {e:#}");
            portal_core::shutdown::leave(1).await
        }
    }
    // **Every path out of `run` goes through the same wind-down**, which is the
    // only shape that works here: `PeerDirectory`, the sessions and the
    // one-shot commands all open control-plane transports on the shared msquic
    // registration, and a process that returns while those handles are live
    // drops the registration into `RegistrationClose` and aborts. Hardware
    // found it twice — once after a successful pairing, once on a connect that
    // was correctly refused — and both times the exit code contradicted what
    // had been printed a line earlier.
    // **Never returns**, and that is the fix for Ctrl+C not stopping these
    // programs once traffic had started: returning from `main` drops the
    // runtime and then the registrations, and `RegistrationClose` blocks
    // uninterruptibly on a configuration's rundown reference that no timeout
    // covers. `portal_core::shutdown` has the whole of it.
    // **Filled in by `run` once an Endpoint exists**, so returning the slot does
    // not depend on which way `run` left. The client does the same.
    let mut enrolled: Option<P2pConfig> = None;
    let code = match run(args, &mut enrolled).await {
        Ok(()) => 0,
        Err(e) => {
            // Printed here because `_exit` skips the reporting `main` would
            // have done by returning the error.
            eprintln!("Error: {e:#}");
            1
        }
    };
    // **Here, and not beside the listener.** `run` returns from several places
    // once the Endpoint exists, and the run that fails before serving starts is
    // exactly the one whose slot should come back.
    if let Some(cfg) = enrolled {
        portal_core::ci::release_the_slot(&cfg).await;
    }
    portal_core::shutdown::leave(code).await
}

/// SIGTERM on Unix, and a future that never completes elsewhere.
///
/// Windows has no SIGTERM; `ctrl_c` covers the interactive case there, and the
/// unattended one does not arise because CI runs this on Linux.
async fn terminate_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            // A process that cannot install the handler should still run; it
            // simply dies on SIGTERM the way it always did.
            Err(e) => {
                tracing::warn!("could not listen for SIGTERM: {e}");
                std::future::pending::<()>().await;
            }
        }
    }
    #[cfg(not(unix))]
    std::future::pending::<()>().await;
}

/// The path `--config` reads when nothing names one.
///
/// Named so the check in [`excluded_local`] can tell "the operator did not ask
/// for a file" from "the operator named one that is not there".
const DEFAULT_CONFIG: &str = "portal-server.toml";

/// What `--key-log` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyLogAction {
    Status,
    Init,
    Check,
    ExportNext,
    Send,
    Rotate,
}

impl std::str::FromStr for KeyLogAction {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "status" => Ok(Self::Status),
            "init" => Ok(Self::Init),
            "check" => Ok(Self::Check),
            "export-next" => Ok(Self::ExportNext),
            "send" => Ok(Self::Send),
            "rotate" => Ok(Self::Rotate),
            other => Err(format!(
                "`{other}` is not a key-log action: status, init, check, export-next, send or \
                 rotate"
            )),
        }
    }
}

/// Refuse a `--key-log` run that carries what it will not act on, before
/// anything is read or sent.
fn check_key_log_args(args: &Args, administering: bool) -> anyhow::Result<()> {
    if args.key_log.is_some() && (administering || !args.allow.is_empty()) {
        anyhow::bail!(
            "--key-log runs on its own: it exits without serving or administering anything"
        );
    }
    match (args.key_log, &args.key_log_out) {
        (Some(KeyLogAction::ExportNext), None) => {
            anyhow::bail!("--key-log export-next needs --key-log-out, the file to write")
        }
        (Some(KeyLogAction::ExportNext), Some(_)) | (_, None) => Ok(()),
        (_, Some(_)) => anyhow::bail!(
            "--key-log-out is where --key-log export-next writes, and this run exports nothing"
        ),
    }
}

/// A password from the terminal, never echoed. **Never from anywhere else**:
/// not an argument, not the environment, not a file -- each of those is the
/// password stored on the device, which is what sealing the next key exists
/// to avoid.
fn read_password(prompt: &str) -> anyhow::Result<zeroize::Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(zeroize::Zeroizing::new)
        .context("read the password from the terminal (this needs one)")
}

/// `--key-log`: this Endpoint's own key history (key continuity, P4).
///
/// `status`, `check` and `export-next` touch nothing but the files beside
/// the key. `init` issues seq 1 locally first and only then signs in to hand
/// it over, so a sign-in that fails costs nothing: the statement is kept, and
/// the next start of the server sends it. `send` signs in and hands it again,
/// to a carrier that refused it for good as well.
async fn key_log(
    args: &Args,
    tokens: &std::path::Path,
    action: KeyLogAction,
) -> anyhow::Result<()> {
    use isekai_p2p::key_continuity::{
        check_password, KdfParams, KeyContinuity, Status, SEAL_TARGET,
    };

    // Loaded, never generated: a key history for a key made a moment ago
    // would be the history of an Endpoint nobody has paired with.
    let endpoint = isekai_p2p::load_endpoint(&args.key)
        .with_context(|| format!("no Endpoint key at {}", args.key.display()))?;
    let id = endpoint.endpoint_id();
    let kept = KeyContinuity::beside(&args.key);
    match action {
        KeyLogAction::Status => {
            println!("endpoint id : {id}");
            println!("key         : {}", endpoint.alg());
            println!("key history : {}", kept.status(id)?);
            if let Some(rotation) = kept.rotation(id)? {
                println!("key {rotation}");
            }
            if kept.next_key_path().exists() {
                println!("next key    : {} (sealed)", kept.next_key_path().display());
            }
        }
        KeyLogAction::Check => {
            let password = read_password("Password for the sealed next key: ")?;
            let checked = kept.check_next_key(id, password.as_bytes())?;
            println!(
                "The password opens the sealed next key, and it is the key the history commits \
                 to: {checked}."
            );
            if !checked.rotates_at_identity() {
                anyhow::bail!("this Endpoint's key history cannot move to a new key");
            }
        }
        KeyLogAction::ExportNext => {
            let out = args
                .key_log_out
                .as_deref()
                .expect("checked with the arguments");
            kept.export_next_key(id, out)?;
            println!(
                "Wrote the sealed next key to {}. It opens only with the password; keep it \
                 off this device, so that a new one can continue the history if this one is lost.",
                out.display()
            );
        }
        KeyLogAction::Init => {
            // Said before the password is asked for, not after.
            if let Status::Issued { seq, .. } = kept.status(id)? {
                anyhow::bail!("this Endpoint's key history is already issued (head at seq {seq})");
            }
            println!(
                "Issuing this Endpoint's key history. A new next key is made and sealed under a \
                 password, which is not stored anywhere: write it down somewhere safe. Without \
                 it the history cannot be continued, and continuing means pairing again."
            );
            let password = read_password("Password (at least 12 characters): ")?;
            // Before the second prompt and the second of sealing, not after.
            check_password(password.as_bytes())?;
            let again = read_password("The same password again: ")?;
            if *password != *again {
                anyhow::bail!("the two passwords differ; nothing was issued");
            }
            println!("Sealing the next key (about a second)...");
            let status = kept.issue_first(
                &endpoint,
                password.as_bytes(),
                KdfParams::calibrate(SEAL_TARGET),
            )?;
            println!("key history : {status}");
            println!("next key    : {} (sealed)", kept.next_key_path().display());

            let cfg = match config(args, tokens).await {
                Ok(cfg) => cfg,
                Err(e) => {
                    println!(
                        "Not handed over yet ({e:#}). It is kept, and the server sends it when \
                         it next starts."
                    );
                    return Ok(());
                }
            };
            say_handed(kept.hand_to_carriers(&cfg).await?)?;
        }
        KeyLogAction::Rotate => {
            // Steps 1-3, here and offline. The carriers are the next start's:
            // a session already running holds the keys it started with, and
            // goes on with them until it is restarted.
            println!(
                "Rotating this Endpoint to the sealed next key. Its password opens it, and a \
                 new next key is sealed under the same password."
            );
            let password = read_password("Password for the sealed next key: ")?;
            println!("Opening and sealing (a second or two)...");
            let rotation =
                kept.start_rotation(id, password.as_bytes(), KdfParams::calibrate(SEAL_TARGET))?;
            println!("key {rotation}");
            println!(
                "Nothing has been sent. The next start of portal-server (with the same --key) \
                 hands it to the proxy and then Identity; restart a server that is running."
            );
        }
        KeyLogAction::Send => {
            if let Status::Unissued = kept.status(id)? {
                anyhow::bail!(
                    "this Endpoint's key history is not issued yet: `--key-log init` issues it"
                );
            }
            let cfg = config(args, tokens).await?;
            // A rotation whose answer was lost and that no start has settled
            // yet: settled here from the key history (the owner's sign-in),
            // or by which key Identity renews a token for (an Enrollment
            // Key). No rotation is sent.
            if let Some(settled) = kept.settle_unconfirmed(&cfg).await? {
                println!("key {}", settled.rotation);
                if let Some(said) = settled.identity {
                    println!("Identity    : {said}");
                }
            }
            let handed = kept.hand_again(&cfg).await?;
            if handed.is_empty() {
                println!("Both carriers hold the history already; nothing was sent.");
            }
            say_handed(handed)?;
            println!("key history : {}", kept.status(id)?);
        }
    }
    Ok(())
}

/// One line per carrier, and an error when one of them needs a person.
fn say_handed(
    handed: Vec<(
        isekai_p2p::key_continuity::Carrier,
        isekai_p2p::key_continuity::Handed,
    )>,
) -> anyhow::Result<()> {
    let mut attention = false;
    for (carrier, handed) in handed {
        println!("{carrier:<11} : {handed}");
        attention |= handed.needs_attention();
    }
    if attention {
        anyhow::bail!("this Endpoint's key history needs a person to look at it");
    }
    Ok(())
}

/// Say where the key history stands, and hand it to whatever does not hold
/// it yet. **Spawned beside the server, never in its way**: a carrier that is
/// down, or one that does not take histories yet, costs a line in the log.
async fn keep_key_history(cfg: P2pConfig, key: PathBuf) {
    use isekai_p2p::key_continuity::{KeyContinuity, Status};

    let kept = KeyContinuity::beside(&key);
    let status = match kept.status(cfg.endpoint.endpoint_id()) {
        Ok(status) => status,
        Err(e) => return tracing::warn!("key history: {e}"),
    };
    match &status {
        Status::Unissued => tracing::warn!(
            "this Endpoint's key history is not issued: whoever holds its original key can \
             still write it. Run `portal-server --key-log init` (with the same --key) to issue it"
        ),
        // Nothing to send. A carrier that refused for good is said once a
        // start, as a fact rather than a fault.
        Status::Issued {
            waiting_for,
            refused_by,
            ..
        } if waiting_for.is_empty() => {
            if !refused_by.is_empty() {
                tracing::info!("key history: {status}");
            }
        }
        Status::Issued { .. } => match kept.hand_to_carriers(&cfg).await {
            Ok(handed) => {
                for (carrier, handed) in handed {
                    if handed.needs_attention() {
                        tracing::error!("key history, {carrier}: {handed}");
                    } else {
                        tracing::info!("key history, {carrier}: {handed}");
                    }
                }
            }
            Err(e) => tracing::warn!("key history: {e}"),
        },
    }
}

/// Everything excluded, from the command line and from the `[network]` section
/// of `--config`, which is **both** rather than one winning.
///
/// See [`isekai_p2p_core::local_address::ExcludedPrefixes::union`] for why both:
/// a flag that replaced the file would mean re-stating the file to add one line
/// for a single run, and a file that won would mean the flag silently did
/// nothing.
fn excluded_local(args: &Args) -> anyhow::Result<ExcludedPrefixes> {
    // **Only the section, and none of the catalogue's own rules.** This runs
    // before `--login` and the grant administration return, and those have
    // never needed a catalogue: reading it with `config::load` made a bad
    // `target` -- or a file holding nothing but `[network]`, which is what the
    // guide invites a client to write -- fail every one of those runs. The
    // catalogue is still read strictly further down, where the services are
    // what it is for.
    let named = args.config != std::path::Path::new(DEFAULT_CONFIG);
    let from_file = match (args.config.exists(), named) {
        (true, _) => portal_core::network::load_section(&args.config)?.exclude_local,
        // **A path the operator named has to be there.** Absent, the default is
        // simply "no file", which is how `--grants` has always run; absent
        // after being asked for by name is a typo, and letting it through would
        // drop the exclusions silently -- the failure this flag is arranged
        // against everywhere else.
        (false, true) => anyhow::bail!(
            "no configuration file at {} (--config named it)",
            args.config.display(),
        ),
        (false, false) => Vec::new(),
    };
    ExcludedPrefixes::union(&args.exclude_local, &from_file)
}

async fn run(args: Args, enrolled: &mut Option<P2pConfig>) -> anyhow::Result<()> {
    if args.example_config {
        // Before the key, the token and the catalogue: this is what somebody
        // runs when they have none of the three yet.
        print!("{}", portal_core::config::EXAMPLE);
        return Ok(());
    }
    if args.example_gateway_config {
        print!("{}", portal_core::gateway::EXAMPLE);
        return Ok(());
    }

    // **Before every way out of this function, not beside the catalogue.**
    // `--login` and the grant administration below both return early, so a
    // policy read further down would be accepted and silently ignored on those
    // runs -- `--pair --gateway-config typo.toml` exiting happily without ever
    // opening the file. This file refuses flags it will not act on in three
    // other places for exactly that reason; the sixth recurrence of that shape
    // in this work is not the one to leave.
    //
    // Reading it here rather than where it is used buys the other half: a
    // statement with three placeholders and two bindings, or a pattern that
    // does not compile, is refused *here* rather than the first time an
    // operation runs -- which, with the PEP deferred, is not in this release at
    // all. What the policy *is* consulted for from the moment it loads is
    // whether each row the control plane sends may be applied.
    // **Before every way out, for the reason the gateway policy above is.** The
    // same argument applies twice over: `--exclude-local` describes the host
    // rather than this run, so a `--pair` that accepted it and then dialled the
    // control plane from the very interface it names would be the
    // silent-ignore shape again.
    let excluded = excluded_local(&args)?;
    set_excluded_local_prefixes(excluded)?;

    let gateway_policy = match &args.gateway_config {
        Some(path) => {
            let policy = portal_core::gateway::load(path)?;
            for protocol in policy.protocols() {
                let class = policy.protocol(protocol).expect("just listed");
                tracing::info!(
                    protocol,
                    operations = class.operations().count(),
                    windows = class.windows().count(),
                    "gateway policy: serving a protocol class"
                );
            }
            check_serves_its_own_classes(&policy, &args.protocol)?;
            Some(policy)
        }
        None => None,
    };

    // **Before the catalogue and before any listener**, because neither is
    // needed to answer them: grants belong to this Endpoint rather than to a
    // listener (spec §8.8), so listing and revoking are Endpoint-token calls on
    // the control plane and nothing more.
    //
    // Standing a listener up for them would be worse than wasteful. A second
    // listener on this Endpoint and protocol is exactly what a client on a
    // grant then has to choose between, so an operator asking "who is in?"
    // would be making the connections they are asking about ambiguous.
    let tokens = args
        .auth0_tokens
        .clone()
        .unwrap_or_else(|| portal_core::login::tokens_beside(&args.key));
    portal_core::login::check_sign_in_args(
        args.login,
        args.organization.is_some(),
        args.device_code,
    )?;
    if args.login {
        // Before the key, the catalogue and the network: this is what somebody
        // runs when they have none of them.
        return portal_core::login::sign_in(
            &tokens,
            args.organization.as_deref(),
            args.device_code,
        )
        .await;
    }

    portal_core::ci::check_unattended_args(
        args.enroll,
        args.auth0_token.is_some(),
        args.register,
        &args.oidc,
        &args.oidc_token_file,
    )?;
    // **Before the catalogue and before the network.** A missing key is a fact
    // about the arguments; reported later it hides behind whatever else fails
    // first, and the operator fixes the wrong thing.
    if args.enroll {
        portal_core::ci::require_key(
            args.enrollment_key_file.as_deref(),
            portal_core::ci::SERVER_ENROLLMENT_KEY_VAR,
        )?;
    }

    // Everything here is an Endpoint-token call that names no listener
    // (§8.8, §8.12), so none of it needs a server standing up first.
    let administering = args.grants
        || args.grant.is_some()
        || args.revoke.is_some()
        || args.pair
        || args.ticket
        || args.tickets
        || args.revoke_ticket.is_some()
        || args.provisioning_key
        || args.provisioning_keys
        || args.provisioning_redemptions.is_some()
        || args.revoke_provisioning_key.is_some();
    // **A binding with nothing to bind is refused, not ignored.** These only
    // mean anything to `--provisioning-key`, and a run that quietly dropped
    // them would start a server while the operator believed they had just
    // restricted a key. That is the same failure the `--allow` guard below
    // exists to avoid.
    if !args.provisioning_key && (args.binding_oidc.is_some() || args.binding_subject.is_some()) {
        anyhow::bail!(
            "--binding-oidc and --binding-subject describe a --provisioning-key, and this run \
             is not issuing one"
        );
    }
    check_grant_options(&args)?;
    // **`--allow` is the one that does need a listener**, and these paths exit
    // before there is one. Dropping it quietly is the worst of the three
    // options: the code or the listing would print, the run would look like it
    // worked, and the capability nobody was issued would be discovered by the
    // peer failing to connect.
    if administering && !args.allow.is_empty() {
        anyhow::bail!(
            "--allow issues a capability against a running listener, and this run exits \
             before there is one. Issue it from the run that serves, or use --pair \
             or --ticket, which need no server"
        );
    }
    check_key_log_args(&args, administering)?;
    if let Some(action) = args.key_log {
        return key_log(&args, &tokens, action).await;
    }
    if administering {
        return administer_grants(&args, &tokens).await;
    }

    // Read before anything else touches the network: a typo in the catalogue
    // should cost a message, not a registered Endpoint and a listener nobody
    // can use.
    let catalogue = portal_core::config::load(&args.config)?.catalogue;

    let cert_key = args.cert_key.clone().unwrap_or_else(|| {
        let mut path = args.key.clone();
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "endpoint".to_owned());
        path.set_file_name(format!("{stem}-portal-cert.pem"));
        path
    });

    // **Said out loud, because a generated key looks exactly like a loaded one
    // until it fails.** `--key` has a default, so running from a different
    // directory than last time silently makes a *second* Endpoint — and the
    // failure is `capability-endpoint-mismatch` from the proxy, several steps
    // later, naming nothing that points back here.
    if !args.key.exists() {
        tracing::info!(path = %args.key.display(), "generating a new Endpoint key");
    }

    let cfg = config(&args, &tokens).await?;
    // A key rotation goes on here, before the session stands up with the
    // keys it leaves in use (`--key-log rotate` starts one). Never fatal.
    let cfg = isekai_p2p::key_continuity::carry_rotation_on(cfg, &args.key, &cert_key).await;
    // From here on this Endpoint may exist, so every way out owes a slot back.
    if args.enroll {
        *enrolled = Some(cfg.clone());
    }

    let shutdown = CancellationToken::new();

    // Beside the server, for the life of nothing: it says where the key
    // history stands and hands it over, once, at start.
    let _key_history = tokio::spawn(keep_key_history(cfg.clone(), args.key.clone()));

    // **Spawned rather than awaited.** Following the control plane is a
    // standing task for the life of the server; doing it inline would hold the
    // listener up, and the forwarding this server exists for does not depend on
    // it. It takes the same token, so stopping the server stops this too.
    // **A watch, because the reader wants the latest and not the history.** A
    // connection is matched against what policy says now; an older set would be
    // a worse answer than waiting, and there is nothing to wait for.
    let (limits_tx, limits_rx) = tokio::sync::watch::channel(PolicyLimits::default());
    let gateway_mode = gateway_policy.is_some();
    let _policy_task = gateway_policy.map(|policy| {
        tokio::spawn(follow_policies(
            cfg.clone(),
            policy,
            limits_tx,
            shutdown.clone(),
        ))
    });

    // `AutoNotify` rather than `Manual`: there is no operator watching a window
    // here, and the Grant the proxy checked is the authorization. It still says
    // who arrived, which is the difference from plain `Auto`.
    let server = portal_core::session::serve(
        cfg,
        &cert_key,
        catalogue,
        AcceptPolicy::AutoNotify,
        match args.relay_only {
            true => portal_core::session::Routing::RelayOnly,
            false => portal_core::session::Routing::PreferDirect,
        },
        shutdown.clone(),
    )
    .await
    .context("stand the portal server up")?;

    println!("endpoint id : {}", server.info.endpoint_id);
    // **The listener id is printed for diagnostics, not for carrying.** A
    // client on a grant looks the current one up for itself; only the
    // capability path needs it by hand, and only until the connect it is for.
    println!("listener id : {}", server.info.listener_id);

    for endpoint in &args.allow {
        let capability = match server.issue_capability(endpoint, args.capability_ttl).await {
            Ok(capability) => capability,
            Err(e) => {
                server.close().await;
                return Err(e.context(format!("issue a capability for {endpoint}")));
            }
        };
        println!("\ncapability  : {capability}   (for {endpoint})");
        println!("One-shot, and it expires -- give the client this and the listener id now.");
    }

    // **One line, last, on stdout.** A CI step needs a point to wait for that
    // means "this is serving", and the ids above are printed before the
    // capabilities are issued, so waiting on one of them can start a client
    // before `--allow` has finished. `portal-client` prints the same word for
    // the same reason, and `camera-core`'s `synthetic_server` before both.
    println!("ready");

    let mut events = server.signaling.subscribe();
    // What each peer currently holds, for the `max_concurrent` count.
    let mut live: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // **Made once, outside the loop.** `ctrl_c()` builds a future over signals
    // that arrive *after* it is created, so calling it inside the select meant
    // a fresh one every time a signaling event woke this loop — and a Ctrl+C
    // landing in the gap between one iteration ending and the next future
    // being built was simply not seen. Pinned so the same future is polled
    // across iterations rather than restarted.
    let signalled = tokio::signal::ctrl_c();
    tokio::pin!(signalled);
    // **SIGTERM too, and the hatch armed with it.** A CI job stops this with a
    // plain `kill`, and on the enrolment path the way out is what returns the
    // slot. Registering takes SIGTERM's default disposition away for the rest
    // of the process, so the hatch has to cover it from that moment or a second
    // `kill` during a blocked close is swallowed.
    let terminate = terminate_signal();
    tokio::pin!(terminate);
    // Only an interrupt arms the hatch: the loop also ends when the signaling
    // stream breaks, and turning a user's *first* press into a hard exit there
    // would skip withdrawing the Peer Listener — the one thing the comment
    // below says must not be skipped.
    /// One wording for the reason, wherever it is picked up from.
    fn unreachable_reason(unreachable_for: Duration, error: &str) -> String {
        format!(
            "the control plane was unreachable for {}s: {error}",
            unreachable_for.as_secs()
        )
    }
    /// The reason an already-stopped session managed to publish, if any.
    ///
    /// Drained, never awaited: the session has ended, so nothing further is
    /// coming, and `recv()` would wait forever on a channel whose sender
    /// `ServerHandle` still holds.
    fn published_reason(
        events: &mut tokio::sync::broadcast::Receiver<isekai_p2p::SignalingEvent>,
    ) -> Option<String> {
        loop {
            match events.try_recv() {
                Ok(isekai_p2p::SignalingEvent::Unreachable {
                    unreachable_for,
                    error,
                }) => return Some(unreachable_reason(unreachable_for, &error)),
                Ok(_) => continue,
                // A gap may have swallowed it; whatever is left is still worth
                // looking through, and `try_recv` reports a gap once.
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    }
    let mut interrupted = false;
    // Why the session stopped, when it stopped on its own. `None` once the loop
    // ends means a signal ended it, which is a success; anything here is the
    // error this process exits with.
    let mut gave_up: Option<String> = None;
    loop {
        tokio::select! {
            _ = &mut signalled => { interrupted = true; break }
            _ = &mut terminate => { interrupted = true; break }
            // **The guarantee; the event below is only the detail.** Waiting
            // on the event alone left this loop parked forever whenever the
            // session stopped without one arriving -- see `ServerHandle::
            // stopped`, which cannot be missed or overtaken.
            _ = server.stopped.cancelled() => {
                // The loop may have published `Unreachable` immediately before
                // it ended, with this arm winning the race to wake; so look
                // before settling for the reason that says nothing.
                gave_up = Some(
                    published_reason(&mut events)
                        .unwrap_or_else(|| "the signaling session ended".to_string()),
                );
                break;
            }
            event = events.recv() => match event {
                Ok(event) => {
                    tracing::info!("signaling: {event:?}");
                    // **The last event a session sends, and the one thing here
                    // that ends the process.** The session has already retried
                    // for `UNREACHABLE_AFTER`; there is nothing left for this
                    // loop to wait for. Exiting with an error is the point: a
                    // listener that cannot reach the control plane is still
                    // listed as one and binds nobody who arrives, so the useful
                    // move is to let whatever started it start it again.
                    // Breaking here skips the gateway bookkeeping below, which
                    // is right: this event names no connection to count.
                    if let isekai_p2p::SignalingEvent::Unreachable {
                        unreachable_for,
                        error,
                    } = &event
                    {
                        gave_up = Some(unreachable_reason(*unreachable_for, error));
                        break;
                    }
                    // **Recorded, never refused.** Enforcement is a later
                    // phase; what this buys now is that a deployment can see
                    // how many connections *would* be turned away before that
                    // is switched on, which is not a number anyone can guess.
                    if gateway_mode {
                        if let isekai_p2p::SignalingEvent::Unbound { connection_id } = &event {
                            forget_connection(&mut live, connection_id);
                        }
                        check_against_policy(&limits_rx, &event, &mut live);
                    }
                }
                // Lagged only loses log lines; the session is unaffected.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    // **The count cannot survive a gap.** A missed `Unbound`
                    // leaves a connection id held forever, and every later
                    // arrival then reads as over the limit — a false warning
                    // that never heals. Starting again understates it for a
                    // moment, which is the recoverable direction.
                    tracing::warn!(missed = n, "missed signaling events; restarting the count");
                    live.clear();
                }
                // Not the path a stopped session takes -- `ServerHandle`
                // holds the sender, so this cannot fire while `server` is
                // alive; the `stopped` arm above is what covers that. Kept
                // because the match needs it, and it exits the same way: a
                // closed channel here would still mean no events are coming.
                Err(_) => {
                    gave_up = Some("the signaling session ended".to_string());
                    break;
                }
            },
        }
    }
    if interrupted {
        portal_core::shutdown::hard_exit_on_second_signal();
    }
    // Not just `shutdown.cancel()`: returning from `main` drops the runtime, and
    // the session withdraws the Peer Listener on its way out. Cancel-and-return
    // leaves it listed for its whole lease, pointing at a process that is gone.
    server.close().await;
    // After `close`, not instead of it: the withdrawal is what keeps a dead
    // process from staying listed, and it is needed most on exactly this path.
    if let Some(reason) = gave_up {
        anyhow::bail!("portal-server stopped: {reason}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_retry_backs_off_and_settles() {
        // The first failure is probably a moment of trouble, so ask again soon.
        assert_eq!(policy_retry_after(POLICY_RETRY_MIN), POLICY_RETRY_MIN * 2);
        // A control plane that cannot be reached does not improve by being
        // asked every few seconds, and the log fills with the same line.
        assert_eq!(policy_retry_after(POLICY_RETRY_MAX), POLICY_RETRY_MAX);
        // And doubling must never wrap round to a short wait.
        let mut d = POLICY_RETRY_MIN;
        for _ in 0..64 {
            d = policy_retry_after(d);
            assert!(d >= POLICY_RETRY_MIN, "backed off to {d:?}");
            assert!(d <= POLICY_RETRY_MAX, "backed off to {d:?}");
        }
    }

    /// **The guide's first line runs before anyone has agreed to anything.**
    /// `portal-server --example-config > portal-server.toml` writes the file
    /// the next step reads, and a gate in front of it leaves that file empty
    /// and the failure one step away from its cause. Neither printer collects
    /// anything, which is what the gate is about.
    #[test]
    fn printing_a_template_is_not_something_to_ask_about() {
        let mut args = args_with(None, None);
        assert!(
            !prints_a_template_only(&args),
            "an ordinary run has to be asked",
        );
        args.example_config = true;
        assert!(prints_a_template_only(&args));
        args.example_config = false;
        args.example_gateway_config = true;
        assert!(prints_a_template_only(&args));
    }

    /// **A grant names a protocol and so does a listener**, and this process
    /// opens exactly one. A policy class that `--protocol` does not name
    /// produces grants for something nobody is listening on — and the failure
    /// is silent on both sides: `policy: granted` here, "nothing reachable
    /// after 30s" there, thirty seconds apart and neither saying why.
    #[test]
    fn a_policy_this_server_cannot_serve_is_refused() {
        let policy = portal_core::gateway::parse(portal_core::gateway::EXAMPLE).expect("example");
        // The class the example declares. Serving it is the whole point.
        check_serves_its_own_classes(&policy, "pg-sales-ro-v1").expect("the class it declares");

        // The default, and what an operator who read only `--gateway-config`
        // would still be running under.
        let refused = check_serves_its_own_classes(&policy, "isekai-portal-v1")
            .expect_err("no listener would answer these grants");
        let text = format!("{refused:#}");
        // Both strings, because the mistake is that they differ and naming one
        // leaves the reader to guess which end to change.
        assert!(text.contains("isekai-portal-v1"), "{text}");
        assert!(text.contains("pg-sales-ro-v1"), "{text}");
        assert!(text.contains("--protocol"), "{text}");
    }

    fn args_with(oidc: Option<&str>, subject: Option<&str>) -> Args {
        let mut args: Args = argh::FromArgs::from_args(&["portal-server"], &[]).expect("defaults");
        args.binding_oidc = oidc.map(str::to_owned);
        args.binding_subject = subject.map(str::to_owned);
        args
    }

    /// An issuer with no subject would admit every workload that issuer knows
    /// about — which is most of GitHub. The proxy refuses it; this refuses it
    /// before a sign-in.
    #[test]
    fn half_a_binding_is_refused() {
        let err = provisioning_binding(&args_with(Some("https://issuer.test"), None)).unwrap_err();
        assert!(format!("{err:#}").contains("--binding-subject"));

        let err = provisioning_binding(&args_with(None, Some("repo:o/r"))).unwrap_err();
        assert!(format!("{err:#}").contains("--binding-oidc"));
    }

    /// Neither is a valid choice, not an oversight: it is the right shape for a
    /// build machine whose secret store is yours.
    #[test]
    fn no_binding_at_all_is_allowed() {
        assert!(provisioning_binding(&args_with(None, None))
            .expect("unbound is a choice")
            .is_none());
    }

    /// A binding that cannot apply is refused rather than dropped.
    ///
    /// The check lives in `run`, so this pins the condition it tests: the
    /// failure being avoided is a server that starts while the operator
    /// believes they have just restricted a key.
    #[test]
    fn a_binding_without_a_key_to_bind_is_a_mistake() {
        let stray = args_with(Some("https://issuer.test"), Some("repo:o/r"));
        assert!(!stray.provisioning_key);
        assert!(stray.binding_oidc.is_some() || stray.binding_subject.is_some());
    }

    #[test]
    fn both_halves_make_an_oidc_binding() {
        let binding =
            provisioning_binding(&args_with(Some("https://issuer.test"), Some("repo:o/r")))
                .expect("valid")
                .expect("some");
        assert_eq!(
            binding,
            ProvisioningBinding::Oidc {
                issuer: "https://issuer.test".to_owned(),
                subject: "repo:o/r".to_owned(),
            },
        );
    }

    /// `--grant` is settled on the argument, before any sign-in: a mistyped ID
    /// is a typo, and an Identity round trip adds nothing to what the string
    /// already says.
    #[test]
    fn a_grant_target_must_look_like_an_endpoint_id() {
        let args = |grant: Option<&str>| Args {
            grant: grant.map(str::to_owned),
            ..Args::from_args(&["portal-server"], &[]).expect("defaults")
        };
        assert_eq!(grant_target(&args(None)).expect("no --grant"), None);
        let ok = "ep:63e2433ae3cd01ea4bdf8a6dab51d6f2caf3f03f7e74ad8c834eb6b6b10318ef";
        assert_eq!(grant_target(&args(Some(ok))).expect("an id"), Some(ok));

        let upper = format!("ep:{}", &ok[3..].to_ascii_uppercase());
        let short = &ok[..20]; // a paste that stopped early
        let long = format!("{ok}ff");
        for bad in [
            "63e2433a",     // no prefix
            "ep:",          // prefix and nothing else
            "ep:not-hex",   // not hex
            "ep:63e2433a!", // trailing junk
            "EP:63e2433a",  // the prefix is lowercase
            "ep:63e2433a ", // a shell leaving a space in
            // **The likeliest paste error, and it used to pass.** Valid hex,
            // lowercase, just not all of it -- so the pre-flight let it reach
            // the control plane, whose refusal is uniform and says nothing.
            short,
            &upper, // hex is compared as text; an uppercase copy names nothing
            &long,  // one digit too many
        ] {
            let err = grant_target(&args(Some(bad)))
                .expect_err(&format!("{bad:?} cannot name an Endpoint"));
            // The message has to carry the offending string: an operator who
            // pasted the wrong field needs to see what arrived.
            assert!(
                format!("{err}").contains(bad),
                "the error should quote {bad:?}, got {err}"
            );
        }
    }

    /// The two options that only describe a `--grant` are refused without one,
    /// rather than dropped — a dated access that silently stands until revoked
    /// is discovered by nothing happening.
    #[test]
    fn key_log_arguments_are_refused_where_they_would_be_ignored() {
        let parse = |argv: &[&str]| Args::from_args(&["portal-server"], argv).unwrap();
        assert!(check_key_log_args(&parse(&["--key-log", "status"]), false).is_ok());
        assert!(check_key_log_args(&parse(&["--key-log", "send"]), false).is_ok());
        assert!(check_key_log_args(
            &parse(&["--key-log", "send", "--key-log-out", "n.json"]),
            false
        )
        .is_err());
        assert!(check_key_log_args(&parse(&["--key-log", "status"]), true).is_err());
        assert!(
            check_key_log_args(&parse(&["--key-log", "init", "--allow", "ep:x"]), false).is_err()
        );
        assert!(check_key_log_args(&parse(&["--key-log", "export-next"]), false).is_err());
        assert!(check_key_log_args(
            &parse(&["--key-log", "export-next", "--key-log-out", "n.json"]),
            false
        )
        .is_ok());
        assert!(check_key_log_args(&parse(&["--key-log-out", "n.json"]), false).is_err());
        assert!(check_key_log_args(
            &parse(&["--key-log", "check", "--key-log-out", "n.json"]),
            false
        )
        .is_err());
        assert!(check_key_log_args(&parse(&["--key-log", "rotate"]), false).is_ok());
        assert!(Args::from_args(&["portal-server"], &["--key-log", "swap"]).is_err());
    }

    #[test]
    fn grant_options_need_a_grant() {
        let args = |grant: Option<&str>, secs: Option<u64>, label: Option<&str>| Args {
            grant: grant.map(str::to_owned),
            grant_expires_in: secs,
            grant_label: label.map(str::to_owned),
            ..Args::from_args(&["portal-server"], &[]).expect("defaults")
        };
        let with_grant_ttl = |grant: Option<&str>, ticket: bool, key: bool| Args {
            grant: grant.map(str::to_owned),
            grant_ttl: Some(3600),
            ticket,
            provisioning_key: key,
            ..Args::from_args(&["portal-server"], &[]).expect("defaults")
        };
        let ep = "ep:63e2433a";
        check_grant_options(&args(None, None, None)).expect("neither option, no grant");
        check_grant_options(&args(Some(ep), Some(60), Some("phone"))).expect("both, with a grant");
        check_grant_options(&args(Some(ep), None, None)).expect("a grant on its own");

        check_grant_options(&args(None, Some(60), None))
            .expect_err("an expiry with nothing to date");
        check_grant_options(&args(None, None, Some("phone")))
            .expect_err("a label with nothing to label");
        check_grant_options(&args(None, Some(60), Some("phone")))
            .expect_err("both, with nothing to describe");

        // **`--grant-ttl` is the trap `--grant`'s own help names.** It is read
        // only on the `--ticket` and `--provisioning-key` paths, so with
        // `--grant` it made an undated grant and said nothing -- the same
        // class as the two above, and the one an operator reaches for first
        // because the names are a letter apart in meaning.
        check_grant_options(&with_grant_ttl(Some(ep), false, false))
            .expect_err("--grant-ttl with --grant and neither path that reads it");
        check_grant_options(&with_grant_ttl(Some(ep), true, false)).expect("--ticket does read it");
        check_grant_options(&with_grant_ttl(Some(ep), false, true))
            .expect("--provisioning-key does read it");
        check_grant_options(&with_grant_ttl(None, true, false))
            .expect("no --grant at all is the ticket flow, untouched");
    }

    /// The lifetime line believes the proxy, not the request — it clamps, so
    /// the two need not agree, and printing the request would name a time that
    /// is not when the grant ends.
    #[test]
    fn the_lifetime_line_reports_what_the_proxy_decided() {
        let grant = |expires: Option<&str>| isekai_p2p::agent::Grant {
            grant_id: "gr_1".to_owned(),
            owner_endpoint: "ep:B".to_owned(),
            allowed_endpoint: Some("ep:A".to_owned()),
            protocol: Some("isekai-portal-v1".to_owned()),
            origin: Some("manual".to_owned()),
            provisioning_key_id: None,
            label: None,
            created_at: None,
            expires_at: expires.map(str::to_owned),
        };

        // Asked two hours, clamped to one: the line says the hour.
        let lines = grant_lifetime_lines(
            &grant(Some("2026-11-05T10:00:00Z")),
            Made::Unknown,
            Some(7200),
        );
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("2026-11-05T10:00:00Z") && !lines[0].contains("7200"),
            "the proxy's expiry, not the request: {}",
            lines[0]
        );

        // No request and no expiry: standing access.
        let lines = grant_lifetime_lines(&grant(None), Made::Unknown, None);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("stands until revoked"), "{}", lines[0]);

        // Asked and ignored: said out loud, because nothing else would show it.
        let lines = grant_lifetime_lines(&grant(None), Made::Unknown, Some(60));
        assert_eq!(lines.len(), 2, "the note is the second line");
        assert!(lines[1].contains("asked for an expiry"), "{}", lines[1]);
    }

    /// Creating over an existing grant is an **update**, and the line must not
    /// promise standing access over something another owner may revoke.
    #[test]
    fn a_create_that_only_updated_says_so() {
        let dated = |created: Option<&str>| isekai_p2p::agent::Grant {
            grant_id: "gr_1".to_owned(),
            owner_endpoint: "ep:B".to_owned(),
            allowed_endpoint: Some("ep:A".to_owned()),
            protocol: Some("isekai-portal-v1".to_owned()),
            origin: Some("manual".to_owned()),
            provisioning_key_id: None,
            label: None,
            created_at: created.map(str::to_owned),
            expires_at: None,
        };

        // Made just now: no note. The proxy returns `created_at` on a fresh
        // create too, so "has one" is not the test -- its age is.
        let fresh = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("format");
        let lines = grant_lifetime_lines(&dated(Some(&fresh)), Made::Unknown, None);
        assert_eq!(
            lines.len(),
            1,
            "a fresh create says nothing extra: {lines:?}"
        );

        // Older than the window: this run updated what was already there.
        let lines = grant_lifetime_lines(&dated(Some("2020-01-01T00:00:00Z")), Made::Unknown, None);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[1].contains("UPDATED it") && lines[1].contains("revoke it"),
            "it has to say both what happened and who else may undo it: {}",
            lines[1]
        );

        // No `created_at` at all: nothing to judge by, so no claim either way.
        assert_eq!(
            grant_lifetime_lines(&dated(None), Made::Unknown, None).len(),
            1
        );
    }

    /// **A `201` silences the note; a `200` leaves the age to decide.**
    ///
    /// The operator's line and the ledger's bookkeeping read the same create
    /// through the same `existed_before`, so this pins the operator-visible
    /// half of that asymmetry: a slow round trip no longer tells an operator
    /// their fresh grant "UPDATED" somebody else's.
    #[test]
    fn the_note_follows_a_fresh_status_and_otherwise_the_age() {
        let dated = |created: Option<&str>| isekai_p2p::agent::Grant {
            grant_id: "gr_1".to_owned(),
            owner_endpoint: "ep:b".to_owned(),
            allowed_endpoint: Some("ep:a".to_owned()),
            protocol: Some("pg".to_owned()),
            origin: None,
            provisioning_key_id: None,
            label: None,
            created_at: created.map(str::to_owned),
            expires_at: None,
        };
        let fresh = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("format");

        // Looks old, but the proxy said we made it.
        let lines = grant_lifetime_lines(&dated(Some("2020-01-01T00:00:00Z")), Made::Fresh, None);
        assert_eq!(lines.len(), 1, "a 201 silences the note: {lines:?}");

        // A `200` with a fresh timestamp: the age decides, and says ours.
        let lines = grant_lifetime_lines(&dated(Some(&fresh)), Made::Existing, None);
        assert_eq!(lines.len(), 1, "a 200 defers to the age: {lines:?}");

        // A `200` with an old one: the two agree, and the note is raised.
        let lines =
            grant_lifetime_lines(&dated(Some("2020-01-01T00:00:00Z")), Made::Existing, None);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("UPDATED it"), "{}", lines[1]);
    }

    fn problem(status: u16, kind: Option<&str>) -> isekai_p2p::agent::ProxyError {
        isekai_p2p::agent::ProxyError::Problem {
            status,
            problem: kind.map(|kind| isekai_p2p::agent::Problem {
                type_uri: format!("https://proxy.test/problems/{kind}"),
                title: String::new(),
                status,
                detail: None,
            }),
            retry_after: None,
        }
    }

    /// The slug the proxy sends for a grant that is not there.
    ///
    /// **And not the generic `not-found` this predicate used to match too.**
    /// That one was here from its first version (#221) and defensively —
    /// nothing records this route sending it — and because `gone_kinds` is
    /// read before the status, it would have taken a gateway's problem
    /// document for a route it does not have as "the grant is already gone",
    /// and dropped from the ledger grants that all still stand.
    /// `reading::GRANT_REVOKE` carries the reasoning.
    #[test]
    fn the_named_slug_means_the_grant_is_gone() {
        assert!(is_already_gone(&problem(404, Some("grant-not-found"))));
        assert!(!is_already_gone(&problem(404, Some("not-found"))));
    }

    /// **A `404` nobody put a problem body on is not an answer about the
    /// grant.** An intermediary's page, a wrong base path or a proxy without
    /// the route all arrive this way, and reading it as "already gone" would
    /// drop from the ledger a grant still standing at the proxy — which would
    /// then keep its TTL with nothing tracking it, and the warning that would
    /// have surfaced the misconfiguration would stop.
    #[test]
    fn a_bodiless_not_found_is_still_a_failure() {
        assert!(!is_already_gone(&problem(404, None)));
        assert!(!is_already_gone(&problem(404, Some("something-else"))));
    }

    /// And nothing else is read that way either.
    #[test]
    fn only_those_slugs_mean_gone() {
        assert!(!is_already_gone(&problem(403, Some("grant-invalid"))));
        assert!(!is_already_gone(&problem(409, None)));
        assert!(!is_already_gone(&isekai_p2p::agent::ProxyError::Transport(
            anyhow::anyhow!("no route to host")
        )));
    }

    /// The once-only rule: said once when it appears, silent while it stands.
    #[test]
    fn a_standing_fact_is_said_once() {
        let mut said = BTreeSet::new();
        let now: BTreeSet<&str> = ["al_1"].into_iter().collect();

        assert_eq!(
            newly(&mut said, now.clone()),
            ["al_1"].into_iter().collect::<BTreeSet<_>>(),
            "the first pass says it",
        );
        assert!(
            newly(&mut said, now).is_empty(),
            "and the next pass does not say it again",
        );
    }

    /// Only the new one, when the set grows.
    #[test]
    fn only_what_is_new_is_said() {
        let mut said: BTreeSet<&str> = ["al_1"].into_iter().collect();
        assert_eq!(
            newly(&mut said, ["al_1", "al_2"].into_iter().collect()),
            ["al_2"].into_iter().collect::<BTreeSet<_>>(),
            "al_1 was already said",
        );
    }

    /// **And a fact that cleared and came back is said again.**
    ///
    /// The thing to get wrong here is to keep the set only growing, which would
    /// silence the second occurrence for the life of the process -- a refusal
    /// that an operator fixed and then reintroduced would go unreported.
    #[test]
    fn a_fact_that_returns_is_said_again() {
        let mut said = BTreeSet::new();
        let one: BTreeSet<&str> = ["al_1"].into_iter().collect();

        assert!(!newly(&mut said, one.clone()).is_empty());
        assert!(
            newly(&mut said, BTreeSet::new()).is_empty(),
            "it clearing is not itself news",
        );
        assert_eq!(
            newly(&mut said, one),
            ["al_1"].into_iter().collect::<BTreeSet<_>>(),
            "but its return is",
        );
    }

    /// **What the line would say is part of the key, so a change to it is news.**
    ///
    /// This is why `Reported` holds `(lease, reason)` and
    /// `(endpoint, protocol, leases)` rather than the id or the pair alone: a
    /// refusal that changes reason, and a pair whose lease count grows, would
    /// otherwise leave the log stating something that has stopped being true —
    /// and the served line's whole point is the blast radius of revoking that
    /// grant.
    #[test]
    fn the_same_subject_saying_something_new_is_said_again() {
        let mut said = BTreeSet::new();
        assert!(!newly(&mut said, [("al_1", "no deadline")].into_iter().collect()).is_empty());
        assert_eq!(
            newly(
                &mut said,
                [("al_1", "lease too short")].into_iter().collect()
            ),
            [("al_1", "lease too short")]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            "the same lease with a different reason is a new line",
        );
    }
}
