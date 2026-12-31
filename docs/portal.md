# ISEKAI portal

Reach a TCP or UDP service that sits behind someone else's NAT, from a local
port on your machine.

```
  ┌─ your machine ─────────┐                      ┌─ theirs ───────────────┐
  │ 127.0.0.1:5432         │  ISEKAI link (QUIC)  │  10.0.0.5:5432         │
  │   ← psql, curl, dig    │ ═══════════════════▶ │    → the actual service │
  └────────────────────────┘   relay, then direct └────────────────────────┘
```

Neither side needs a reachable address and neither opens a firewall port. The
connection starts over a relay and moves to a direct path when the two ends can
punch one, after which the relay is out of the data path.

Two programs:

| | runs where | |
| --- | --- | --- |
| `portal-server` | with the services | declares what may be reached |
| `portal-client` | with the local ports | maps a port onto a name |

---

## Before you start

You need an **ISEKAI account**, and a browser once, on each machine. Everything
else — Endpoint keys, certificates, tokens — is generated or fetched on first
use.

### The privacy policy, once per program

Both programs print the policy and refuse to start until they are told you
agree to it:

```sh
portal-server --show-privacy-policy      # read it on its own
portal-server --accept-privacy-policy …  # agree, and carry on with the run
```

**It is recorded**, per user and per program, so it is asked once rather than
on every run — and again when the policy is revised, which is what the version
at the top of it is for. `--withdraw-privacy-consent` forgets the answer on
this machine.

An unattended job passes the flag every time instead: a fresh runner has no
record to inherit. The policy itself is
[here](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/privacy-policy.en.md)
([日本語](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/privacy-policy.ja.md)),
and the programs print whichever your locale asks for.

### Download a release

Grab the archive for your platform from
[Releases](https://github.com/seera-networks/ISEKAI-link/releases), unpack it,
and run it from anywhere:

```sh
unzip portal-ubuntu-22.04.zip     # x86-64; portal-ubuntu-22.04-arm.zip on arm64
cd portal-ubuntu-22.04
./portal-server --help
./portal-client --help
```

The archive carries the libraries these need — `libmsquic` above all, which
nothing installs — so it runs on a machine that has never built this. On Linux
and macOS the two names at the top level are launchers that point the loader at
the bundled `lib/`; on Windows the DLLs sit beside the executables.

The Linux archive also carries `systemd/portal-server.service`, for
[leaving the server running](#leaving-it-running-under-systemd).

### Or build it

```sh
cd rust
cargo run --release -p portal-server -- --help
cargo run --release -p portal-client -- --help
```

**`cargo run`, and not the binary it produces.** msquic is a shared library
built into `target/…/build/seera-msquic-*/out/lib` and nothing puts it on the
loader's path — `cargo run` adds it for the run, and
`./target/release/portal-server` fails at startup with

```
error while loading shared libraries: libmsquic.so.2
```

To get a binary you can move, build the same archive the release does:

```sh
cargo build --release -p portal-server -p portal-client
cd .. && scripts/bundle-apps.sh rust/target/release dist portal portal-server portal-client
```

The rest of this page writes `portal-server` and `portal-client` for whichever
of these you are using, and every command runs from wherever the key files and
`portal-server.toml` should live.

The binaries default to the public deployment (`identity.isekai.tools`,
`link.isekai.tools`); `--identity-url` and `--proxy-url` point them
somewhere else.

---

## 0. Sign in, once per machine

```sh
portal-server --login          # on the machine with the services
portal-client --login          # on the machine with the local ports
```

```
To sign in, open:

    https://seera-networks.jp.auth0.com/authorize?response_type=code&…

Waiting for the browser to come back…
```

Open it, sign in, and that machine is signed in for good: the tokens land
beside the Endpoint key and **refresh themselves from then on**. No command
after this needs a token. The browser redirects to a loopback port this process
opened, so there is nothing to transcribe.

### Which organization, and therefore which tenant

```sh
portal-client --login --organization org_…
```

**An Endpoint is filed under the organization its sign-in named.** Identity
reads the `org_id` claim, and a token without one is filed personally — so a
machine signed in without an organization registers into the individual tenant.

**Better than typing the id: let Auth0 ask.** With *Display Organization
Prompt* turned on for the application, omitting `--organization` makes Universal
Login ask which organization to sign in to, **by name**, and the claim reaches
the token just the same. `org_a1b2c3` is not something anyone can check by
looking at it; a name in a browser is.

Pass the id when the choice has to be made without a person — a script, an
unattended machine, or a tenant with no prompt. Auth0 shows it under
Organizations, and the *name* is not accepted in its place.

`ISEKAI_AUTH0_ORGANIZATION` names one for the camera apps, which have no field
to type it into. It is read wherever the flag would be, so the sign-in checks
what arrived against it the same way.

**The sign-in says which organization it landed in**, by name where the tenant
sends one:

```
Signed in to seera-networks (org_a1b2c3).
```

and says so plainly when it landed in none. Asking for one and getting another —
or none — is a warning, not a silence. Afterwards, `--whoami` answers the same
question without signing in again:

```
$ portal-client --whoami
ep:8c3f28d3…
organization: seera-networks (org_a1b2c3)
role: member
```

The Endpoint ID is on stdout and the rest on stderr, so
`EP=$(portal-client --whoami)` still yields the id and nothing else.

**`role` is Identity's answer, not this machine's.** How a tenant resolves and
who counts as an administrator are settings of the deployment, so the question
is asked rather than worked out from the token in hand — and it is the only way
to see a **guest** membership and the date it ends. The network call is the one
thing in this command that can fail, and it is allowed to: it gives Identity ten
seconds, then says what happened and prints the Endpoint ID anyway. This command
answered with no network at all until now, and `EP=$(…)` waits for it to exit.

**The id is read from the access token**, which is the same claim Identity reads
to decide the tenant — so this answers for machines that signed in before any of
this existed, with no second sign-in.

**The name is harder, and may need one line in Auth0.** Auth0 puts `org_id` in
the tokens; whether it puts `org_name` beside it depends on the tenant, and on
this one it does not. Without a name there is only the id, which is the one
thing nobody can check by looking at it. So an Action can supply it:

```js
// Auth0 → Actions → Login flow, beside whatever already sets tenant_roles
exports.onExecutePostLogin = async (event, api) => {
  if (event.organization) {
    api.accessToken.setCustomClaim(
      "https://identity.isekai.tools/org_name",
      event.organization.name,
    );
  }
};
```

Read from the access token it needs no recording and no second sign-in: the next
token refresh carries it, and `--whoami` starts printing the name. `org_name`,
where a tenant does send it, is used the same way.

### Moving an Endpoint to an organization

**A registration cannot follow a sign-in.** An Endpoint ID is derived from its
keypair, and one key registers once — Identity refuses the same key in a second
tenant. So a machine that was signed in personally and is now signed in to an
organization keeps pointing at an Endpoint the new tenant does not contain, and
every call fails with:

```
Error: Identity could not verify ep:… . It answers this both for a bad signature
and for an Endpoint it does not find in the tenant the Auth0 token names, …
: Identity API returned 401: {"type":".../problems/pop-signature-invalid", …}
```

which is Identity hiding the truth from a stranger and, incidentally, from its
owner: it answers the same thing for a bad signature and for an Endpoint it
cannot find. The signature was fine.

**Check the rotation first when the key is one the Endpoint rotated to.**
Then the same `401` more likely means Identity has not switched to that key
yet, and the error leads with that ("Identity did not accept the ML-DSA-65 key
ep:… signed with …"). `--key-log status` shows where the rotation stands; the
next start carries on one this program started, and one another tool made has
to be finished by that tool. Only if Identity holds the key and the sign-in has
changed since is it the case above -- and a new key, a new Endpoint, the way on.

Moving means a **new key, registered under the organization**:

```sh
portal-client --revoke-endpoint ep:… --reason endpoint_deleted   # while still personal
portal-client --login --organization org_…
mv portal-client.pem portal-client.pem.personal
portal-client --register --map …
```

**Revoke before signing in to the organization**, because revoking resolves its
tenant from the Auth0 token as well: once the sign-in names an organization, the
old Endpoint answers `404` from that machine, for the same reason as above.

Out of order is not a dead end — revoking is a Route A command and needs no key,
so `--login` back to a personal session, revoke, and sign in to the organization
again. But left alone the Endpoint stays registered: **nothing sweeps Endpoints
on this route**, so "I will get to it" means "for good".

Everything that named the old Endpoint has to be redone against the new one:
pairing, capabilities, tickets, and the entitlements that decide its ceiling —
those are keyed by tenant as well, so the ones written while personal do not
apply to the organization.

### Signing in over SSH

The redirect goes to `127.0.0.1` on the machine that is signing in, which a
browser somewhere else cannot reach. **Forward the port rather than giving up
the organization**:

```sh
ssh -L 38700:127.0.0.1:38700 the-host          # from the machine with the browser
portal-server --login --organization org_…
```

Open the printed URL locally; the redirect lands on your own `127.0.0.1:38700`
and the tunnel carries it to the waiting process. **38700 is the default**, so
nothing has to be set for this to work — the port has to be known in advance to
be forwarded, and it is in the `redirect_uri` Auth0 checks, so it must also be
among the application's Allowed Callback URLs, which is the reason it is fixed
rather than ephemeral. `ISEKAI_AUTH0_CALLBACK_PORT` moves it if 38700 is taken
or if the tenant lists a different one; the forward and the Allowed Callback URL
then have to agree with whatever it says.

**`channel N: open failed: connect failed: Connection refused` after signing in
is `ssh` saying the tunnel had nowhere to go** — the sign-in finished, the
process stopped listening, and the browser asked for one more thing. Check the
saved token rather than the message: if the sign-in worked, the file is there
and carries the organization.

**`--device-code` is the last resort, and it costs the organization.** It signs
in by code typed into a browser anywhere — the only flow that needs no loopback
at all — but the device grant has no way to carry an organization. Auth0 accepts
the parameter and ignores it (measured: `/authorize` refuses an organization that
does not exist, `/oauth/device/code` answers `200` for the same one, and the
token comes back with no `org_id`). So everything that sign-in registers goes to
the individual tenant. `--device-code` refuses `--organization` rather than
pretending otherwise.

**Each binary has its own store**, because each is a separate Endpoint with its
own key — `portal-server-auth0.json` beside `portal-server.pem`,
`portal-client-auth0.json` beside `portal-client.pem`. So a machine running both
signs in twice, and a non-default `--key` has to be passed to `--login` as well,
since that is what the name is derived from.

**This is what lets a server be left running.** An Endpoint Token lasts minutes
and is reissued for the life of the session, and each reissue needs a current
Auth0 token — so a session started with a token that later expires stops being
able to renew, and ends. `--auth0-token` still works for scripts that already
have one, and it says so in the log; it cannot be refreshed.

The saved file is a credential in its own right — a refresh token mints access
tokens until it is revoked — so it is written owner-readable, like the key
beside it. `--auth0-tokens` puts it somewhere else.

If the sign-in is ever revoked, the next start says so and names the fix rather
than failing several minutes in:

```
Error: refresh the Auth0 access token
Caused by:
    the Auth0 session has ended, sign in again: Unknown or invalid refresh token.
```

---

## 1. Say what may be reached

On the machine with the services:

```sh
portal-server --example-config > portal-server.toml
```

Edit it. This file is the **whole** of what a peer can reach:

```toml
[service.db]
protocol = "tcp"
target   = "10.0.0.5:5432"

[service.dns]
protocol = "udp"
target   = "10.0.0.1:53"
```

A peer asks for `db`. It cannot ask for a host and port — that is the one design
decision this program is built around, because a caller that could name an
address would turn the server into an open proxy onto whatever network it sits
on: every device on that LAN, every link-local metadata endpoint, every
`127.0.0.1` service you never meant to expose.

`target` is an **address, not a hostname**. Resolving one would put a DNS answer
in charge of where forwarded traffic goes.

The file is read before anything touches the network, so a typo costs you a
message naming the service rather than a half-started server.

## 2. Start the server

```sh
portal-server --register --config portal-server.toml
```

```
endpoint id : ep:9z8y7x…
listener id : pl_1a2b3c…
```

Leave it running. The listener id is printed for diagnostics: a client on a
grant looks the current one up for itself, and only the one-shot capability
path below needs it by hand.

**Started by hand like this, it does not come back by itself.** If nothing
reaches the control plane for five minutes, the server exits with an error and
leaves restarting to whatever started it. On a machine meant to stay reachable,
run it [under systemd](#leaving-it-running-under-systemd), whose unit restarts
it.

`--register` is only needed the first time, when the key is new. Keep
`portal-server.pem`: a new key is a new Endpoint ID, and every grant made
against the old one stops applying.

**A new key is ES256 unless `--key-alg ml-dsa-65` says otherwise** (the same
option on `portal-client`, where it covers `--agent`'s key too). It chooses
only what a key not made yet is: a key that is there is used as it is, and one
of the other kind is refused rather than replaced -- moving a key to ML-DSA-65
is [a rotation](#rotate-its-key), which keeps the Endpoint. **Nothing moves a
key back to ES256**: a rotation only goes to ML-DSA-65, so an ES256 key for an
Endpoint made with ML-DSA-65 is a new Endpoint, registered and paired again. An ML-DSA-65 key
needs two things that ES256 does not:

- **an Identity that registers it.** One that takes only ES256 refuses with
  `key-algorithm-not-allowed`, naming what it takes; delete the new key and its
  `.id` file, and start again without `--key-alg`.
- **its ID file.** An ML-DSA key cannot be told from one rotated to once a
  key history is beside it, so `portal-server.pem.id` is written with the key,
  and the key is not kept if the ID cannot be. Without the ID file the key
  still loads until its history is issued; after that it does not, and the
  error says what the ID is if the key is the first.

Clients before 0.11.0 cannot check an ML-DSA key, so they cannot connect to a
server made with one.

### Issue its key history, once

A client that has connected to this server pins it to its key. **The key
history is what lets that key be replaced later** without every client
refusing the server -- and until it is issued, whoever holds the server's
original key can write the history instead. The server says so at every start
until it is done:

```sh
portal-server --key-log init      # with the same --key as the server
```

It asks for a password twice, from the terminal and nowhere else. The password
seals a new **next key**, the one the next replacement will be signed with; it
is not stored anywhere, so write it down somewhere safe. **Lose it and the
history cannot be continued: the clients have to pair again.** The server keeps
running with its current key either way.

`init` then signs in and hands the history to the proxy and to Identity. One
that is unreachable, or does not take histories yet, is not a failure: the
history is kept beside the key, and every start of the server sends it again
until both hold it. The one exception is an **ephemeral** Endpoint -- one
registered with an enrollment key issued without `"ephemeral": false`, such as
those from `portal-client --issue-enrollment-key`: Identity never rotates its
key, so it never takes the history. That refusal is recorded and not sent again;
the proxy still serves the history, and `status` says *"refused for good by
Identity"*. `portal-server --key-log send` hands it once more, to a carrier that
refused it as well -- for after something has changed.

```sh
portal-server --key-log status                                # where it stands
portal-server --key-log check                                 # does the password open it?
portal-server --key-log export-next --key-log-out next-key.json
portal-server --key-log send                                  # hand it over now
```

`check` also says what kind of key it is: an **ML-DSA-65** key, which the key
moves to when it is next replaced. A history issued by a build before
ML-DSA (the pre-release `main` of December 2026) committed to an EC key instead,
which Identity never takes as a replacement; `check` says so and exits non-zero,
and such an Endpoint has to be paired again under a new ID before its key can be
replaced.

`export-next` copies the sealed next key to a new file -- it refuses one that
already exists; keep the copy **off this machine**,
so that a new one can continue the history if this one is lost. It opens only
with the password. Beside the key, `portal-server.pem.key-log.json` holds the
history and `portal-server.pem.next-key.json` the sealed key; keep both with
the key.

If a start ever logs that a carrier holds *"a different statement"* or holds
the history *"past the head kept here"*, somebody other than this server has
signed with authority over it. That does not go away by restarting: revoke the
Endpoint and pair the clients again under a new one.

### Rotate its key

Once the history is issued, the server's key can be replaced by the sealed
next key -- an **ML-DSA-65** key -- without any client pairing again:

```sh
portal-server --key-log rotate    # with the same --key; asks for the password
```

It opens the sealed next key with the password, seals a new one after it under
the same password, signs the statement that makes the opened key the head, and
keeps all of it beside the key (`portal-server.pem.rotation.json`, which holds
the new key in plaintext: keep it with the key). **It sends nothing.** The
next start of the server takes it on, before it stands up:

1. it hands the history to the proxy, with a statement about its certificate
   signed by the new key. If the proxy's certificate for this server is for
   another certificate key (this one's was lost), the start issues one for
   the key it has, and the next start goes on;
2. it asks Identity to switch to the new key. From then on the server signs
   with the new key;
3. at the first start after the old key's tokens have run out (a quarter of
   an hour, as Identity says; an hour if its answer was lost), it writes the new key over the old one, which is gone after
   that, and removes the rotation file. The Endpoint ID stays in
   `portal-server.pem.id`, and is needed now: an ML-DSA key does not say whose
   it is. Keep both.

So restart a server that is running, and once more after that.
None of it stops a start: a step that fails is logged, and tried again at the
next one. `status` says where the rotation stands. One rotation at a time:
another can start once the last one's key is in place.

**Identity has to take ML-DSA-65 keys** (`ENDPOINT_KEY_ALGS`) for step 2. One
that does not yet refuses with `key-algorithm-not-allowed`, and the rotation
waits after step 1, asked again at every start: clients already pin the new
key, and the server keeps signing in with the old one.

If Identity's answer to step 2 is lost, the same start finds out whether it
switched. If it still holds the old key, the next start checks again and asks
again only then: the request may still have been going through. Signed in as the owner, it reads
the key Identity holds. **A server run with `--enroll` cannot read it** --
Identity shows an Endpoint's keys only to its owner's sign-in -- so it renews a
token with each key in turn, the new one first: Identity renews only for the key
it holds. If neither renews (Identity is out of reach, say), the rotation waits,
saying *"its answer was lost"*, and the next start asks again. The owner can also
settle it, signed in and without `--enroll`:

```sh
portal-server --key-log send --key <the server's key>
```

If a start logs that Identity *"refused it"*, the rotation is stuck and a
person has to look; the server keeps both keys and goes on working.

A server whose key was rotated **without it** -- by another tool, or with its
`<key>.rotation.json` lost -- holds a key the proxy no longer pins, and every
start stops at its certificate with `400 attestation-invalid`. The error names
the key the server attested with. Put the key it was rotated to in the key file,
with the Endpoint ID in `<key>.id` beside it, and start again.

### Leaving it running, under systemd

The Linux archive ships the unit it needs, at
`portal-ubuntu-22.04/systemd/portal-server.service` — the same file as
[`packaging/systemd/portal-server.service`](../packaging/systemd/portal-server.service),
and the copy that matches the binaries beside it. Put the unpacked directory
where it will stay and install from there:

```sh
unzip portal-ubuntu-22.04.zip
sudo mv portal-ubuntu-22.04 /usr/local/portal
sudo chown -R root:root /usr/local/portal       # unzip ran as you; mv kept that
sudo chmod -R go-w /usr/local/portal
sudo cp /usr/local/portal/systemd/portal-server.service /etc/systemd/system/
```

The `chown` matters: without it the binary a system service executes stays
writable by the account that unpacked the archive.

`ExecStart` then runs `/usr/local/portal/portal-server`, which is the
launcher — it finds its own directory, points the loader at the bundled `lib/`,
and `exec`s the real binary, so the service's main process is `portal-server`
itself and a stop signal reaches it rather than a wrapper. Nothing about the
library path has to be set.

The unit's own comments carry the rest. A few things in it are worth knowing
before you write your own instead.

**Sign in as the service's user, once, before enabling it** — and pass
`--accept-privacy-policy` to *that* command too. The agreement is recorded per
user, a fresh service account has no record, and without the flag `--login`
refuses before it ever prints a sign-in URL. The Endpoint key and the Auth0
tokens then live together, and the tokens are what keep a long-running server
working: an `--auth0-token` cannot be refreshed and takes the session with it
when it expires. A host with no browser forwards the callback port, as in
[Signing in over SSH](#signing-in-over-ssh).

**Pass `--accept-privacy-policy` on every start.** The agreement is recorded,
but it is asked again whenever the policy is revised — so a service that leans
on the record stops starting the day that happens, refusing with a non-zero
exit after printing the whole policy into the journal, once per restart
attempt. The flag means the person who installed the unit agreed, which is who
would have been asked anyway.

**`Restart=on-failure` is the other half of the five-minute rule.** The server
stops with an error when nothing has reached the control plane for five minutes:
it is still listed as a Peer Listener while it can bind nobody who arrives, and
nothing inside the process can mend that, so it exits and leaves the decision to
whatever started it. Without a restart line that is just a server that stopped.
A `systemctl stop` exits cleanly and stays stopped.

**Do not pair it with a start-rate limit**, which is the obvious next line and
the one that will leave you with a dead server. A failure to *start* is not
slow — an unreachable control plane refuses the request and the process is gone
in about a hundredth of a second, with no retry of its own, because the
five-minute tolerance belongs to a session that was already established. So any
burst is spent in seconds, and a network that turns up three minutes after a
reboot exhausts it and stays down until somebody notices. Back the restarts off
instead.

Give it `TimeoutStopSec` in the twenties, too. Stopping withdraws the Peer
Listener and then waits for msquic to let go — about ten seconds at worst — and
a listener killed before that stays listed for its whole lease, pointing at a
process that is gone.

## 3. Show a pairing code

```sh
portal-server --pair
```

```
pairing code: K7QM-3XPD
    endpoint: ep:9z8y7x…
  or the URI: isekai://pair?code=K7QM-3XPD&ep=ep:9z8y7x…
  expires at: 2026-08-22T07:31:04Z

The peer runs: portal-client --pair K7QM-3XPD --peer ep:9z8y7x…
(--pair K7QM-3XPD alone also pairs, but then which server the code
belongs to is the proxy's word)
```

**Hand over the Endpoint ID with the code.** It is this server's whole ID, and
the client refuses the pairing if the proxy pairs it with any other server. A
code read out alone still pairs, but which server it belongs to is then the
proxy's word. The URI carries the same two things, for a QR; on a command line,
`--peer` is the safer form, because a URI's `&` ends the command in `cmd.exe` and
in an unquoted paste, leaving a bare code that pairs without the check. It lasts five minutes and can be redeemed
once; asking again replaces it, so an unused code is not something you have to
clean up.

**This does not start the server**, and does not need one running either. A
pairing code names a protocol and nothing else — what redeeming it makes is a
grant, and a grant's key has no listener in it — so it can be issued while a
server is already up, which is the usual case once something is installed.

So this is a second terminal, not a second server — which is what it had to be
before, and the reason for the change.

## 4. Redeem it, once

On the client machine:

```sh
portal-client --register --pair K7QM-3XPD --peer ep:9z8y7x…
```

```
paired with : ep:9z8y7x…
grant       : gr_5f6a7b…

Connect with --map alone; the listener is found for you.
```

**That is the last time either side has to carry anything.** What pairing makes
is a *Grant*, and a Grant's key is `(server Endpoint, your Endpoint, protocol)`
with no listener in it — so it is reusable, it has no expiry unless one is set,
and it keeps working when the server restarts onto a new listener id. The client
asks the proxy which listener that Endpoint has now, every time it connects.

`--register` on the first run only: the key was generated here and the Identity
API has not seen it yet.

## 5. Forward a port

```sh
portal-client --map 5432:db --map udp:5353:dns
```

```
connection id: b7f0c1…
tcp 127.0.0.1:5432 -> db
udp 127.0.0.1:5353 -> dns
```

No listener id, no capability, and the same command works tomorrow and after the
server has been restarted. Paired with more than one server, add
`--peer ep:9z8y7x…`; the client says so, and lists them, if it needs telling.

### Connect only while something is using it

```sh
portal-client --on-demand --map 5432:db --map udp:5353:dns
```

The ports are bound at once, and nothing is connected. The first use of one
connects, and every port shares that connection. When nothing has used it for
five minutes it is closed; `--idle-timeout 60` makes that one minute. The next
use connects again. For a client left running all day and used now and then,
that is no keep-alives in between, and no relay leg held on the server's side.

What counts as using it is an open TCP connection, however quiet, or a UDP
session, which ends after a minute without a datagram.

It changes when you find out that something is wrong:

- **`ready` means the ports are bound**, not that the server can be reached. A
  server that is not running, or that you never paired with, is found out by
  the first use. Leave `--on-demand` out of a script that has to know.
- The application is let in at once and then waits while the connection is made,
  usually a second or two. If it cannot be made, its connection is closed. One
  that gives up while waiting may still have what it sent delivered once the
  connection is up, so a request that must not run twice should not be retried
  on a short timeout.
- After a failure the client waits 1, 2, 4, 8 and then 15 seconds before trying
  again, and closes what arrives in between at once. A failure that needs you
  (a sign-in that has ended, a server to pair with again) is tried again after a
  minute. The log says which it was. After `--login`, start the client again: it
  read the old sign-in when it started.

It needs a standing grant, so not `--capability`, which is good for one
connection. Nor does it go with `--enroll` or `--agent`: those Endpoints last
for one task, and an enrolled one is retired when it goes quiet.

On Linux and Windows,
[ISEKAI Companion](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/companion.md)
connects the same way and gives the services names and addresses of their own
instead of ports on `127.0.0.1`. An application then waits before it is let in,
and is refused when there is nothing to reach.

### Which server answers is checked

**The server named is the one that has to answer**, whether it was named with
`--peer`, by being let in, or by the listener `--map` found for you. The proxy
picks the connection's other end, and a client that took its word for it would
connect wherever it was sent.

The client also keeps, in `portal-peers.json` in the per-user configuration directory
(`~/.config/isekai-link/` on Linux, `~/Library/Application Support/ISEKAI link/`
on macOS, `%APPDATA%\ISEKAI link\` on Windows):

- the servers it paired with;
- how far each server's key has moved on, if it has been replaced;
- which servers it has connected to with their key **pinned** — the server
  signed for the key its connection presents.

**A server pinned once is refused from then on without that signature**, rather
than trusted by name, and when it is the only server you paired with and pinned,
`--map` alone names it. A refusal says which of these it was. Only one of them is
cured by pairing again: *"its keys disagree, and it has to be paired again"* —
pairing again with that server starts its record over. The others mean the
proxy's answer does not hold together. If the file itself is damaged, the next
`--pair` sets it aside as `portal-peers.json.damaged` and begins a new one.
Deleting `portal-peers.json` forgets every pin and trusts the proxy again about
every server; do that only on purpose.

**The proxy could hold back a server's newer keys**, and keep showing the one
it moved away from. So the client also asks Identity, which keeps a second copy
of each server's key history, and keeps whatever is newer:

- right after `--pair`, which prints the answer as `key history : …`;
- once a day while `--map` is running, first a few minutes after it starts;
- whenever you ask:

  ```sh
  portal-client --check-key-logs
  ```

  This prints one line for each server you paired with or pinned. It exits
  non-zero if one could not be asked or has forked.

Identity is asked about a server's ID without any credentials, and is never
told when you connect. If Identity holds a *different* signed key for a step
this client already keeps, the server's keys have forked, and every connection
to it is refused until you pair with it again.

And then, from anything on that machine:

```sh
psql -h 127.0.0.1 -p 5432
dig @127.0.0.1 -p 5353 example.com
```

**Which local port stands for which service is your business** — nothing about
`--map` is sent, and the server only ever sees the name. Pick a port that is
free; `--map 15432:db` is as good as `--map 5432:db`.

The protocol prefix is not optional for UDP and cannot be guessed: the server
looks a name up *under a protocol*, so asking for `dns` over TCP is refused with
the same answer as a name that does not exist.

Forwarded ports bind to loopback. `--bind 0.0.0.0` opens them to your network,
which is a second door onto the server's services — do it deliberately.

### What a run counted

Both programs count how their connections went: whether they came up, how long
that took, whether they got off the relay onto a direct path, how far the relays
were, and how pairing and the peers' key histories went. Each also adds what it
counted to totals kept on this machine (`portal-client-stats-totals.json` and
`portal-server-stats-totals.json`, beside the privacy-policy record), every ten
minutes and as it exits. `--stats` prints this run's counts as the program exits
(for the server, when it is stopped), then the totals, on stderr:

```sh
portal-client --stats --map 5432:db
```

```
Counted this run:
connect
  attempted{role=initiator} 1
  established{role=initiator} 1
  time_to_established_ms{role=initiator} 1 (≤250:1)
path
  became_direct{family=ipv4} 1
  time_to_direct_ms 1 (≤2000:1)
```

A histogram reads as its count, then each bucket that has anything in it:
`≤250:1` is one observation above the bucket below and at most 250 ms.
`--reset-stats` forgets the totals and exits. An `--agent` run, an `--enroll`
and a run with a Provisioning Key keep nothing: they are not somebody's own
use of the machine, and are often CI.

Nothing is sent unless you choose to share. `--share-stats on` prints what would
be sent ([usage-stats.en.md](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.en.md); in Japanese when the locale
is), and asks; only a person at a terminal can answer, so a script cannot turn
it on. From then on, each finished UTC day's counts go to ISEKAI link's control
server once, on a connection of their own that carries no token or signature,
and are deleted here once taken. `--share-stats show` prints those reports as
they would be sent, `--share-stats status` says whether this program shares,
and `--share-stats off` stops and deletes what was not sent yet. The choice is
per program: turning it on for `portal-client` does not turn it on for
`portal-server`. The privacy policy's section 3.7 covers it.

A server that runs for days can show the same counts while it runs, as
OpenMetrics text for Prometheus or a similar scraper:

```sh
portal-server --metrics-addr 9464
curl -s http://127.0.0.1:9464/metrics
```

A port alone listens on `127.0.0.1` only. To let a scraper on another machine
read it, give the address yourself (`--metrics-addr 0.0.0.0:9464`), and keep
the port out of reach of anyone who should not see how the server is used.
Every value is there, zeros included; a counter is named
`{group}_{value}_total` (`connect_attempted_total{role="listener"}`). It is off
unless asked for, and an address that cannot be bound stops the start.
`camera-server --metrics-addr ADDR` does the same.

**Nothing leaves the machine unless asked.** The totals stay in their file;
`--metrics-addr` shows the counts only to whoever can reach the address given;
and nothing is sent to us unless `--share-stats on` was answered at a terminal.
What each value means is in
[`usage-stats.en.md`](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.en.md)
([日本語](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.ja.md)).

### The client's own key history

The client's key has a history too, kept and rotated the same way as the
server's ([Issue its key history, once](#issue-its-key-history-once) and
[Rotate its key](#rotate-its-key)), with `portal-client` in place of
`portal-server`:

```sh
portal-client --key-log init      # with the same --key as the client
portal-client --key-log rotate
```

Nothing checks a client's key against its history yet: servers do not pin the
clients that connect to them. **Issue it anyway**, now. Only what is signed
from seq 1 on protects the key, so a server that starts pinning clients later
can trust a history issued before that, and not one issued afterwards by
whoever may have taken the key in between. Until it is issued, every run that
connects says so.

The differences from the server's:

- **A run that connects is the "next start".** It carries a rotation on
  before connecting: the first such run after `rotate` hands it over and
  switches Identity to the new key, and one after the old key's tokens have
  run out puts the new key in its place. A run that forwards (`--map`) also
  hands the history to the proxy and to Identity, beside the connection.
- **Stop the other runs on the same key first.** A run already going keeps
  the key it started with, and once Identity has switched it cannot renew
  its tokens with that key, so it stops working within the quarter of an
  hour; start it again. Runs started together take the rotation one at a
  time (a lock beside the key, `<key>.rotation.json.lock`).
- **No certificate.** The proxy issues certificates only for a server's
  listener, so the client's history goes to the proxy without a statement
  about one.
- **Not with `--agent`.** An agent run's key is made for one task and never
  written, so it has no history, and `--key-log` refuses `--agent`.
- `--key-log` runs on its own: it refuses what it would otherwise drop, such
  as `--map` or `--pair`, by name.

---

## If the host has addresses that go nowhere useful

Both programs let the QUIC stack decide which of the host's own addresses to
send from, and it will try all of them: it pairs every address the machine has
with the proxy and the relay, and opens a path from each. On a machine with one
network that is exactly right and there is nothing to do here.

On a machine with a container bridge, a VPN that does not route to the proxy, or
a management interface, those addresses are tried too. They cannot work — the
proxy's answer has nowhere to come back to — and each attempt costs a socket and
one of the four connection IDs a connection has to spend. Naming them takes them
out of the running:

```sh
portal-server --exclude-local 172.17.0.0/16 --exclude-local 10.8.0.0/24
portal-client --exclude-local 172.17.0.0/16
```

Or, for something that should outlast the command line, in the `[network]`
section — of `portal-server.toml` for the server, and of a file of its own for
the client:

```sh
portal-client --example-config > portal-client.toml
```

```toml
[network]
exclude_local = ["172.17.0.0/16", "10.8.0.0/24"]
```

The flag and the file are **added together**, so a prefix that matters for one
run does not have to be written into the file. An entry is an address and a
prefix length; a bare address means the whole of it, so `10.1.2.3` is
`10.1.2.3/32`. At most 16 entries, and anything that is not an address and
prefix is refused by name before either program touches the network.

This excludes addresses from being chosen *automatically*. It is not a firewall
and it is not about what peers may reach — that is the catalogue, above.

---

## What this does not do

**It does not authenticate the service.** The forward carries whatever the
service speaks. If that is a database with no password, then anyone you pair
with has a database with no password — a tunnel makes the *transport*
private, and says nothing about what is at the end of it. Put the same
authentication on a forwarded service that you would put on an exposed one.

**UDP payloads over 1163 bytes travel differently**, and the difference is
visible. Up to 1163 bytes a payload rides a QUIC datagram: it arrives at once
or not at all, which is what UDP means. Over that it gets a QUIC stream of its
own, which is **retransmitted if it is lost** — so it arrives late rather than
not at all.

Nothing is ever split. A datagram service that silently splits is worse than one
that silently loses, because the application cannot tell the difference.

```
  up to 1163      a datagram. May be lost; never late
  1164 .. 65507   a stream of its own. Late rather than lost -- unless this
                  end is already behind, which is counted when it happens
  over 65507      refused -- larger than UDP itself carries
```

"Already behind" is a real case rather than a hedge: a forward that offers more
oversize datagrams at once than the connection can carry drops them instead of
holding them, because waiting there would stop the port being read at all and
lose the small ones too. The same is true of one that arrives in pieces slower
than the forward will wait for.

**Both ends have to be new enough.** The size a forward can carry is agreed when
a session opens, and a peer from before this existed takes the datagram carrier
only — against one of those, **payloads over 1163 bytes are dropped and
counted**, as they were everywhere before. Nothing has to be configured for the
larger sizes; they are used when both ends have them.

**If late is worse than lost, say so:**

```sh
portal-client --map udp+no-retrans:5353:dns
```

Oversize datagrams on that forward are given up on at the first sign of loss
instead of being retransmitted — UDP's own semantics, at the cost of the
datagram. **It covers both directions**: the choice goes out with the session,
so the server's replies honour it too. That matters because the large half of a
request and its answer is usually the answer. A large DNS answer wants the
default; a protocol whose data is stale once it is late wants this.

> One number worth knowing before choosing: a datagram spread over N packets
> with no retransmission is lost at roughly N times a single packet's rate. A
> 4 KB answer is four packets and change. That is the fragility IP
> fragmentation always had, which is faithful to UDP and not what a resolver
> wants.

### Where 1163 comes from

It is not a setting. It is what a QUIC datagram has left after the connection's
1248-byte MTU has paid for IPv6 and UDP headers, the QUIC packet and DATAGRAM
frame, and the four bytes portal spends naming the session:

```
  1248  the peer connection's MTU, which msquic will not go under
  - 48  IPv6 and UDP headers
  - 33  QUIC packet + DATAGRAM frame + encryption
  -  4  portal's session id
  1163
```

**It is the same on every network**, and deliberately so. The connection's own
limit is 20 bytes larger on an IPv4 path, and today every relayed path is IPv4 —
but a forward that used those bytes would start losing large datagrams the
moment it moved onto an IPv6 direct path, which is worse than being 20 bytes
short everywhere.

> This page said "about 1200" and the code enforced 1180, until the arithmetic
> was measured. 1180 was 17 too generous — payloads in that gap would have been
> accepted here and refused by the connection. None were, because every relayed
> path is IPv4, where 20 more bytes fit; the gap was only ever reachable on an
> IPv6 direct path.
>
> And this page then said payloads over 1163 were dropped, full stop, which was
> true until they were not. The limit is where the carrier changes now, not
> where the forward gives up.

The case to know is DNS: EDNS0 commonly advertises a 1232-byte buffer, so a
large response is over the datagram limit — and now crosses on a stream rather
than being dropped. Against a peer from before this existed it is still
dropped, with no truncation bit and no ICMP, which leaves a stub resolver
waiting out a timeout rather than retrying over TCP.

**One peer at a time per client.** The session model supports more; the
command line does not, yet. `--peer` chooses which of several paired servers to
connect to, not how many at once.

---

## Letting in something that has no screen

Pairing needs a person: one side shows eight characters, the other types them,
and there is **one live code per protocol** because that is what fits on a
screen. Three CI jobs cannot each have their own, and an agent sandbox has
nobody to read a code aloud.

A **ticket** is the same idea with those two constraints removed. It is a
256-bit secret handed over out of band, several can be outstanding at once, and
what redeeming one makes **expires on its own**.

```sh
portal-server --ticket --ticket-label ci-run-4821 --grant-ttl 3600
```

```
Hand over this one string:

  iskt1_eyJwIjoidG9reW8ubGluay5pc2VrYWkudG9vbHM6ODQ0MyIsInQiOiJ0a3QxX1FBODF…

ticket id   : tkt_AbC12345  (--revoke-ticket takes this)
expires at  : 2026-08-28T08:45:00Z
grant ttl   : 3600s

The peer runs: portal-client --redeem <that string>

It works once, it is not shown again, and it is a secret until
it is spent -- send it the way you would send a password.
```

The secret is printed **first, and before anything that could be missing from
the proxy's answer**: it is shown once and never again, so nothing optional gets
to come between you and it.

```sh
portal-client --redeem iskt1_eyJwIjoi… --map 5432:db
```

```
let in by   : ep:9z8y7x…
grant       : gr_AbC12345
expires at  : 2026-08-28T09:32:00Z
connection id: b7f0c1…
tcp 127.0.0.1:5432 -> db
```

**Redeeming and connecting are one command.** Add `--map` and the same run goes
on to forward, using the Endpoint it was just let in by — there is no reason to
start the client twice, and the second run would only have to be told the peer
the first one had this second been told. Leave `--map` off and it stops after
redeeming, which is what you want when the ticket arrives before the work does.

The same goes for `--pair`.

After that it is an ordinary grant — `--map` alone, the listener looked up each
time, restarts survived — until its expiry, at which point access ends without
anyone having to remember to take it away. **That is what a ticket is for**:
work that finishes.

### Two lifetimes, and they are different quantities

`--ticket-ttl` is how long the paper stays good; `--grant-ttl` is how long
whoever presents it may stay. A 15-minute ticket making a 1-hour grant is the
normal case, not a mistake. Both clamp to 60..=86,400 seconds, defaulting to 900
and 3,600.

**A ticket cannot make unlimited access.** That is the one thing pairing does
that this deliberately does not.

### The string carries the proxy, but does not choose it

`--redeem` takes the whole `iskt1_` string rather than the bare secret, because
a ticket by itself does not say **where** to spend it: presenting one to the
wrong proxy is refused as an unknown ticket, with nothing in the answer to
suggest the address was the problem.

What it does **not** do is send you there. Redeeming presents this Endpoint's
token, and the proof-of-possession covers the method, path and body but not the
host — so a string composed by somebody else would otherwise decide where your
credentials go. If the ticket names a proxy other than `--proxy-url`, portal
stops and tells you what to pass:

```
Error: this ticket is for osaka.link.isekai.tools:6443, but --proxy-url is
link.isekai.tools:6443.
```

Pass that `--proxy-url` to the later commands too — **the grant lives at the
proxy you redeemed at**, and `--map` looks it up wherever `--proxy-url` points.

Put it in a link's **fragment** if you send one (`https://…/join#iskt1_…`): a
path or a query ends up in `Referer` headers and access logs. `--redeem` takes
that form too.

Treat it as a password until it is spent. Both `iskt1_` and `tkt1_` are fixed
prefixes so that secret scanners and `grep` can find one that got away. Handing
a ticket to `--pair` by mistake is refused before anything is sent, rather than
travelling to the proxy in a field meant for an eight-character code.

### Seeing where they went

```sh
portal-server --tickets
```

```
ticket      : tkt_AbC12345  redeemed by ep:4d5e6f… as gr_AbC12345 at 2026-08-28T08:32:00Z, ci-run-4821
ticket      : tkt_Dd77e210  unredeemed, expires 2026-08-28T09:15:00Z, nightly-backup
```

**This is the only record of where a ticket went.** Whoever redeems binds
themselves to it, and if the wrong party got there first this is where you see
it — and the intended one finds out because their redemption is refused. The
grant it made does not say where it came from, so nothing else records this.

**It is the only record until it ages out**, which it does: a redeemed ticket
stays for a retention window — a day, on the default deployment — and the proxy
keeps a bounded number of them per Endpoint, dropping the oldest first. That is
sized for "who was let in recently", not for a permanent log. If a redemption
matters beyond that, read it while it is here.

```sh
portal-server --revoke-ticket tkt_Dd77e210
```

Tearing up an unused ticket stops it being redeemable. **It does not remove
anybody already let in by it** — that is a grant now, and `--revoke` is what
takes a grant away. Tearing up the paper does not evict the person who already
walked in.

**A ticket that has already been redeemed is left alone**, and the command still
answers the same way. There is nothing left to stop, and deleting the row would
take the record of who came in on it with it — the grant does not say where it
came from, so that listing is the only place it is written down. It ages out
with the rest.

## Letting a CI job in

A ticket suits work that ends. **CI is work that ends over and over**, and
nobody is there to cut a new ticket each time — so a job needs two things a
ticket does not give it: a way to have an Endpoint at all, and a way in that
does not expire between runs.

Those are two keys, issued by two servers, and **both are needed**. One without
the other is either an Endpoint that can reach nobody or a standing welcome for
a runner that cannot register.

| | plugs | issued by | revoked at |
| --- | --- | --- | --- |
| **Enrollment Key** | a runner has no Endpoint, and registering wants a sign-in | Identity | Identity |
| **Provisioning Key** | you cannot cut a ticket per run | the proxy | the proxy |

### Issue them once

```sh
# Yours: what lets the job register an Endpoint. Sign in first.
portal-client --issue-enrollment-key \
    --binding-oidc https://token.actions.githubusercontent.com \
    --binding-subject 'repo:your-org/your-repo:ref:refs/heads/main' \
    --max-live-endpoints 4 --endpoint-idle-ttl 1800

# The server's: what lets that Endpoint reach this one.
portal-server --provisioning-key \
    --binding-oidc https://token.actions.githubusercontent.com \
    --binding-subject 'repo:your-org/your-repo:ref:refs/heads/main' \
    --grant-ttl 1800 --max-live-grants 4
```

Each prints its secret **once**. Put them in the repository's secrets as
`ISEKAI_ENROLLMENT_KEY` and `ISEKAI_PROVISIONING_KEY`.

**`--binding-oidc` is what stops the key alone being enough.** With it, whoever
holds the secret still cannot use it unless they are that workflow, on that
branch, in that repository. Without it the string is the whole credential —
acceptable on a build machine whose secret store is yours, and **never for a
public repository**. `--binding-none` is how you say you meant it.

The `subject` is matched **exactly**: no wildcards, no prefixes. Covering
another branch means another key, which is the point rather than a limitation.

### Run it

```yaml
permissions:
  id-token: write          # without this the runner mints no token and the
  contents: read           # bound key is refused

env:
  ISEKAI_ENROLLMENT_KEY:   ${{ secrets.ISEKAI_ENROLLMENT_KEY }}
  ISEKAI_PROVISIONING_KEY: ${{ secrets.ISEKAI_PROVISIONING_KEY }}

steps:
  - name: Forward the server's ports into this runner
    if: env.ISEKAI_ENROLLMENT_KEY != '' && env.ISEKAI_PROVISIONING_KEY != ''
    run: |
      set -euo pipefail
      LOG="$RUNNER_TEMP/portal-client.log"
      portal-client --accept-privacy-policy \
        --enroll --oidc github \
        --key "$RUNNER_TEMP/ci-endpoint.pem" \
        --label "gha-${GITHUB_RUN_ID}" \
        --map 15432:db > "$LOG" 2>&1 < /dev/null &
      echo $! > "$RUNNER_TEMP/portal-client.pid"
      for _ in $(seq 1 120); do grep -q '^ready$' "$LOG" && exit 0; sleep 1; done
      cat "$LOG"; exit 1

  # … your tests, reaching the service at 127.0.0.1:15432 …

  - name: Stop it and give the slot back
    if: always()
    run: |
      PID=$(cat "$RUNNER_TEMP/portal-client.pid" 2>/dev/null) || exit 0
      kill -TERM "$PID" 2>/dev/null || exit 0
      for _ in $(seq 1 10); do kill -0 "$PID" 2>/dev/null || exit 0; sleep 1; done
      kill -KILL "$PID" 2>/dev/null || true
```

Five things in there are load-bearing.

**`--accept-privacy-policy`.** Both programs refuse to start without it until
the agreement has been recorded, and a runner is a new machine every time, so
there is never a record to inherit.

**`--key` under `$RUNNER_TEMP`.** One key registers one Endpoint, so a reused
keypair is refused on the second run — a fresh one per job is the design, not
waste. (The forwarding side orders no certificate, so this costs nothing.)

**Neither secret is ever an argument.** They are read from the environment
because an argument list is readable by anything running as the same user, and
a CI runner runs other people's code.

**`if: always()` on the teardown.** Stopping the client is what returns the
enrolment slot, and the run whose slot you most want back is the one where the
tests failed.

**`grep -q '^ready$'`.** The client prints `ready` once every forward is bound.
Waiting on that rather than on a sleep is the difference between a flaky job and
a job.

### Sizing the slots

`max_live_endpoints` and `max_live_grants` are **how many at once**, not how
many a day: a job that finishes returns its slot, and re-redeeming does not take
a second grant. Match them to how many jobs run in parallel, plus a little for
runs that were killed before they could tidy up.

`endpoint_idle_ttl` is the insurance for those. A running job renews its token
every few minutes, so 1800 is generous; shorter means a slot lost to a
`kill -9` comes back sooner.

### Seeing who came in, and stopping them

```sh
portal-client --enrollment-keys                     # your keys
portal-client --enrollment-key-enrollments enk_…    # which jobs registered
portal-server --provisioning-keys                   # the server's keys
portal-server --provisioning-redemptions pvk_…      # which Endpoints came in
```

The enrolment records say how each Endpoint ended. **`enrollment_released` means
the job tidied up after itself; `enrollment_idle` means nothing did and the
sweep got there.** The second one climbing is a CI problem — a teardown that is
not running — rather than a capacity one.

### Rotating, and stopping

Four of each may be live at once, so rotation needs no downtime: issue a new
one, swap the secret, watch a few runs pass, revoke the old one.

**Revoking is where the two differ, and it matters.**

```sh
portal-client --revoke-enrollment-key enk_…   # no new Endpoints; ephemeral ones go too
portal-server --revoke-provisioning-key pvk_…  # AND deletes the grants it made
```

Revoking a ticket leaves whoever already walked in — tearing up the paper does
not remove them. **Revoking a Provisioning Key closes the door it opened**,
because you cannot see who came in on a key without asking, and "stop this key"
that left them connected would leave you watching a door you cannot shut.
Running jobs lose their authorisation. Do it when that is what you mean.

### Before any of this works

The two deployments have to be configured for it:

- Identity needs `ENROLLMENT_KEYS_ENABLED=1`. **It is off by default**, and
  while it is off every `--issue-enrollment-key` and `--enroll` answers `404` —
  opening a way past a sign-in is a decision an operator makes deliberately.
- Both need the GitHub issuer allowed: `ENROLLMENT_OIDC_ISSUERS` on Identity and
  `--p2p-provisioning-oidc-issuer` on the proxy. A caller cannot name one,
  because the server fetches its JWKS.
- The Endpoint issuing Provisioning Keys needs `peer-provisioning:create`, which
  is **not** in the default permission set. Adding it to `DEFAULT_PERMISSIONS`
  grants it to every Endpoint that deployment registers — which is why
  `--issue-enrollment-key` narrows a CI key to `peer-connect:initiate` alone.
- The protocol has to be in the issuing user's ceiling. A personal account's
  default is empty, so this is usually a per-user setting rather than something
  that just works.

**The two `audience` values are different on purpose** — Identity wants
`isekai-identity` and the proxy `isekai-proxy` — so a token minted for one is
refused by the other. `--issue-enrollment-key` and `--provisioning-key` each
print the one their side expects; the client mints both and you configure
neither.

## Letting somebody in just once

Pairing is standing access. For a guest — someone who should reach a service
today and not next week — there is a capability instead:

```sh
portal-client --whoami                     # they send you this Endpoint ID
portal-server --allow ep:4d5e6f… --capability-ttl 300
portal-client \
              --listener pl_1a2b3c… --capability cap_7g8h9i… --map 5432:db
```

**It is one-shot and lasts 300 seconds at most**, so the peer has to be at the
keyboard. That is the point of it rather than a limitation: what you are handing
over is one connection, not a way back in.

## Letting the account decide

Everything above is the far side letting you in: a code typed by a person, a
ticket cut for a guest, a key bound to a workflow. **This one is decided
somewhere else.** An entitlement on the account says that someone may reach a
class of service through a particular server; the two programs carry that out,
and nobody shows a code or holds a secret.

It takes both halves, which are new modes of the two programs you already have:

| | runs as | |
| --- | --- | --- |
| `portal-server --gateway-config` | a **Gateway** | turns entitlements into grants |
| `portal-client --agent` | an **agent runtime** | runs one task under a key made for it |

```
  an entitlement, on the account
        │
        │   the agent asks for a token narrowed to one protocol and one
        │   Gateway -- and issuing it is what raises the lease
        ▼
   Identity ──── lease ────▶  portal-server --gateway-config
                                   │  checked against this server's envelope
                                   ▼
                             a grant at the proxy
                                   │
   portal-client --agent ──────────┘   connects, forwards, revokes itself
```

**Neither program registers the entitlement.** That is account administration —
the dashboard, or Identity's API — and it is what says which Endpoint is the
Gateway for which protocol class. Until one exists the agent raises no lease,
no grant is made, and its wait runs out.

### The Gateway side

```sh
portal-server --example-gateway-config > gateway.toml   # a starter to edit
portal-server --gateway-config gateway.toml \
              --protocol pg-sales-ro-v1                 # the class it serves
```

**`--protocol` has to name the class in the file**, and it does not default to
it. A grant this Gateway makes is for **its own Endpoint** under the policy's
protocol, and the agent holding one looks for a listener of exactly that string
— while this process opens one listener, under `--protocol`, which defaults to
`isekai-portal-v1`. Leave it and every grant is for something nobody is
listening on. The server refuses to start rather than let that happen:

```
Error: this server listens on `isekai-portal-v1` and the gateway policy declares
`pg-sales-ro-v1`. … Pass --protocol with the class you mean
```

The same string appears in four places and they must all agree: the entitlement
on the account, `[protocols."…"]` in this file, the server's `--protocol`, and
the agent's.

The file says what this server is **willing to be told**: which window labels it
understands, what values an attribute may take, and what operations exist. The
control plane chooses within that; it cannot add to it.

```toml
[protocols."pg-sales-ro-v1"]
windows = ["business_hours"]

[protocols."pg-sales-ro-v1".attributes]
region = { type = "enum", allowed = ["kanto", "kansai", "kyushu"] }

[[protocols."pg-sales-ro-v1".operations]]
name     = "query_sales"
sql      = "SELECT id, region, amount FROM sales WHERE region = $1 AND month = $2"
bind     = ["{{region}}", "$month"]
max_rows = 1000

[protocols."pg-sales-ro-v1".operations.params]
month = { type = "string", pattern = '^[0-9]{4}-[0-9]{2}$' }
```

**Leaving a key out is not "anything".** No `windows` means no label is
recognised, so every row carrying one is refused — which is the safe way round,
because the other reading serves a row meant for business hours around the
clock. A row naming a window this file does not list, or an attribute outside
its schema, is **not applied**, and the server says which:

```
gateway policy: serving a protocol class  protocol=pg-sales-ro-v1 operations=1 windows=1
policy: reconciled with the control plane  offered=2 applied=1 refused=1
policy: not applied: attribute `region` is out of range: kyoto   lease=al_…
policy: granted  grant=gr_… allowed=ep:4d5e6f… protocol=pg-sales-ro-v1 ttl=1739 leases=1 ours=true
```

The file is read at **startup**, before anything else: a statement with three
placeholders and two bindings, or a pattern that does not compile, is refused
there rather than the first time it would have mattered.

Three things about the grants it makes are worth knowing.

**It removes only what it made.** That is the `ours=true` above. Grants are
keyed by the pair and the protocol, so creating one over a pair you had already
paired with succeeds, answers with *your* grant id, and would otherwise be
deleted when the lease ended. A grant it did not make is left alone — including
one it finds already there at startup.

**A refusal is per row.** The proxy caps grants at 64 per Endpoint and answers
`429` for the one over, leaving the rest untouched, so the log says
`policy: could not grant` and the policy is applied in part. The cap is a
deployment setting and not something the Gateway can work around.

**The stream ending is routine.** Identity closes it when the token that opened
it expires, which is what forces the proof of possession to be checked again;
the server reconciles and opens another. A lease that simply runs out is noticed
by the server's own clock, because nothing is sent when one lapses.

### The agent side

```sh
portal-client --login --organization org_…       # once, as the person;
                                                 # saves portal-client-auth0.json

portal-client --agent --task nightly-report \
    --auth0-tokens portal-client-auth0.json \
    --protocol pg-sales-ro-v1 --gateway ep:7a8b9c… --map 5432:db
```

**`--auth0-tokens` is not optional here**, which it is everywhere else. The
saved sign-in is normally named after the key file, and this mode has no key
file — so there is nothing to derive it from and the run is refused before it
starts. It has to be the refreshing sign-in rather than a pasted
`--auth0-token`: the revocation at the end is an authenticated call, and a long
task would reach it holding a token that expired hours ago.

That run makes a key **for the task and nothing else**: it is generated in
memory, never written, and gone when the process is. It registers, asks for a
token narrowed to that one protocol and that one Gateway, waits for the grant
that arrives because of it, forwards, and on the way out revokes the Endpoint
it registered.

**`--gateway` is not a permission.** It selects which entitlement raises a
lease. Omit it and a lease starts at *every* Gateway offering the protocol —
harmless with one and a surprise with ten — so the client warns when it is
missing.

**It waits up to 30 seconds for the grant**, which no other client does. Every
other client's grant has stood since it paired, so an empty answer there means
the server is not running; this Endpoint was registered seconds ago and its
grant is still in flight. In a live deployment the measured wait was **796 ms**.

**The flags it refuses are the ones that would contradict it**, and each is
refused on the arguments, before anything is spent:

| | why |
| --- | --- |
| `--key` | stores a key that outlives the task; this mode keeps one that does not |
| `--enroll` | authenticates a workload with an Enrollment Key. `--agent` runs as the signed-in person |
| `--pair`, `--redeem`, a Provisioning Key | ways of being let in by the peer. An agent is let in by an entitlement |
| `--whoami` | has no answer: the key was made seconds ago and reachability comes from the entitlement, not from being named |
| `--capability`, `--listener` | were issued for an Endpoint that already existed. This one is made for the task, so none of them can match it |
| `--auth0-token` | cannot be refreshed. The revocation at the end would fail on a long task |

(`--login`, `--relays` and the account-level commands are refused too: each
returns before a key is ever made, so `--agent` beside one would mean nothing
and exit 0 — which is how an operator comes to believe a task-scoped run
happened when an ordinary one did.)

**The revocation is not best effort.** Returning a CI enrolment slot can be left
to the idle sweep, but nothing sweeps an Endpoint registered this way — a
revocation that did not happen leaves it registered for good. So a task that
succeeded and could not put its Endpoint away exits non-zero and says so. (A
task that had already failed keeps its own exit code.) It is tried twice, and
**where it sits depends on how the run ended.** On a forced stop — Ctrl+C, or a
CI runner's SIGTERM — it goes *before* the connection is closed, because closing
reports the connection and can wait out a timeout, which is the thing a forced
stop is escaping. On an ordinary ending it goes after, because revoking first
makes that report fail on every successful run: it goes through the auth layer
that has just stopped honouring this Endpoint. A second Ctrl+C skips it
entirely.

Reachability does not depend on that going through: the token renewal is the
lease's clock, so a process that vanishes loses its grant within one lease TTL
either way. Revoking is how you stop waiting for that.

### What is not enforced yet

**Nothing executes the operations.** `portal-server` links no database driver;
the statements in that file are parsed, checked against their bindings, and held.
What the Gateway does with a policy row today is decide whether to make a grant
for it — the part that would run `query_sales` and bind `{{region}}` to what the
control plane chose is a separate piece of work.

The limits are **validated, not enforced**, in the same sense. A row whose
window label or attribute values fall outside the envelope is never applied, so
it yields no grant at all. But a connection that no policy covers, or one over
`max_concurrent`, is counted and logged rather than refused:

```
policy: a connection the policy covers   peer=ep:4d5e6f… open=1 max_concurrent=Some(4)
policy: over the concurrent limit; enforcement would refuse it
policy: no policy covers this peer; enforcement would refuse it
```

The point of that is being able to see how many connections *would* be turned
away before switching it on, which is not a number anyone can guess.
`docs/portal_gateway_plan.md` has the shape of what is still missing.

One more limit worth knowing: a grant is keyed by the pair and the protocol, so
**two leases for the same agent and the same protocol share one grant**, and the
Gateway removes it when the last of them goes. Telling them apart needs a change
at the proxy.

## Joining as a contractor

An organization can admit someone **until a date**: a freelancer for the length
of a contract, a supplier for a trial. That is a **guest** membership, and it is
the one kind of member whose access stops on its own.

Nothing about signing in is different:

```sh
portal-client --login --organization org_…
portal-client --whoami
```

```
ep:8c3f28d3…
organization: acme (org_a1b2c3)
role: guest (until 2027-01-31T23:59:59Z)
```

**That date is the answer to everything that happens afterwards**, and it is
not written anywhere else on the machine. Nothing counts down to it and nothing
warns; the day it passes, issuing a token stops working.

### What a guest may do, and what stops

A guest **may connect** and **may not let anyone else in**. In permissions that
is one word — `peer-connect:initiate` — and everything below turns on its
absence rather than on a list of prohibitions:

| | a guest |
| --- | --- |
| redeem a pairing code or a Ticket, and forward | **yes** — this is the whole point |
| run `portal-server` | no. Standing a Peer Listener up is opening a door |
| show a pairing code, cut a Ticket, `--allow` | no. All three are the same permission |
| issue an Enrollment Key | no, and this one is refused separately — an unattended key would outlive the contract |
| be a Gateway | no |

A refusal says the same thing from either side — `not available to a guest`
from the proxy, `guests cannot …` from Identity — but the client says it as soon
as it has a token, rather than leaving it to be discovered one refusal at a
time:

```
WARN this sign-in is a guest of the tenant: it may connect, and it may not open
     a way in for anyone else -- no Peer Listener, pairing code, Ticket,
     capability or grant. Everything it holds stops at the date above
     until=2027-01-31T23:59:59Z permissions=peer-connect:initiate
```

So the working shape is the ordinary one with the roles fixed: **the
organization runs `portal-server` and hands out the way in**, the guest redeems
it and forwards. A Ticket suits this best — it expires on its own, and a
contract that ends is exactly the case tickets were written for.

### When the contract ends

Two endings, and the client tells them apart because what to do about them is
not the same:

```
Error: this guest membership has ended. Everything it was issued stops with it
-- ask whoever invited you to extend it, which is one call on their side and
takes effect at the next renewal: Identity API returned 403:
{"type":"…/membership-expired","detail":"membership expired at 2027-01-31T23:59:59Z"}
```

```
Error: this guest membership was revoked, which is not the same as running out:
an administrator of the tenant ended it early. The date it would have run to is
no longer the point
```

**The exact moment is stated rather than hidden.** Concealing whether something
exists is a rule about strangers, and this is somebody asking after their own
membership.

What stops, and when:

- **Issuing a token** stops at the moment the contract ends. It is a comparison
  against the clock rather than a sweep, so there is nothing to wait for.
- **A token already in hand stops too.** The contract's end travels in the token
  as its own claim, separate from the expiry, and the proxy compares against
  that — so a token with ten minutes left on it is refused the moment the
  contract ends, as `401 token-expired`. It is the same second on both sides.
- **Nothing derived from the contract outlives it.** Grants, the relay leg's
  lease, the addresses and rows held behind it are all cut to the contract's end
  when they are made.
- **A live connection is not torn down** at that instant. One still on the relay
  stops when its leg's lease lapses — which is the contract's end at the latest,
  because that lease was cut to it. One that has moved to a direct path is
  between the two machines and is not reached by any of this.

`--whoami` keeps answering afterwards, and says which ending it was:

```
role: guest -- membership expired at 2027-01-31T23:59:59Z
role: guest -- membership was revoked
```

**An extension is a single act on the organization's side**, and it takes effect
at the guest's next token renewal — no second sign-in, no new Endpoint.

### The administrator who is also a guest

If someone is an administrator of the tenant *and* has a live guest membership,
**the guest membership wins** — it is a narrowing record, and narrowing is what
it is for. Said out loud, because the alternative is an administrator wondering
where their administration went:

```
role: guest (until 2027-01-31T23:59:59Z) -- an administrator here, but the guest membership wins
```

It is refused when the membership is created, but administration can be granted
afterwards, and the moment it is granted is not something Identity is told
about.

## Letting somebody in by Endpoint ID

`--pair` and `--ticket` both arrange standing access by handing something over
and having it redeemed. When you already know the peer's Endpoint ID, there is
nothing to hand over:

```sh
portal-server --grant ep:4d5e6f… --grant-label "masa's laptop"
```

```
granted     : gr_5f6a7b…  ep:4d5e6f…  (isekai-portal-v1, masa's laptop)
              stands until revoked (--revoke gr_5f6a7b…)
```

**A grant is the pair *and* the protocol**, and the protocol comes from
`--protocol` — whose default is `isekai-portal-v1`. One for a protocol this
server does not serve reaches nothing, which is why the line prints it.

Dated access instead of standing:

```sh
portal-server --grant ep:4d5e6f… --grant-expires-in 3600
```

The line then names the expiry **the proxy decided**, not the seconds asked
for: it clamps, so the two need not agree. Do not reach for `--grant-ttl` here
— that one is the life of the grant a redeemed `--ticket` or
`--provisioning-key` makes, and passing it with `--grant` is refused rather
than ignored.

> **Creating over a pair that already has a grant updates it**, label and
> expiry included, and the proxy answers with the existing id. The line says so
> when that happens, because if something else made that grant — a
> `--gateway-config` run, a redeemed ticket — that owner may still revoke it,
> and the access you believe you just arranged would go with it.

The Endpoint ID is checked before anything signs in: `ep:` followed by 64
lowercase hex digits. A half-copied id is the likeliest mistake here, and the
control plane answers the same way for an unknown Endpoint as for a revoked
one, so it cannot tell you which.

## Taking access away

```sh
portal-server --grants
```

```
grant       : gr_5f6a7b…  ep:4d5e6f…  (pairing, masa's laptop)
grant       : gr_8c9d0e…  ep:1a2b3c…  (manual, until 2026-11-05T10:00:00Z)
```

```sh
portal-server --revoke gr_5f6a7b…
```

Both answer and exit without serving anything. That is not just tidiness: a
second Peer Listener under this Endpoint is one more row for every client that
looks one up, so asking "who is in?" must not put one there.

A grant stands until revoked unless one was dated with `--grant-expires-in`,
in which case `--grants` names the expiry. Either way this is the counterpart
of pairing and not an afterthought. Grants belong to the Endpoint rather than
to a listener, so they survive restarts — which means nothing expires an
undated one by accident either.

### Taking a device away

A grant says who may reach you. Retiring the **device itself** is a different
and larger act, and it is the one for a laptop that was lost:

```sh
portal-client --endpoints                     # what this account owns
portal-client --revoke-endpoint ep:4d5e6f… --reason device_lost
```

```
revoked     : ep:4d5e6f…
torn down   : 1 listeners, 2 grants
proxy       : told, and enforcing it
```

**`--reason` is required**, because it lands in an audit log somebody reads
during an incident and a default would put a word there that nobody chose.

Three things this prints are worth reading rather than skipping.

**What was torn down.** Revoking an Endpoint takes its listeners, grants,
capabilities and open connections with it. "Nothing was there to remove" is a
real answer and not an error.

**Whether the proxy heard.** Identity settles its own record either way, so a
success here does **not** mean the device stopped: if the proxy was not told,
its grants and listeners stand until it is. Repeating the command once the
proxy is reachable is the fix, and it is safe to repeat.

Once it *has* heard, a session already running ends too, rather than lasting
until the device next reconnects. A relay leg lives to the lease its ticket
wrote (proxy spec §8.14), and extending it means fetching a fresh ticket, which
the proxy will not write for a revoked Endpoint. **Assume the full lease** — 20
minutes by default. A well-behaved client folds at half that, when its renewal
is refused, but a lost device is exactly where that assumption does not hold;
the lease is what the relay enforces regardless.

**Whether the key is still good elsewhere.** If another Endpoint shares the same
public key, revoking this one stopped a name and not a credential — the output
names the rows that keep working, and you want all of them.

Revoked Endpoints are hidden from `--endpoints` by default, and the count of
what was hidden is printed so that the hiding is visible; `--endpoint-status
all` shows them. Their `revoke_reason` is worth a look on a CI account:
`enrollment_released` means a job tidied up after itself, `enrollment_idle`
means nothing did and the sweep got there.

**This cannot be undone.** One key registers one Endpoint, so the device needs
a new key to come back.

---

## When it does not work

Both programs log to **stderr** at `info`, so the ids they print on stdout stay
copy-pasteable. `RUST_LOG=debug` gets the rest, including the per-second
connection counters and which path they are about.

| what you see | what it means |
| --- | --- |
| `the Auth0 session has ended, sign in again` | the saved sign-in was revoked or expired past refreshing. `--login` again |
| ``the peer does not offer `db` `` | not in the catalogue, or offered under the other protocol. The two are deliberately the same answer on the wire — the server's log says which |
| ``the peer could not reach `db` `` | it is in the catalogue and the target did not answer. The service is down, or `target` is wrong |
| the local connect succeeds and then closes at once | the same refusal, seen by an application that does not print the reason |
| with `--on-demand`, the local connect succeeds and closes at once, or after a wait | the connection to the server could not be made, or an earlier failure is being waited out. The log says `could not connect` and why |
| `no relay leg claims this connection` | a connection arrived that no leg accounts for. It works, over the relay only |
| forwarding works but stays slow | check for `forwarding moved onto the direct path`. Without it you are on the relay, which is a round trip through someone else's machine |
| a DNS query times out and small ones work | the response is over the size limit above |
| the program prints the privacy policy and stops | it has not been told you agree to it. `--accept-privacy-policy` agrees and is recorded; `--show-privacy-policy` prints it without agreeing |
| `403` on everything, and `--whoami` says `membership expired` / `was revoked` | a guest membership has ended. It is not a fault on this machine: ask the organization to extend it, and the next renewal picks it up |
| `insufficient-permission` when standing a server up, showing a pairing code, or cutting a Ticket | a guest may connect and may not let anyone else in. `--whoami` says whether this sign-in is one |
| the agent's wait runs out although the Gateway logged `policy: granted` | the grant is for a protocol nothing listens on. The Gateway's `--protocol` must name the class its policy declares; it is refused at startup now, so this is a server started before that check |
| the agent's wait runs out with no grant | nothing raised a lease. Either no entitlement names this person and protocol, or the Gateway it names is not running with `--gateway-config`. The Gateway's log says what it was offered |
| `policy: not applied: …` on the Gateway | a policy row the server will not act on, and the rest of the line says why. An unlisted window label or an attribute outside its schema is a disagreement with your `gateway.toml`; `the lease is too short` (under 120 s) and `no deadline` are not — those are the row itself, and there is nothing in the file to fix |
| `capability-endpoint-mismatch` | the capability was issued for a different Endpoint. Usually a second key: `--key` defaults to `portal-client.pem` in the working directory, so running from another directory makes a new Endpoint. The client says `generating a new Endpoint key` when it does |
| nothing below `error` in the log | you are on a build before this was fixed — `RUST_LOG=info` |

**`capability-endpoint-mismatch` on the capability path**: it was issued for a
different Endpoint, or it has already been used. A capability is one-shot and
lasts 300 seconds at most. On the pairing path this cannot happen.

---

## The design

`docs/portal_plan.md` is the whole of it, including the parts that were
considered and rejected. The short version:

- **`portal-core`** — the forwarding protocol over a peer QUIC connection.
  One bidirectional stream per TCP connection; QUIC datagrams keyed by a session
  id for UDP.
- **`isekai-p2p`** — the session, the relay legs, the certificates, and getting
  a connection off the relay. The camera apps use the same code.
- The service catalogue (§4.3) is the one real policy decision, and the reason
  the initiator can never name an address.
- **`docs/portal_gateway_plan.md`** and **`docs/portal_agent_plan.md`** are the
  two halves of the chapter above, including what each deliberately leaves for
  later.
