# ISEKAI camera

Stream a camera from one machine to another, with no port opened, no firewall
rule, and no reachable address at either end.

Two desktop apps: **`camera-server`** publishes a camera, **`camera-client`**
watches it. There are mobile viewers too — [`ios/`](../ios/README.md) and
[`android/`](../android/) — and they pair exactly the way the desktop viewer
does.

The session starts on a relay and moves onto a direct peer-to-peer path when the
two networks allow one. Nothing has to be configured for that; it is what §5
below is about.

> The implementation is written down in
> [`camera-apps-spec.md`](camera-apps-spec.md). This page is how to use it.

---

## Get the apps

### Download a release

Grab the archive for your platform from
[Releases](https://github.com/seera-networks/ISEKAI-link/releases/latest),
unpack it, and run it from anywhere:

```sh
unzip camera-apps-ubuntu-latest.zip
cd camera-apps-ubuntu-latest
./camera-server        # on the machine with the camera
./camera-client        # on the machine that watches
```

The archive carries the libraries these need — OpenCV, which no current Ubuntu
packages at the version required, and `libmsquic`, which nothing installs — so
it runs on a machine that has never built this. On Linux and macOS the two names
at the top level are launchers that point the loader at the bundled `lib/`; on
Windows the DLLs sit beside the executables.

### Or build it

```sh
cd rust
cargo run --release -p camera-server
cargo run --release -p camera-client
```

**`cargo run`, and not the binary it produces** — `libmsquic` is built into
`target/…/build/seera-msquic-*/out/lib` and nothing puts it on the loader's
path. These two are also the only crates in the workspace that need OpenCV and
libclang; [`Build.md`](Build.md) is what makes that work on each platform.

Both apps read and write their files **relative to the directory you start them
in**, so run each one from wherever its keys should live.

---

## 0. The privacy policy, once

Both apps show the policy in full on first run and **nothing else can be
operated until it is accepted**. Using this requires an account and collects
personal data, which is what that is for.

Japanese and English are both included and can be switched between. The record
is kept per user, not per directory — so it is not something a different working
directory asks again. Accepting is recorded against a version: if the policy is
revised, the next start asks once more.

### Usage statistics, if you choose

Right after the policy, each app asks once whether to share
[usage statistics](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.en.md)
([日本語](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.ja.md)):
counts of how connections and pairing went, sent once a day for each finished
day, with no account, Endpoint ID or address in them. The explainer is shown in
full, and *See what would be sent* shows the report itself. **Nothing is shared
unless you press *Share*.** Closing the question without answering asks again
at the next start; *Don't share* does not ask again.

Change it later under *Usage statistics* in the window. That section also shows
what is waiting to be sent, and what the app has counted on this machine since
it started keeping totals, which it does whether or not you share; *Forget the
totals* clears them. The camera and the viewer are asked separately. If the
explainer is revised to send something new, an app that was sharing stops and
asks again.

Reports go to the Proxy the window has used: the Proxy URL of the last *Open*
(camera) or *Connect* or camera list (viewer) that the Proxy answered. Until one
has, nothing is sent, so editing the Proxy URL field, or leaving it at its
default, sends nothing anywhere. Once a Proxy has answered, what is waiting is
sent within ten minutes, at a random moment rather than right beside the
connection. The section says where reports go, and when a day that could not be
sent is tried again.

---

## 1. Sign in, once per machine

Both apps have an **`Auth0:`** row. Press **`Sign in`** and it shows a short
code and a link:

```
Auth0:  enter this code:  CVNR-SWDW   [open the page]
```

Open the page in any browser, confirm the code, and that machine is signed in
for good — the row changes to **`signed in — the token renews itself`**, and the
tokens land beside the Endpoint key.

**Each app has its own store**, because each is a separate Endpoint with its own
key: `camera-server-auth0.json` beside `camera-server-endpoint.pem`, and
`camera-client-auth0.json` beside `camera-client-endpoint.pem`. A machine
running both signs in twice.

> **One at a time, on a machine running both.** The sign-in comes back on a
> fixed loopback port — 38700, which is what the Auth0 application lists as a
> callback URL — so the second app to press `Sign in` while the first is still
> waiting for its browser fails with `open 127.0.0.1:38700 … something else
> holds it`. Finish one sign-in before starting the other. The first app holds
> the port until its browser round-trip completes, so an abandoned tab means
> pressing `Sign in` again on that app to release it.

**This is what lets a camera be left running.** The Endpoint Token behind every
proxy call lasts minutes and is reissued for the life of the session, and each
reissue needs a current Auth0 token. A signed-in app refreshes its own; the
`Auth0 token:` paste field — which only appears while signed out — cannot be
refreshed, so a session started with a pasted token ends when that token
expires. The field says as much.

**`Sign out`** removes the saved tokens.

---

## 2. Start the camera and show a pairing code

On the machine with the camera. The settings above the buttons default to the
public deployment:

| | |
| --- | --- |
| `Identity URL:` | `https://identity.isekai.tools:9443` |
| `Proxy URL:` | `https://link.isekai.tools:6443` |
| `Key path:` | `camera-server-endpoint.pem` |
| `Protocol:` | `isekai-camera-v1` |

> **`Protocol:` has to be in the tenant's allowed list, or nothing connects —
> and it says so late.** The Identity API intersects what an endpoint asks for
> with the tenant's ceiling and never widens it, so a tenant whose list does not
> carry `isekai-camera-v1` still issues a token, with `200` and an empty
> `protocols`. Nothing fails at sign-in; the listener create or the connect
> fails afterwards, and from the viewer it looks like the camera is simply not
> there. The server-side default is recorded in
> `docs/portal_ci_enrollment_plan.md` (§ Narrowing) — organisation tenants
> defaulted to `["isekai-validator-v1"]`, the name this field used to hold.

Tick **`Register endpoint on open`** the first time, when the key is new — that
is what introduces this device to the Identity API. Leave it off afterwards.

**Keep `camera-server-endpoint.pem`**, and the `camera-server-endpoint.pem.id`
written beside it. A new key is a new Endpoint ID, and every device paired
against the old one stops being able to connect.

Press **`🔌 Open`**. The app creates its Peer Listener and reports:

```
P2P: listener pl_8Ai-8hjwzfvH8xBf ready (endpoint ep:47db230e…)
Direct path offered:  not yet — bind a relay first
Endpoint ID:  ep:47db230e…
Listener ID:  pl_8Ai-8hjwzfvH8xBf
```

Then pick a camera and start capturing:

- **`Camera:`** is a dropdown of what this machine appears to have, and
  **`Scan`** rescans. The list is only built when you ask for it — finding out
  whether a device works means *opening* it, and doing that at startup would
  light the camera indicator with nobody watching.
- The list is a hint, not the limit. Whether a device can be used is decided by
  opening it, and the result is shown. An index can be typed in directly for
  something the list does not name.
- **`▶ Start`** begins capturing; **`■ Stop`** ends it. The device can be changed
  while streaming.

Capture is **640×480 at about 30 fps, JPEG**, and none of that is adjustable.

Finally, under **`Add a device`**, press **`Show a pairing code`**:

```
Add a device
Scan this, or type the code into the viewer:
    [QR]
    182E-FC9J
    expires in 289s
```

Read the code to whoever should be let in, or let them scan the QR. It counts
down on screen and can be redeemed once; asking again replaces it, so an unused
code is not something to clean up.

**The QR is the stronger of the two.** It carries the camera's whole Endpoint ID
beside the code (`isekai://pair?code=…&ep=ep:…`), and a viewer that reads it
refuses the pairing if the proxy pairs it with any other Endpoint. A code typed
in still pairs, but which camera it belongs to is then the proxy's word.

---

## 3. Pair the viewer, once

On the machine that watches, with the same settings — its own key path
(`camera-client-endpoint.pem`) and **`Register endpoint on connect`** ticked the
first time.

Under **`Cameras`**, type or paste the code into **`Pairing code:`** and press
**`Pair`**. A scanned `isekai://pair?code=…` URI works, and so do the eight
characters with or without the dash. A URI that names the camera's Endpoint
(`&ep=ep:…`) is held to it: if the proxy pairs the viewer with anything else, the
pairing is refused and nothing is recorded. The mobile viewers do not pass the ID
on yet.

**That is the last time anything has to be carried across.** What pairing makes
is a *grant*, and a grant belongs to the camera's **Endpoint**, not to the
listener it happens to be running — so the camera appears in the list from then
on, **including after it has been restarted onto a new listener**. The viewer
asks the proxy which listener that Endpoint has now, every time it connects.

The list is fetched automatically as soon as there is a credential to ask with,
so it should not need **`Refresh`**.

---

## 4. Watch

Select the camera in the **`Cameras`** list and press **`Connect`**. Video
appears below, and the app reports the connection it made:

```
P2P: connected; give connection id to the server, then it streams: conn_Ovqv0RedtVEa
Connection ID:  conn_Ovqv0RedtVEa
```

**Up to 8 viewers** are served at once. Beyond that a viewer is reported as
waiting and is taken as soon as a slot frees up.

A viewer that goes away — closed, killed, crashed, or off the network — stops
being carried within a minute or so. Nothing has to be reported for that to
happen and there is nothing to clean up.

---

## 5. Moving onto a direct path

Once connected, the viewer shows both paths it is holding, with `▶` on the one
in use:

```
▶ Isekai Link path:  127.0.0.1:61808 -> 127.0.0.1:61806
   Direct path    :  192.168.0.12:61807 -> 192.168.0.12:61810
```

`Direct path` reads `not available` until one has been found and validated.
Once both are known, **`Migrate to P2P`** becomes pressable and moves the stream
onto the direct path; the button then offers the way back. The graph below is
the round-trip time, sampled every second, which is where the difference between
the two shows up.

**The relay is not thrown away.** Both paths stay active, and the relay leg is
kept warm by a per-path keepalive. That matters for more than falling back: the
keepalive is also how the camera knows a viewer is still there once the video
has stopped going through the relay.

Whether a direct path can be established at all is up to the two networks. When
none can be, everything above still works — over the relay.

---

## Leaving a camera running, under systemd

`camera-server --accept-privacy-policy` answers the consent screen in advance
and records the agreement exactly as **Agree** does. Because it was answered
before the window existed, the window then presses **Open** and **Start** by
itself. Sign-in and pairing are still done in the window, once. If it is not
signed in, it opens nothing and says so in its log.

The Linux archive ships
[`packaging/systemd/camera-server.service`](../packaging/systemd/camera-server.service),
which runs that window on a virtual display (`xvfb-run`). Its header has the
install steps:
- unpack to `/usr/local/camera-apps`;
- create a `camera` user in `video` and `render`;
- sign in and pair in the window once, as that user;
- enable the service.

Two settings in it are measured rather than guessed:
- **`render` group.** The window draws through the GPU, and without the render
  nodes it exits with `WGPU error: Parent device is lost`.
- **`CAMERA_PREVIEW_FPS=2`.** The window repaints at the camera's 30 frames a
  second by default, and nobody looks at this one. On a Jetson Orin that is 1.1
  cores at 30 and 0.4 at 2. What viewers receive is the same either way.

---

## Managing who may connect

**`Allowed devices`** lists the grants this camera has issued. **`Remove`**
revokes one, and that device stops being able to connect; it does not need to be
told. **`Refresh`** re-reads the list.

**`Manual exchange (capability + connection id)`**, folded away at the bottom, is
the exchange pairing replaced: issue a one-shot capability to a named Endpoint,
and bind a connection id by hand. It is there for a proxy without grants and for
working around anything the automatic path gets wrong. Note that a connection
bound this way is **not** kept renewed, so it will expire on its own — see the
known limitations in [`camera-apps-spec.md`](camera-apps-spec.md).

---

## What each machine keeps

Written next to wherever the app was started, and `0600`.

| File | What it is |
| --- | --- |
| `camera-server-endpoint.pem` | The camera's Endpoint key. **A long-lived secret; do not copy it anywhere.** |
| `camera-server-endpoint.pem.id` | The camera's Endpoint ID, derived from its first key and kept. Not a secret; keep it with the key. |
| `camera-server-endpoint-video-tls.pem` | The TLS key for the video connection. **Generated on the device and never sent.** |
| `camera-server-auth0.json` | The saved sign-in. A refresh token mints access tokens until it is revoked. |
| `camera-server-endpoint.pem.key-log.json` | The camera's key history, once issued: what lets its key be replaced without every viewer refusing it. |
| `camera-server-endpoint.pem.next-key.json` | The camera's **next key, sealed under a password** that is stored nowhere. Key material; keep it with the key. |
| `camera-server-endpoint.pem.rotation.json` | A key rotation under way. **Holds the key moved to in plaintext**: keep it with the key. Gone once the rotation is done. |
| `camera-client-endpoint.pem` | The viewer's Endpoint key. |
| `camera-client-endpoint.pem.id` | The viewer's Endpoint ID. |
| `camera-client-endpoint.pem.key-log.json`, `.next-key.json`, `.rotation.json` | The viewer's own key history, sealed next key and key rotation, as the camera's above. |
| `camera-client-auth0.json` | The viewer's saved sign-in. |

`.gitignore` ignores `*.pem`, `*.pem.id` and the two key-history files, so none
of these can be committed by accident.

**Issue the camera's key history once**, under *Key history* in the window once
the camera is open. Until it is issued, whoever holds the camera's original key
can write it instead, and the window and the log say so. Issuing asks for a
password twice: it seals a new next key, the one a later replacement of the key
is signed with, and it is not stored anywhere. **Lose it and the history cannot
be continued, and the viewers have to pair again.** *Check password* confirms
you still have it, and says what kind of key it is (ML-DSA-65; an EC key from a
pre-release build cannot be moved to, and the window says so); *Export* copies the sealed key, which opens only with the
password, to a new file for keeping off the camera. The history is handed to the proxy and to
Identity, and sent again each time the camera opens until both hold it --
except to a carrier that refuses it for good (Identity, for an ephemeral
Endpoint), which the window shows and which is not sent it again unless you
press *Send again*.

*Rotate key* moves the camera to its sealed next key, an ML-DSA-65 key, which
the password opens; a new next key is sealed under the same password. **It
sends nothing**: the next time the camera opens, before it stands up, the
history goes to the proxy and Identity is asked to switch, and from then on the
camera signs with the new key. At the first open after the old key's tokens
have run out (a quarter of an hour, or an hour), the new key is written over the
old one and the rotation file goes. So close and open the camera after
rotating, and once more later. A step that fails is shown in the log and tried
again at the next open, and the window says where the rotation stands. It needs
an Identity that takes ML-DSA-65 keys; until it does, the rotation waits with
the proxy already serving the new key, and the camera signing in with the old
one.

**The viewer's key has a history too**, under *Key history* below the
*Connect* button, with the same buttons. Nothing checks a viewer's key against
it yet -- cameras do not pin the viewers that connect -- but issue it anyway:
only what is signed from seq 1 on protects the key, so a camera that starts
pinning viewers later can trust a history issued before then. For the viewer,
**a connect is the next open**: it carries a rotation on before connecting, and
hands the history over beside the connection. So after *Rotate key*, connect
once, and once more after a quarter of an hour. The viewer holds no
certificate, so its history goes to the proxy without a statement about one.

Each app also keeps its usage statistics in the per-user configuration
directory, beside the privacy consent: `{app}-stats-totals.json` (the totals),
`{app}-stats-consent.json` (the choice to share), `{app}-stats-asked.json` (that
the question was answered "no") and, while sharing, `{app}-stats-pending.json`
(the days not sent yet), with `{app}` being `camera-server` or `camera-client`.

The viewer also keeps `camera-peers.json` in the per-user configuration directory, beside
the privacy consent: the cameras it paired with, how far each camera's key has
moved on, and which it has connected to with their key pinned. **A camera pinned
once is refused from then on without its signed statement.** An older
`paired-endpoints.json` there is still read, and is no longer written.

**The video TLS key never leaves the device.** Only a certificate request goes
out — a public key and a name. The relay carries the video's ciphertext, so a
key the proxy generated would leave that stretch encrypted against everyone
except the party carrying it.

---

## What this does not do

- **Resolution is fixed at 640×480.** The device can be chosen; the format
  cannot.
- **The chosen camera is not remembered.** Every start goes back to index 0, so
  a machine using anything other than its built-in camera has to be told again.
- **A viewer that is running but not sending is dropped.** What is measured is
  traffic, not liveness.
- **An iOS viewer suspended in the background loses the video after 30 seconds**
  — the video connection's idle timeout, which is reached long before the
  connection's own lease. Coming back says the connection was lost and one press
  of `Connect` restores it. Returning to the foreground deliberately does *not*
  reconnect on its own: coming out of a pocket is not a reason to open a camera
  and start using the network.
- **The video certificate is only renewed by restarting.** It is valid for about
  90 days and is not replaced while running.
- **An actively malicious relay operator is not yet locked out.** The TLS key
  stays on the device, so the relay holds only ciphertext — but the proxy is
  also what derives the name and holds the ACME account, so it could obtain its
  own certificate for that name and sit in the middle. Closing that needs SPKI
  pinning backed by the peer's Endpoint key.

---

## Troubleshooting

**`Direct path offered: not yet — bind a relay first`** — expected before a
viewer has connected. The camera has nothing to advertise until a leg exists.

**`Migrate to P2P` is greyed out** — it needs both paths known. Either the direct
path has not validated yet, or these two networks cannot make one.

**The camera list says `none — pair with a camera below`** — no grant yet. Pair
with a code from the camera. If a camera was paired and has disappeared, its
listener lease may have expired: open it again on the camera machine.

**A device cannot be opened** — usually another application is holding it. The
reason is shown, and it keeps retrying twice a second, so re-plugging or quitting
the other app recovers without pressing anything.

**Sign-in stops working** — if it was revoked, signing in again is the fix; the
app says so rather than failing several minutes later.
