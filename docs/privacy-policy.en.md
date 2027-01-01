# ISEKAI link Privacy Policy

Version: 2027-01-01

## 1. Who we are

| | |
| --- | --- |
| Operator | SEERA Networks |
| Representative | Makiko Kozuka |
| Address | 6-23-4 2F Jingumae, Shibuya-ku, Tokyo, Japan |
| Data protection officer | Makiko Kozuka |
| Contact | support@seera-networks.com |

Referred to below as "we".

## 2. What this covers

Two families of application, and the Identity API and relay (proxy) servers
they both connect to.

- **ISEKAI camera** — the camera application (camera-server), the desktop
  viewer (camera-client) and the iOS and Android viewers.
- **ISEKAI portal** — the server that offers a service (portal-server) and the
  client that maps a local port onto it (portal-client), including the
  unattended uses of them: a CI job that enrols with a key, and an agent run
  authorised by an entitlement. The two applications below are part of ISEKAI
  portal as well.
- **ISEKAI Companion** (a portal application, for Android, Linux and Windows)
  lets the other applications on a device use the services of your portal
  server. On Android they appear as ports on the device; on Linux and Windows,
  as hosts at the end of a tunnel inside the device (section 5).
- **ISEKAI LocalLine** (a portal application, for Android) chats with a
  language model (LLM) server you run, reached through portal.

Where something below applies to only one of camera and portal, it says so.

## 3. What we collect

### 3.1 Account

Using the service requires an account. Authentication is provided by Auth0
(Okta, Inc.), through which we receive:

- your email address
- profile information held by Auth0, such as your name and picture
- the user identifier Auth0 issues

### 3.2 Device (Endpoint)

Registering a device sends the following to our Identity API:

- the device's public key, and the device identifier derived from it
  (Endpoint ID)
- a device name (`camera-server`, `camera-client`, `portal-server`,
  `portal-client` or `portal-client-android` by default; for the Android viewer,
  the manufacturer and model of the device; for the iOS viewer, the name the
  device has in its settings, which may be one you gave it; or whatever you set)
- the times of registration and of each token issued

If you issue a "key history" for a device, that is sent to our Identity API and
to the server that brokers connections as well. It is what lets those you have
paired with confirm that it is still the same device after its key has been
replaced.

- It holds the device's public keys, a hash that stands for the next key, and
  signatures. It holds no private key, no name of yours and no device name.
- We hand it to whoever is connecting to the device. **The Identity API also
  gives it, without authentication, to anyone who knows the device
  identifier.** That is so the other side can check that we are not holding
  part of it back.
- The applications ask the Identity API for the key history of each device you
  have paired with, when pairing and about once a day after that. What is sent
  is that device's identifier, with nothing that identifies your account or
  your own device.

For portal, a device may instead be registered by an unattended job rather than
by a person at a keyboard. Where it is, we also receive:

- the record of which key admitted it, and the identity the job presented
  (for a job on a hosting service, the repository and branch it ran for)
- the label the job gave the registration, so that a run can be recognised
  later

### 3.3 Connections

When traffic passes through the relay, our servers handle:

- **IP addresses and port numbers.** To establish a direct path, the service
  observes the public address your device appears from and tells your device
  what it is. This is inherent to how the connection is made. It is your device,
  not our servers, that gives this public address to the other side. It may also
  give an address of the device itself, which may be one on your local network.
  Both are sent inside the encrypted connection between the two devices, where we
  cannot read them.
- how long each relay server takes to answer your device, and whether it was
  reached over IPv4 or IPv6, which is used to choose a relay near you
- connection identifiers, listener identifiers, grants, pairing codes and
  tickets
- operational records such as connection start and end times and traffic
  volume. For an application that connects only when needed, as ISEKAI
  Companion on Linux and Windows does, the start and end times broadly reflect
  when you used a service

For portal we additionally hold, for an organization that uses one:

- which people may reach which class of service, and — where somebody has been
  admitted for a fixed term as a guest — the date that term ends
- where a public address has been allocated for a service, that address and the
  port

### 3.4 What you send through it

**Camera.** Video sent by the camera application passes through our relay on
its way to a viewer. It may show people, the inside of a home, or anything else
in view.

**Portal.** Whatever the service you forward speaks passes through our relay on
its way to the other side — a database session, a web request, a name lookup,
anything the operator of the server chose to offer. We do not know what any of
it is, and the list of services a portal-server offers stays on that machine
(section 8).

How we handle both is set out in section 5.

### 3.5 Logs

We keep operational logs, including the connection information above, to
investigate faults. What an application logs on your device, including any
diagnostic logging that you switch on, is shown and kept on that device only,
and is not sent to us. ISEKAI Companion's log may be kept in the log of the
operating system (the systemd journal on Linux, the event log on Windows), and
includes such things as the name of a service that a connection was refused to.

Our servers also record a trace of each request they handle: which account made
it and from which organisation, whether that person is a member of it or a
guest, which device, connection, listener, grant or ticket it concerned, the
device at the other end, the kind of service being connected to, which relay
was used, its result, how long it took and, for a relayed connection, how many
bytes went each way. A trace carries no IP address and no
content of what you send. We use traces to investigate faults, and keep them in
the monitoring service in section 6.1.

### 3.6 What we do not collect

The applications use no third-party push notification, advertising, analytics,
or crash and error reporting service, and send nothing to third parties for any
of those purposes. Our servers' own traces, which we use to investigate faults,
are described in section 3.5 and kept at the processor in section 6.1. The usage statistics in section 3.7, if you
choose to share them, go to our own servers only, never to a third-party
analytics service.

### 3.7 Usage statistics (only if you choose to share them)

The applications count, on your device, things such as how often a connection
succeeded and how often it moved onto a direct path (section 8). **Only if you
choose to share them, for each application separately**, that application
sends us one day's totals, once a day. Nothing is sent by default, and every
feature works without sharing.

Only the following is sent. The full list of what is counted is in
"[ISEKAI link usage statistics](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.en.md)",
which the applications show before you choose to share.

- the date counted (UTC; no time of day)
- the application and its version, the kind of OS (`linux`, `macos`,
  `windows`, `android` or `ios`; not the OS version or the device model), and
  the kind of CPU
- for each item, that day's count, and durations counted into fixed ranges
- a random number used only so that one report is not counted twice (it
  changes every day and does not identify the device)

No IP address, host name or URL, no device identifier or other identifier, no
pairing code, no account or organisation identifier, no email address, no
per-device or per-installation identifier, no name, address or content of a
service a portal forwards, no video, no error text and no record of individual
connections is sent.

- A report carries neither your account's token nor your device's signature,
  and is sent on a connection separate from all other traffic.
- Our server uses the IP address a report comes from only to limit how many
  reports it takes in a short time, and neither stores nor logs it.
- **However, where the combination of version, OS and CPU is rare, one day's
  report may be guessed to come from the same device as another's.** We make
  that harder by keeping received reports for a short time (section 7) and by
  leaving combinations with few reports out when the totals are made.
- The totals are statistics with combinations of few reports left out, in a
  form that identifies no person or device. We may publish them as figures on
  how ISEKAI link is used.
- Whether ISEKAI Companion on Linux and Windows shares is chosen in Companion,
  apart from `portal-client`. The addresses inside the tunnel and the names of
  the hosts and services you set up are not sent.
- Reports from ISEKAI Companion and ISEKAI LocalLine name the application as
  `portal-client`.
- Unattended jobs (agent runs, registration from CI) send nothing and keep no
  counts on the device, whatever was chosen.
- When you stop sharing, the values not yet sent are deleted from the device.
- The statistics are used only to see trends, never to decide how the service
  behaves (such as which relay to use).

### 3.8 When you write to us

If you write to the contact in section 1, including to make a request under
section 9, we receive:

- the email address you write from, and the name your email shows
- what you send: the subject, the message and any attachments

**Send feedback** in ISEKAI Companion and ISEKAI LocalLine for Android opens a
draft to that contact in your device's email application. Only the name and
version of the application and the version of Android are filled in, and you can
delete them before sending. Nothing reaches us until you send the message from
your email application.

## 4. Why we use it

1. To provide the service: authentication, device registration, connection
   brokering and relaying video.
2. To prevent abuse and keep the service secure.
3. To investigate faults and improve quality, including by analysing the
   usage statistics in section 3.7.
4. To meet legal obligations.
5. To publish totals of the usage statistics, in a form that identifies no
   person or device (section 3.7).
6. To answer your enquiries, feedback and requests under section 9
   (section 3.8).

## 5. Video, and what you forward

**The key that encrypts your video is created on the device running the camera
application, and does not leave it.** What reaches us is a certificate signing
request — a public key and a name — and our servers return a certificate signed
against it. We do not hold the matching private key. Video passing through the
relay is therefore ciphertext whose content we cannot read.

We do, however, issue that certificate, and we control the name it is issued
for. In principle, then, we could obtain a second certificate for the same name
and place ourselves in the middle. To prevent that, the camera application signs
a statement, with the device's own key, saying which key it uses; the viewer
application refuses any connection that does not present that key. A certificate
we obtained separately does not allow the connection to be established at all.
The viewer also checks that the device answering is the one recorded when you
paired with it.

- We do not view or retain video beyond the purposes in this policy.
- We do not record or accumulate video. The relay forwards it and nothing more.
- We do not provide video to anyone other than the viewer you have authorised.
- **Once a direct path is established between camera and viewer, the video no
  longer passes through our relay.** Whether that path can be established
  depends on both networks.

Two things this does not change:

- **This section does not describe version 0.1.0 of the camera application.**
  In that version the private key for the video connection is issued by our
  servers and given to the application, and the application signs no statement
  about which key it uses, so the viewer validates only the name on the
  certificate. **In that case we remain technically capable of accessing the
  content of the video.**
- Separately from content, **when two devices communicated, which ones, and how
  much** is handled by our servers (sections 3.3 and 7).

### Portal

The connection a portal forward runs inside is the same one, made the same way
and with the same key arrangement, so **what passes through our relay is
ciphertext we cannot read**, and it stops passing through us once a direct path
is established. The four statements above — that we do not view, retain,
accumulate or hand on what is relayed — apply to it unchanged.

One thing is different, and it is the operator's to know rather than ours:
**the forward carries whatever the service speaks, and makes no promise about
it.** A service with no password of its own is reached by whoever you let in,
exactly as if it were exposed; the tunnel protects the transport and says
nothing about what is at the end of it.

### ISEKAI Companion's tunnel (Linux and Windows)

On Linux and Windows, ISEKAI Companion makes a tunnel inside the device, with
the virtual network support of the operating system. **It is not a VPN service
of the usual kind, which takes all of your internet traffic through the
provider's servers.**

- **Only traffic to the hosts you set up goes through the tunnel.** All other
  traffic of the device goes the way it always did, and neither ISEKAI Companion
  nor we handle it.
- What goes through the tunnel reaches the portal server you paired with as a
  portal forward, as described above. What passes through our relay is
  ciphertext we cannot read, including which service it is for.
- **The only name lookups ISEKAI Companion receives are those for
  `isekai.internal`, for the names you set up and the administrator allows, and
  for names under these.** It answers them on the device, and sends them neither
  to us nor to the portal server.
- We do not sell what goes through the tunnel, where it goes, or those name
  lookups, use them for advertising, or provide them to third parties.
- **Every application and every user of the device can reach the hosts you set
  up.** A page open in a browser can also cause a connection to be made. Where a
  service needs protecting, give it authentication of its own.

## 6. Sharing, processors and transfers abroad

### 6.1 Processors

- **Auth0 (Okta, Inc.)** provides authentication and handles the information in
  section 3.1.
- **Microsoft Corporation** receives and stores the email you send us, and
  handles the information in section 3.8.
- **Grafana Cloud (Grafana Labs Inc.)** is where we monitor our servers. It holds
  the traces in section 3.5, and measurements of the servers themselves, none of
  which can be tied to an account.

Otherwise we do not disclose personal information to third parties without your
consent, except where the law requires it.

### 6.2 Transfers of personal data to third parties in foreign countries

We transfer personal data to third parties in foreign countries as follows.

| Recipient | Country | Information transferred | Basis |
| --- | --- | --- | --- |
| Okta, Inc. (Auth0) | United States | the information in section 3.1 | provision to a party that has established a system conforming to the standard in Article 16 of the APPI Enforcement Rules (we have entered into a data processing addendum with them) |
| Microsoft Corporation | United States | the information in section 3.8 | the same (their data processing addendum is part of our agreement with them) |
| Grafana Labs Inc. (Grafana Cloud) | United States | the traces in section 3.5 | the same (we have entered into a data processing agreement with them) |

Okta, Inc. and Grafana Labs Inc. use sub-processors in providing their services.
We have confirmed that they impose obligations on them equivalent to or stronger
than their own, and we review how that is carried out at regular intervals.
[TO CONFIRM: the regular review for Grafana Labs Inc., for example asking for
their audit report once a year.]

Microsoft Corporation uses sub-processors as well. In its data processing
addendum it undertakes to bind them in writing to at least the level of data
protection required of itself, and to oversee that they keep to it.

On request to the contact in section 1, we will provide information about the
data-protection regime of the country the data is transferred to, an outline of
the measures the recipient takes, and how often and by what means we review
them.

**Apart from the traces above, the information in sections 3.2 to 3.5 and 3.7
— device information, connection information, video, operational logs and
usage statistics — is not transferred to any third party in a foreign
country.**

## 7. How long we keep it

| | |
| --- | --- |
| Account information | until you close your account |
| Device registrations (section 3.2) | kept without a set period; not deleted when you remove the device, nor when you close your account (see below) |
| Connection logs | 3 years from collection |
| Traces of requests (section 3.5) | 14 days from the request |
| How long relay servers take to answer, and whether over IPv4 or IPv6 | about 1 hour from measurement |
| A device's key history (section 3.2) | kept without a set period; no longer given out by the Identity API once you remove the device |
| Video, and what a portal forwards | not retained — relayed only |
| Records of which unattended job registered which device (section 3.2) | kept without a set period, as part of the device registration (see below) |
| What you send when you write to us (section 3.8) | 3 years from when we receive it |
| Usage statistics reports (section 3.7) | 90 days from the day they cover |
| Usage statistics totals (with combinations of few reports left out, identifying no person or device; section 3.7) | kept without a set period |

**Removing a device disables it, so that it can no longer use the service, but we
do not delete its registration.** We go on keeping the device's public key, its
identifier and name, the identifier of the user who registered it, and the times
of registration and of tokens issued, together with when and why it was
disabled. For a device that an unattended job registered, that includes which
key admitted it, the identity the job presented and the label the job gave.
Keeping the service secure requires this:

- to prevent the key of a disabled device from being registered and used again
- to be able to establish afterwards, if a key leaks or is misused, which device
  was registered, when, and by whom

## 8. What stays on your device

The following is stored on your device and not sent to us:

- the device's private key, a long-lived secret that must not be shared
- the private key used to encrypt the video connection, likewise
- if you issued a key history, the next key, encrypted with a password you
  chose. The password is not stored
- the list of cameras and portal servers you have paired with, and how far the
  key history of each has been checked. Their device identifiers (Endpoint IDs)
  themselves are sent to our servers when you connect and when a key history is
  asked for
- your Auth0 access and refresh tokens. Of these, the access token is sent to our
  servers to confirm who you are
- settings such as which servers to connect to
- your agreement to this policy, and which version of it you agreed to
- for usage statistics (section 3.7): each application's running totals, and
  whether you chose to share them, with the version of the explainer shown
  when you did. The totals are counted whether or not you share them
- for portal: the list of services a portal-server offers and the addresses
  behind them, the policy a gateway is willing to apply, and any key or ticket
  you were given to let a job in
- for ISEKAI Companion on Linux and Windows: the names of the hosts you set up,
  the server and services each stands for, and the address each has inside the
  tunnel; and, as set by the administrator, the user names of those who may use
  the tunnel and the names allowed
- for ISEKAI LocalLine: your chats (what you wrote and what the LLM server
  answered), the name of each, when it was started and last used, and the names of
  the service and model it used. When you continue a chat, what was said in it so
  far is sent again to your LLM server, as portal traffic (section 5)

In addition, if you choose to share usage statistics, the daily values not yet
sent are stored on the device. Unlike everything listed above, those are sent
to us, as section 3.7 describes.

Signing out of an application deletes the Auth0 tokens from that device. **Chats in
ISEKAI LocalLine stay on the device after you sign out.** You can delete them one by
one from the application's list of chats. Uninstalling the application, or clearing
its data in Android's settings, deletes all of them.

## 9. Your rights, and how to exercise them

You may ask us to notify you of the purpose of use, and to disclose, correct,
add to, delete, suspend the use of, erase or stop sharing the personal
information we hold about you, and to disclose our records of provision to
third parties.

- **Where to send it**: support@seera-networks.com
- **How**: write to us from your registered email address, setting out what you
  are asking for.
- **How we verify it is you**: as well as the message coming from your
  registered address, we send a confirmation code to that address and treat
  your reply as confirming your identity.
- **Requests through a representative**: a statutory representative (a parent
  or guardian of a minor, an adult guardian, and so on) or an appointed
  representative should also send a document evidencing their authority (a
  family register extract, a certificate of registered matters, a power of
  attorney) together with a copy of their own identification.
- **How disclosure is made**: you may ask for disclosure by electromagnetic
  record, in writing, or by another means. Without a preference we answer by
  electromagnetic record. Where the method you ask for would be difficult — if
  it would cost a great deal, for instance — we disclose in writing.
- **Fee**: none.

Some requests cannot be met, where the law says so. We will tell you, with our
reasons.

## 10. Measures taken to manage security

- **Technical**: traffic between your device and our servers is encrypted with
  TLS. Device private keys and authentication tokens are stored readable only by
  their owner. Access to personal data is limited to the people whose work
  requires it.
- **Organisational**: we limit who handles personal data and operate to an
  internal procedure setting out how. We have a procedure for reporting and
  responding to a leak or similar incident. We review how personal data is
  handled, and the measures in this section, at regular intervals and revise
  them where needed.
- **Personnel**: those who handle personal data are informed of what handling
  it requires of them.
- **Where the servers are**: our Identity API runs in Japan (the Tokyo
  Region of Amazon Web Services), the server that sets up connections in Japan
  (Tokyo), and our relay servers in Japan (Tokyo) and the United States (San
  Jose, California), on equipment operated by cloud providers. Those providers
  do not handle our personal data. A connection that goes through a relay uses
  the one the service assigns to it, which may be in either country.
- **Countries in which personal data is handled**: the information in sections
  3.2 to 3.5 and 3.7 is handled in Japan and, for connections that go through our relay
  in the United States, in **the United States**. The traces in section 3.5 are
  kept in **the United States** by our monitoring provider, for every request,
  including those handled in Japan. The account information in
  section 3.1 is held primarily in the Japan region by our authentication
  provider, and may also be handled in **the United States, Germany and
  Romania** through its sub-processors. What you send when you write to us
  (section 3.8) is stored in **the United States** by our email provider. Some
  processing, by the nature of content delivery networks, is in a country that
  cannot be identified in advance. We have informed ourselves of the data-protection regimes of these
  countries and take the measures necessary and appropriate to manage security.

## 11. Minors

If you are under 16, please use the service with the consent of a parent or
guardian. Minors of 16 and over may use it only with the appropriate
involvement of a parent or guardian.

## 12. Changes

If we change this policy we will update its version, and applications will ask
for your agreement again the next time they start. For the portal programs,
which have no window (ISEKAI Companion on Linux and Windows among them), that
means printing the policy and refusing to run until
`--accept-privacy-policy` is passed again. We will give notice of significant
changes by other means as well.

## 13. Contact

SEERA Networks
support@seera-networks.com
