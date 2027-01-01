# ISEKAI link usage statistics

Version: 2026-12-19

This document explains in detail the "usage statistics" of section 3.7 of the
[privacy policy](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/privacy-policy.en.md).
The applications show it before you choose to share.

## 1. What this is

ISEKAI link's applications count, on your device, things such as how often a
connection succeeded and how often it moved onto a direct path. **Only if you
choose to share them**, they send those totals to us once a day. We use them to
find faults in ISEKAI link and to compare one version with the next.

- **Nothing is sent by default.** Every feature works whether you share or not.
- **You choose per application.** Turning sharing on in one application does
  not turn it on in any other.
- **You can stop at any time.** When you do, totals not yet sent are deleted
  from your device.
- **The counting happens on your device either way.** You can always look at
  your own totals (§5).

## 2. What a report contains

One day's totals go in one report, which holds only the following.

| Field | Example | Meaning |
| --- | --- | --- |
| Date | `2026-12-16` | The day counted (UTC). No time of day is sent. |
| Application | `portal-client` | Which application. |
| Version | `0.12.0` | The application's version. |
| OS | `linux` | One of `linux`, `macos`, `windows`, `android`, `ios`. Neither the OS version nor the device model is sent. |
| Architecture | `aarch64` | The kind of CPU. |
| Report number | (random) | Only so the same report is not counted twice. It changes every day and does not identify your device. |
| Counts | §3 | That day's totals for the values listed in §3. Zeros are left out. |

## 3. What is counted

Every value is a total, or a count per fixed bucket. No record of an
individual connection is sent.

### Connections (`connect`)

| Value | Meaning |
| --- | --- |
| `attempted` | Connections started: by the side connecting when it starts to reach the other, and by the side accepting when it starts to set up its path through the relay |
| `established` | Connections that came up: for the side connecting, when the cryptographic handshake with the other side completed; for the side accepting, when its path through the relay was set up |
| `failed` | Connections that failed talking to the server or on the path through the relay, by kind of failure (refused, no answer, and so on: 8 kinds) |
| `failed_other` | Handshakes with the other side that failed by timing out, by being refused at the transport, or by a certificate this side refused |
| `time_to_established_ms` | How long coming up took (the handshake for the side connecting, setting up the relay path for the side accepting), counted in fixed buckets (100 ms or less, 250 ms or less, …) |

### Paths (`path`)

| Value | Meaning |
| --- | --- |
| `became_direct` | Connections that moved onto a direct path, not through a relay (IPv4 and IPv6 separately). Each connection is counted once, the first time |
| `time_to_direct_ms` | How long after connecting that took, counted in fixed buckets |
| `fell_back_to_relay` | Times a direct path was given up for the relay |
| `switched` | Times one direct path was replaced by another |
| `relay_only` | Connections that ended without a direct path |

### Relays (`relay`)

| Value | Meaning |
| --- | --- |
| `rtt_ms` | Round trip to a relay, counted in fixed buckets (10 ms or less, 25 ms or less, …) |
| `unreachable` | Times a relay did not answer |
| `lease_ended` | Times a path through a relay ended because it could not be renewed, by reason (5 kinds) |

### Pairing (`pairing`)

| Value | Meaning |
| --- | --- |
| `code_shown` | Pairing codes issued |
| `redeemed` | Pairing codes, tickets and provisioning keys redeemed, by kind |
| `redeem_failed` | Redemptions that failed, by kind of failure |

### Key continuity (`key_continuity`)

| Value | Meaning |
| --- | --- |
| `peer_checked` | Times a peer's key history was checked on connecting, by result (unchanged, moved on, conflicting, unreadable, could not be checked, missing what it had before, another device answered) |
| `rotation_reached` | Times this device's own key rotation reached each step |

## 4. What is never sent

None of the following is sent, in any form.

- IP addresses, ports, host names, URLs
- Your device's identifier (Endpoint ID); identifiers of connections, grants,
  tickets and the like; pairing codes
- Account or organization identifiers, email addresses
- Any identifier of your device. There is no per-install ID either.
- The names, addresses or contents of the services portal forwards, and video
- The text of error messages
- Records of individual connections

**However, a rare combination can make one day's report look like the next.**
If, say, only one device runs a given version on an unusual OS and architecture,
the reports with that combination can be guessed to come from the same device
every day. To make that harder, we keep received reports only briefly and leave
combinations with few reports out when the totals are made (§6).

## 5. Choosing, and seeing your own totals

- **Command-line applications:** `--share-stats on` turns sharing on and `off`
  turns it off. `status` shows the current choice, and `show` prints the next
  report exactly as it would be sent. `--stats` shows the totals counted on your
  device, and the servers (`portal-server`, `camera-server`) can also serve
  them to a scraper such as Prometheus with `--metrics-addr`, on this machine
  only unless you give an address that says otherwise. Neither sends anything
  to us.
- **Applications with a window** (the camera application, Android, iOS):
  a switch in Settings. They ask once, on first start, and the default is not
  to share.
- **Unattended tasks** (`portal-client --agent`, enrolment in CI) send nothing
  and keep no totals, whatever was chosen.
- **When this document's version goes up** (when something new is counted, for
  example), nothing is sent until you have been asked again.

## 6. Where reports go, and how long they are kept

- Reports go to ISEKAI link's control server, not to any other company's
  analytics service.
- A report carries neither your account's token nor your device's signature,
  and is sent on a connection separate from all other traffic.
- The server uses the IP address a report came from only to limit how many
  reports it takes in a short time, and neither stores nor logs it.
- Received reports are deleted 90 days after the day they cover.
- Totals by date, application, version and OS are made with combinations of
  few reports left out, and are kept without a set period. Since they cannot
  be traced to any person or device, we may publish them as figures on how
  ISEKAI link is used.
- The totals are never used to decide how the service behaves (such as which
  relay to use).

## 7. Contact

See "Contact" in the
[privacy policy](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/privacy-policy.en.md).
