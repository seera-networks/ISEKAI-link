# Wintun spike

Phase 0 (d) of
[`docs/companion_tunnel_plan.md`](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/companion_tunnel_plan.md):
does the Windows shape hold? A service running as SYSTEM owns the Wintun
adapter. Everything that parses a packet runs as the ordinary user, at the far
end of a named pipe.

**It holds.** This is a prototype, not the start of the product: there is no
portal-server behind it, and `src/stack.rs` lists the ports that stand in for
one. It is a workspace of its own, and no CI builds it.

## Results

Windows Server 2025 (build 26100), 2 vCPU, KVM guest on a busy host,
2026-12-29, Wintun 0.14.1. Not tried: Windows 11, ARM64, sleep and resume.

| Question | Answer |
| --- | --- |
| Can an ordinary user use the tunnel? | Yes: HTTP by address and by name, UDP, DNS, ping |
| Bringing the adapter up | 3.0 s the first time (it installs the driver), then 0.15 to 1.2 s |
| Who can open the pipe | Only the user it was installed for. Another user and an administrator are both refused |
| The user's process is killed | Adapter, address, routes and name rules are gone within 2 s |
| The service is killed | The same. Windows restarts it, and it removes the name rule left behind |
| Reboot while up | Nothing is left |
| Removal | `delete-driver` removes the driver. The network profile's name stays in the registry |
| Memory | Service 2 MB private, body 19 MB after a few connections |

What an application sees, which decided more than the rest:

- **`connect()` gives up after 21 s.** A SYN held for 20 s and then accepted
  works; one held for 22 s does not. Windows resends it after 1, 3, 7 and 15 s.
- **A refusal takes 2 s to arrive**, as it does on `127.0.0.1`: Windows answers a
  RST by sending the SYN again, 0.5 s later, three times. Each is a new
  connection to whoever holds SYNs, so a refusal after 3 s took 10 s and three
  attempts. The stack remembers refusals for that reason. ICMP unreachable is
  worse: Windows ignores it for TCP and waits the full 21 s.
- **UDP's "port unreachable" is stopped by Windows Firewall.** The application
  waits instead of getting an error. One inbound rule for ICMPv4 3:3 from the
  range fixes it.
- **UDP larger than the MTU arrives in fragments.** The prototype drops them; the
  real thing has to put them together.

Throughput in Mbit/s (median of three runs), `direct` being the same code with
no pipe:

| MTU | | up x1 | up x4 | down x1 | down x4 | round trip |
| --- | --- | --- | --- | --- | --- | --- |
| 1500 | direct | 6,029 | 9,637 | 209 | 293 | 56 us |
| 1500 | pipe | 5,164 | 7,120 | 571 | 292 | 76 us |
| 9000 | direct | 16,401 | 20,593 | 3,282 | 2,073 | 40 us |
| 9000 | pipe | 7,756 | 11,662 | 1,539 | 1,629 | 49 us |
| 65535 | direct | 14,584 | 13,598 | 11,949 | 10,146 | 38 us |
| 65535 | pipe | 11,352 | 15,852 | 11,665 | 8,680 | 48 us |

- **The pipe is fast enough**, so shared memory is not needed. It costs up to half
  at 9000 and little otherwise, and what is left at 9000 is above 1.5 Gbit/s.
- **Down at 1500 is slow with or without the pipe.** The window is full, and
  each ACK releases two packets, which wake Windows up for two packets. With
  ACKs gathered for 0.3 ms before answering (by spinning, in a throwaway build of
  `direct`), 190 Mbit/s became 900.
- The same run varies by a factor of two to three on this host, so read these as
  orders of magnitude.

Names, by a rule in the Name Resolution Policy Table (NRPT):

- Only the registered names come here, for every user, at once; the rest go
  where they went before.
- **On a machine whose Group Policy has an NRPT rule of any kind, ours is
  ignored.** Writing ours beside the policy's took no effect while running. The
  `hosts` file does work there.
- **A rule is for the whole machine**, so an ordinary user must not choose the
  name. The service takes `*.isekai.internal`, and otherwise only the names it was
  installed with.

The pipe's name is under `ProtectedPrefix\Administrators`. On an ordinary name,
another user could create it while the service was stopped, and the service then
could not start. The body also checks that SYSTEM owns the pipe.

## Running it

```sh
rustup target add x86_64-pc-windows-gnu    # and mingw-w64
cargo build --release --target x86_64-pc-windows-gnu
```

Put the binary next to `wintun.dll` (`bin/amd64` of
<https://www.wintun.net/builds/wintun-0.14.1.zip>, SHA-256
`07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`) in a
directory only administrators can write to. Then, as an administrator:

```powershell
mkdir C:\ProgramData\IsekaiCompanionSpike    # helper.log goes here
$exe = 'C:\Program Files\IsekaiSpike\wintun-spike.exe'
$sid = (Get-LocalUser alice).SID.Value
New-Service IsekaiCompanionSpike -BinaryPathName "`"$exe`" service --user $sid --name wiki.corp.example"
sc.exe failure IsekaiCompanionSpike reset= 60 actions= restart/1000
Start-Service IsekaiCompanionSpike
# So that an application hears of a refused UDP port.
New-NetFirewallRule -Name IsekaiCompanionSpike -DisplayName 'ISEKAI Companion spike' `
    -Direction Inbound -Protocol ICMPv4 -IcmpType 3:3 -RemoteAddress 198.19.83.0/24
```

And as that user:

```powershell
wintun-spike body 1500 home.isekai.internal=198.19.83.10 wiki.corp.example=198.19.83.11
curl.exe http://wiki.corp.example/
wintun-spike bench connect 198.19.83.10:7010    # held for 10 s, then accepted
wintun-spike bench down 198.19.83.10:19 5 1
```

To remove it: stop and `sc.exe delete` the service, then `wintun-spike delete-driver`
and `Remove-NetFirewallRule IsekaiCompanionSpike`.
