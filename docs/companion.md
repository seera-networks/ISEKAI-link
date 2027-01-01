# ISEKAI Companion on Linux and Windows

`portal-client` gives a portal server's services ports on `127.0.0.1`. ISEKAI
Companion gives them hosts instead: a name and an address each, on a tunnel that
only this machine has.

```
$ curl http://home.isekai.internal/
$ ssh home.isekai.internal
$ curl https://wiki.corp.example/          # the real name, so https works
```

- **It connects when something uses a service**, and disconnects when nothing has
  for five minutes. Until then it only holds the addresses.
- **An application hears what really happened.** `connect()` succeeds once the
  service itself has answered, and is refused when the service is down, not
  offered, or cannot be reached. A port on `127.0.0.1` accepts first and finds
  out afterwards.
- **Only what you list goes through.** The tunnel takes one /24 out of
  `198.18.0.0/15`, a range set aside for testing. All other traffic of this
  machine stays as it was, name lookups included.

The server is an ordinary [`portal-server`](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/portal.md),
unchanged. This is a command-line program, for Linux and Windows so far.

## The two programs

| | runs as | does |
| --- | --- | --- |
| `isekai-companion` | you | reads your hosts, connects to the servers, handles every packet |
| `companion-helper` | root, or a Windows service | opens the tunnel |

The helper has no key and opens no connection. What it set up is gone when the
tunnel is, however Companion ends.

- **On Linux** it is there for a moment: it makes the tunnel, hands it over and
  exits, and never sees a packet. The address, the route and the names all belong
  to the interface, and the kernel removes that with the last program that has it
  open.
- **On Windows** a tunnel cannot be handed over. The helper stays, as the service
  `IsekaiCompanionHelper`, and passes the packets on without looking at them. It
  makes the adapter when Companion asks for it, and removes it when Companion is
  gone. The driver is [Wintun](https://www.wintun.net), by the authors of
  WireGuard.

## 1. Get it

From the [releases](https://github.com/seera-networks/ISEKAI-link/releases), any
after v0.11.0. Each of these has `isekai-companion`, its helper and `portal-client`:

| | |
| --- | --- |
| Linux, x86-64 | `isekai-companion-ubuntu-22.04.zip`, for Ubuntu 22.04, Debian 12 (a Chromebook's Linux) and anything with as new a glibc |
| Linux, arm64 | `isekai-companion-ubuntu-22.04-arm.zip`, for Ubuntu 22.04 and anything with as new a glibc |
| Windows, x86-64 | `isekai-companion-windows.msi` |

Or [build it](#build-it-yourself).

## 2. Install it, as the administrator

### Linux

With the archive unpacked, in the directory it is in:

```sh
sudo rm -rf /usr/local/isekai-companion       # an earlier version
sudo cp -r isekai-companion-ubuntu-22.04 /usr/local/isekai-companion
cd /usr/local/isekai-companion
sudo ln -sf ../isekai-companion/isekai-companion ../isekai-companion/portal-client \
    /usr/local/bin/
sudo install -D -m 0755 bin/companion-helper /usr/local/libexec/isekai-companion-helper
sudo install -m 0644 systemd/isekai-companion-helper* /etc/systemd/system/
sudo systemctl daemon-reload
```

For a later version, do the same again, and start Companion again. The first time,
this as well:

```sh
bin/companion-helper --example-config | sudo tee /etc/isekai-companion.toml
sudoedit /etc/isekai-companion.toml
sudo systemctl enable --now isekai-companion-helper.socket
```

`/etc/isekai-companion.toml` says who may have a tunnel. Nobody may until
somebody is named:

```toml
users = ["alice"]
names = ["wiki.corp.example"]
```

To remove it all, with `isekai-companion` stopped:

```sh
sudo systemctl disable --now isekai-companion-helper.socket
sudo rm -r /usr/local/isekai-companion /usr/local/libexec/isekai-companion-helper \
    /usr/local/bin/isekai-companion /usr/local/bin/portal-client \
    /etc/systemd/system/isekai-companion-helper* /etc/isekai-companion.toml
sudo systemctl daemon-reload
```

### Windows

Open the installer, and it asks who may have a tunnel, which is you unless you
change it, and for which real host names. It runs on Windows 10 version 1809 and
Windows Server 2019, and on later ones.

**It is not signed, and Windows says so**: that it protected your PC, or that the
publisher is unknown. The release has the installer's SHA-256 beside it, to compare
with what this prints:

```powershell
(Get-FileHash isekai-companion-windows.msi).Hash
```

To install it without being asked anything, as an administrator. **Nobody may
have a tunnel unless `USERS` says who**:

```powershell
msiexec /i isekai-companion-windows.msi /qn USERS="alice,CORP\bob" HOSTNAMES="wiki.corp.example"
```

All of it is in `C:\Program Files\ISEKAI Companion`: the helper, a service that is
there from then on, and the two other programs, which are found from any terminal
opened after this. `helper.toml` in that folder has the same `users` and `names`
as above, and is read when the service starts:

```powershell
Restart-Service IsekaiCompanionHelper
```

A later version is installed over this one, and leaves `helper.toml` as it is.
Uninstall it in Windows' Settings: that removes all of it, `helper.toml` too, and
the driver unless another program uses that. What Companion keeps for each user
stays. Windows itself remembers the name of the network.

### Both

**Think about `names` before adding to it.** While the tunnel is open, a name
listed there leads into it for *every* user of this machine, with all that is
under it: `wiki.corp.example` takes `a.wiki.corp.example` as well, which then
does not exist. Whoever is in `users` decides where it leads. Names under
`isekai.internal` need no entry.

There is one tunnel to a machine. A second user is told that there is one
already.

## 3. Sign in and pair

Companion uses `portal-client`'s key, sign-in and pairings, and these are made
in the directory where they are to stay. Pair with each server:

```sh
mkdir -p ~/.config/isekai-companion && cd ~/.config/isekai-companion   # Linux
mkdir $env:LOCALAPPDATA\isekai-companion; cd $env:LOCALAPPDATA\isekai-companion   # Windows
portal-client --login
portal-client --pair ABCD-1234
```

The key and the sign-in are looked for in the directory it is started from, as
`portal-client.pem` and `portal-client-auth0.json`. `--key` names another.

## 4. Say which hosts there are

```sh
isekai-companion --example-config > companion.toml
```

(The PowerShell that comes with Windows writes UTF-16 that way, which is not
read. There, `isekai-companion --example-config | Set-Content companion.toml`.)

```toml
[host.home]                       # home.isekai.internal
server = "ep:…"
ports  = { "tcp/80" = "web", "tcp/22" = "ssh", "udp/53" = "dns" }

[host."wiki.corp.example"]        # that name itself
server = "ep:…"
ports  = { "tcp/443" = "wiki" }
```

`server` is the Endpoint ID that the server prints when it starts, and again
beside a pairing code. `ports` says which port of the host
is which service in the server's catalogue. Any other port is refused here,
without asking the server.

Two hosts may be on one server. That is also how two services get the same port.

## 5. Run it

In the same directory. **The first time, it prints the privacy policy and
exits**: read it, and if you agree, say so with `--accept-privacy-policy`. That
is recorded, and asked again only when the policy changes.

```
$ isekai-companion
198.19.83.10 home.isekai.internal
    tcp/22 ssh
    tcp/80 web
    udp/53 dns
198.19.83.11 wiki.corp.example
    tcp/443 wiki
ready
```

**A host keeps its address** from one run to the next, so it can be written down
where a name cannot be used. They are kept in
`~/.config/isekai-link/companion-addresses.json`, or on Windows in
`%APPDATA%\ISEKAI link\companion-addresses.json`. If something else on the
machine starts to use the same /24, the hosts move to another and this is said
at start.

To have it running whenever you are signed in, once it has run by hand, on Linux:

```sh
install -D -m 0644 /usr/local/isekai-companion/systemd/isekai-companion.service \
    ~/.config/systemd/user/isekai-companion.service
systemctl --user daemon-reload
systemctl --user enable --now isekai-companion
journalctl --user -u isekai-companion -f
```

## Good to know

- **Every program and every user of this machine can use the services**, as with
  a port on `127.0.0.1`. And because Companion connects when asked, a page open
  in a browser can make it connect. Give a service a password if it matters.
- **Other machines cannot.** Packets that do not come from this machine's end of
  the tunnel are dropped, even if this machine is set up as a router.
- `ping` answers while the server is connected, and does not connect to it. No
  answer does not mean that a service cannot be reached.
- There is no IPv6 in the tunnel. Asking for a host's IPv6 address gets "none",
  so programs go on with IPv4.
- `--idle-timeout` is how many seconds a connection is kept unused.
- **It sends no usage statistics unless you turn them on here**, with
  `isekai-companion --share-stats on`. What you chose in `portal-client` does not
  count. `--share-stats off`, `status` and `show`, `--stats` and `--reset-stats`
  are as [in `portal-client`](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/portal.md#what-a-run-counted),
  and the totals are Companion's own. The reports name the application as
  `portal-client`, and hold none of your hosts, services or addresses.

## When it does not work

| | |
| --- | --- |
| `reach the helper that opens the tunnel` | Linux: `systemctl status isekai-companion-helper.socket`. Windows: `Get-Service IsekaiCompanionHelper`, or `users` in its `helper.toml` does not have you |
| `the helper refused: …` | what the helper's configuration does not allow, or a tunnel that is open already. The helper's side is in `journalctl -u 'isekai-companion-helper*'`, or on Windows in `Get-WinEvent -ProviderName 'ISEKAI Companion'` |
| `what is sent to … does not go into the tunnel` | another VPN takes all traffic before this machine's own routes are looked at. Leave `198.18.0.0/15` out of it there, or turn it off |
| `this machine does not find these hosts by name` | Linux: it has no systemd-resolved, or does not use it (`/etc/resolv.conf` should lead to `/run/systemd/resolve/stub-resolv.conf`). Windows: its domain has rules of its own for names. The lines printed for the hosts file do as well |
| a browser does not find a host and `ping` does | the browser asks a name server of its own ("secure DNS"). Turn that off, or make an exception for the name |
| `connection refused` | the log says why: the server cannot be reached, or does not offer the service, or the service is down |
| a server was not reachable, and now is | after a failure it is tried again within 15 seconds, or a minute if it looked as though you had to do something |

## Build it yourself

As in [Build.md](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/Build.md),
and then:

```sh
cd rust
cargo build --release -p companion -p companion-helper -p portal-client
```

On Linux, this makes what the archive has, in `target/dist/isekai-companion`. From
there on it is [as above](#2-install-it-as-the-administrator):

```sh
../scripts/bundle-apps.sh target/release target/dist isekai-companion \
    isekai-companion portal-client companion-helper
```

On Windows, in PowerShell, this makes the installer. It needs a
[.NET SDK](https://dotnet.microsoft.com/download), 8 or later:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
..\scripts\bundle-apps.ps1 target\release target\dist companion isekai-companion portal-client companion-helper
..\scripts\fetch-wintun.ps1 target\dist\companion
..\scripts\build-msi.ps1 target\dist\companion target\dist\isekai-companion-windows.msi
```

Without a .NET SDK, leave the last of these out. A script then installs the helper
alone, as an administrator, and `uninstall.ps1`, beside it, removes it again. The
other programs are run from `target\dist\companion`:

```powershell
..\packaging\windows\install.ps1 -From target\dist\companion -User alice -HostName wiki.corp.example
$env:Path += ";$PWD\target\dist\companion"
```
