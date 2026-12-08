# Net Finder

![Net Finder: a scan fills the host list with vendors, hostnames and services, the IP conflict and ARP spoofing tabs flag a duplicate address and a laptop claiming the gateway, the DHCP, HSRP/VRRP and LLDP/CDP tabs list the infrastructure, the view switches to IPv6 and back, a JSON export is compared after a new camera joins, the settings show a value waiting for a restart, the live log and the HTTPS certificate, an admin adds an operator on the Users tab, the Backup tab exports the settings to a file sealed with a password, the Update tab shows the running version and the latest release, and dark mode closes it](docs/demo.gif)

[한국어 문서](docs/README.ko.md)

A real-time network scanner and monitoring dashboard with a built-in web UI. Net Finder discovers hosts on your local network using both IPv4 and IPv6, detects network infrastructure, and monitors for security threats - all from a single static binary.

## Features

- **IPv4 & IPv6 dual-stack support** - Scan IPv4-only, IPv6-only, or both simultaneously with the `-mode` flag
- **ARP-based host discovery** - Scans directly-attached subnets using ARP requests and passively captures ARP traffic to discover all active IPv4 hosts. Gateways (every next hop in the routing tables) are not ARPed by the scanner: their addresses come from the kernel's neighbour table, so a host that guards its gateways against ARP spoofing (arp_project) keeps accepting a gateway's further ports. The machine Net Finder runs on is listed as well, though it never answers its own probes
- **NDP-based host discovery** - Discovers IPv6 hosts via Neighbor Discovery Protocol multicast solicitations
- **Cross-subnet discovery** - For subnets outside the interface's own range, real MACs are harvested from L2-reachable secondary subnets (same broadcast domain) using a stable per-subnet synthetic identity - a genuine-vendor-OUI MAC plus a free in-subnet source IP found via RFC 5227 probes. Truly routed subnets are discovered via ordinary L3 traffic (TCP connects + ICMP echo) from the real source IP, never source-spoofed; a subnet the routing table sends through a gateway is not harvested, since ARP does not cross the router; it is probed from the start of a scan beside the ARP scan, trying the probe ports of an address at once, and its hosts are listed every 2 seconds as they answer rather than once every routed subnet has been probed. Without `-s`, the subnets scanned are the interface's own, those whose addresses appear in ARP on the link (at start and later), and the networks the routing table sends through a gateway on the interface; default routes, host routes (/31, /32) and networks wider than /16 are left out. A subnet seen in ARP after the start is learned only from a private sender (10/8, 172.16/12, 192.168/16), at most 4 every 5 seconds and 64 in all (IPv6 prefixes seen in NDP likewise, from any global address), and at most 256 new hosts are listed every 5 seconds, so forged ARP or NDP cannot make it scan without end. Given `-s`, only its subnets are scanned
- **IP conflict detection** - Identifies multiple MAC addresses claiming the same IP (both IPv4 and IPv6) and classifies them: genuine collisions are flagged, while systematic VIP / NIC-bond / SDN patterns (a MAC shared across IPs, such as the second NIC of a machine that also answers at an address of its own, a repeated vendor pair, OpenStack overlays, all-local MACs) are labelled *likely VIP/bond* and kept out of the alert stream
- **DHCP/DHCPv6 server detection** - Discovers DHCP and DHCPv6 servers on the network and reports offered IPs, subnet masks, routers, and DNS servers
- **Hostname resolution** - Resolves hostnames via DNS PTR, NetBIOS, mDNS, the NTLM answer of SMB (445) and RDP (3389) - the computer name Windows and Samba give before any account is asked for, which reaches across a router where NetBIOS does not - TLS certificates (port 443, and for a host none of these name, any TLS port the service scan finds), SMTP banners, and passive LLDP/CDP cross-reference. The names of a certificate a server makes up when it has none of its own (Traefik's random `*.traefik.default`, ingress-nginx's `ingress.local`) are not taken. In IPv6-only mode, uses internal ARP to share hostnames via MAC address matching
- **Service detection** - After the initial scan, a background SYN scan sweeps all 65535 TCP ports on every host except the gateways and the machine Net Finder runs on, over IPv4 and IPv6 alike, sending from a raw socket and reading the replies off AF_PACKET so no port costs a connection timeout. Each open port is first listened to: a server that greets on connect (SSH, FTP, SMTP, POP3, IMAP, VNC, MySQL) is told by its greeting and sent nothing. A silent one is asked in the protocol its port number suggests (RDP on 3389, SMB on 445, the NetBIOS session service on 139), so these servers get no stray TLS or HTTP request to log as an error; when that protocol does not answer, the port serves something else and the probes below go on. Open ports are probed for HTTP/HTTPS (identified via HTML titles, `X-*-Version`/`Server` headers, JSON API responses, following redirects up to 3 hops) and for common databases (MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Memcached, MSSQL, Oracle). Hosts that turn up after the initial scan (passive ARP/NDP, the sweep of a newly seen subnet) are scanned the same way a few seconds after they appear, and so is an address that has passed to another device. A host showing more than 256 open ports (a SYN proxy answers every port) has only the well-known ones probed. Results are displayed incrementally with real-time progress tracking
- **Scan exclusion list** - Addresses, IPv4 and IPv6 subnets, MACs and vendor prefixes no probe is aimed at, set in the settings and in effect at once; such hosts are still listed, marked (see [Scan exclusion list](#scan-exclusion-list))
- **OUI vendor lookup** - Maps MAC addresses to hardware vendors using the IEEE OUI database
- **Network protocol listeners**
  - **HSRP** (Hot Standby Router Protocol) - Detects Cisco HSRP v1/v2 advertisements
  - **VRRP** (Virtual Router Redundancy Protocol) - Captures VRRP advertisements
  - **LLDP** (Link Layer Discovery Protocol) - Discovers neighboring switches and network devices
  - **CDP** (Cisco Discovery Protocol) - Discovers Cisco devices and their details
- **Security monitoring**
  - **ARP spoofing detection** - Continuously monitors ARP traffic against the MACs listed for each host, with critical alerts for gateway spoofing. When an address moves to another device (a new DHCP lease, a laptop going from Wi-Fi to cable), the change is reported once and opens a conflict; once the re-check sees only the new MAC answering, the conflict is resolved and the host is listed with the new MAC. A gateway keeps its MAC, so a spoofed gateway goes on being reported
  - **NDP spoofing detection** - Monitors IPv6 NDP traffic for suspicious neighbor advertisements. When an address moves to another device, the change is reported once; once the re-check sees only the new MAC answering, the alert is cleared and the host is listed with the new MAC. A gateway keeps its MAC, so a spoofed gateway goes on being reported
  - **DNS spoofing detection** - Compares responses from multiple DNS servers to detect mismatches and suspiciously fast responses
- **Email alerts** - Configurable per-subnet email alerts with separate IPv4/IPv6 event selection, encrypted config storage (AES-256-GCM)
- **Web dashboard** - Single-page web UI with real-time scan progress, host lists, conflict alerts, protocol information, and multi-language support (English, Korean, Japanese, Chinese)
- **Settings screen** - Settings in the header menu opens tabs for the General options (the command-line values below), logs, email alerts, HTTPS, your own account, the users, the settings backup, updates and a service tab that restarts Net Finder in place; values waiting for a restart are listed above the tabs. Each role sees only the tabs it may use
- **HTTPS** - The web UI is served over HTTPS by default with a self-signed certificate made on first start; `http://` on the same port redirects to it. The certificate can be renewed or replaced with your own from the settings screen without a restart
- **Login** - The web UI and API need a login. Several users, each an admin, operator or viewer (see [Users and roles](#users-and-roles)); on first start a random initial password is written to a file only root can read, and the first login with it sets up the first administrator. Sessions use an HttpOnly cookie plus a CSRF token, and failed logins are rate-limited
- **One database** - Users, settings, email alert rules and the HTTPS certificate are kept in one SQLite file, the secrets in it encrypted with a key file of its own (see [Stored data](#stored-data)). The settings and the alert rules can be exported to a password-protected file and imported on another machine
- **Updates** - The Update tab checks GitHub for a newer release on a timer and shows its release notes; where Net Finder runs as the systemd service registered with `-install`, it installs a signed release and restarts the service (see [Update](#update))
- **Export and compare** - Export / Compare in the header menu opens a page of its own, from the dashboard or the settings screen. Export JSON saves every list (hosts, conflicts, DHCP, HSRP/VRRP, LLDP/CDP, security alerts) to one file; for CSV you pick one list, whatever tab is open, and hosts and IP conflicts follow the dashboard's IPv4/IPv6 view, subnet checkboxes and search. Drag a JSON export onto the compare box (or click it to choose the file) and the page lists what changed since: new and vanished hosts, MAC changes on the same IP, hostname/vendor/service changes, and new and resolved IP conflicts. Nothing is stored on the server

## Requirements

- Linux
- Go 1.27+
- Root privileges (required for raw packet capture)

No external C libraries are needed. Net Finder uses Linux AF_PACKET raw sockets directly, producing a fully static binary with no runtime dependencies.

The `nft` command is used once at startup, to keep the port scan's own traffic out of connection tracking (see [How It Works](#how-it-works)). It is optional: if `nft` is missing or the process lacks `NET_ADMIN`, Net Finder logs a warning and keeps scanning, with the SYN rate lowered so the scan's conntrack entries stay within a quarter of `nf_conntrack_max` (for example 546 packets/sec at the common 262144).

## Build

```bash
make build
```

`CGO_ENABLED=0` is set by default in the Makefile, producing a fully static binary.

Other targets:

```bash
make clean       # Remove the binary and the release files
make deps        # Download and tidy Go modules
make update      # Upgrade Go modules to their latest versions
make fmt         # Format source code
make vet         # Run go vet
```

## Install

```bash
make install    # Install to /usr/local/bin
make uninstall  # Remove from /usr/local/bin
```

### Run as a systemd service

```bash
sudo ./net-finder -install [flags]
```

`-install` puts the executable at `/usr/local/bin/net-finder` (another absolute path with `-bin`), writes the systemd unit `/lib/systemd/system/net-finder.service`, enables it and starts it. It takes the latest release from GitHub when its signature and checksum check out, and the running executable otherwise. The other flags given beside `-install` go into the unit, for example `sudo ./net-finder -install -i eth0`. The service runs as root with `HOME=/root`, so it keeps its database in `/root/.config/net-finder`. Running `-install` again replaces the executable and the unit and restarts the service; an install that would leave a service registered at another executable behind is refused. Only this service can install updates from the [Update](#update) tab.

## Docker

```bash
make docker-build   # Build Docker image (alpine-based)
make docker-push    # Build and push to Docker Hub
make docker-run     # Run container (--network host, NET_RAW/NET_ADMIN, ./config mounted)
make docker-up      # Start with docker compose (detached)
make docker-down    # Stop docker compose
```

Or run directly with Docker:

```bash
docker build -t net-finder .
docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/config:/root/.config/net-finder" -v /etc/machine-id:/etc/machine-id:ro \
  net-finder
```

`--network host` is required for raw packet capture on the host network. The `./config` mount keeps the database and its key file across runs (see [Stored data](#stored-data)), and the initial password appears in it as `./config/initial-password`. `/etc/machine-id` is needed only at the first start after an upgrade from 4.x, to move the alert rules and the HTTPS key that 4.x encrypted with it (see [Upgrading from 4.x](#upgrading-from-4x)). Pass flags after the image name:

```bash
docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/config:/root/.config/net-finder" -v /etc/machine-id:/etc/machine-id:ro \
  net-finder -i eth0 -p 8080
```

## Usage

```bash
sudo ./net-finder [options]
```

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-i` | (auto-detect) | Network interface to use |
| `-s` | (auto-discover) | Subnets to scan (comma-separated CIDR, e.g. `192.168.1.0/24,10.0.0.0/24`) |
| `-p` | `9090` | Web dashboard port (1-65535) |
| `-auto` | `true` | Start scanning automatically on launch |
| `-mode` | `both` | IP version mode: `ipv4`, `ipv6`, or `both` |
| `-arp-rate` | `10` | Max ARP packets/sec (kept low to stay under Dynamic ARP Inspection thresholds), 1-1000 |
| `-probe-rate` | `100` | Max routed L3 liveness probes/sec, 1-10000 |
| `-syn-rate` | `20000` | SYN-scan send rate (packets/sec) for the background service scan, 1-100000 |
| `-portscan-rate` | `500` | Ceiling for the latency-adaptive connect-scan rate (conns/sec), used when the interface has no address of the family being scanned, 1-10000 |
| `-https` | `true` | Serve the web UI over HTTPS; `-https=false` serves plain HTTP |
| `-reset-password` | | Write a new initial password file to set up an administrator (the other users are kept) and exit |
| `-install` | | Install Net Finder as the systemd service and start it; the other flags given go into the unit (see [Run as a systemd service](#run-as-a-systemd-service)) |
| `-bin` | `/usr/local/bin/net-finder` | With `-install`, where the executable goes |

The same values (all but `-reset-password`, `-install` and `-bin`) can be changed in the web UI's settings (`-https` in the HTTPS tab), which saves them in the database (see [Stored data](#stored-data)). A flag given on the command line wins over the stored value, and the settings screen shows that value as locked. Values saved from the settings screen take effect on the next restart, which the settings screen can do in place.

### Examples

```bash
# Auto-detect interface and subnet, open dashboard on port 9090
sudo ./net-finder

# Specify interface and subnet
sudo ./net-finder -i eth0 -s 192.168.1.0/24

# Scan multiple subnets on a custom port
sudo ./net-finder -s 192.168.1.0/24,10.0.0.0/24 -p 8080

# IPv6-only scan
sudo ./net-finder -mode ipv6

# IPv4-only scan
sudo ./net-finder -mode ipv4

# Start without auto-scan (manual trigger from the web UI)
sudo ./net-finder -auto=false

# Serve the web UI over plain HTTP
sudo ./net-finder -https=false
```

The web dashboard opens automatically at `https://localhost:9090` (or your chosen port). The browser warns about the self-signed certificate on the first visit; see [HTTPS](#https).

### First login

1. On the first start Net Finder writes a random password to `~/.config/net-finder/initial-password` (mode 0600; for root that is `/root/.config/net-finder/`). With `docker compose` the file appears as `./config/initial-password`. The log names the file but never prints the password.
2. Open the dashboard (`https://<host>:9090`; `http://` redirects there), accept the browser's warning about the self-signed certificate (see [HTTPS](#https)), leave the username empty and log in with that password.
3. Choose the username and password of the first administrator (at least 8 characters and at most 72 bytes). The initial password stops working and its file is deleted.

Change your own username or password in the Account tab of the settings screen. If you forget the password, an admin can set a new one in the Users tab. If no admin can log in, stop Net Finder, run `sudo ./net-finder -reset-password` (with docker: `docker compose run --rm net-finder -reset-password`) and start it again. The users are kept, and a new initial password is written as in step 1. Log in with it, leaving the username empty, and choose an administrator's username and password: a new name adds an admin, and an existing name gets the new password and the admin role.

A session ends after 12 hours without use and after 7 days at most; restarting Net Finder ends every session. After 5 failed logins an address is locked out for 1 minute, doubling with each further failure up to 15 minutes. Past 20 failures in 15 minutes from all addresses together, each login attempt is slowed down by a second; a right password still gets in.

### Users and roles

Net Finder keeps up to 100 users, each with one role:

| Role | May |
|------|-----|
| Admin | Everything, including the settings, logs, HTTPS, restarting, the users, the [settings export and import](#settings-export-and-import) and the [updates](#update) |
| Operator | What a viewer may, and also start and stop scans, switch the IP mode the scan runs in, and manage the email alert rules |
| Viewer | Read the scan results only. Switching the dashboard between IPv4 and IPv6 changes only the view in that user's own browser |

- Every user changes their own username and password in the Account tab of the settings screen.
- Admins manage the users in the Users tab: add a user, change a role, set a new password, delete a user. Each change asks for the admin's current password and is logged with who made it.
- The last admin cannot be deleted or given another role.
- When a user is changed or deleted, that user's sessions end.
- Passwords are at least 8 characters and at most 72 bytes (bcrypt reads no further).
- The settings screen shows each role only the tabs it may use (a viewer sees Account, an operator also the email alerts), and the server answers 403 to a request the role may not make.

### Scan exclusion list

The General tab of the settings (admins) holds a list of what no probe is aimed at, one rule a line, with anything after `#` a note:

```
192.0.2.10            # an IPv4 address
192.0.2.64/28         # an IPv4 subnet
2001:db8:1::/64       # an IPv6 prefix
fd00::25              # an IPv6 address
aa:bb:cc:dd:ee:ff     # a MAC
aa:bb:cc              # a vendor prefix (the first 3 bytes of a MAC)
```

- Nothing it covers gets an ARP request (scan, re-check, ICMP fallback, harvest), an L3 probe, a SYN or connect port scan, or a name or service query (PTR, NetBIOS, mDNS, SMB, RDP, TLS, SMTP, HTTP, databases), nor is a DNS server it covers asked in the DNS spoofing check. Each send checks the list, so a change reaches a scan that is running; the list takes effect on save, without a restart, and goes into a settings export.
- A host it covers stays listed as it was found before it was excluded (address, MAC, name), marked Scan excluded, through later scans and a new scan, for as long as its subnet is scanned; one never found before is listed once it shows itself (its own ARP or NDP). No name is asked of it either; with no name from before, its name column reads Scan excluded host. IP conflict and ARP/NDP spoofing detection go on for it.
- A MAC or vendor rule covers an address once that address has answered from the MAC, so each scan sends one ARP request to it first; list the address too to avoid that. Hosts behind a router have no MAC to match. The IPv6 NDP sweep is one multicast to all nodes and cannot leave a host out.
- At most 1024 rules; a line that is none of these is refused with its line number.

### Logs

Log lines go to stderr as before, now with a level: `2026/12/06 11:52:16 [INFO] Mode: both`. The Logs tab of the settings screen shows the last 2000 lines, which are kept in memory (filter by level, search, refresh every 5 seconds, download), and holds the log settings, saved in the database with the other settings:

| Setting | Default | Description |
|---------|---------|-------------|
| Level | `info` | `debug`, `info`, `warn` or `error`. Applies as soon as it is saved. Web requests are logged at `debug`, so the default level leaves them out; the dashboard's own polling (`/api/status`, `/api/hosts`, `/api/logs`) is never logged |
| File | off | Also write the log to a file. This and the settings below take effect on the next restart |
| Path | `~/.config/net-finder/logs/net-finder.log` | `./config/logs/net-finder.log` with `docker compose`. Another absolute path can be set outside the system folders (/etc, /usr, /proc and the like); a new file's name must end in `.log`, and an existing file must be a Net Finder log |
| Max size | 100 MB | When the file would grow past this, it is renamed `net-finder-<time>.log` and a new one is started |
| Old files to keep | 5 | 0 keeps all of them |
| Days to keep old files | 30 | 0 keeps them however old they are |
| Compress | on | Rotated files are gzipped |

The log file is created with mode 0600 and its folder with mode 0700.

### HTTPS

The web UI is served over HTTPS by default, so the password and the session cookie never cross the network in the clear.

- On the first start Net Finder makes a self-signed certificate (ECDSA P-256, valid 825 days) for `localhost`, the host name and the machine's addresses, and keeps it in the database. The private key is encrypted there with the key file, as the SMTP passwords are (see [Stored data](#stored-data)). The log prints its SHA-256 fingerprint.
- The key file keeps the private key unreadable when the database, or a backup of it, is copied without the key file; it does not keep it from root on the same machine, who can read the key file as well. When the key file is lost or replaced, the private key can no longer be decrypted: a new self-signed certificate is made at start, and a certificate you installed has to be installed again.
- A certificate that 4.x kept in `tls/` is moved into the database at the first start (see [Upgrading from 4.x](#upgrading-from-4x)).
- Because the certificate is self-signed, the browser warns on the first visit. Check that the fingerprint matches the one in the log or the HTTPS tab, then continue. The certificate is limited by name constraints to this machine's own names and addresses, so trusting it in the browser or the OS cannot make it vouch for any other site.
- `http://` addresses keep working: plain HTTP to the same port is answered with a 307 redirect to `https://` on that port, for host names and addresses the certificate covers.
- The HTTPS tab of the settings screen shows the certificate (subject, issuer, names, validity, days left), makes a new self-signed one, or replaces it with your own certificate chain and private key in PEM (the server certificate first). An encrypted key is accepted with its passphrase in two forms: PKCS#8 `ENCRYPTED PRIVATE KEY` with PBES2 (PBKDF2 and AES-CBC, as `openssl genpkey ... -aes256` and `openssl pkcs8 -topk8 -v2 aes-256-cbc` write it), and the older `Proc-Type: 4,ENCRYPTED` form (`openssl ec -aes256`, `openssl rsa -aes256`). The passphrase only decrypts the key, which is then stored in the database as above; the passphrase is not stored or logged. Renewing and replacing apply to new connections at once, without a restart, and need the current password. A certificate saved while HTTPS is off is used once HTTPS is on.
- A stored certificate that is missing, unreadable, expired, does not match its key or whose key cannot be decrypted is replaced with a new self-signed one at start, and the log says why. If no certificate can be prepared, Net Finder stops instead of falling back to plain HTTP; start it with `-https=false` to serve plain HTTP.
- `Strict-Transport-Security` (30 days) is sent only with a certificate issued by a CA, never with the self-signed one.
- To turn HTTPS off, untick it in the HTTPS tab (this needs the current password) and restart, or start Net Finder with `-https=false`, which also locks the setting in the HTTPS tab. The restart button opens the page again on the new scheme.

### Stored data

Users, settings, email alert rules and the HTTPS certificate are kept in one SQLite database, `~/.config/net-finder/net-finder.db` (`./config/net-finder.db` with `docker compose`), mode 0600. The secrets in it, the SMTP passwords and the certificate's private key, are encrypted with AES-256-GCM under a random key in `~/.config/net-finder/keys/net-finder.key` (mode 0600, folder 0700), made at the first start. A key file that others can read is refused, and Net Finder does not start until it is made 0600.

- A copy of the database alone does not give away the SMTP passwords or the private key. Back up the key file together with the database.
- If the key file is lost, a new one is made at the next start: the SMTP passwords have to be entered again, and a new self-signed certificate is made (a certificate you installed has to be installed again).
- `/etc/machine-id` is no longer used for encryption. It is read only to move what 4.x encrypted with it.

### Upgrading from 4.x

At the first start of 5.0.0 the files 4.x kept in the config folder are moved into the database once. They are left in place, never changed or removed:

| File | Moved into the database as |
|------|----------------------------|
| `account.json` | An admin. Its password still works, and is hashed again with bcrypt at the first login |
| `settings.json` | The settings |
| `alerts.dat` | The email alert rules. The file is decrypted with `/etc/machine-id`, so keep that mount for the first start in docker. If it does not decrypt, a warning is logged and the rules have to be entered again |
| `tls/cert.pem` with `tls/key.enc` or `tls/key.pem` | The HTTPS certificate. `key.enc` is decrypted with `/etc/machine-id` as well; if it does not decrypt, a new self-signed certificate is made |

After the move these files are no longer read and can be removed by hand (`tls/key.pem`, where there is one, holds the private key unencrypted). Going back to 4.x reads the old files again; changes made since are not there.

### Settings export and import

In the Backup tab of the settings screen, admins can export the settings and the email alert rules, SMTP passwords included, as a file encrypted with a password they choose, at least 8 characters (saved as `net-finder-settings-<date>-<time>.nfsettings`), and import that file on another machine by choosing it or dropping it on the tab. After an import the tab lists the settings it changed and the ones it skipped, and offers a restart when a changed setting needs one. The file is encrypted with scrypt (N=2^15, r=8, p=1) and AES-256-GCM in the format of [tunnel-manager](https://github.com/jollaman999/tunnel-manager), and starts with `nfpwenc:v1:`. Both export and import ask for the account password again.

- Import replaces the email alert rules with those in the file and applies the settings, except those set on the command line and a network interface this machine does not have. Those are reported as skipped.
- Users and the HTTPS certificate are not in the file.
- See `/api/export/settings` and `/api/import/settings` under [API Endpoints](#api-endpoints).

### Update

The Update tab of the settings screen (admins only) shows the version running, the latest release of [jollaman999/net-finder](https://github.com/jollaman999/net-finder/releases) on GitHub, when that was last checked and whether the release is newer, up to date or not comparable, or that the check failed. A failed check is said as a failure, not as "up to date". Only tags of three numbers (`v5.0.1`, `5.0.1`) are compared; any other tag is shown as not comparable and is never installed.

**Checking.** The check reads the latest release and the list of the 30 newest releases from the GitHub API, without credentials, with a 30-second limit; nothing is downloaded. It runs on a timer, not when the tab opens; Check now runs it at once. The tab holds the settings, saved in the database and applied as soon as they are saved:

| Setting | Default | Description |
|---------|---------|-------------|
| Check for a newer release | on | Turns the timer off or on |
| Check every (hours) | 24 | 1 to 8760 |
| Install a newer release without asking | off | See below |

The time and the result of every check, Check now or the timer, failed or not, are kept in `update-check.last` in the config folder. After a restart the tab shows that result again (compared again with the version now running), and the interval is counted from that time, so a restart neither checks at once nor starts the interval over. Without the file the first check comes one interval after the start.

**Release notes.** Under the versions the tab shows the notes of every release after the running one up to the latest, newest first with the newest open, or the notes of the running release where it is the latest. They are shown in English as the release was written, with their Markdown drawn: headings, lists and the lists under an item, code blocks, tables, rules, **bold**, `code` and links. Only http and https addresses become links, and nothing in the notes is read as HTML. Each release links to its page on GitHub. Drafts and prereleases are left out, and the notes of one release are cut after 32 KiB.

**Docker.** In a container the tab checks and shows the notes but cannot install: update by pulling the new image and recreating the container.

**Installing.** The Install button appears only where the last check found a newer release and this process is the main process of the systemd service registered with `-install` (as root, with its data in `/root/.config/net-finder`, from the executable the unit starts; a copy started by hand does not count). Elsewhere the tab says why. Install asks for your account password again. Net Finder then runs itself with `-install` and the arguments the unit starts it with, as a separate transient systemd unit, which downloads the release binary for this machine (`net-finder-linux-amd64` or `net-finder-linux-arm64`), checks the ed25519 signature of `SHA256SUMS` (`SHA256SUMS.sig`) against the release key built into Net Finder, checks that the first line of `SHA256SUMS`, `# net-finder vX.Y.Z`, names the release tag, checks the binary's SHA-256, stops the service, puts the binary in place and starts the service again. The restart ends every session; the page waits up to 3 minutes and then asks you to log in, after which the tab says whether the version changed. An update installs a release or nothing: where the release cannot be used, nothing is stopped or replaced. A development build (`-tags dev`) skips the signature check and the tab says so beside the version.

- Only one install runs at a time: it holds `install.lock` in the config folder, and a second press, the timer or a `-install` typed at a terminal is refused while it is held.
- An install started from the tab that fails writes why into `update-install.problem` in the config folder, and the tab shows it until the next install starts, also after a restart. The install's own report is in the system journal.

**Install without asking.** Off by default. When on, a newer release that the timer finds is installed and the service restarted without anyone pressing Install, whenever the release comes out. Turning it on asks for your account password. It acts only on a check the timer has just made and only where the Install button would appear. A [settings file](#settings-export-and-import) exported with it on turns it on where the file is imported.

## How It Works

1. **OUI database load** - Downloads and caches the IEEE OUI vendor database
2. **Parallel scanning** - Runs all discovery phases concurrently (based on `-mode`):
   - ARP scan across attached IPv4 subnets, MAC harvest / L3 probes across remote subnets, and/or NDP scan across IPv6 subnets, followed by hostname resolution
   - DHCP/DHCPv6 server detection, followed by DNS spoofing checks
   - Protocol listeners for HSRP, VRRP, LLDP, and CDP (30-second capture windows)
3. **Background monitoring** - After the initial scan completes, continuously listens for:
   - New HSRP/VRRP/LLDP/CDP advertisements
   - ARP traffic anomalies indicating potential spoofing (IPv4)
   - NDP traffic anomalies indicating potential spoofing (IPv6)
   - Newly-appeared subnets and hosts, folded in automatically (rate-limited)
4. **Background service scan** - SYN scan of all 65535 TCP ports on each host, IPv4 hosts first and then IPv6, probing the open ports for HTTP/HTTPS and database services. Hosts found later are added to it as they appear. Results update incrementally in the web UI. If the interface has no address of the family being scanned, that family falls back to a latency-adaptive connect scan, which covers the same ports but has to wait on each one

Packet capture uses Linux `AF_PACKET` raw sockets with kernel-level BPF filters, bypassing the need for libpcap. Packet parsing is handled by `gopacket/layers` (pure Go).

The SYN scan sends from a raw socket, so the kernel would otherwise create a connection-tracking entry per probe and a full sweep would fill the conntrack table, at which point unrelated traffic on the machine starts getting dropped. To avoid that, Net Finder installs an nftables table at startup that marks its own scan source port `notrack`. Each run has its own table, `net_finder_notrack_<port>`, removed on exit; a table left by a killed run is cleared by the next start once nothing holds its port. Nothing else on the machine is affected, and the scan itself needs no tracking because it reads its replies from AF_PACKET rather than through the socket layer.

## API Endpoints

Every endpoint except `/api/login` and `/api/session` needs a logged-in session (the `nf_session` cookie) whose role may use it (see [Users and roles](#users-and-roles)); otherwise the answer is 403. A session opened with the initial password may only use `/api/setup` and `/api/logout`. Requests other than GET must also send the session's CSRF token, returned by `/api/login`, in an `X-CSRF-Token` header.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/login` | POST | Log in with `username` and `password`; sets the session cookie and returns the CSRF token |
| `/api/session` | GET | Whether this browser is logged in, as whom and with which `role`, and whether the first setup is still pending |
| `/api/setup` | POST | Set up an administrator with `username` and `password` (setup session only): a new user, or a new password and the admin role for an existing name |
| `/api/account` | PUT | Change your own username and password with `{current, username, password}` |
| `/api/logout` | POST | End the session |
| `/api/status` | GET | Scan status and progress |
| `/api/scan/start` | POST | Start a new scan |
| `/api/scan/stop` | POST | Stop the current scan |
| `/api/hosts` | GET | Discovered hosts |
| `/api/conflicts` | GET | IP address conflicts |
| `/api/dhcp` | GET | Detected DHCP servers |
| `/api/dhcpv6` | GET | Detected DHCPv6 servers |
| `/api/hsrp` | GET | HSRP advertisements |
| `/api/vrrp` | GET | VRRP advertisements |
| `/api/lldp` | GET | LLDP neighbors |
| `/api/cdp` | GET | CDP neighbors |
| `/api/hostnames` | GET | Resolved hostnames |
| `/api/security/arp` | GET | ARP spoofing alerts |
| `/api/security/ndp` | GET | NDP spoofing alerts |
| `/api/security/dns` | GET | DNS spoofing alerts |
| `/api/mode` | GET/PUT | Current IP version mode; PUT `{mode}` switches it and restarts the scan |
| `/api/version` | GET | The running version: `{version}` |
| `/api/interfaces` | GET | Available network interfaces |
| `/api/settings` | GET/PUT | Saved settings, the values running now, the fields locked by command-line flags and the saved values waiting for a restart; PUT changes only the fields it sends, and turning `https.enabled` off or `update.autoInstall` on also needs `currentPassword` (a wrong one is 403 with `code: "bad_credentials"`) |
| `/api/restart` | GET/POST | POST restarts Net Finder in place (same binary, arguments and environment) so saved settings take effect |
| `/api/logs` | GET | The last log lines kept in memory: `?lines=N` (default 200, at most 2000) returns `{lines: [{time, level, message}], max, file: {enabled, path, size}}` |
| `/api/logs/download` | GET | The current log file as a `text/plain` attachment, or the lines kept in memory when no file is written |
| `/api/certificate` | GET | The HTTPS certificate in use: `{fingerprintSha256, subject, issuer, selfSigned, hosts, notBefore, notAfter, daysRemaining, certPem, httpsEnabled, httpsRunning}`. The private key is never returned |
| `/api/certificate` | PUT | Replace the certificate with `{certPem, keyPem, keyPassphrase, currentPassword}`; returns `{certificate, previousFingerprintSha256, warning, httpsRunning}` |
| `/api/certificate/renew` | POST | Make a new self-signed certificate with `{currentPassword}`; returns `{certificate, previousFingerprintSha256, httpsRunning}` |
| `/api/alerts` | GET/POST/PUT/DELETE | Manage email alert configurations |
| `/api/alerts/test` | POST | Send a test alert email |
| `/api/users` | GET | The users: `[{username, role, self}]`, `self` marking your own |
| `/api/users` | POST | Add a user with `{current, username, password, role}` |
| `/api/users` | PUT | Change a user's role, set a new password, or both, with `{current, username, role, password}`; leave out what stays |
| `/api/users` | DELETE | Delete a user with `{current, username}` |
| `/api/export/settings` | POST | Export the settings and the email alert rules with `{password, accountPassword}`; returns `{kind, file, exportedAt, alerts}`, `file` being the encrypted text |
| `/api/import/settings` | POST | Import a file with `{password, file, accountPassword}`; returns `{status, changes, skipped, alerts, restartRequired, exportedAt, exportedBy}` |
| `/api/update` | GET | What the last check found: `{version, devBuild, latest, newer, comparable, checkedAt, problem, notes: [{tag, publishedAt, body, url}], installable, installProblem, installRunning}`; `checkedAt` is null before the first check |
| `/api/update/check` | POST | Check now; returns the same as `GET /api/update`, or 502 with `code: "check_failed"` and the reason |
| `/api/update/install` | POST | Install the newer release with `{accountPassword}`; returns the same as `GET /api/update` once the install has started (it ends by restarting the service) |

`/api/users` is for admins only; `current` is the admin's own password. It answers 400 for a bad value, 403 with `code: "bad_credentials"` for a wrong current password, 404 for a user that does not exist, and 409 for a name already taken or a change that would leave no admin. In the export and import, `password` is the file's password and `accountPassword` is your own account password.

`/api/update/install` answers 409 with `code` `not_installable` (not the registered service), `nothing_newer` (the last check found no newer release) or `install_running`, 400 with `code: "reauth_required"` without `accountPassword`, 403 with `code: "bad_credentials"` for a wrong one, 429 after too many wrong ones, and 500 with `code: "install_failed"` when the install could not be started.

## Releasing

For maintainers: tag the commit `vX.Y.Z` and run `make release` in a clean working tree. It builds `net-finder-linux-amd64` and `net-finder-linux-arm64` with CGO off and `-X main.version=vX.Y.Z`, writes `SHA256SUMS` with `# net-finder vX.Y.Z` as its first line and signs it into `SHA256SUMS.sig` with `tools/releasesign`, using the ed25519 private key (PKCS#8 PEM) named by `RELEASE_SIGNING_KEY`. A key other than the one Net Finder checks against is refused, and so is a development build (`-tags dev`, also through `GOFLAGS`). Upload the four files to the GitHub release of that tag; updates take nothing else.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
