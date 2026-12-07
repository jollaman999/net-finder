# Net Finder

![Net Finder: a scan fills the host list with vendors, hostnames and services, the IP conflict and ARP spoofing tabs flag a duplicate address and a laptop claiming the gateway, the DHCP, HSRP/VRRP and LLDP/CDP tabs list the infrastructure, the view switches to IPv6 and back, a JSON export is compared after a new camera joins, the settings show a value waiting for a restart, the live log and the HTTPS certificate, and dark mode closes it](docs/demo.gif)

[한국어 문서](docs/README.ko.md)

A real-time network scanner and monitoring dashboard with a built-in web UI. Net Finder discovers hosts on your local network using both IPv4 and IPv6, detects network infrastructure, and monitors for security threats - all from a single static binary.

## Features

- **IPv4 & IPv6 dual-stack support** - Scan IPv4-only, IPv6-only, or both simultaneously with the `-mode` flag
- **ARP-based host discovery** - Scans directly-attached subnets using ARP requests and passively captures ARP traffic to discover all active IPv4 hosts. Gateways (every next hop in the routing tables) are not ARPed by the scanner: their addresses come from the kernel's neighbour table, so a host that guards its gateways against ARP spoofing (arp_project) keeps accepting a gateway's further ports. The machine Net Finder runs on is listed as well, though it never answers its own probes
- **NDP-based host discovery** - Discovers IPv6 hosts via Neighbor Discovery Protocol multicast solicitations
- **Cross-subnet discovery** - For subnets outside the interface's own range, real MACs are harvested from L2-reachable secondary subnets (same broadcast domain) using a stable per-subnet synthetic identity - a genuine-vendor-OUI MAC plus a free in-subnet source IP found via RFC 5227 probes. Truly routed subnets are discovered via ordinary L3 traffic (TCP connects + ICMP echo) from the real source IP, never source-spoofed. Without `-s`, the subnets scanned are the interface's own, those whose addresses appear in ARP on the link (at start and later), and the networks the routing table sends through a gateway on the interface; default routes, host routes (/31, /32) and networks wider than /16 are left out. A subnet seen in ARP after the start is learned only from a private sender (10/8, 172.16/12, 192.168/16), at most 4 every 5 seconds and 64 in all (IPv6 prefixes seen in NDP likewise, from any global address), and at most 256 new hosts are listed every 5 seconds, so forged ARP or NDP cannot make it scan without end. Given `-s`, only its subnets are scanned
- **IP conflict detection** - Identifies multiple MAC addresses claiming the same IP (both IPv4 and IPv6) and classifies them: genuine collisions are flagged, while systematic VIP / NIC-bond / SDN patterns (a MAC shared across IPs, such as the second NIC of a machine that also answers at an address of its own, a repeated vendor pair, OpenStack overlays, all-local MACs) are labelled *likely VIP/bond* and kept out of the alert stream
- **DHCP/DHCPv6 server detection** - Discovers DHCP and DHCPv6 servers on the network and reports offered IPs, subnet masks, routers, and DNS servers
- **Hostname resolution** - Resolves hostnames via DNS PTR, NetBIOS, mDNS, TLS certificates, SMTP banners, and passive LLDP/CDP cross-reference. In IPv6-only mode, uses internal ARP to share hostnames via MAC address matching
- **Service detection** - After the initial scan, a background SYN scan sweeps all 65535 TCP ports on every host except the gateways and the machine Net Finder runs on, over IPv4 and IPv6 alike, sending from a raw socket and reading the replies off AF_PACKET so no port costs a connection timeout. Open ports are probed for HTTP/HTTPS (identified via HTML titles, `X-*-Version`/`Server` headers, JSON API responses, following redirects up to 3 hops) and for common databases (MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Memcached, MSSQL, Oracle). Hosts that turn up after the initial scan (passive ARP/NDP, the sweep of a newly seen subnet) are scanned the same way a few seconds after they appear, and so is an address that has passed to another device. A host showing more than 256 open ports (a SYN proxy answers every port) has only the well-known ones probed. Results are displayed incrementally with real-time progress tracking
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
- **Settings screen** - Settings in the header menu opens tabs for the General options (the command-line values below), logs, email alerts, HTTPS, the account and a service tab that restarts Net Finder in place; values waiting for a restart are listed above the tabs
- **HTTPS** - The web UI is served over HTTPS by default with a self-signed certificate made on first start; `http://` on the same port redirects to it. The certificate can be renewed or replaced with your own from the settings screen without a restart
- **Login** - The web UI and API need a login. One account; on first start a random initial password is written to a file only root can read, and the first login with it sets the real username and password. Sessions use an HttpOnly cookie plus a CSRF token, and failed logins are rate-limited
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
make clean       # Remove the binary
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

`--network host` is required for raw packet capture on the host network. The `./config` mount keeps the account, the HTTPS certificate and the settings across runs, and the initial password appears in it as `./config/initial-password`; `/etc/machine-id` is what the stored private key and alert settings are encrypted with. Pass flags after the image name:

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
| `-p` | `9090` | Web dashboard port |
| `-auto` | `true` | Start scanning automatically on launch |
| `-mode` | `both` | IP version mode: `ipv4`, `ipv6`, or `both` |
| `-arp-rate` | `10` | Max ARP packets/sec (kept low to stay under Dynamic ARP Inspection thresholds) |
| `-probe-rate` | `100` | Max routed L3 liveness probes/sec |
| `-syn-rate` | `20000` | SYN-scan send rate (packets/sec) for the background service scan |
| `-portscan-rate` | `500` | Ceiling for the latency-adaptive connect-scan rate (conns/sec), used when the interface has no address of the family being scanned |
| `-reset-password` | | Remove the web UI account, write a new initial password file and exit |

The same values (all but `-reset-password`) can be changed in the web UI's settings, which saves them to `~/.config/net-finder/settings.json` (mode 0600; `./config/settings.json` with `docker compose`). A flag given on the command line wins over the file, and the settings screen shows that value as locked. Values saved from the settings screen take effect on the next restart, which the settings screen can do in place.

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
```

The web dashboard opens automatically at `https://localhost:9090` (or your chosen port). The browser warns about the self-signed certificate on the first visit; see [HTTPS](#https).

### First login

1. On the first start Net Finder writes a random password to `~/.config/net-finder/initial-password` (mode 0600; for root that is `/root/.config/net-finder/`). With `docker compose` the file appears as `./config/initial-password`. The log names the file but never prints the password.
2. Open the dashboard (`https://<host>:9090`; `http://` redirects there), accept the browser's warning about the self-signed certificate (see [HTTPS](#https)), leave the username empty and log in with that password.
3. Choose your username and password (at least 8 characters). The initial password stops working and its file is deleted.

Change the username or password in the Account tab of the settings screen. If you forget the password, stop Net Finder, run `sudo ./net-finder -reset-password` (with docker: `docker compose run --rm net-finder -reset-password`) and start again from step 1.

A session ends after 12 hours without use and after 7 days at most; restarting Net Finder ends every session. After 5 failed logins an address is locked out for 1 minute, doubling with each further failure up to 15 minutes. Past 20 failures in 15 minutes from all addresses together, each login attempt is slowed down by a second; a right password still gets in.

### Logs

Log lines go to stderr as before, now with a level: `2026/12/06 11:52:16 [INFO] Mode: both`. The Logs tab of the settings screen shows the last 2000 lines, which are kept in memory (filter by level, search, refresh every 5 seconds, download), and holds the log settings, saved in `settings.json` under `log`:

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

- On the first start Net Finder makes a self-signed certificate (ECDSA P-256, valid 825 days) for `localhost`, the host name and the machine's addresses, and keeps it in `~/.config/net-finder/tls/` (folder 0700; `./config/tls/` with `docker compose`): the certificate as `cert.pem` and its private key, encrypted with AES-256-GCM, as `key.enc` (mode 0600 each). The log prints its SHA-256 fingerprint.
- The private key is encrypted with a key made from `/etc/machine-id` (the host name when there is none). This keeps it unreadable when the config folder, or a backup of it, is copied to another machine; it does not keep it from root on the same machine, who can read `/etc/machine-id` as well. When the machine ID changes (a reinstalled OS, or a container recreated without `/etc/machine-id` mounted), the key can no longer be decrypted: a new self-signed certificate is made at start, and a certificate you installed has to be installed again. `docker-compose.yaml` mounts `/etc/machine-id` read-only for this; with `docker run`, add `-v /etc/machine-id:/etc/machine-id:ro`.
- An unencrypted `key.pem` beside `cert.pem`, as version 4.0.0 and older kept it (or as you put it there), is encrypted into `key.enc` at start and then removed, when the two are a usable pair; a pair that is not usable is left as it is. Going back to 4.0.0 or older after that finds no `key.pem` and replaces the certificate with a new self-signed one.
- Because the certificate is self-signed, the browser warns on the first visit. Check that the fingerprint matches the one in the log or the HTTPS tab, then continue. The certificate is limited by name constraints to this machine's own names and addresses, so trusting it in the browser or the OS cannot make it vouch for any other site.
- `http://` addresses keep working: plain HTTP to the same port is answered with a 307 redirect to `https://` on that port, for host names and addresses the certificate covers.
- The HTTPS tab of the settings screen shows the certificate (subject, issuer, names, validity, days left), makes a new self-signed one, or replaces it with your own certificate chain and private key in PEM (the server certificate first). An encrypted key is accepted with its passphrase in two forms: PKCS#8 `ENCRYPTED PRIVATE KEY` with PBES2 (PBKDF2 and AES-CBC, as `openssl genpkey ... -aes256` and `openssl pkcs8 -topk8 -v2 aes-256-cbc` write it), and the older `Proc-Type: 4,ENCRYPTED` form (`openssl ec -aes256`, `openssl rsa -aes256`). The passphrase only decrypts the key, which is then stored in `key.enc` as above; the passphrase is not stored or logged. Renewing and replacing apply to new connections at once, without a restart, and need the current password. A certificate saved while HTTPS is off is used once HTTPS is on.
- A stored certificate that is missing, unreadable, expired, does not match its key or whose key cannot be decrypted is replaced with a new self-signed one at start, and the log says why. If no certificate can be prepared, Net Finder stops instead of falling back to plain HTTP.
- `Strict-Transport-Security` (30 days) is sent only with a certificate issued by a CA, never with the self-signed one.
- To turn HTTPS off, untick it in the HTTPS tab (this needs the current password) and restart, or set `"https": {"enabled": false}` in `settings.json` and restart. The restart button opens the page again on the new scheme.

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

Every endpoint except `/api/login` and `/api/session` needs a logged-in session (the `nf_session` cookie). Requests other than GET must also send the session's CSRF token, returned by `/api/login`, in an `X-CSRF-Token` header.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/login` | POST | Log in with `username` and `password`; sets the session cookie and returns the CSRF token |
| `/api/session` | GET | Whether this browser is logged in, and whether the first setup is still pending |
| `/api/setup` | POST | Set the first username and password (setup session only) |
| `/api/account` | PUT | Change the username and password (needs the current password) |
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
| `/api/mode` | GET | Current IP version mode |
| `/api/interfaces` | GET | Available network interfaces |
| `/api/settings` | GET/PUT | Saved settings, the values running now, the fields locked by command-line flags and the saved values waiting for a restart; PUT changes only the fields it sends, and turning `https.enabled` off also needs `currentPassword` (a wrong one is 403 with `code: "bad_credentials"`) |
| `/api/restart` | GET/POST | POST restarts Net Finder in place (same binary, arguments and environment) so saved settings take effect |
| `/api/logs` | GET | The last log lines kept in memory: `?lines=N` (default 200, at most 2000) returns `{lines: [{time, level, message}], max, file: {enabled, path, size}}` |
| `/api/logs/download` | GET | The current log file as a `text/plain` attachment, or the lines kept in memory when no file is written |
| `/api/certificate` | GET | The HTTPS certificate in use: `{fingerprintSha256, subject, issuer, selfSigned, hosts, notBefore, notAfter, daysRemaining, certPem, httpsEnabled, httpsRunning}`. The private key is never returned |
| `/api/certificate` | PUT | Replace the certificate with `{certPem, keyPem, keyPassphrase, currentPassword}`; returns `{certificate, previousFingerprintSha256, warning, httpsRunning}` |
| `/api/certificate/renew` | POST | Make a new self-signed certificate with `{currentPassword}`; returns `{certificate, previousFingerprintSha256, httpsRunning}` |
| `/api/alerts` | GET/POST/PUT/DELETE | Manage email alert configurations |
| `/api/alerts/test` | POST | Send a test alert email |

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
