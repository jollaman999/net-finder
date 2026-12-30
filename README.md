# Net Finder

![Net Finder: a scan fills the host list with vendors, hostnames and services, the IP conflict and ARP spoofing tabs flag a duplicate address and a laptop claiming the gateway, the DHCP, HSRP/VRRP and LLDP/CDP tabs list the infrastructure, the view switches to IPv6 and back, a JSON export is compared after a new camera joins, the settings show a scan exclusion that applies at once, a value waiting for a restart and the live log, an SSH target on a second network is added, its host key approved and its collection started, and the hosts of that network join the host list with their MACs and vendors and the target as their source, one of them on the scan exclusion list, the settings show the HTTPS certificate, an admin adds an operator on the Users tab, the Backup tab exports the settings to a file sealed with a password, the Update tab shows the running version and the latest release, and dark mode closes it](docs/demo.gif)

[한국어 문서](docs/README.ko.md)

A real-time network scanner and monitoring dashboard with a built-in web UI. Net Finder discovers hosts on your local network using both IPv4 and IPv6, detects network infrastructure, and monitors for security threats - all from a single static binary.

## Features

- **IPv4 & IPv6 dual-stack support** - Scan IPv4-only, IPv6-only, or both simultaneously with the `-mode` flag
- **ARP-based host discovery** - Scans directly-attached subnets using ARP requests and passively captures ARP traffic to discover all active IPv4 hosts. Gateways (every next hop in the routing tables) are not ARPed by the scanner: their addresses come from the kernel's neighbour table, so a host that guards its gateways against ARP spoofing (arp_project) keeps accepting a gateway's further ports. The machine Net Finder runs on is listed as well, though it never answers its own probes: every address it has in the scanned subnets, additional ones and IPv6 included, with its own MAC. No new-host mail is sent for them, and another device using one of the IPv4 addresses is an IP conflict
- **NDP-based host discovery** - Discovers IPv6 hosts via Neighbor Discovery Protocol multicast solicitations
- **Cross-subnet discovery** - For subnets outside the interface's own range, real MACs are harvested from L2-reachable secondary subnets (same broadcast domain) using a stable per-subnet synthetic identity - a genuine-vendor-OUI MAC plus a free in-subnet source IP found via RFC 5227 probes. Up to 4 such subnets are harvested at a time, within the same `-arp-rate`: while one waits for its answers the others send. The addresses of such a subnet that did not answer the harvest are then asked once more over ARP from the real source IP, and up to three times in a /24 where that finds a host; only those that answer are probed over L3. Truly routed subnets are discovered via ordinary L3 traffic (TCP connects + ICMP echo) from the real source IP, never source-spoofed; a subnet the routing table sends through a gateway is not harvested, since ARP does not cross the router; it is probed from the start of a scan beside the ARP scan, trying the ping and the probe ports of an address at once, and its hosts are listed every 2 seconds as they answer rather than once every routed subnet has been probed. Without `-s`, the subnets scanned are the interface's own, those whose addresses appear in ARP on the link (at start and later), and the networks the routing table sends through a gateway on the interface; default routes, host routes (/31, /32) and networks wider than /16 are left out. Without `-i`, an interface that only leads inside this machine is not chosen: a Linux bridge with no port, or none of whose ports leads out of the machine (veth, tap, dummy and vxlan devices, or a VLAN or bond over only those: docker `docker0` and `br-*`, libvirt NAT `virbr0`, Kubernetes `cni0`); a routed network that overlaps the subnet of such a bridge is left out too, so pod addresses other machines reach through routing do not come in either. `-i` and `-s` still pick them. A bridge with a port that leads to a NIC (the NIC itself, or a bond or VLAN over one), and an interface whose kind is not told (an Open vSwitch bridge, wireguard), are used as before. At the start, at most 64 subnets (`-learned-subnets`) are taken from the ARP on the link besides the interface's own. Public ones are among them only when the interface has a public IPv4 address itself; otherwise they are left out and named in the log, so one forged ARP on a private network does not have the internet scanned (a carrier NAT subnet, 100.64/10, is also taken when the interface has an address in that range). To scan a subnet left out, name every subnet to scan with `-s`. A subnet seen in ARP after the start is learned by the same rule, judged by the addresses the interface has at that time, at most 4 every 5 seconds and 64 at any time, by the same setting (IPv6 prefixes seen in NDP likewise, from any global address), and at most 256 new hosts are listed every 5 seconds, so forged ARP or NDP cannot make it scan without end. The subnets follow the network while Net Finder runs (see [How It Works](#how-it-works)). Given `-s`, only its subnets are scanned: no other is learned, whatever is heard or changes
- **IP conflict detection** - Identifies multiple MAC addresses claiming the same IP (both IPv4 and IPv6) and classifies them: genuine collisions are flagged, while systematic VIP / NIC-bond / SDN patterns (a MAC shared across IPs, such as the second NIC of a machine that also answers at an address of its own, a repeated vendor pair, OpenStack overlays, all-local MACs) are labelled *likely VIP/bond* and kept out of the alert stream. For an IPv4 address it also asks each MAC directly, from Net Finder's own link when the address is there: a TCP SYN to an open port of the address goes through each MAC twice, and when the TCP timestamps of the replies run on one clock the address is marked *same host (one TCP clock)* and kept out of the alerts and off the IP conflict list (the host list still shows its MACs with that mark), otherwise *different hosts (TCP clocks differ)* and alerted as a genuine collision even when its MACs look like a VIP or bond. An address behind a router, on a secondary subnet of the wire, or seen only over SSH is checked by an [SSH target](#ssh-collection) that sees it from a Linux machine whose collector runs as root and holds an address in that subnet; the reason shown with the verdict names the target. Such an address with no such target, one with fewer than two of its MACs left to ask once those on the scan exclusion list are left out, or a host with none of the tried ports (its known open ports, then 22, 80, 443, 445, 3389, 135, 139, 8080) open or with TCP timestamps turned off, keeps the guess from its MACs. The clock tells hosts apart, not boxes: containers sharing one kernel that put the same IP on the link, or a MAC that belongs to a proxy-ARP or forwarding router passing the probe on to the other device, come out as the same host, and then no conflict mail is sent
- **DHCP/DHCPv6 server detection** - Discovers DHCP and DHCPv6 servers on the network and reports offered IPs, subnet masks, routers, and DNS servers
- **Hostname resolution** - Resolves hostnames via DNS PTR, NetBIOS, mDNS, the NTLM answer of SMB (445) and RDP (3389) - the computer name Windows and Samba give before any account is asked for, which reaches across a router where NetBIOS does not - TLS certificates (port 443, and for a host none of these name, any TLS port the service scan finds), SMTP banners, and passive LLDP/CDP cross-reference. The names of a certificate a server makes up when it has none of its own (Traefik's random `*.traefik.default`, ingress-nginx's `ingress.local`) are not taken. In IPv6-only mode, uses internal ARP to share hostnames via MAC address matching
- **Service detection** - Once the ARP and NDP scans and the probe of the routed subnets have found their hosts, a background SYN scan sweeps all 65535 TCP ports on every host except the gateways, the machine Net Finder runs on and the addresses routed out of another interface (see [How It Works](#how-it-works)), over IPv4 and IPv6 alike, sending from a raw socket and reading the replies off AF_PACKET so no port costs a connection timeout. Each open port is first listened to: a server that greets on connect (SSH, FTP, SMTP, POP3, IMAP, VNC, MySQL) is told by its greeting and sent nothing. A silent one is asked in the protocol its port number suggests (RDP on 3389, SMB on 445, the NetBIOS session service on 139), so these servers get no stray TLS or HTTP request to log as an error; when that protocol does not answer, the port serves something else and the probes below go on. Open ports are probed for HTTP/HTTPS (identified via HTML titles, `X-*-Version`/`Server` headers, JSON API responses, following redirects up to 3 hops) and for common databases (MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Memcached, MSSQL, Oracle). Hosts that turn up after the initial scan (passive ARP/NDP, the sweep of a newly seen subnet) are scanned the same way a few seconds after they appear, and so is an address that has passed to another device. A host showing more than 256 open ports (a SYN proxy answers every port) has only the well-known ones probed. Results are displayed incrementally with real-time progress tracking
- **Scan exclusion list** - Addresses, IPv4 and IPv6 subnets, MACs and vendor prefixes no probe is aimed at, set in the settings and in effect at once; such hosts are still listed, marked (see [Scan exclusion list](#scan-exclusion-list))
- **SSH collection** - Net Finder stays logged in over SSH to the Linux servers and network devices registered in the settings and lists the hosts each one sees on its own links, with their MACs and vendors and, from a Linux server, the names heard there. Hosts behind a router get a MAC this way (see [SSH collection](#ssh-collection))
- **OUI vendor lookup** - Maps MAC addresses to hardware vendors using the IEEE OUI database. A prefix it does not hold is looked up online in the background: until the answer comes, the host or alert shows the vendor as Unknown, and a new-host, conflict, conflict-resolved, DHCP or ARP/NDP spoofing mail waits for it for up to 30 seconds
- **Network protocol listeners**
  - **HSRP** (Hot Standby Router Protocol) - Detects Cisco HSRP v1/v2 advertisements
  - **VRRP** (Virtual Router Redundancy Protocol) - Captures VRRP advertisements
  - **LLDP** (Link Layer Discovery Protocol) - Discovers neighboring switches and network devices
  - **CDP** (Cisco Discovery Protocol) - Discovers Cisco devices and their details
- **Security monitoring**
  - **ARP spoofing detection** - Continuously monitors ARP traffic against the MACs listed for each host, with critical alerts for gateway spoofing. When an address moves to another device (a new DHCP lease, a laptop going from Wi-Fi to cable), the change is reported once and opens a conflict; once the re-check sees only the new MAC answering, the conflict is resolved and the host is listed with the new MAC. A gateway keeps its MAC, so a spoofed gateway goes on being reported
  - **NDP spoofing detection** - Monitors IPv6 NDP traffic for suspicious neighbor advertisements. When an address moves to another device, the change is reported once; once the re-check sees only the new MAC answering, the alert is cleared and the host is listed with the new MAC. A gateway keeps its MAC, so a spoofed gateway goes on being reported
  - **DNS spoofing detection** - Compares responses from multiple DNS servers to detect mismatches and suspiciously fast responses
- **Email alerts** - Configurable per-subnet email alerts with separate IPv4/IPv6 event selection, an on/off switch for each rule, encrypted config storage (AES-256-GCM). A rule mails the same IP and MAC as a new host at most once in 24 hours; that is recorded in the database, so it holds across a restart, and a host whose mail could not be sent is mailed the next time it is new
- **Web dashboard** - Single-page web UI with real-time scan progress, host lists, conflict alerts, protocol information, and multi-language support (English, Korean, Japanese, Chinese). The dashboard reads the results every 2 seconds while its browser tab is shown and stops while the tab is hidden
- **Settings screen** - Settings in the header menu opens tabs for the General options (the command-line values below), logs, email alerts, SSH collection, HTTPS, your own account, the users, the settings backup, updates and a service tab that restarts Net Finder in place; values waiting for a restart are listed above the tabs. Each role sees only the tabs it may use
- **HTTPS** - The web UI is served over HTTPS by default with a self-signed certificate made on first start; `http://` on the same port redirects to it. The certificate can be renewed or replaced with your own from the settings screen without a restart
- **Login** - The web UI and API need a login. Several users, each an admin, operator or viewer (see [Users and roles](#users-and-roles)); on first start a random initial password is written to a file only root can read, and the first login with it sets up the first administrator. Sessions use an HttpOnly cookie plus a CSRF token, and failed logins are rate-limited per address (an IPv6 /64 counting as one) and capped from all addresses together at 10 password checks a second (see [First login](#first-login))
- **One database** - Users, settings, email alert rules, SSH targets and the HTTPS certificate are kept in one SQLite file, the secrets in it encrypted with a key file of its own (see [Stored data](#stored-data)). The settings, the alert rules and the SSH targets can be exported to a password-protected file and imported on another machine
- **Updates** - The Update tab checks GitHub for a newer release on a timer and shows its release notes; where Net Finder runs as the systemd service registered with `-install`, it installs a signed release and restarts the service (see [Update](#update))
- **Export and compare** - Export / Compare in the header menu opens a page of its own, from the dashboard or the settings screen. Export JSON saves every list (hosts, conflicts, DHCP, HSRP/VRRP, LLDP/CDP, security alerts) to one file; for CSV you pick one list, whatever tab is open, and hosts and IP conflicts follow the dashboard's IPv4/IPv6 view, subnet checkboxes and search. Drag a JSON export onto the compare box (or click it to choose the file) and the page lists what changed since: new and vanished hosts, MAC changes on the same IP, hostname/vendor/service changes, and new and resolved IP conflicts. Nothing is stored on the server

## Requirements

- Linux
- Go 1.27+
- Root privileges (required for raw packet capture)

No external C libraries are needed. Net Finder uses Linux AF_PACKET raw sockets directly, producing a fully static binary with no runtime dependencies.

The `nft` command is used once at startup, to keep the port scan's own traffic out of connection tracking (see [How It Works](#how-it-works)). It is optional: if `nft` is missing or the process lacks `NET_ADMIN`, Net Finder logs a warning and keeps scanning, with the SYN rate lowered so the scan's conntrack entries stay within a quarter of `nf_conntrack_max` (for example 546 packets/sec at the common 262144). Without `NET_ADMIN` the SYN scan's send buffer also cannot grow past `net.core.wmem_max`: at the usual 212992, a handful of listed hosts that have gone silent are enough to make it miss open ports on the others, and a warning says how many SYNs failed to send.

## Build

```bash
make build
```

`CGO_ENABLED=0` is set by default in the Makefile, producing a fully static binary.

`make build` first builds nf-agent, the collector Net Finder runs on Linux SSH targets (see [SSH collection](#ssh-collection)), for amd64, arm64 and armv7 into `internal/agentbin/bin/`, and the binary embeds the three, which makes it about 10 MB larger (about 3.3 MB each). `make release` and the Docker image build them the same way. A plain `go build ./cmd/net-finder` without them gives a Net Finder with no collector: on Linux targets it only reads the neighbour tables.

Other targets:

```bash
make agents      # Build only the collectors for Linux SSH targets
make clean       # Remove the binary, the release files and the collectors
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
| `-arp-rate` | `10` | Max ARP packets/sec (kept low to stay under Dynamic ARP Inspection thresholds), 1-1000. It takes in the ARP requests the kernel would send for the L3 probe, the hostname lookups and the service scan: the kernel is given the MACs the scan has heard, and where it has to ask itself, that request counts too |
| `-probe-rate` | `300` | Max routed L3 liveness probes/sec, 1-10000 |
| `-syn-rate` | `50000` | SYN-scan send rate (packets/sec) for the background service scan, 1-100000. The hosts scanned together (for the common ports every host, or as many as the kernel's neighbour table has room for; then up to 128 at a time for the rest) take turns, so each gets a share of it; a host scanned on its own gets all of it |
| `-portscan-rate` | `500` | Ceiling for the latency-adaptive connect-scan rate (conns/sec), used when the interface has no address of the family being scanned, 1-10000 |
| `-learned-subnets` | `64` | Most subnets taken from the ARP heard at the start (without `-s`), and again the most learned from ARP (IPv4) and from NDP (IPv6) while it runs, 1-1024. Scanning one can take about a minute |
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

A session ends after 12 hours without use and after 7 days at most; restarting Net Finder ends every session. After 5 failed logins an address is locked out for 1 minute, doubling with each further failure up to 15 minutes. An IPv6 address counts with its whole /64, since a host given a /64 can use any address in it. Past 20 failures in 15 minutes from all addresses together, each login attempt is slowed down by a second; a right password still gets in. Attempts from all addresses together reach the password check at most 10 times a second; any more are refused, a right password too, and count as no failure. A refused attempt is answered 429 with `Retry-After`, the seconds to wait. The account password asked again for a change counts the same way.

### Users and roles

Net Finder keeps up to 100 users, each with one role:

| Role | May |
|------|-----|
| Admin | Everything, including the settings, logs, the [SSH targets](#ssh-collection), HTTPS, restarting, the users, the [settings export and import](#settings-export-and-import) and the [updates](#update) |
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
- A MAC or vendor rule covers an address once that address has answered from the MAC, so each scan sends one ARP request to it first; list the address too to avoid that. Hosts behind a router have no MAC to match, unless an SSH target sees them. The IPv6 NDP sweep is one multicast to all nodes and cannot leave a host out.
- The list covers [SSH collection](#ssh-collection) too: an SSH target or jump host whose address it covers is not connected to, and the collector on a Linux target sends nothing to what it covers.
- At most 1024 rules; a line that is none of these is refused with its line number.

### SSH collection

The scan from this machine learns MACs only on its own links: ARP does not cross a router, so a host behind one is listed by its address alone. SSH collection fills that in. Admins register Linux servers and network devices as SSH targets in the SSH collection tab of the settings; while a scan runs, Net Finder stays logged in to each target that is turned on and lists the hosts the target sees on its own links, with their MACs and, from a Linux target, often their names.

**Registering a target.** The SSH collection tab (admins only) lists the targets with their status and edits them with these fields:

| Field | Description |
|-------|-------------|
| Name | How the target is shown, in the tab and in the hosts list. Unique, at most 64 characters |
| Address | A host name or an IP address, without a port (the port has its own field). Brackets around an IPv6 address are taken off; a space, `/`, `@` or a leading `-` is refused |
| Port | 22 when left empty |
| Account | The account to log in with |
| Password, Private key (PEM), Key passphrase | A password, a private key, or both. The key is read in PEM or OpenSSH form, and a key protected by a passphrase is refused without the passphrase that opens it. The key is tried first, then the password, also as the answer to keyboard-interactive prompts |
| Kind | Detect automatically, Linux or Network device. Detect runs `uname -sm`: a target that answers `Linux <machine>` is Linux, and one that answers anything else or refuses the command is a network device |
| Jump hosts | Other registered targets to go through, in order (see below) |
| Collect from this target | On or off |
| Description | Free text, at most 500 characters |

- The password, the private key and the key passphrase are stored encrypted (see [Stored data](#stored-data)) and are never shown again: the tab says only whether each is stored. Leaving one empty keeps it, and Remove the stored one deletes it.
- Changing the address, port, account or jump route while a stored secret is kept asks for your own account password, since that secret would then go to another server. Typing every stored secret again, or removing it, needs none.
- Changing the address, port, account, a secret, the kind or the jump route of a target, or the address, port, account, a secret or the host key of a target on its jump route, starts its connection over at once. Turning a target off or deleting it disconnects it and takes it out of the hosts it was seeing.
- A target on the jump route of another one cannot be deleted.
- A Linux target needs `cat` and `uname` on the account's shell.

**Host keys.** A host key is never trusted on first use. A target with no approved key is not logged in to: the key its server presents on the first connection waits in the tab with its SHA256 fingerprint, and nothing is collected until an admin approves it. Compare the fingerprint with the one on the server itself (`ssh-keygen -lf` on its host key file) before approving. A server that later presents another key is refused, and the new key waits for approval the same way. The key is checked in the handshake before the login, so a server that fails the check is never sent the password or the private key. Forget the key drops the approved and the waiting key. Approving and forgetting ask for your own account password. Every jump host is checked the same way, against its own approved key.

**Jump hosts.** A target can be reached through up to 8 other registered targets, in the order given: the first is connected to from here and each one after it from the one before.

- The jump route of a target is its whole path: the jump hosts of the targets on it are not followed. A target cannot be on its own route, or on one twice.
- The host name of a hop after the first is looked up on the hop before it (`getent ahosts`), so the names of a network behind a jump host work. When that gives nothing, it is looked up here.
- A login a jump host refuses is shown as that jump host's, `jump host <name>: ...`.

**Linux targets.** Net Finder copies nf-agent, its own static collector, to `/tmp/nf-agent.<16 random hex digits>` (mode 0700, through `cat`, so neither scp nor sftp is needed) and runs it for as long as the connection holds. It is built for amd64, arm64 and armv7, which `uname -m` reports as `x86_64`, `aarch64` or `arm64`, and `armv7...` or `armv8l`.

- The collector removes its own file as soon as it starts and ends when the SSH connection closes, so it leaves nothing in `/tmp`. A copy cut off before it ran (the connection dropped during the upload) is removed at the next connection: a file of that name the account owns that has not changed for 10 minutes.
- If `/tmp` does not allow running programs (mounted `noexec`), the collector is copied to the account's home directory as a hidden file, `~/.nf-agent.<16 random hex digits>`, and run from there, with the same clean-up. If the home directory does not allow it either, only the neighbour tables are read and the target's status says why.
- It runs as root when the account is root or may run `sudo -n` without a password, and as the account otherwise.
- As root it:
  - reads the ARP and IPv6 neighbour tables every 30 seconds;
  - listens on every interface for ARP (also from senders of other subnets on the same wire), IPv6 neighbour discovery, DHCP requests with the host name in them (option 12), and the names in mDNS, NetBIOS and LLMNR answers and announcements. It joins the multicast traffic of the interfaces and does not turn on promiscuous mode, so it hears what is broadcast or multicast on the link and what is sent to the target itself, not unicast between other hosts;
  - sends an ARP request to every address of its own IPv4 subnets every 10 minutes, at the ARP rate Net Finder runs with (`-arp-rate`). A subnet wider than /16 is only listened on;
  - asks each host it finds on its own subnets, when no name was heard for it, for its name with a NetBIOS node status query and an mDNS reverse lookup (mDNS only for IPv6), under the same rate and at most once in 30 minutes a host;
  - runs the same-host check of [IP conflict detection](#features) for an IPv4 conflict Net Finder asks it about, from the interface whose subnet holds the address and with that interface's address: TCP SYNs with timestamps through each MAC and a RST after each answer, one check at a time, under the same rate, and nothing to an address or MAC on the scan exclusion list. An address in none of its subnets is answered unknown.
- Without root it only reads the neighbour tables, and the status says so.
- Root or not, it leaves out the interfaces that only lead inside the target: a Linux bridge with no port, or none of whose ports leads out of the machine (veth, tap, dummy and vxlan devices, or a VLAN or bond over only those: docker `docker0` and `br-*`, libvirt NAT `virbr0`, Kubernetes `cni0`). They and their ports are not listed among the target's interfaces, their subnets are not swept, and a host in its neighbour tables or heard on one of them is not reported, so containers on two targets that use the same private range do not show up as an IP conflict. Pod addresses on such a bridge are left out even where other machines reach them through routing. A bridge with a port that leads to a NIC (the NIC itself, or a bond or VLAN over one) is collected, and so is an interface whose kind is not told (an Open vSwitch bridge, wireguard, a veth or tap outside a bridge), so pod addresses a target reaches over a veth with no bridge (Calico and the like) still come in. The neighbour-table reading below, without the collector, does not tell these interfaces apart.
- On an architecture the collector is not built for, and with a Net Finder built without the collectors (see [Build](#build)), Net Finder reads `/proc/net/arp` and `ip -6 neigh show` every 30 seconds instead.
- A command Net Finder runs on a Linux target over SSH (`uname`, `id -u`, the neighbour tables above and the like) fails when it writes more than 16 MiB. Of its standard error the first 64 KiB is kept and the rest dropped, and the error of a failed command shows the first 512 bytes of it.
- Root in the status of a target is whether the collector runs as root. Test connection tells about the account instead: root, sudo without a password, or neither.

**Network devices.** Net Finder opens an interactive shell, tells the family of the device from its prompt and its version output (`show version`, `display version`, `/system resource print`), turns the pager off once and reads the ARP and IPv6 neighbour tables every minute over the same shell:

| Family | Pager off | Commands |
|--------|-----------|----------|
| Cisco IOS, IOS-XE, NX-OS and CLIs that copy them, such as Arista EOS | `terminal length 0` | `show ip arp`, `show ipv6 neighbors` |
| Juniper Junos | `set cli screen-length 0` | `show arp no-resolve`, `show ipv6 neighbors` |
| Huawei VRP | `screen-length 0 temporary` | `display arp`, `display ipv6 neighbors` |
| H3C / HPE Comware | `screen-length disable` | `display arp`, `display ipv6 neighbors all` |
| HPE ArubaOS-Switch (ProCurve) | `no page` | `show arp` |
| MikroTik RouterOS | | `/ip arp print terse without-paging`, `/ipv6 neighbor print terse without-paging` |

- Entries without a MAC or marked incomplete are left out, and so are IPv6 link-local (fe80::/10) neighbours: a device prints them without the interface, so the same fe80 address on two VLANs would look like one address with two MACs.
- A device gives no host names.
- A command whose output comes to more than 16 MiB, as received or once its terminal escapes (cursor moves and the like) are applied, fails.
- Each command, and the wait for the first prompt, is given up on after 20 seconds without output, and after 3 minutes 20 seconds (10 times that) in all, even while output keeps coming.
- A device of another family is shown as an unsupported device with the first line of its banner, and is tried again after 10 minutes.
- The parsers follow the published output formats of these commands and have not been tried on every device and release; report a device whose tables are not read.

**While a scan runs.** Targets are connected to only while a scan is running, from Start until Stop, background monitoring included; Stop disconnects them. A connection that fails or drops is tried again after 5 seconds, doubling up to 5 minutes, and a refused login after 1 minute, doubling up to 30 minutes, so a wrong password does not lock the account out. Once a connection collects, the waits start over. A target waiting for a host key is connected to again as soon as the key is approved.

**In the hosts list.**

- A host a target sees is listed with `[SSH: <target name>]` beside it (the names of all the targets that see it). A host not listed yet is added, as one the scan finds; a listed host without a MAC gets the MAC the target saw and its vendor, and with it the MAC and vendor rules of the [scan exclusion list](#scan-exclusion-list).
- A name heard on the target (DHCP, mDNS, NetBIOS, LLMNR) is used only when Net Finder's own lookups find no name for the host.
- A new host is mailed as one the scan finds. Two devices' MACs seen for one IPv4 address within 2 minutes open an IP conflict, sorted out like those of the ARP scan; IPv6 opens none, as with the NDP scan.
- Net Finder looks up the names of these hosts and runs the service detection on them as on every host it lists, so these probes go from this machine across the router. Hosts on the scan exclusion list are left out.
- A host a target has not reported for 30 minutes is no longer that target's; one no target sees and the scan has not found leaves the list. The collector on a Linux target reports a host it still sees again every 10 minutes.
- Nothing from SSH targets is stored: after a restart the hosts come back as the targets report them.

**The scan exclusion list.** A target or jump host whose address is on the [scan exclusion list](#scan-exclusion-list) is not connected to, and the status says which. A host name is looked up first (on the hop before it, as above); one that cannot be looked up is not connected to, since the list cannot be checked. The collector on a Linux target is given the list and sends nothing, neither ARP requests nor name queries, to an address it covers, or to a MAC or vendor it covers once the MAC is known. A change to the list reaches every running collector within a few seconds, and a target that comes onto the list is disconnected.

**Status and test.** Each target in the tab shows its state (Connecting, Collecting, Waiting for host key approval, Login failed, Error, On the scan exclusion list, Unsupported device, Stopped) with the reason, whether the collector runs as root on a Linux target, how many addresses the target reported in the last 30 minutes and when it was last heard from. Test connection logs in once with the stored values, without copying the collector, and tells the kind, the OS (`uname -sr`) or the version line of the device, the architecture and whether this Net Finder holds a collector for it, and whether the account is root or may run sudo without a password. A host key it meets that is not approved waits for approval, as with the collection.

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

Line breaks and other control characters in a message (tabs aside) are written as `\n`, `\r`, `\x1b` and the like, so each message stays on one line.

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
- Every answer, over HTTPS or plain HTTP, carries a `Content-Security-Policy` (`default-src 'self'`, `frame-ancestors 'none'` and the like): the page loads nothing from and sends nothing to anywhere but Net Finder, and another site cannot put it in a frame.
- To turn HTTPS off, untick it in the HTTPS tab (this needs the current password) and restart, or start Net Finder with `-https=false`, which also locks the setting in the HTTPS tab. The restart button opens the page again on the new scheme.

### Stored data

Users, settings, email alert rules, SSH targets and the HTTPS certificate are kept in one SQLite database, `~/.config/net-finder/net-finder.db` (`./config/net-finder.db` with `docker compose`), mode 0600. The secrets in it, the SMTP passwords, the passwords, private keys and key passphrases of the SSH targets, and the certificate's private key, are encrypted with AES-256-GCM under a random key in `~/.config/net-finder/keys/net-finder.key` (mode 0600, folder 0700), made at the first start. A key file that others can read is refused, and Net Finder does not start until it is made 0600.

- A copy of the database alone does not give away the SMTP passwords, the secrets of the SSH targets or the private key. Back up the key file together with the database.
- If the key file is lost, a new one is made at the next start: the SMTP passwords and the secrets of the SSH targets have to be entered again, and a new self-signed certificate is made (a certificate you installed has to be installed again).
- The SSH targets are in the tables `ssh_targets`, which also holds each target's approved host key and the one waiting for approval, and `ssh_target_jumps`, the jump routes. The hosts the targets see are not stored (see [SSH collection](#ssh-collection)).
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

In the Backup tab of the settings screen, admins can export the settings, the email alert rules and the SSH targets, SMTP passwords and the targets' passwords, private keys and key passphrases included, as a file encrypted with a password they choose, at least 8 characters (saved as `net-finder-settings-<date>-<time>.nfsettings`), and import that file on another machine by choosing it or dropping it on the tab. After an import the tab lists the settings it changed and the ones it skipped, and offers a restart when a changed setting needs one. The file is encrypted with scrypt (N=2^15, r=8, p=1) and AES-256-GCM, and starts with `nfpwenc:v1:`. Both export and import ask for the account password again.

- Import replaces the email alert rules with those in the file and applies the settings, except those set on the command line and a network interface this machine does not have. Those are reported as skipped.
- Import also replaces every SSH target with those in the file, each with its approved host key and its jump route. A file exported before there were SSH targets leaves them as they are. A secret that the key file did not decrypt at the export is not in the file and has to be entered again.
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

1. **OUI database load** - Downloads and caches the IEEE OUI vendor database. With a cached copy older than 7 days the scan starts at once with that copy; the new one is downloaded in the background, and the vendors already listed are then updated from it. Without a copy the scan waits for the download
2. **Parallel scanning** - Runs all discovery phases concurrently (based on `-mode`):
   - ARP scan across attached IPv4 subnets, MAC harvest / L3 probes across remote subnets, and/or NDP scan across IPv6 subnets, followed by hostname resolution. The names of the hosts of subnets learned from ARP or NDP are looked up in the background, 200 hosts at a time, and appear in the list as they are found: neither the end of the scan nor the monitoring after it nor the service scan waits for them
   - DHCP/DHCPv6 server detection, followed by DNS spoofing checks
   - Protocol listeners for HSRP, VRRP, LLDP, and CDP in 30-second capture windows, started with the scan and kept running after it; the scan does not wait for a window to end, and what a window hears is added when it ends
3. **Background monitoring** - After the initial scan completes, continuously listens for:
   - New HSRP/VRRP/LLDP/CDP advertisements (the listeners started with the scan)
   - ARP traffic anomalies indicating potential spoofing (IPv4)
   - NDP traffic anomalies indicating potential spoofing (IPv6)
   - Newly-appeared subnets and hosts, folded in automatically (rate-limited)

   Without `-s` the subnets to scan follow the interface's addresses and the routing table all the while, during a scan as well as after it, without a restart. A subnet that turns up there is added about 5 seconds after the change and swept on its own, beside a scan that is running; one that is no longer there is taken out a minute later, unless it is back by then, and nothing more is sent to it. A subnet learned from ARP or NDP is taken out once no device in it has been heard for 5 minutes and none is listed, which makes room for another; heard again within an hour of a sweep that found nobody there, it is added without another sweep. The hosts, conflicts and alerts of a subnet go with it, without a mail; a host an SSH target sees stays for as long as the target sees it. Starting a scan matches the subnets at once, without the minute's wait. While the interface is down or gone, nothing is taken out. After Stop the list is still kept up to date, but nothing is sent. Alert rules keep the subnets they name when these are taken out

   What the scan sends from is followed the same way, also with `-s`: the interface's IPv4 and IPv6 addresses, its MAC, and the interface itself when it is made anew under the same name (a USB adapter, the veth of a container). When the address the scan sends from gives way to another, or the MAC changes, the scan begins anew by itself from the new one, once a minute at most; other addresses beside it change nothing. An IPv6 address that gives way to another of the same /64, as when the system retires a temporary one, is replaced without a new scan unless the scan phase is still running. An address that is only missing, as while DHCP renews it, is waited for up to a minute, and if it stays away the scan goes on with what is left. The scan's probes wait from the moment the change is noticed until this is settled, and nothing is sent from an address the interface has lost. While the interface is down or gone the scan waits and the silence of the hosts is not held against them: they stay on the list, no mail is sent, and the log says once that it went down and once that it is back. After Stop a change is taken up as well, but no scan is started
4. **Background service scan** - Starts during the scan, once the ARP and NDP scans are done and the routed subnets are probed, and goes on after it. The MAC harvest of secondary subnets, the L3 probe of those and the hostname lookups run beside it, and the hosts they add are taken as they come. SYN scan of all 65535 TCP ports on each host, IPv4 hosts first and then IPv6, probing the open ports for HTTP/HTTPS and database services. Some 150 common ports go first on every host and what is open there is probed at once, so the first results do not wait for a full sweep. When there are more hosts than the kernel's neighbour table has room for (`net.ipv4.neigh.default.gc_thresh3` and its IPv6 counterpart, 1024 by default, of which an eighth is left to the rest of the machine, or a quarter once steps are needed), they go in steps: packets to a host a full table cannot take in are dropped. Before each step Net Finder takes the entries it added for the hosts before it out of the table again. Entries it did not add stay, and it waits for them to expire, usually under a minute; where they are kept in use and leave too little room for that, it goes on in smaller steps in half of what is left. Raising that sysctl takes the steps away. For the same reason the L3 probe of a secondary subnet the kernel reaches without a gateway, during the scan or of a subnet learned later, and the hostname lookups go on to the next addresses only while the table has room for them and, for up to a minute, for 128 more hosts of the SYN scan. They run beside the SYN scans, and take longer when these fill the table. The other ports follow 128 hosts at a time, and only the ports they newly turn up are probed. The probes of one group of hosts run while the next group is being SYN-scanned, at most 16 hosts at once in all, and the group after that waits for them. The hosts of the interface's own subnets, the routed ones and those given with `-s` go before the hosts of subnets learned from ARP or NDP (of either IP version), which take turns subnet by subnet, and in each of the two groups the hosts with a common port open go first: a device that answers ARP for thousands of made-up addresses does not hold up the others, and no host is left out. Hosts found later are added to it as they appear, those of the first group between two batches of a scan that is still running. Results update incrementally in the web UI. If the interface has no address of the family being scanned, that family falls back to a latency-adaptive connect scan, which covers the same ports but has to wait on each one
5. **SSH collection** - While the scan runs, stays logged in to the SSH targets that are turned on and adds the hosts they see on their own links (see [SSH collection](#ssh-collection))

Packet capture uses Linux `AF_PACKET` raw sockets with kernel-level BPF filters, bypassing the need for libpcap. Packet parsing is handled by `gopacket/layers` (pure Go).

The SYN scan sends from a raw socket, so the kernel would otherwise create a connection-tracking entry per probe and a full sweep would fill the conntrack table, at which point unrelated traffic on the machine starts getting dropped. To avoid that, Net Finder installs an nftables table at startup that marks its own scan source port `notrack`. Each run has its own table, `net_finder_notrack_<port>`, removed on exit; a table left by a killed run is cleared by the next start once nothing holds its port. Nothing else on the machine is affected, and the scan itself needs no tracking because it reads its replies from AF_PACKET rather than through the socket layer.

The routed L3 probe connects through the socket layer from ephemeral ports, so it cannot be exempted that way: each connect to an address that does not answer holds a `SYN_SENT` entry for `nf_conntrack_tcp_timeout_syn_sent` (120s by default). Its rate is therefore held to the same quarter of `nf_conntrack_max` whatever `-probe-rate` says (546 a second at 262144 with the 120s timeout), and a warning is logged when it is lowered. The stored setting is left as it is.

An address the kernel routes out of an interface other than the scan interface gets neither the SYN scan nor the L3 probe. This is an address no route of the scan interface covers, which then goes out the default route, for instance a VPN tunnel: the probes would only load that interface, and a WireGuard tunnel drops them when the address is not among its peers' allowed IPs. Which interface an address goes out of is asked of the kernel (a UDP socket connected to the address, which sends nothing), so policy routing is followed; an address whose interface cannot be told is probed as before. The log says how many the service scan and a scan's L3 probe left out and which interface they go out of; the re-check of known routed hosts leaves them out without a line. A host of a secondary subnet on this link is re-checked over ARP instead, from the subnet's synthetic identity as the scan found it, so it stays listed as long as it answers. A host of another subnet that only the L3 probe has found, with no MAC known for it, is re-checked with the L3 probe alone. When it has stopped answering, it is asked over ARP once before it leaves the list, unless the routing table sends its subnet through a gateway: ARP does not cross a router, so such a host leaves without being asked.

## API Endpoints

Every endpoint except `/api/login` and `/api/session` needs a logged-in session (the `nf_session` cookie) whose role may use it (see [Users and roles](#users-and-roles)); otherwise the answer is 403. A session opened with the initial password may only use `/api/setup` and `/api/logout`. Requests other than GET must also send the session's CSRF token, returned by `/api/login`, in an `X-CSRF-Token` header. A JSON or HTML answer of 1 KiB or more, the page included, is sent gzipped when the request's `Accept-Encoding` takes gzip.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/login` | POST | Log in with `username` and `password`; sets the session cookie and returns the CSRF token. Answers 429 with `Retry-After` while logins are refused (see [First login](#first-login)) |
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
| `/api/alerts` | GET/POST/PUT/PATCH/DELETE | Manage email alert configurations. PATCH with `{id, enabled}` turns a rule on or off; a PUT without `enabled` leaves it as it is |
| `/api/alerts/test` | POST | Send a test alert email. A failure is `{status: "error", message}`: an admin gets the error as it is, any other role only the step that failed (`connection failed`, `STARTTLS failed`, `authentication failed`, `sending failed`); the full error goes to the log |
| `/api/users` | GET | The users: `[{username, role, self}]`, `self` marking your own |
| `/api/users` | POST | Add a user with `{current, username, password, role}` |
| `/api/users` | PUT | Change a user's role, set a new password, or both, with `{current, username, role, password}`; leave out what stays |
| `/api/users` | DELETE | Delete a user with `{current, username}` |
| `/api/ssh-targets` | GET | The SSH targets: `[{id, name, address, port, user, kind, enabled, description, passwordSet, keySet, passphraseSet, hostKeyFingerprint, pendingHostKeyFingerprint, jumps, status, createdAt, updatedAt}]`, `jumps` being target IDs in order and `status` where the connection stands |
| `/api/ssh-targets` | POST | Add a target with `{name, address, port, user, kind, enabled, description, password, privateKey, keyPassphrase, jumps}` |
| `/api/ssh-targets/{id}` | GET/PUT/DELETE | One target. PUT takes the same fields as POST; an empty secret keeps the stored one, and `clearPassword`, `clearPrivateKey`, `clearKeyPassphrase` remove it. Keeping a stored secret while the address, port, account or jump route changes also needs `currentPassword` |
| `/api/ssh-targets/{id}/host-key` | POST/DELETE | POST `{fingerprint, currentPassword}` approves the host key waiting for approval, when the fingerprint is its own; DELETE `{currentPassword}` forgets the approved and the waiting key |
| `/api/ssh-targets/{id}/test` | POST | Test connection: `{state, message, kind, os, vendor, version, root, sudo, arch, collector, fingerprint, hop}` |
| `/api/export/settings` | POST | Export the settings, the email alert rules and the SSH targets with `{password, accountPassword}`; returns `{kind, file, exportedAt, alerts, sshTargets}`, `file` being the encrypted text |
| `/api/import/settings` | POST | Import a file with `{password, file, accountPassword}`; returns `{status, changes, skipped, alerts, sshTargets, restartRequired, exportedAt, exportedBy}`, `sshTargets` only when the file holds them |
| `/api/update` | GET | What the last check found: `{version, devBuild, latest, newer, comparable, checkedAt, problem, notes: [{tag, publishedAt, body, url}], installable, installProblem, installRunning}`; `checkedAt` is null before the first check |
| `/api/update/check` | POST | Check now; returns the same as `GET /api/update`, or 502 with `code: "check_failed"` and the reason |
| `/api/update/install` | POST | Install the newer release with `{accountPassword}`; returns the same as `GET /api/update` once the install has started (it ends by restarting the service) |

`/api/users` is for admins only; `current` is the admin's own password. It answers 400 for a bad value, 403 with `code: "bad_credentials"` for a wrong current password, 404 for a user that does not exist, and 409 for a name already taken or a change that would leave no admin. `/api/ssh-targets` is for admins only and never returns a password, private key or key passphrase. It answers 400 with `field` for a bad value, 404 for a target that does not exist, and 409 for deleting a target on another one's jump route, for approving when no key waits or with another key's fingerprint, and for a PUT when the target was changed elsewhere while it was being saved. Where `currentPassword` is needed, it answers 400 with `code: "reauth_required"` without it, 403 with `code: "bad_credentials"` for a wrong one and 429 while it is refused. In the export and import, `password` is the file's password and `accountPassword` is your own account password.

`/api/update/install` answers 409 with `code` `not_installable` (not the registered service), `nothing_newer` (the last check found no newer release) or `install_running`, 400 with `code: "reauth_required"` without `accountPassword`, 403 with `code: "bad_credentials"` for a wrong one, 429 after too many wrong ones, and 500 with `code: "install_failed"` when the install could not be started.

## Releasing

For maintainers: tag the commit `vX.Y.Z` and run `make release` in a clean working tree. It builds `net-finder-linux-amd64` and `net-finder-linux-arm64` with CGO off and `-X main.version=vX.Y.Z`, writes `SHA256SUMS` with `# net-finder vX.Y.Z` as its first line and signs it into `SHA256SUMS.sig` with `tools/releasesign`, using the ed25519 private key (PKCS#8 PEM) named by `RELEASE_SIGNING_KEY`, by default `~/net-finder/nf.key`, outside the repository. A key other than the one Net Finder checks against is refused, and so is a development build (`-tags dev`, also through `GOFLAGS`). Upload the four files to the GitHub release of that tag; updates take nothing else.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
