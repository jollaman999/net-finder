# Demo recording

`run.sh` records `docs/demo.gif`, the animation at the top of the README. It
runs everything on this machine, on Docker networks of its own, and removes
what it started when it is done.

```bash
tools/demo/run.sh                                  # writes docs/demo.gif
tools/demo/run.sh -out /tmp/try.gif                # writes somewhere else
tools/demo/run.sh -scenes scan,compare -out /tmp/short.gif
```

## What it does

1. Builds net-finder from this repository as the version `NF_VERSION`
   names, with nf-agent built in first (`make agents`), the recorder
   (`recorder/`) and a small sender of layer 2 announcements (`l2/`), and an
   Alpine image (`image/`) with net-finder, the sender, dnsmasq, keepalived,
   Redis, the BusyBox web server, OpenSSH's server and sudo in it. The image
   also holds an OUI file cut down to the vendors of the demo hosts, so
   net-finder has nothing to download.
2. Makes three Docker networks in ranges set aside for documentation:

   | Network | Subnets | What it is for |
   |---------|---------|----------------|
   | `net-finder-demo-lan` | `198.51.100.0/24`, `2001:db8:100::/64` | The network net-finder scans: a macvlan network with no parent interface, which Docker hangs off a dummy link of its own. This machine has no address on it and the containers get no default route, so the scan reaches the demo hosts and nothing else |
   | `net-finder-demo-ui` | `192.0.2.0/24` | An internal bridge network with this machine (`192.0.2.1`) and net-finder (`192.0.2.10`) on it, for Chrome to open the UI on `https://192.0.2.10:9090` |
   | `net-finder-demo-remote` | `203.0.113.0/24` | The network behind the SSH target, a macvlan network with no parent as well. net-finder is not on it and has no route to it: its hosts come into the list only through the SSH target |

3. Starts the hosts on the scanned network, each with a MAC address of a real
   vendor, named `net-finder-demo-` and the name below:

   | Host | Address | Vendor | What it does |
   |------|---------|--------|--------------|
   | `core-sw` | `.2` | Cisco | HSRP active router of group 10 (virtual IP `.253`), CDP and LLDP |
   | `dist-sw` | `.3` | Cisco | HSRP standby router of group 10, CDP |
   | `fw-a` | `.4` | Juniper | keepalived, VRRP master of the gateway address `.1` |
   | `fw-b` | `.5` | Juniper | keepalived, VRRP backup, started once `fw-a` holds the gateway address |
   | `dns` | `.10` | Dell | dnsmasq: DHCP and DHCPv6 server, and the name server net-finder asks for reverse names |
   | `nas` | `.20` | Synology | web page "Synology DiskStation - nas01" |
   | `printer` | `.21` | HP | web page "HP LaserJet Pro MFP M428fdw", NetBIOS name `PRINTER-2F` |
   | `camera` | `.22` | Hikvision | web page "Hikvision Network Camera - Lobby", mDNS name `lobby-cam` |
   | `db` | `.30` | Supermicro | Redis |
   | `pi` | `.40` | Raspberry Pi | web page "Grafana", mDNS name `raspberrypi`, and the phone's address `.45` as a second address: an IP conflict |
   | `phone` | `.45` | Yealink | nothing but its address, which the Raspberry Pi answers for as well |
   | `ap` | `.50` | Ubiquiti | web page "UniFi Network", LLDP |
   | `laptop` | `.66` | Intel | once the scan is done, sends ARP replies that say the gateway address `.1` is at its own MAC: the ARP spoofing alert |
   | `axis-cam` | `.70` | Axis | started between the JSON export and the compare, so that the compare has a host to show as added |
   | `remote-gw` | `.60` | Dell | sshd, with the account `netops` that has sudo without a password; on the network behind it as `203.0.113.1` as well. The SSH target the recording adds |

   Every host also has the IPv6 address with the same last part
   (`2001:db8:100::20` and so on).

   And the hosts on the network behind `remote-gw`, which net-finder learns
   of only from `remote-gw`:

   | Host | Address | Vendor | What it does |
   |------|---------|--------|--------------|
   | `plc` | `203.0.113.10` | Siemens | nothing but its address |
   | `io-coupler` | `203.0.113.11` | WAGO | nothing but its address |
   | `label-printer` | `203.0.113.20` | Zebra | NetBIOS name `ZT411-LINE2` |
   | `serial-srv` | `203.0.113.30` | Moxa | sends an ARP announcement of its address every 2 seconds. The general settings scene puts it on the scan exclusion list, so nothing is sent to it and it is listed only because it announces itself |

4. Starts net-finder in a container on the scanned network with
   `-i eth0 -s 198.51.100.0/24,2001:db8:100::/64`, the capabilities it needs
   (`NET_RAW`, `NET_ADMIN`), its settings folder on a volume of its own
   (`net-finder-demo-config`) and the demo's name server in its
   `/etc/resolv.conf`, and connects it to the UI network after that.
   net-finder sends on `eth0`, the scanned network, alone; the log it wrote is
   saved as `net-finder.log` in the work directory, with its `Interface:` and
   `Subnets:` lines at the top.
5. Reads the initial password out of the container and drives the UI in
   headless Chrome (`recorder/`), 1280 by 800, with a dot where the pointer
   is and a caption for each step.
6. Turns the frames into a GIF 960 pixels wide with ffmpeg, with fewer colors,
   and last without dithering, when it comes out larger than 5 MB.

## Scenes

The recorder runs a list of named scenes; `-scenes` picks the ones that are
recorded (`go run ./recorder -list` in this directory prints them). `login`
and `scan` run every time, off camera when they are not picked, because the
others need what they leave behind.

| Scene | What it shows |
|-------|---------------|
| `login` | The first sign in with the initial password and the setup of the account. Not in the default list |
| `scan` | The scan running and the host list filling in with vendors, then the hostnames and services |
| `conflicts` | The IP conflicts tab |
| `security` | The security tab with the ARP spoofing alert |
| `protocols` | The DHCP, HSRP/VRRP and LLDP/CDP tabs; a tab with no rows is left out |
| `ipv6` | The view switched to IPv6 and back |
| `compare` | A JSON export, the Axis camera joining, and the compare against the export |
| `settings-general` | A rule added to the scan exclusion list (`serial-srv`), a changed value and the card of the values waiting for a restart |
| `settings-logs` | The live log view |
| `settings-ssh` | `remote-gw` added as an SSH target with its address, account and password, its host key fingerprint approved, the state turning to Collecting with the count of hosts it sees going up, and the host list with the hosts of `203.0.113.0/24` marked `[SSH: remote-gw]`, with their MACs and vendors; last `serial-srv`, whose name cell says it is a scan excluded host when `settings-general` ran before. From then on the hosts of the scanned network carry the mark as well, since `remote-gw` sees them too |
| `settings-https` | The certificate details |
| `settings-users` | The list of users with their roles, and an operator added with a name and passwords of the demo's own |
| `settings-backup` | An export of the settings to a file sealed with a file password of the demo's own |
| `settings-update` | The running version and the latest release. The demo network has no way out, so no check has been made and Check now is not pressed |
| `dark` | Dark mode |

The recorder takes `-pace`, how many times as long every frame of the GIF is
held as the recording asks for; `1.5` when it is not given, which leaves time
to read each caption. A wait plays four times faster than it was recorded
and is not stretched by `-pace`, and a wait in which the screen does not
change takes no time in the GIF.

## What the demo network cannot show

Every dashboard tab of the default scenes has rows. What stays empty:

- The DNS spoofing and NDP spoofing sections of the security tab. No host of
  the demo sends forged DNS answers or neighbour advertisements; the ARP
  spoofing section above them has the laptop's alert.
- The offered address of the DHCPv6 server. dnsmasq answers the solicit
  net-finder sends with "no addresses available", so the row has the server,
  its vendor and its DNS server but no address.

The scanned network is a macvlan network rather than a Docker bridge network
for two reasons, both seen while this was put together: a bridge network marked
internal drops DHCP, HSRP and VRRP, which go to broadcast and multicast
addresses outside the subnet, and a Linux bridge does not pass LLDP, whose
group address `01:80:c2:00:00:0e` it keeps to itself unless root changes the
bridge's `group_fwd_mask`. The macvlan network passes all of them and needs no
root.

## Requirements and cleanup

It needs Go, Docker (without root: the user in the `docker` group), ffmpeg and
Google Chrome. The script stops before it starts anything when a container,
network or volume of the names above is already there, or when this machine
has a route inside `198.51.100.0/24`, `192.0.2.0/24`, `203.0.113.0/24` or
`2001:db8:100::/64`.

| Variable | What it changes |
|----------|-----------------|
| `NF_SRC` | The tree net-finder is built from; `make agents` leaves nf-agent in its `internal/agentbin/bin`. The repository this script is in when it is not set |
| `NF_VERSION` | The version net-finder is built as, which the Update tab shows. What `git describe --tags --always --dirty` says in `NF_SRC`, as the Makefile builds it, when it is not set |
| `CHROME` | The Chrome executable. `/usr/bin/google-chrome` when it is not set |
| `DEMO_WORK_PARENT` | Where the work directory is made. `$TMPDIR`, or `/tmp`, when it is not set |

On the way out the script removes the containers, the three networks and the
volume. The image `net-finder-demo` is kept so that the next run builds
faster; `docker image rm net-finder-demo` removes it. The work directory holds
the frames, the exported files (the JSON snapshot and the sealed settings file), the net-finder log and the copy of the initial
password; it is left in place and its path is the last line the script
prints. Remove it when you are done with it.

The passwords in these files are for the demo and open nothing else: the
installation they belong to exists only while the script runs.
