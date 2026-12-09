#!/usr/bin/env bash
# Records the demo GIF: builds net-finder and an image for the demo network,
# starts the hosts of that network and net-finder on Docker networks of their
# own, drives the UI through Chrome and turns the frames into a GIF.
# Everything it started is removed on the way out.
#
#   tools/demo/run.sh [-scenes LIST] [-out FILE]
#
# -scenes is a comma-separated list of the scenes to record (see
# `go run ./recorder -list` in this directory), or all; the recorder's own list
# when it is not given. -out is the GIF to write, docs/demo.gif when it is not
# given. NF_SRC names another tree to build net-finder from, NF_VERSION the
# version it is built as (what the Update tab shows), CHROME another Chrome
# executable, and DEMO_WORK_PARENT the directory the work files are put under.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$DEMO_DIR/../.." && pwd)"
NF_SRC="${NF_SRC:-$REPO_DIR}"
# The version the Makefile would build it as, when it is not given.
NF_VERSION="${NF_VERSION:-$(git -C "$NF_SRC" describe --tags --always --dirty 2>/dev/null || echo dev)}"
CHROME="${CHROME:-/usr/bin/google-chrome}"
OUT="$REPO_DIR/docs/demo.gif"
SCENES=""

while [ $# -gt 0 ]; do
	case "$1" in
	-scenes)
		SCENES="${2:?-scenes needs a list}"
		shift 2
		;;
	-out)
		OUT="${2:?-out needs a file}"
		shift 2
		;;
	*)
		echo "usage: $0 [-scenes LIST] [-out FILE]" >&2
		exit 2
		;;
	esac
done

PREFIX=net-finder-demo
IMAGE=net-finder-demo
MAX_GIF_BYTES=$((5 * 1024 * 1024))

# The network that is scanned, in ranges set aside for documentation. It is a
# macvlan network with no parent interface: Docker hangs it off a dummy link of
# its own, this machine has no address on it and the containers get no default
# route, so nothing on it reaches this machine or anything past it. A bridge
# network marked internal would not do: the rules Docker puts on it drop
# packets to addresses outside its subnet, and DHCP, HSRP and VRRP go to
# broadcast and multicast addresses.
LAN_NET=$PREFIX-lan
LAN_SUBNET=198.51.100.0/24
LAN_GATEWAY=198.51.100.254
LAN6_SUBNET=2001:db8:100::/64
LAN6_GATEWAY=2001:db8:100::fffe
# The reverse zones of the two subnets, the names the demo's name server answers
# for.
REV4_ZONE=100.51.198.in-addr.arpa
REV6_ZONE="$(printf '%s' 20010db80100 | rev | sed 's/./&./g')ip6.arpa"
V4=198.51.100
V6=2001:db8:100:
# The network the UI is reached on from here: internal as well, with this
# machine on it so that Chrome can open the UI.
UI_NET=$PREFIX-ui
UI_SUBNET=192.0.2.0/24
UI_IP=192.0.2.10
UI_PORT=9090
# The network behind the SSH target: net-finder has no address on it and no
# route to it, and learns its hosts only from the target, which is on both
# networks. A macvlan network with no parent, as the scanned one.
REMOTE_NET=$PREFIX-remote
REMOTE_SUBNET=203.0.113.0/24
REMOTE_GATEWAY=203.0.113.254
R4=203.0.113
NETWORKS=("$LAN_NET" "$UI_NET" "$REMOTE_NET")

SCANNER=$PREFIX-scanner
CONFIG_VOLUME=$PREFIX-config
# The host the recording brings in between the export and the compare.
NEWCOMER=axis-cam
NEWCOMER_IP=$V4.70
# The host that claims the gateway's address once the scan is done.
ATTACKER=laptop
GATEWAY_IP=$V4.1
# The SSH target the recording adds, with its account. The password belongs
# to the demo installation, which exists only while this script runs.
SSH_TARGET=remote-gw
SSH_TARGET_IP=$V4.60
SSH_USER=netops
# A fresh random password for the throwaway container's account each run.
SSH_PASSWORD=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
# The hosts on the network behind it, and the one of them the recording puts
# on the scan exclusion list.
REMOTE_HOSTS=(plc io-coupler label-printer serial-srv)
REMOTE_IPS="$R4.10,$R4.11,$R4.20,$R4.30"
EXCLUDED_IP=$R4.30

HOSTS=(core-sw dist-sw fw-a fw-b dns nas printer camera db pi phone ap laptop "$NEWCOMER" "$SSH_TARGET" "${REMOTE_HOSTS[@]}")
CONTAINERS=("$SCANNER")
for name in "${HOSTS[@]}"; do
	CONTAINERS+=("$PREFIX-$name")
done

# The vendors of the MAC addresses the hosts are given, as the IEEE lists them.
OUI_LIST="00-00-0C:Cisco Systems, Inc
00-1B-54:Cisco Systems, Inc
00-05-85:Juniper Networks
00-14-22:Dell Inc.
00-11-32:Synology Incorporated
3C-D9-2B:Hewlett Packard
44-19-B6:Hangzhou Hikvision Digital Technology Co.,Ltd.
00-25-90:Super Micro Computer, Inc.
DC-A6-32:Raspberry Pi Trading Ltd
80-5E-C0:YEALINK(XIAMEN) NETWORK TECHNOLOGY CO.,LTD.
F0-9F-C2:Ubiquiti Inc
00-1B-21:Intel Corporate
00-40-8C:Axis Communications AB
00-0E-8C:Siemens AG
00-30-DE:WAGO Kontakttechnik GmbH
94-FB-29:Zebra Technologies Inc.
00-90-E8:MOXA TECHNOLOGIES CORP., LTD."

WORK="$(mktemp -d "${DEMO_WORK_PARENT:-${TMPDIR:-/tmp}}/net-finder-demo.XXXXXX")"
STARTED=""

log() {
	printf '== %s\n' "$*"
}

cleanup() {
	set +e

	if [ -n "$STARTED" ] && docker container inspect "$SCANNER" >/dev/null 2>&1; then
		timeout 30 docker logs "$SCANNER" >"$WORK/net-finder.log" 2>&1
	fi

	for container in "${CONTAINERS[@]}"; do
		if docker container inspect "$container" >/dev/null 2>&1; then
			timeout 30 docker rm -f "$container" >/dev/null
		fi
	done

	for network in "${NETWORKS[@]}"; do
		if docker network inspect "$network" >/dev/null 2>&1; then
			timeout 30 docker network rm "$network" >/dev/null
		fi
	done

	if [ -n "$STARTED" ] && docker volume inspect "$CONFIG_VOLUME" >/dev/null 2>&1; then
		timeout 30 docker volume rm "$CONFIG_VOLUME" >/dev/null
	fi

	log "work files are left in $WORK"
}

# wait_for runs the command given until it succeeds, once a second, for at most
# the number of tries given.
wait_for() {
	local what="$1" tries="$2"
	shift 2

	for _ in $(seq 1 "$tries"); do
		if "$@" >/dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done

	echo "gave up waiting for $what" >&2
	return 1
}

for container in "${CONTAINERS[@]}"; do
	if docker container inspect "$container" >/dev/null 2>&1; then
		echo "a container named $container is already there. Remove it and run this again." >&2
		exit 1
	fi
done

for network in "${NETWORKS[@]}"; do
	if docker network inspect "$network" >/dev/null 2>&1; then
		echo "a network named $network is already there. Remove it and run this again." >&2
		exit 1
	fi
done

if docker volume inspect "$CONFIG_VOLUME" >/dev/null 2>&1; then
	echo "a volume named $CONFIG_VOLUME is already there. Remove it and run this again." >&2
	exit 1
fi

# A route of this system inside one of the subnets would be shadowed by the
# network of the demo, or the other way round.
for subnet in "$LAN_SUBNET" "$UI_SUBNET" "$REMOTE_SUBNET"; do
	if [ -n "$(ip route show root "$subnet")" ]; then
		echo "this system already has a route in $subnet. The demo uses that range for a network of its own." >&2
		exit 1
	fi
done

if [ -n "$(ip -6 route show root "$LAN6_SUBNET")" ]; then
	echo "this system already has a route in $LAN6_SUBNET. The demo uses that range for a network of its own." >&2
	exit 1
fi

# From here on everything that is started is ours to remove.
STARTED=1
trap cleanup EXIT

mkdir -p "$WORK/image"

log "building net-finder $NF_VERSION from $NF_SRC"
# nf-agent first, which net-finder takes in and runs on the SSH target, as
# `make build` does.
make -s -C "$NF_SRC" agents >/dev/null
(cd "$NF_SRC" && CGO_ENABLED=0 go build -ldflags "-X main.version=$NF_VERSION" -o "$WORK/image/net-finder" ./cmd/net-finder)

log "building the recorder and the l2 sender"
(cd "$DEMO_DIR" && go build -o "$WORK/recorder" ./recorder && CGO_ENABLED=0 go build -o "$WORK/image/l2" ./l2)

log "building the image"
cp "$DEMO_DIR/image/Dockerfile" "$DEMO_DIR/image/host.sh" "$WORK/image/"
while IFS=: read -r prefix vendor; do
	printf '%s   (hex)\t\t%s\n' "$prefix" "$vendor"
done <<<"$OUI_LIST" >"$WORK/image/oui.txt"
timeout 600 docker build -q -t "$IMAGE" "$WORK/image" >/dev/null

log "making the networks"
timeout 30 docker network create -d macvlan \
	--subnet "$LAN_SUBNET" --gateway "$LAN_GATEWAY" \
	--ipv6 --subnet "$LAN6_SUBNET" --gateway "$LAN6_GATEWAY" "$LAN_NET" >/dev/null
timeout 30 docker network create --internal --subnet "$UI_SUBNET" "$UI_NET" >/dev/null
timeout 30 docker network create -d macvlan \
	--subnet "$REMOTE_SUBNET" --gateway "$REMOTE_GATEWAY" "$REMOTE_NET" >/dev/null

# host_cmd prints the docker run command that starts the host named on the
# scanned network, as one line a shell reads back: the last octet of its
# addresses, its MAC address, then docker options, --, and its command.
host_cmd() {
	local name="$1" last="$2" mac="$3"
	shift 3

	local options=()
	while [ $# -gt 0 ] && [ "$1" != -- ]; do
		options+=("$1")
		shift
	done
	shift

	printf '%q ' timeout 60 docker run -d --name "$PREFIX-$name" --hostname "$name" \
		--network "name=$LAN_NET,ip=$V4.$last,ip6=$V6:$last,mac-address=$mac" \
		"${options[@]}" "$IMAGE" "$@"
}

start_host() {
	eval "$(host_cmd "$@")" >/dev/null
}

log "starting the hosts"
start_host core-sw 2 00:00:0c:9f:10:02 -- \
	l2 -hsrp "10:110:active:$V4.253" \
	-cdp-id core-sw01.lab -cdp-platform "cisco C9300-24T" -cdp-port GigabitEthernet1/0/1 \
	-cdp-version "Cisco IOS XE Software, Version 17.09.04a" \
	-lldp-name core-sw01.lab -lldp-desc "Cisco IOS XE Software, Version 17.09.04a" -lldp-port Gi1/0/1
start_host dist-sw 3 00:1b:54:4a:20:03 -- \
	l2 -hsrp "10:100:standby:$V4.253" \
	-cdp-id dist-sw01.lab -cdp-platform "cisco C9200L-48T" -cdp-port GigabitEthernet1/0/48 \
	-cdp-version "Cisco IOS XE Software, Version 17.09.04a"
start_host fw-a 4 00:05:85:3c:11:04 --cap-add NET_ADMIN \
	-e VRRP_STATE=MASTER -e VRRP_PRIO=150 -e "VRRP_VIP=$GATEWAY_IP/24" -- \
	keepalived -n -l -f /etc/keepalived/keepalived.conf
# The backup starts once the master holds the gateway address, or both take it
# while neither hears the other yet.
wait_for "the VRRP master" 30 sh -c "timeout 5 docker logs $PREFIX-fw-a 2>&1 | grep -q 'Entering MASTER STATE'"
start_host fw-b 5 00:05:85:3c:11:05 --cap-add NET_ADMIN \
	-e VRRP_STATE=BACKUP -e VRRP_PRIO=100 -e "VRRP_VIP=$GATEWAY_IP/24" -- \
	keepalived -n -l -f /etc/keepalived/keepalived.conf
start_host dns 10 00:14:22:6e:31:10 --cap-add NET_ADMIN -- \
	dnsmasq -k --log-facility=- --no-resolv --no-hosts --domain=lab \
	--local=/lab/ --local="/$REV4_ZONE/" --local="/$REV6_ZONE/" \
	--dhcp-range="$V4.150,$V4.199,12h" --dhcp-option=option:router,"$GATEWAY_IP" \
	--dhcp-option=option:dns-server,"$V4.10" --dhcp-range="$V6:1000,$V6:1fff,64,12h" \
	--host-record="fw-a.lab,$V4.4,$V6:4" --host-record="fw-b.lab,$V4.5,$V6:5" \
	--host-record="dns01.lab,$V4.10,$V6:10" --host-record="nas01.lab,$V4.20,$V6:20" \
	--host-record="db01.lab,$V4.30,$V6:30"
start_host nas 20 00:11:32:8b:42:20 -e "WEB_TITLE=Synology DiskStation - nas01" -- \
	tail -f /dev/null
start_host printer 21 3c:d9:2b:5a:63:21 -e "WEB_TITLE=HP LaserJet Pro MFP M428fdw" -- \
	l2 -netbios PRINTER-2F
start_host camera 22 44:19:b6:2c:74:22 -e "WEB_TITLE=Hikvision Network Camera - Lobby" -- \
	l2 -mdns lobby-cam
start_host db 30 00:25:90:7d:85:30 -- \
	redis-server --protected-mode no --bind "* -::*" --save ""
# The Raspberry Pi has the phone's address as a second address: an IP
# conflict.
start_host pi 40 dc:a6:32:19:96:40 --cap-add NET_ADMIN -e "EXTRA_IP=$V4.45/24" -e WEB_TITLE=Grafana -- \
	l2 -mdns raspberrypi
start_host phone 45 80:5e:c0:3a:5b:45 -- tail -f /dev/null
start_host ap 50 f0:9f:c2:31:a7:50 -e "WEB_TITLE=UniFi Network" -- \
	l2 -lldp-name ap-lobby -lldp-desc "UniFi U6-Lite 6.6.77" -lldp-port eth0 -interval 5s
start_host "$ATTACKER" 66 00:1b:21:6b:c8:66 -- tail -f /dev/null
# The SSH target, on the scanned network and on the one behind it.
start_host "$SSH_TARGET" "${SSH_TARGET_IP##*.}" 00:14:22:6e:31:60 \
	--network "name=$REMOTE_NET,ip=$R4.1,mac-address=00:14:22:6e:31:61" \
	-e "SSH_USER=$SSH_USER" -e "SSH_PASSWORD=$SSH_PASSWORD" -- \
	/usr/sbin/sshd -D -e

# start_remote_host starts the host named on the network behind the SSH
# target: the last octet of its address, its MAC address, then its command.
start_remote_host() {
	local name="$1" last="$2" mac="$3"
	shift 3

	timeout 60 docker run -d --name "$PREFIX-$name" --hostname "$name" \
		--network "name=$REMOTE_NET,ip=$R4.$last,mac-address=$mac" \
		"$IMAGE" "$@" >/dev/null
}

start_remote_host plc 10 00:0e:8c:4f:21:10 tail -f /dev/null
start_remote_host io-coupler 11 00:30:de:0b:5c:11 tail -f /dev/null
start_remote_host label-printer 20 94:fb:29:3e:70:20 l2 -netbios ZT411-LINE2
# It is on the scan exclusion list by the time the target is added, so
# nothing is sent to it: it is heard only because it announces itself.
start_remote_host serial-srv "${EXCLUDED_IP##*.}" 00:90:e8:6a:14:30 l2 -announce -interval 2s

# What the recorder runs once the scan is done, and between the export and the
# compare.
SPOOF_CMD="$(printf '%q ' timeout 30 docker exec -d "$PREFIX-$ATTACKER" l2 -claim "$GATEWAY_IP" -interval 2s)"
CHANGE_CMD="$(host_cmd "$NEWCOMER" "${NEWCOMER_IP##*.}" 00:40:8c:5d:e1:70 -e "WEB_TITLE=AXIS P3245-V Network Camera" -- \
	l2 -announce -interval 2s)"

log "starting net-finder on $LAN_SUBNET and $LAN6_SUBNET"
# Its names come from the demo's name server, not from Docker's.
printf 'nameserver %s\n' "$V4.10" >"$WORK/resolv.conf"
timeout 60 docker run -d --name "$SCANNER" --hostname net-finder \
	--cap-add NET_RAW --cap-add NET_ADMIN \
	--network "name=$LAN_NET,ip=$V4.100,ip6=$V6:100,mac-address=00:25:90:00:01:00" \
	-v "$CONFIG_VOLUME:/root/.config/net-finder" \
	-v "$WORK/resolv.conf:/etc/resolv.conf:ro" \
	"$IMAGE" net-finder -i eth0 -s "$LAN_SUBNET,$LAN6_SUBNET" -auto=false -arp-rate 200 >/dev/null
timeout 30 docker network connect --ip "$UI_IP" "$UI_NET" "$SCANNER"

wait_for "net-finder" 60 timeout 2 curl -kfsS "https://$UI_IP:$UI_PORT/"
# Chrome drops the requests that are in flight when an interface of this machine
# changes, and the interface of the UI network is still taking its IPv6
# link-local address for a second or two after it comes up.
# shellcheck disable=SC2016 # the inner shell expands it
wait_for "the interfaces of this machine to settle" 30 sh -c '[ -z "$(ip -6 addr show tentative)" ]'
wait_for "the initial password" 30 timeout 5 docker exec "$SCANNER" test -s /root/.config/net-finder/initial-password
timeout 10 docker exec "$SCANNER" cat /root/.config/net-finder/initial-password >"$WORK/initial-password"
chmod 600 "$WORK/initial-password"

log "recording"
RECORDER_ARGS=(
	-base "https://$UI_IP:$UI_PORT"
	-initial-password-file "$WORK/initial-password"
	-frames "$WORK/frames"
	-downloads "$WORK/downloads"
	-chrome "$CHROME"
	-after-scan "$SPOOF_CMD"
	-change "$CHANGE_CMD"
	-change-ip "$NEWCOMER_IP"
	-exclude "$EXCLUDED_IP  # serial server, do not probe"
	-ssh-name "$SSH_TARGET"
	-ssh-address "$SSH_TARGET_IP"
	-ssh-user "$SSH_USER"
	-ssh-password "$SSH_PASSWORD"
	-ssh-expect "$REMOTE_IPS"
)
if [ -n "$SCENES" ]; then
	RECORDER_ARGS+=(-scenes "$SCENES")
fi
"$WORK/recorder" "${RECORDER_ARGS[@]}"

log "making the GIF"
mkdir -p "$(dirname "$OUT")"
for step in 128:bayer 64:bayer 32:bayer 32:none 16:none; do
	colors=${step%:*}
	dither=${step#*:}
	if [ "$dither" = bayer ]; then
		dither=bayer:bayer_scale=5
	fi

	timeout 600 ffmpeg -v error -y -f concat -safe 0 -i "$WORK/frames/frames.txt" \
		-vf "scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=$colors:stats_mode=diff[p];[b][p]paletteuse=dither=$dither:diff_mode=rectangle" \
		-fps_mode vfr -loop 0 "$WORK/demo.gif"

	size=$(stat -c %s "$WORK/demo.gif")
	log "$colors colors, dither ${dither%%:*}: $size bytes"
	if [ "$size" -le "$MAX_GIF_BYTES" ]; then
		break
	fi
done

cp "$WORK/demo.gif" "$OUT"
log "wrote $OUT ($(stat -c %s "$OUT") bytes, $(grep -c '^duration' "$WORK/frames/frames.txt") frames)"
