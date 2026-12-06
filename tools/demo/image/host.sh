#!/bin/sh
# Starts what the environment asks for and then runs the command given.
#
#   WEB_TITLE  serve a page with this title on port 80
#   EXTRA_IP   add this address (with its prefix) to eth0, as a second address
#   VRRP_STATE MASTER or BACKUP: run keepalived for VRRP_VIP with VRRP_PRIO
set -eu

touch /root/.cache/net-finder/oui.txt /root/.cache/net-finder/mam.txt /root/.cache/net-finder/oui36.txt

if [ -n "${EXTRA_IP:-}" ]; then
	ip addr add "$EXTRA_IP" dev eth0
fi

if [ -n "${WEB_TITLE:-}" ]; then
	mkdir -p /srv/www
	printf '<!doctype html>\n<html><head><title>%s</title></head><body><h1>%s</h1></body></html>\n' \
		"$WEB_TITLE" "$WEB_TITLE" >/srv/www/index.html
	httpd -p 80 -h /srv/www
fi

if [ -n "${VRRP_STATE:-}" ]; then
	mkdir -p /etc/keepalived
	cat >/etc/keepalived/keepalived.conf <<CONF
vrrp_instance LAN {
	state $VRRP_STATE
	interface eth0
	virtual_router_id ${VRRP_ID:-51}
	priority $VRRP_PRIO
	advert_int 1
	virtual_ipaddress {
		$VRRP_VIP
	}
}
CONF
fi

exec "$@"
