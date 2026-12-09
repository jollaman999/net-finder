# One image for every container of the demo network: net-finder itself and
# the hosts it finds. run.sh builds it from a directory it puts together, with
# the net-finder and l2 binaries it built and a small OUI file next to this one.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# nftables is what net-finder takes its scan out of connection tracking with;
# the rest are the services of the hosts. openssh-server and sudo are for the
# host net-finder collects from over SSH.
RUN apk add --no-cache nftables busybox-extras dnsmasq keepalived redis openssh-server sudo

COPY net-finder l2 host.sh /usr/local/bin/
# The OUI database net-finder would download, cut down to the vendors of the
# demo hosts. host.sh marks it fresh on every start so nothing is downloaded.
COPY oui.txt /root/.cache/net-finder/oui.txt
RUN touch /root/.cache/net-finder/mam.txt /root/.cache/net-finder/oui36.txt

ENTRYPOINT ["host.sh"]
