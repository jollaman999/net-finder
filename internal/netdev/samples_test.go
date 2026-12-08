// The device outputs below are written by hand after the layouts shown in
// the vendors' public command references and common examples of them. None
// of them has been checked against a real device. Addresses are from the
// documentation ranges (192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32) and
// MACs are locally administered (02:00:00:...).

package netdev

const ciscoShowVersion = `Cisco IOS XE Software, Version 17.03.04a
Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4a, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2021 by Cisco Systems, Inc.
Compiled Tue 20-Jul-21 04:59 by mcpre


Cisco IOS-XE software, Copyright (c) 2005-2021 by cisco Systems, Inc.
All rights reserved.  Certain components of Cisco IOS-XE software are
licensed under the GNU General Public License ("GPL") Version 2.0.

ROM: IOS-XE ROMMON
BOOTLDR: System Bootstrap, Version 17.6.1r[FC2], RELEASE SOFTWARE (P)

sw1 uptime is 3 weeks, 2 days, 4 hours, 11 minutes
Uptime for this control processor is 3 weeks, 2 days, 4 hours, 13 minutes
System returned to ROM by Reload Command
System image file is "flash:packages.conf"
Last reload reason: Reload Command`

const ciscoShowIPARP = `Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.0.2.1               -   0200.0000.0001  ARPA   Vlan10
Internet  192.0.2.10             12   0200.0000.000a  ARPA   Vlan10
Internet  192.0.2.20              0   Incomplete      ARPA
Internet  198.51.100.7            3   0200.0000.0107  ARPA   GigabitEthernet1/0/24`

const ciscoShowIPv6Neighbors = `IPv6 Address                              Age Link-layer Addr State Interface
2001:DB8::1                                 0 0200.0000.0001  REACH Vl10
FE80::FF:FE00:1                             2 0200.0000.0001  STALE Vl10
2001:DB8::A                                 1 0200.0000.000a  STALE Vl10
2001:DB8::9                                 0 -               INCMP Vl10`

const nxosShowIPARP = `
Flags: * - Adjacencies learnt on non-active FHRP router
       + - Adjacencies synced via CFSoE
       # - Adjacencies Throttled for Glean
       D - Static Adjacencies attached to down interface

IP ARP Table for context default
Total number of entries: 3
Address         Age       MAC Address     Interface       Flags
192.0.2.1       00:01:23  0200.0000.0001  Vlan10
192.0.2.2       00:00:12  INCOMPLETE      Vlan10
192.0.2.3       00:12:40  0200.0000.0003  Ethernet1/1`

const nxosShowIPv6Neighbor = `
Flags: # - Adjacencies Throttled for Glean
       G - Adjacencies of vPC peer with G/W bit

IPv6 Adjacency Table for VRF default
Total number of entries: 2
Address         Age       MAC Address     Pref Source     Interface
2001:db8::1     00:02:39  0200.0000.0001  50   icmpv6     Vlan10
fe80::ff:fe00:1 00:02:39  0200.0000.0001  50   icmpv6     Vlan10`

const aristaShowIPARP = `Address         Age (sec)  Hardware Addr   Interface
192.0.2.1         0:00:12  0200.0000.0001  Vlan10, Ethernet1
192.0.2.2             N/A  0200.0000.0002  Vlan20, not learned`

const junosShowVersion = `Hostname: r1
Model: mx204
Junos: 21.4R3.15
JUNOS OS Kernel 64-bit  [20220915.f0321c3_builder_stable_12_214]
JUNOS OS libs [20220915.f0321c3_builder_stable_12_214]
JUNOS OS runtime [20220915.f0321c3_builder_stable_12_214]`

const junosShowARP = `MAC Address       Address         Interface                Flags
02:00:00:00:00:01 192.0.2.1       ge-0/0/0.0               none
02:00:00:00:00:02 192.0.2.2       irb.10 [ge-0/0/1.0]      none
Total entries: 2`

const junosShowIPv6Neighbors = `IPv6 Address                 Linklayer Address  State       Exp   Rtr  Secure  Interface
2001:db8::1                  02:00:00:00:00:01  stale       546   yes  no      ge-0/0/0.0
fe80::ff:fe00:1              02:00:00:00:00:01  reachable   28    yes  no      ge-0/0/0.0
2001:db8::9                  none               incomplete  1     no   no      ge-0/0/0.0
2001:db8:1234:5678:9abc:def0:1234:5678
                             02:00:00:00:00:05  reachable   12    no   no      irb.10
Total entries: 4`

const vrpDisplayVersion = `Huawei Versatile Routing Platform Software
VRP (R) software, Version 8.180 (CE6850EI V200R005C10SPC800)
Copyright (C) 2012-2018 Huawei Technologies Co., Ltd.
HUAWEI CE6850-48T4Q-EI uptime is 120 days, 2 hours, 3 minutes`

const vrpDisplayARP = `IP ADDRESS      MAC ADDRESS     EXPIRE(M) TYPE        INTERFACE      VPN-INSTANCE
                                          VLAN/CEVLAN PVC
------------------------------------------------------------------------------
192.0.2.1       0200-0000-0001            I -         Vlanif10
192.0.2.2       0200-0000-0002  20        D-0         GE0/0/1
                                          10/-
192.0.2.3       0200-0000-0003  15        D-0         GE0/0/2
                                          10/-
192.0.2.4       Incomplete      1         D-0         GE0/0/3
------------------------------------------------------------------------------
Total:4         Dynamic:3       Static:0     Interface:1`

const vrpDisplayIPv6Neighbors = `-----------------------------------------------------------------------------
IPv6 Address : 2001:DB8::2
Link-layer   : 0200-0000-0002                     State : STALE
Interface    : Vlanif10                            Age   : 7
VLAN         : 10                                  CEVLAN: -
VPN name     :                                     Is Router: TRUE
Secure FLAG  : UN-SECURE
-----------------------------------------------------------------------------
IPv6 Address : FE80::FF:FE00:2
Link-layer   : 0200-0000-0002                     State : STALE
Interface    : Vlanif10                            Age   : 7
VLAN         : 10                                  CEVLAN: -
VPN name     :                                     Is Router: TRUE
Secure FLAG  : UN-SECURE
-----------------------------------------------------------------------------
IPv6 Address : 2001:DB8::9
Link-layer   : 0000-0000-0000                     State : INCMP
Interface    : Vlanif10                            Age   : -
VLAN         : 10                                  CEVLAN: -
VPN name     :                                     Is Router: FALSE
Secure FLAG  : UN-SECURE
-----------------------------------------------------------------------------
Total: 3         Dynamic: 3         Static: 0`

const comwareDisplayVersion = `H3C Comware Software, Version 7.1.070, Release 6635P07
Copyright (c) 2004-2021 New H3C Technologies Co., Ltd. All rights reserved.
H3C S6520X-30QC-EI uptime is 0 weeks, 3 days, 1 hour, 22 minutes
Last reboot reason : User reboot`

const comwareDisplayARP = `  Type: S-Static   D-Dynamic   O-Openflow   R-Rule   M-Multiport  I-Invalid
IP address      MAC address    VLAN/VSI name Interface                Aging Type
192.0.2.1       0200-0000-0001 10            GE1/0/1                  1167  D
192.0.2.2       0200-0000-0002 N/A           Vlan10                   20    D`

const comwareDisplayIPv6Neighbors = `Type: S-Static    D-Dynamic    O-Openflow    R-Rule    IS-Invalid static
IPv6 address                   Link layer     VID  Interface   State T  Aging
2001:DB8::1                    0200-0000-0001 10   GE1/0/1     STALE D  238
FE80::FF:FE00:1                0200-0000-0001 10   GE1/0/1     REACH D  2`

const arubaBanner = `HP J9729A 2920-48G-POE+ Switch
Software revision WB.16.10.0009

(C) Copyright 2019 Hewlett Packard Enterprise Development LP

                       RESTRICTED RIGHTS LEGEND
 Confidential computer software. Valid license from HPE required for possession,
 use or copying.

We'd like to keep you up to date about:
  * Software feature updates
  * New product announcements
  * Special events

Please register your products now at:  www.hpe.com/networking/register

`

const arubaShowVersion = `Image stamp:    /ws/swbuildm/rel_ukiah_qaoff/code/build/bom(swbuildm_rel_ukiah_qaoff_rel_ukiah)
                Mar  6 2019 10:28:40
                WB.16.10.0009
                1223
Boot Image:     Primary`

const arubaShowARP = `
 IP ARP table

  IP Address       MAC Address       Type    Port
  ---------------  ----------------- ------- ----
  192.0.2.1        020000-000001     dynamic 1
  192.0.2.2        020000-000002     dynamic 24
  192.0.2.3        020000-000003     static  Trk1`

const routerOSResource = `                   uptime: 3w2d4h11m
                  version: 7.11.2 (stable)
               build-time: Aug/31/2023 13:55:47
         factory-software: 7.1
              free-memory: 197.3MiB
                 cpu: ARMv7
              board-name: hEX
                 platform: MikroTik`

const routerOSARP = ` 0 DC address=192.0.2.1 mac-address=02:00:00:00:00:01 interface=bridge status=reachable
 1 DC address=192.0.2.10 mac-address=02:00:00:00:00:0A interface=ether2 status=stale
 2  I address=192.0.2.20 interface=bridge status=failed
 3 X  address=192.0.2.30 mac-address=02:00:00:00:00:1E interface=bridge
 4  C address=192.0.2.40 mac-address=02:00:00:00:00:28 interface=bridge comment="lab printer" status=permanent`

const routerOSIPv6Neighbors = ` 0 address=2001:db8::1 interface=bridge mac-address=02:00:00:00:00:01 status=reachable
 1 address=fe80::ff:fe00:1 interface=bridge mac-address=02:00:00:00:00:01 router=yes status=stale
 2 address=2001:db8::9 interface=bridge status=failed`
