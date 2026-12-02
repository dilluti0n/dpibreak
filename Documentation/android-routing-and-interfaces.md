# Android routing and interfaces

Notes on how Android routes packets. Observed on one rooted
device. Others may differ.

| | |
|---|---|
| Device | Galaxy S26 (SM-S942N) |
| Android | 17 (CP2A.260605.016.S942NKSU4BZI6) |
| Kernel | 6.12.69-android16 (GKI) |
| iptables | 1.8.11 (legacy) |
| Date | 2026-12 |

## Kernel and tools

- `CONFIG_NETFILTER_NETLINK_QUEUE`,
  `CONFIG_NETFILTER_XT_TARGET_NFQUEUE`, `CONFIG_NETFILTER_XT_MATCH_U32`
  and `CONFIG_NETFILTER_XT_MATCH_MARK` are built in (`=y`).
- `CONFIG_NF_TABLES` is not set and there is no `nft` binary.
- DPIBreak musl release binary runs as is. musl cannot read Android's
  tzdata, so log times are in UTC.

## Routing by fwmark

The main routing table is empty.  netd creates a routing table per
network, numbered 1000 + ifindex and named after the interface
(`wlan0`, `rmnet1`, `v4-rmnet1`, ...), and `ip rule` picks the table
by the packet's fwmark and uid.

bionic's `socket()` and `connect()` pass the socket to netd, which
sets `SO_MARK` and packet's fwmark. The layout, from AOSP
`system/netd/include/Fwmark.h`:

    bit  0-15  netId (e.g. 0x6e wlan0, 0x64 rmnet1, 0x66 tun0)
    bit    16  network explicitly selected by the app
    bit    17  allowed to bypass VPN
    bit 18-19  permission
    bit    20  data usage accounted
    bit 21-28  reserved by AOSP
    bit 29-30  reserved for vendors
    bit    31  ingress CPU wakeup

A trimmed `ip rule` from the device:

    11000: iif lo oif wlan0 uidrange 0-0 lookup wlan0
    13000: fwmark 0x0/0x20000 iif lo uidrange 10370-10370 lookup tun0
    16000: fwmark 0x1006e/0x1ffff iif lo lookup wlan0
    16000: fwmark 0x10064/0x1ffff iif lo lookup rmnet1
    16000: fwmark 0x10066/0x1ffff iif lo uidrange 0-0 lookup tun0
    17000: iif lo oif wlan0 lookup wlan0
    23000: fwmark 0x6e/0x1ffff iif lo lookup wlan0
    31000: fwmark 0x0/0xffff iif lo lookup wlan0
    32000: unreachable

Rule 31000 is the default network. A packet whose netId matches no
network falls through to 32000.

Anyway, this results in any mark that steps on netd's bits getting the
packet 'routed'. So DPIBreak preserves reserved bits and only ORs in
`--mark` (`0x40000000` by default, a bit reserved for vendors), just
enough for prevent infinite loop on its own rules.

`0x40000000` is still a vendor bit and DPIBreak is not a vendor
(obviously). At least S26 does not use it on outgoing packets. To
check, look for rules that match or set it:

    iptables-save | grep -E 'mark 0x[0-9a-f]+/0x[4-7c-f][0-9a-f]{7}'

## Interfaces

| Interface | `type` | Link layer header |
|---|---|---|
| `wlan0` | 1 (Ethernet) | 14 bytes |
| `rmnet*` | 519 (`ARPHRD_RAWIP`) | none |
| `v4-rmnet*` | 65534 (`ARPHRD_NONE`) | none |

On the tested carrier (SK Telecom, APN `5g.sktelecom.com`) the
cellular network is IPv6 only: `rmnet*` has no IPv4 address, and
Android runs clat because the network has a NAT64 prefix
(`64:ff9b::/96`). Other carriers or APN settings may give dual-stack
IPv4 on `rmnet*` directly, without clat. On an IPv6-only network,
IPv4 reaches it in two ways:

- clat: an app that connects to an IPv4 address goes through
  `v4-rmnet*`, and clat translates it to IPv6 on `rmnet*`. The SYN/ACK
  is seen on both, as `64:ff9b::<v4>` and as the IPv4 address.
- DNS64/NAT64: an app that resolves an IPv4-only host gets a
  `64:ff9b::<v4>` AAAA record and connects over IPv6 directly; the
  carrier translates it.

On such a network most HTTPS is therefore IPv6, and the ip6tables
rule matters as much as the iptables one.

Because `rmnet*` has no link layer header, the rxring socket for
`--fake-autottl` is `SOCK_DGRAM`, where packets start at the IP header
on every link type.

## Further concerns and mitigations (untested)

- Apps behind a VPN (`tun0`): their routing depends on uid, which an
  injected packet (uid 0) does not have, so the injected packets
  likely leave through the default network and the connection fails.
  Excluding `tun+` from the queue avoids this.
- Apps that explicitly select a non-default network: keeping the
  original mark should route them correctly (rule 16000).
- Tethering: forwarded ClientHellos reach POSTROUTING, but NAT and BPF
  tethering offload may change what happens.
