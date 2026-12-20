#!/bin/sh
set -eu

if iptables-nft -L OUTPUT >/dev/null 2>&1; then
    export IPT="iptables-nft"
    export IP6T="ip6tables-nft"
elif iptables-legacy -L OUTPUT >/dev/null 2>&1; then
    export IPT="iptables-legacy"
    export IP6T="ip6tables-legacy"
else
    echo "FATAL: No working iptables backend in kernel" >&2
    exit 1
fi

# 1. Drop all non-loopback IPv6 (blocks ::ffff:0:0/96 IPv4-mapped IPv6 & fe80::/10 link-local SSRF)
$IP6T -F OUTPUT
$IP6T -P OUTPUT DROP
$IP6T -A OUTPUT -o lo -j ACCEPT

# 2. Reset IPv4 OUTPUT & create dynamic per-job SCAN_ALLOWLIST chain
$IPT -F OUTPUT
$IPT -P OUTPUT DROP
$IPT -N SCAN_ALLOWLIST 2>/dev/null || $IPT -F SCAN_ALLOWLIST

# 3. Block scanner-worker (UID 10001) from bypassing 127.0.0.1:5353 via direct UDP/TCP port 53 or Docker embedded DNS (127.0.0.11, which DNATs port 53 to an ephemeral port in nat OUTPUT)
$IPT -A OUTPUT -m owner --uid-owner 10001 -d 127.0.0.11/32 -j REJECT
$IPT -A OUTPUT -m owner --uid-owner 10001 -p udp --dport 53 -j REJECT
$IPT -A OUTPUT -m owner --uid-owner 10001 -p tcp --dport 53 -j REJECT

# 4. Allow loopback (127.0.0.1:9900 control, 127.0.0.1:5353 pinned DNS, 127.0.0.11:53 Docker DNS for UID 0) & established replies
$IPT -A OUTPUT -o lo -j ACCEPT
$IPT -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
$IPT -A OUTPUT ! -o lo -d 127.0.0.0/8 -j REJECT

# 5. Allow narrow control-plane channel ONLY to api (172.28.1.10:8000)
$IPT -A OUTPUT -d 172.28.1.10/32 -p tcp --dport 8000 -j ACCEPT

# 6. Mode-specific base rules before jumping to per-job SCAN_ALLOWLIST
if [ "${DEMO_MODE:-false}" = "true" ]; then
    # DEMO_MODE: allow ONLY demo-target (172.28.3.10:3000) and demo-shadow-ai (172.28.3.11:11434); SCAN_ALLOWLIST remains empty and external internet is DROPPED
    $IPT -A OUTPUT -d 172.28.3.10/32 -p tcp --dport 3000 -j ACCEPT
    $IPT -A OUTPUT -d 172.28.3.11/32 -p tcp --dport 11434 -j ACCEPT
else
    # Production: unconditionally REJECT all private, link-local/IMDS, CGNAT, Docker bridge, TEST-NET, and multicast CIDRs
    for CIDR in \
        0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 \
        192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 \
        198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4; do
        $IPT -A OUTPUT -d "$CIDR" -j REJECT
    done
    # Allow ONLY scan-firewall daemon (UID 0) upstream UDP/TCP 53 resolution during grant activation
    if [ "${VANTAGE_POINT:-connected}" = "connected" ]; then
        $IPT -A OUTPUT -m owner --uid-owner 0 -p udp --dport 53 -j ACCEPT
        $IPT -A OUTPUT -m owner --uid-owner 0 -p tcp --dport 53 -j ACCEPT
        $IPT -A OUTPUT -j SCAN_ALLOWLIST
    fi
fi

exec python /usr/local/bin/firewall_daemon.py
