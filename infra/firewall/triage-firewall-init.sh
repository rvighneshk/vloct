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

if [ -z "${LLM_BASE_URL:-}" ]; then
    echo "FATAL: LLM_BASE_URL must be set when using docker-compose.sovereign-llm.yml" >&2
    exit 1
fi

# Resolve LLM_BASE_URL host & port once, rejecting private/IMDS/bridge CIDRs unless explicitly pinned via LLM_ALLOWED_IP
RESOLVED="$(python - <<'PY'
import ipaddress, os, socket, sys
from urllib.parse import urlparse

url = os.environ["LLM_BASE_URL"]
parsed = urlparse(url)
if parsed.scheme not in ("https", "http") or not parsed.hostname:
    sys.exit("FATAL: Invalid LLM_BASE_URL")
port = parsed.port or (443 if parsed.scheme == "https" else 80)

override_ip = os.environ.get("LLM_ALLOWED_IP", "").strip()
if override_ip:
    ip_obj = ipaddress.IPv4Address(override_ip)
else:
    infos = socket.getaddrinfo(parsed.hostname, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    if not infos:
        sys.exit(f"FATAL: Could not resolve IPv4 for {parsed.hostname}")
    ip_obj = ipaddress.IPv4Address(infos[0][4][0])

forbidden = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]
for net in forbidden:
    if ip_obj in net:
        sys.exit(f"FATAL: Resolved LLM IP {ip_obj} falls inside forbidden CIDR {net}")

print(f"{ip_obj} {port}")
PY
)"

LLM_IP="$(echo "$RESOLVED" | awk '{print $1}')"
LLM_PORT="$(echo "$RESOLVED" | awk '{print $2}')"

# 1. Drop all non-loopback IPv6
$IP6T -F OUTPUT
$IP6T -P OUTPUT DROP
$IP6T -A OUTPUT -o lo -j ACCEPT

# 2. Default-DROP IPv4 OUTPUT
$IPT -F OUTPUT
$IPT -P OUTPUT DROP
$IPT -A OUTPUT -o lo -j ACCEPT
$IPT -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# 3. Allow ONLY api control-plane (172.28.1.10:8000) and the single /32 pinned Sovereign LLM IP:port
$IPT -A OUTPUT -d 172.28.1.10/32 -p tcp --dport 8000 -j ACCEPT
$IPT -A OUTPUT -d "${LLM_IP}/32" -p tcp --dport "${LLM_PORT}" -j ACCEPT

# 4. Block direct DNS from triage-worker (UID 10002) and all private/IMDS/Docker CIDRs
$IPT -A OUTPUT -m owner --uid-owner 10002 -p udp --dport 53 -j REJECT
$IPT -A OUTPUT -m owner --uid-owner 10002 -p tcp --dport 53 -j REJECT
for CIDR in \
    0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 \
    192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
    $IPT -A OUTPUT -d "$CIDR" -j REJECT
done

touch /tmp/triage_firewall_ready
echo "[triage-firewall] Pinned egress ready: api=172.28.1.10:8000 llm=${LLM_IP}:${LLM_PORT}"
exec tail -f /dev/null
