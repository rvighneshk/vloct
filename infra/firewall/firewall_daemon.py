#!/usr/bin/env python3
"""Per-job /32 IP allowlist control daemon (127.0.0.1:9900) and loopback
authoritative pinning DNS responder (127.0.0.1:5353).

Uses Python stdlib only to keep memory footprint under 48m.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [scan-firewall] %(levelname)s %(message)s",
)
logger = logging.getLogger("scan-firewall")

DEMO_MODE = os.environ.get("DEMO_MODE", "false").lower() == "true"
VANTAGE_POINT = os.environ.get("VANTAGE_POINT", "demo").lower()
FIREWALL_HMAC_SECRET = os.environ.get("FIREWALL_HMAC_SECRET", "")
IPT_BIN = os.environ.get("IPT", "iptables-nft")
DEMO_TARGET_MAP = {
    "demo-target": "172.28.3.10",
    "demo-shadow-ai": "172.28.3.11",
}
UPSTREAM_DNS = ("127.0.0.11", 53)
READY_FILE = "/tmp/firewall_ready"

BLOCKED_NETWORKS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]

DNS_QTYPE_A = 1
DNS_QTYPE_NS = 2
DNS_QTYPE_CNAME = 5
DNS_QTYPE_MX = 15
DNS_QTYPE_TXT = 16
DNS_QTYPE_AAAA = 28
DNS_QTYPE_CAA = 257

FORWARDABLE_QTYPES = {
    DNS_QTYPE_NS,
    DNS_QTYPE_CNAME,
    DNS_QTYPE_MX,
    DNS_QTYPE_TXT,
    DNS_QTYPE_CAA,
}

DNS_HELPER_PREFIXES = ("_dmarc.", "_mta-sts.", "_strata-verify.")


def _normalize_host(hostname: str) -> str:
    return hostname.strip().lower().rstrip(".")


def _is_ip_allowed_prod(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return not any(addr in net for net in BLOCKED_NETWORKS)


def _matches_authorized(hostname: str, authorized_entries: list[dict[str, Any]]) -> bool:
    norm = _normalize_host(hostname)
    for entry in authorized_entries:
        domain = _normalize_host(str(entry.get("domain", "")))
        include_sub = bool(entry.get("include_subdomains", False))
        if not domain:
            continue
        if norm == domain:
            return True
        if include_sub and norm.endswith("." + domain):
            return True
    return False


def _matches_dns_forward_scope(qname: str, authorized_entries: list[dict[str, Any]]) -> bool:
    norm = _normalize_host(qname)
    if _matches_authorized(norm, authorized_entries):
        return True
    for prefix in DNS_HELPER_PREFIXES:
        if norm.startswith(prefix):
            stripped = norm[len(prefix) :]
            if _matches_authorized(stripped, authorized_entries):
                return True
    return False


def verify_grant_token(token: str) -> dict[str, Any]:
    if not FIREWALL_HMAC_SECRET:
        raise ValueError("FIREWALL_HMAC_SECRET not configured")
    parts = token.split(".")
    if len(parts) != 2:
        raise ValueError("Malformed grant token")
    payload_b64, sig_hex = parts
    expected_sig = hmac.new(
        FIREWALL_HMAC_SECRET.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig_hex, expected_sig):
        raise ValueError("Invalid grant token signature")
    padding = "=" * (-len(payload_b64) % 4)
    payload_bytes = base64.urlsafe_b64decode(payload_b64 + padding)
    payload = json.loads(payload_bytes.decode("utf-8"))
    exp = float(payload.get("exp", 0))
    if time.time() > exp:
        raise ValueError("Grant token expired")
    return payload


class FirewallState:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.active_job_id: str | None = None
        self.exp: float = 0.0
        self.authorized_domains: list[dict[str, Any]] = []
        self.pinned_hosts: dict[str, str] = {}
        self.allowed_ips: set[str] = set()

    def _flush_chain_locked(self) -> None:
        try:
            subprocess.run(
                [IPT_BIN, "-F", "SCAN_ALLOWLIST"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=5,
            )
        except Exception as exc:
            logger.error("Failed to flush SCAN_ALLOWLIST: %s", exc)

    def clear(self) -> None:
        with self._lock:
            self._flush_chain_locked()
            self.active_job_id = None
            self.exp = 0.0
            self.authorized_domains = []
            self.pinned_hosts = {}
            self.allowed_ips = set()

    def expire_if_needed(self) -> None:
        with self._lock:
            if self.active_job_id is not None and time.time() > self.exp:
                logger.info("Auto-expiring allowlist for job %s", self.active_job_id)
                self.clear()

    def activate(self, payload: dict[str, Any], hostnames: list[str]) -> dict[str, str]:
        job_id = str(payload.get("job_id", ""))
        exp = float(payload.get("exp", 0))
        raw_domains = payload.get("authorized_domains", [])
        authorized_entries: list[dict[str, Any]] = []
        for item in raw_domains:
            if isinstance(item, str):
                authorized_entries.append({"domain": item, "include_subdomains": False})
            elif isinstance(item, dict):
                authorized_entries.append(item)

        normalized_hosts = [_normalize_host(h) for h in hostnames if _normalize_host(h)]
        if not normalized_hosts:
            raise ValueError("No valid hostnames requested")

        if DEMO_MODE:
            pinned_demo: dict[str, str] = {}
            for host in normalized_hosts:
                if host not in DEMO_TARGET_MAP:
                    raise PermissionError(f"Host '{host}' forbidden in DEMO_MODE")
                pinned_demo[host] = DEMO_TARGET_MAP[host]
            with self._lock:
                self._flush_chain_locked()
                self.active_job_id = job_id
                self.exp = exp
                self.authorized_domains = [
                    {"domain": h, "include_subdomains": False} for h in pinned_demo
                ]
                self.pinned_hosts = dict(pinned_demo)
                self.allowed_ips = set(pinned_demo.values())
            return dict(pinned_demo)

        if VANTAGE_POINT != "connected":
            raise PermissionError(f"Egress activation disabled under vantage_point={VANTAGE_POINT}")

        resolved_map: dict[str, str] = {}
        ips_to_allow: set[str] = set()
        for host in normalized_hosts:
            if not _matches_authorized(host, authorized_entries):
                raise PermissionError(f"Host '{host}' outside signed grant scope")
            try:
                infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise ValueError(f"Failed to resolve '{host}': {exc}") from exc
            chosen_ip: str | None = None
            for info in infos:
                candidate = info[4][0]
                if _is_ip_allowed_prod(candidate):
                    chosen_ip = candidate
                    break
            if chosen_ip is None:
                raise PermissionError(f"Resolved IP for '{host}' is in blocked private/link-local range")
            resolved_map[host] = chosen_ip
            ips_to_allow.add(chosen_ip)

        with self._lock:
            self._flush_chain_locked()
            for ip_addr in sorted(ips_to_allow):
                subprocess.run(
                    [IPT_BIN, "-A", "SCAN_ALLOWLIST", "-d", f"{ip_addr}/32", "-p", "tcp", "-j", "ACCEPT"],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=5,
                )
            self.active_job_id = job_id
            self.exp = exp
            self.authorized_domains = authorized_entries
            self.pinned_hosts = resolved_map
            self.allowed_ips = ips_to_allow

        logger.info("Activated allowlist for job=%s hosts=%s", job_id, resolved_map)
        return dict(resolved_map)

    def lookup_pinned(self, qname: str) -> str | None:
        norm = _normalize_host(qname)
        with self._lock:
            if DEMO_MODE and norm in DEMO_TARGET_MAP:
                return DEMO_TARGET_MAP[norm]
            if self.active_job_id is not None and time.time() <= self.exp:
                return self.pinned_hosts.get(norm)
            return None

    def can_forward_dns(self, qname: str, qtype: int) -> bool:
        if DEMO_MODE or VANTAGE_POINT != "connected":
            return False
        if qtype not in FORWARDABLE_QTYPES:
            return False
        with self._lock:
            if self.active_job_id is None or time.time() > self.exp:
                return False
            return _matches_dns_forward_scope(qname, self.authorized_domains)


STATE = FirewallState()


class ControlHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("control %s", format % args)

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "demo_mode": DEMO_MODE})
            return
        self._send_json(404, {"detail": "not found"})

    def do_POST(self) -> None:
        content_length = int(self.headers.get("Content-Length", "0"))
        if content_length > 65536:
            self._send_json(413, {"detail": "payload too large"})
            return
        raw = self.rfile.read(content_length) if content_length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"detail": "invalid json"})
            return

        if self.path == "/allowlist/clear":
            STATE.clear()
            self._send_json(200, {"status": "cleared"})
            return

        if self.path == "/allowlist/activate":
            token = str(body.get("firewall_grant_token", ""))
            hostnames = body.get("hostnames", [])
            if not isinstance(hostnames, list):
                self._send_json(400, {"detail": "hostnames must be a list"})
                return
            try:
                grant = verify_grant_token(token)
                pinned = STATE.activate(grant, [str(h) for h in hostnames])
            except PermissionError as exc:
                self._send_json(403, {"detail": str(exc)})
                return
            except ValueError as exc:
                self._send_json(400, {"detail": str(exc)})
                return
            except Exception as exc:
                logger.exception("Allowlist activation error")
                self._send_json(500, {"detail": str(exc)})
                return
            self._send_json(200, {"status": "ok", "pinned": pinned})
            return

        self._send_json(404, {"detail": "not found"})


def _parse_dns_question(packet: bytes) -> tuple[int, int, str, int, int, bytes] | None:
    if len(packet) < 12:
        return None
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        return None
    idx = 12
    labels: list[str] = []
    while idx < len(packet):
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        if length > 63 or idx + length > len(packet):
            return None
        labels.append(packet[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
    if idx + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[idx : idx + 4])
    question_wire = packet[12 : idx + 4]
    qname = ".".join(labels).lower()
    return txid, flags, qname, qtype, qclass, question_wire


def _build_dns_response(
    txid: int,
    req_flags: int,
    question_wire: bytes,
    rcode: int,
    ipv4_answer: str | None = None,
) -> bytes:
    rd = req_flags & 0x0100
    # QR=1 (0x8000), AA=1 (0x0400), RD=copied, RA=1 (0x0080), RCODE
    resp_flags = 0x8480 | rd | (rcode & 0x000F)
    ancount = 1 if ipv4_answer is not None else 0
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, ancount, 0, 0)
    if ipv4_answer is None:
        return header + question_wire
    # Compression pointer 0xC00C points to question name at offset 12
    rdata = socket.inet_aton(ipv4_answer)
    answer = struct.pack("!HHHIH", 0xC00C, DNS_QTYPE_A, 1, 30, 4) + rdata
    return header + question_wire + answer


def _forward_udp_dns(packet: bytes) -> bytes | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3.0)
        sock.sendto(packet, UPSTREAM_DNS)
        resp, _ = sock.recvfrom(4096)
        return resp


def handle_dns_packet(packet: bytes) -> bytes | None:
    parsed = _parse_dns_question(packet)
    if parsed is None:
        return None
    txid, req_flags, qname, qtype, _qclass, question_wire = parsed

    pinned_ip = STATE.lookup_pinned(qname)
    if pinned_ip is not None:
        if qtype == DNS_QTYPE_A:
            return _build_dns_response(txid, req_flags, question_wire, rcode=0, ipv4_answer=pinned_ip)
        if qtype == DNS_QTYPE_AAAA:
            # Return NOERROR with 0 answers so clients cleanly use IPv4
            return _build_dns_response(txid, req_flags, question_wire, rcode=0, ipv4_answer=None)
        if STATE.can_forward_dns(qname, qtype):
            try:
                forwarded = _forward_udp_dns(packet)
                if forwarded:
                    return forwarded
            except Exception as exc:
                logger.warning("Upstream DNS forward failed for %s: %s", qname, exc)
        return _build_dns_response(txid, req_flags, question_wire, rcode=0, ipv4_answer=None)

    if STATE.can_forward_dns(qname, qtype):
        try:
            forwarded = _forward_udp_dns(packet)
            if forwarded:
                return forwarded
        except Exception as exc:
            logger.warning("Upstream DNS forward failed for %s: %s", qname, exc)
            return _build_dns_response(txid, req_flags, question_wire, rcode=2, ipv4_answer=None)

    # REFUSED (rcode=5) for out-of-scope domains
    return _build_dns_response(txid, req_flags, question_wire, rcode=5, ipv4_answer=None)


class UDPDNSHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        resp = handle_dns_packet(data)
        if resp is not None:
            sock.sendto(resp, self.client_address)


class TCPDNSHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(3.0)
        length_bytes = self.request.recv(2)
        if len(length_bytes) < 2:
            return
        msg_len = struct.unpack("!H", length_bytes)[0]
        if msg_len > 4096:
            return
        data = b""
        while len(data) < msg_len:
            chunk = self.request.recv(msg_len - len(data))
            if not chunk:
                return
            data += chunk
        resp = handle_dns_packet(data)
        if resp is not None:
            self.request.sendall(struct.pack("!H", len(resp)) + resp)


class ThreadingUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _expiry_loop(stop_event: threading.Event) -> None:
    while not stop_event.wait(5.0):
        STATE.expire_if_needed()


def main() -> None:
    stop_event = threading.Event()

    control_server = ThreadingHTTPServer(("127.0.0.1", 9900), ControlHandler)
    udp_dns_server = ThreadingUDPServer(("127.0.0.1", 5353), UDPDNSHandler)
    tcp_dns_server = ThreadingTCPServer(("127.0.0.1", 5353), TCPDNSHandler)

    threads = [
        threading.Thread(target=control_server.serve_forever, daemon=True, name="control-http"),
        threading.Thread(target=udp_dns_server.serve_forever, daemon=True, name="dns-udp"),
        threading.Thread(target=tcp_dns_server.serve_forever, daemon=True, name="dns-tcp"),
        threading.Thread(target=_expiry_loop, args=(stop_event,), daemon=True, name="expiry-reaper"),
    ]
    for t in threads:
        t.start()

    with open(READY_FILE, "w", encoding="utf-8") as fh:
        fh.write("ready\n")
    logger.info(
        "scan-firewall ready (DEMO_MODE=%s, VANTAGE_POINT=%s, control=127.0.0.1:9900, dns=127.0.0.1:5353)",
        DEMO_MODE,
        VANTAGE_POINT,
    )

    def _shutdown(signum: int, _frame: Any) -> None:
        logger.info("Shutting down on signal %s", signum)
        stop_event.set()
        STATE.clear()
        try:
            os.remove(READY_FILE)
        except OSError:
            pass
        control_server.shutdown()
        udp_dns_server.shutdown()
        tcp_dns_server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    while not stop_event.is_set():
        time.sleep(1.0)


if __name__ == "__main__":
    main()
