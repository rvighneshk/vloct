"""Deterministic secrets + Malaysian PII redaction and prompt-injection escaping.

All untrusted scanner evidence (HTTP banners, HTML titles, headers, body snippets) MUST
pass through this module BEFORE ever leaving the air-gapped API control plane for
triage-worker or any OpenAI-compatible Sovereign LLM endpoint.
"""

from __future__ import annotations

import json
import re
import secrets
from collections import Counter
from typing import Any
from xml.sax.saxutils import escape as xml_escape

# --- 1. Control, ANSI & Unicode Bidirectional Spoofing Stripping ---
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
# Unicode bidi overrides/isolates/marks + zero-width format chars + soft hyphen
_UNICODE_BIDI_AND_INVISIBLE_RE = re.compile(
    r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u061c\ufeff\u00ad]"
)
# ASCII control chars except \t (0x09) and \n (0x0a)
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# --- 2. Secrets & Credential Redaction Patterns (Ordered Most-Specific First) ---
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_AUTH_BEARER_RE = re.compile(
    r"(?i)(\bauthorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s,;\"'<>]+)"
)
_STANDALONE_BEARER_RE = re.compile(
    r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{16,})"
)
_CONN_URI_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/@\"'<>]+:)([^@\s\"'<>]+)(@)"
)
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")
_OPENAI_ANTHROPIC_KEY_RE = re.compile(
    r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|rk_live_[A-Za-z0-9]{16,})\b"
)
_GITHUB_GITLAB_KEY_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{16,})\b"
)
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_COOKIE_HEADER_RE = re.compile(
    r"(?i)(\b(?:set-cookie|cookie)\s*:\s*)([^\r\n]+)"
)
_GENERIC_KV_SECRET_RE = re.compile(
    r"(?i)([\"']?(?:password|passwd|pwd|secret|client_secret|api_key|apikey|access_token|refresh_token|private_key|aws_secret_access_key|session_id|x-api-key)[\"']?\s*[:=]\s*[\"']?)([^\s,;\"'<>}\]]{6,})([\"']?)"
)

# --- 3. Malaysian PII & Luhn Payment Card Redaction Patterns ---
# Valid Malaysian MyKad state/place-of-birth (PB) codes (JPN Malaysia 01-16, 21-59, 60-68, 71-79, 82-99)
_VALID_MYKAD_PB_CODES = (
    set(range(1, 17))
    | set(range(21, 60))
    | set(range(60, 69))
    | set(range(71, 80))
    | set(range(82, 100))
)
_MYKAD_HYPHENATED_RE = re.compile(
    r"\b(\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])-(\d{2})-(\d{4})\b"
)
# Unhyphenated 12-digit MyKad when preceded by IC/NRIC/MyKad/KP context label
_MYKAD_LABELED_UNHYPHENATED_RE = re.compile(
    r"(?i)(\b(?:mykad|nric|ic(?:\s*no\.?|\s*number)?|no\.?\s*kp|kad\s*pengenalan)\s*[:=#-]?\s*)(\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(\d{2})(\d{4})\b"
)

# Malaysian +60 phone numbers (mobile +601x and landline +603/+604/+605/+606/+607/+608x/+609)
_MY_PHONE_INTL_RE = re.compile(
    r"(?<!\d)(?:\+?60[\s-]?(?:1[0-9]|[3-9]\d?)[\s-]?\d{3,4}[\s-]?\d{4})(?!\d)"
)
# Malaysian local mobile 01x-xxxx xxxx or 01xxxxxxxx
_MY_PHONE_LOCAL_MOBILE_RE = re.compile(
    r"(?<!\d)01[0-9][-\s]?\d{3,4}[-\s]?\d{4}(?!\d)"
)

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# Candidate 13-19 digit payment card sequences (validated via Luhn checksum before redacting)
_CARD_CANDIDATE_RE = re.compile(
    r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "x-api-key",
        "access_token",
        "refresh_token",
        "private_key",
        "token",
    }
)


def passes_luhn(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial all-zero or repeated-digit sequences
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_mykad_date_and_pb(yy: str, mm: str, dd: str, pb: str) -> bool:
    month = int(mm)
    day = int(dd)
    pb_int = int(pb)
    if pb_int not in _VALID_MYKAD_PB_CODES:
        return False
    if month == 2 and day > 29:
        return False
    if month in (4, 6, 9, 11) and day > 30:
        return False
    return 1 <= month <= 12 and 1 <= day <= 31


def sanitize_control_and_bidi(text: str, counts: Counter[str]) -> str:
    """Strip ANSI escape sequences, Unicode bidirectional overrides, and control chars."""
    out, n_ansi = _ANSI_ESCAPE_RE.subn("", text)
    if n_ansi:
        counts["ansi_escape_stripped"] += n_ansi

    out, n_bidi = _UNICODE_BIDI_AND_INVISIBLE_RE.subn("", out)
    if n_bidi:
        counts["bidi_or_invisible_stripped"] += n_bidi

    out, n_ctrl = _ASCII_CTRL_RE.subn("", out)
    if n_ctrl:
        counts["control_char_stripped"] += n_ctrl

    return out


def redact_text(text: str, counts: Counter[str] | None = None) -> tuple[str, dict[str, int]]:
    """Deterministically redact secrets, Malaysian PII, Luhn cards, and strip bidi/ANSI."""
    counter: Counter[str] = counts if counts is not None else Counter()
    out = sanitize_control_and_bidi(text, counter)

    # 1. PEM Private Keys
    out, n = _PEM_PRIVATE_KEY_RE.subn("[REDACTED_PRIVATE_KEY]", out)
    if n:
        counter["secret_private_key"] += n

    # 2. JWTs
    out, n = _JWT_RE.subn("[REDACTED_JWT]", out)
    if n:
        counter["secret_jwt"] += n

    # 3. Connection URIs with embedded credentials
    out, n = _CONN_URI_RE.subn(r"\1[REDACTED_SECRET]\3", out)
    if n:
        counter["secret_connection_uri"] += n

    # 4. Authorization headers & standalone Bearer tokens
    out, n = _AUTH_BEARER_RE.subn(r"\1[REDACTED_TOKEN]", out)
    if n:
        counter["secret_bearer"] += n
    out, n = _STANDALONE_BEARER_RE.subn(r"\1[REDACTED_TOKEN]", out)
    if n:
        counter["secret_bearer"] += n

    # 5. Cloud / API keys
    for pat, label, key in (
        (_AWS_ACCESS_KEY_RE, "[REDACTED_AWS_KEY]", "secret_aws_key"),
        (_OPENAI_ANTHROPIC_KEY_RE, "[REDACTED_API_KEY]", "secret_api_key"),
        (_GITHUB_GITLAB_KEY_RE, "[REDACTED_GIT_TOKEN]", "secret_git_token"),
        (_SLACK_TOKEN_RE, "[REDACTED_SLACK_TOKEN]", "secret_slack_token"),
        (_GOOGLE_API_KEY_RE, "[REDACTED_GOOGLE_KEY]", "secret_google_key"),
    ):
        out, n = pat.subn(label, out)
        if n:
            counter[key] += n

    # 6. Cookie / Set-Cookie headers
    out, n = _COOKIE_HEADER_RE.subn(r"\1[REDACTED_COOKIE]", out)
    if n:
        counter["secret_cookie"] += n

    # 7. Generic key-value secrets (skip values already replaced with [REDACTED_...])
    def _replace_kv(match: re.Match[str]) -> str:
        val = match.group(2)
        if val.startswith("[REDACTED_"):
            return match.group(0)
        counter["secret_kv"] += 1
        return f"{match.group(1)}[REDACTED_SECRET]{match.group(3)}"

    out = _GENERIC_KV_SECRET_RE.sub(_replace_kv, out)

    # 8. Malaysian MyKad NRIC (hyphenated)
    def _replace_mykad_hyph(match: re.Match[str]) -> str:
        yy, mm, dd, pb, _seq = match.groups()
        if _valid_mykad_date_and_pb(yy, mm, dd, pb):
            counter["pii_mykad_nric"] += 1
            return "[REDACTED_MYKAD]"
        return match.group(0)

    out = _MYKAD_HYPHENATED_RE.sub(_replace_mykad_hyph, out)

    # 9. Malaysian MyKad NRIC (labeled unhyphenated 12 digits)
    def _replace_mykad_labeled(match: re.Match[str]) -> str:
        prefix, yy, mm, dd, pb, _seq = match.groups()
        if _valid_mykad_date_and_pb(yy, mm, dd, pb):
            counter["pii_mykad_nric"] += 1
            return f"{prefix}[REDACTED_MYKAD]"
        return match.group(0)

    out = _MYKAD_LABELED_UNHYPHENATED_RE.sub(_replace_mykad_labeled, out)

    # 10. Emails (before phone to avoid any accidental partial overlap)
    out, n = _EMAIL_RE.subn("[REDACTED_EMAIL]", out)
    if n:
        counter["pii_email"] += n

    # 11. Malaysian phone numbers (+60 & 01x)
    out, n = _MY_PHONE_INTL_RE.subn("[REDACTED_MY_PHONE]", out)
    if n:
        counter["pii_my_phone"] += n
    out, n = _MY_PHONE_LOCAL_MOBILE_RE.subn("[REDACTED_MY_PHONE]", out)
    if n:
        counter["pii_my_phone"] += n

    # 12. Luhn-validated payment card numbers
    def _replace_card(match: re.Match[str]) -> str:
        raw = match.group(0)
        # Skip strings that look like ISO timestamps or hyphenated UUIDs/hashes
        digits = re.sub(r"[^0-9]", "", raw)
        if passes_luhn(digits):
            counter["pii_payment_card"] += 1
            return "[REDACTED_CARD]"
        return raw

    out = _CARD_CANDIDATE_RE.sub(_replace_card, out)

    return out, dict(counter)


def redact_evidence_object(
    obj: Any,
    *,
    max_str_len: int = 1200,
    max_items: int = 32,
    _counts: Counter[str] | None = None,
) -> tuple[Any, dict[str, int]]:
    """Recursively redact and bound untrusted scanner evidence dictionaries/lists/strings."""
    counts = _counts if _counts is not None else Counter()

    if isinstance(obj, str):
        redacted, _ = redact_text(obj, counts)
        if len(redacted) > max_str_len:
            redacted = redacted[:max_str_len] + "...[TRUNCATED]"
        return redacted, dict(counts)

    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(obj.items()):
            if idx >= max_items:
                out["_truncated_keys"] = len(obj) - max_items
                break
            key_str, _ = redact_text(str(k)[:128], counts)
            if key_str.lower() in _SENSITIVE_KEY_NAMES and v is not None:
                counts["secret_sensitive_header_or_field"] += 1
                out[key_str] = "[REDACTED_SENSITIVE_FIELD]"
            else:
                out[key_str], _ = redact_evidence_object(
                    v,
                    max_str_len=max_str_len,
                    max_items=max_items,
                    _counts=counts,
                )
        return out, dict(counts)

    if isinstance(obj, list):
        items = [
            redact_evidence_object(
                item,
                max_str_len=max_str_len,
                max_items=max_items,
                _counts=counts,
            )[0]
            for item in obj[:max_items]
        ]
        if len(obj) > max_items:
            items.append(f"...[{len(obj) - max_items} additional items truncated]")
        return items, dict(counts)

    return obj, dict(counts)


def escape_xml_untrusted(text: str) -> str:
    """Escape XML syntax so untrusted banners/titles cannot break out of evidence tags."""
    return xml_escape(text, entities={'"': "&quot;", "'": "&apos;"})


def format_untrusted_evidence_xml(
    evidence: Any,
    *,
    nonce: str | None = None,
    max_str_len: int = 1200,
) -> tuple[str, str, dict[str, int]]:
    """Redact evidence, XML-escape it, and wrap in a nonce-fenced untrusted XML envelope."""
    resolved_nonce = nonce or secrets.token_hex(12)
    redacted_obj, counts = redact_evidence_object(evidence, max_str_len=max_str_len)
    if isinstance(redacted_obj, str):
        serialized = redacted_obj
    else:
        serialized = json.dumps(redacted_obj, ensure_ascii=True, sort_keys=True)
    escaped_body = escape_xml_untrusted(serialized)
    xml_block = (
        f'<untrusted_scanner_evidence nonce="{resolved_nonce}">\n'
        f"{escaped_body}\n"
        f"</untrusted_scanner_evidence>"
    )
    return xml_block, resolved_nonce, counts


def contains_unredacted_sensitive_data(text: str) -> list[str]:
    """Detect whether an LLM response accidentally echoes secrets or Malaysian PII."""
    _, counts = redact_text(text)
    sensitive_hits = [
        key
        for key, count in counts.items()
        if count > 0 and (key.startswith("secret_") or key.startswith("pii_"))
    ]
    return sorted(sensitive_hits)
