from __future__ import annotations

import hashlib
import json
import os
import uuid
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

NONCE_SIZE = 12


def build_evidence_aad(
    *,
    tenant_id: uuid.UUID | str,
    scan_id: uuid.UUID | str,
    finding_id: uuid.UUID | str,
) -> bytes:
    return f"{tenant_id}|{scan_id}|{finding_id}".encode("utf-8")


def canonical_evidence_bytes(evidence: dict[str, Any]) -> bytes:
    return json.dumps(
        evidence,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def encrypt_evidence(evidence: dict[str, Any], *, aad: bytes) -> tuple[bytes, str]:
    settings = get_settings()
    keys = settings.parsed_encryption_keys()
    active_key_id, active_key = next(iter(keys.items()))

    plaintext = canonical_evidence_bytes(evidence)
    sha256_hex = hashlib.sha256(plaintext).hexdigest()

    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(active_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    blob = f"{active_key_id}:".encode("ascii") + nonce + ciphertext
    return blob, sha256_hex


def decrypt_evidence(blob: bytes, *, aad: bytes) -> dict[str, Any]:
    sep_idx = blob.find(b":")
    if sep_idx <= 0:
        raise ValueError("Invalid encrypted evidence blob: missing key version prefix")
    key_id = blob[:sep_idx].decode("ascii")
    payload = blob[sep_idx + 1 :]
    if len(payload) <= NONCE_SIZE:
        raise ValueError("Invalid encrypted evidence blob: payload too short")

    settings = get_settings()
    keys = settings.parsed_encryption_keys()
    key = keys.get(key_id)
    if key is None:
        raise ValueError(f"Unknown encryption key_id '{key_id}'")

    nonce = payload[:NONCE_SIZE]
    ciphertext = payload[NONCE_SIZE:]
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))
