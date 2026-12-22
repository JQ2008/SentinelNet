from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from typing import Any, Mapping

GENESIS_PREV_HASH = "GENESIS"
SUPPORTED_MODES = ("sha256", "hmac-sha256")
MIN_HMAC_KEY_BYTES = 32
MAX_HMAC_KEYRING_CHARS = 16 * 1024
MAX_HMAC_KEYS = 32
MAX_HMAC_KEY_ID_LENGTH = 64


class AuditChainError(Exception):
    """Raised when an audit chain entry fails signing or verification."""


def parse_hmac_keyring(raw: str | None = None) -> dict[str, bytes]:
    """Parse a bounded AUDIT_HMAC_KEYS keyring."""
    value = os.environ.get("AUDIT_HMAC_KEYS", "") if raw is None else raw
    if len(value) > MAX_HMAC_KEYRING_CHARS:
        raise AuditChainError("HMAC keyring exceeds maximum configured size")

    keyring: dict[str, bytes] = {}
    if not value.strip():
        return keyring

    for part in value.split(","):
        item = part.strip()
        if not item:
            continue
        if ":" not in item:
            raise AuditChainError("Malformed HMAC keyring entry (expected key_id:b64_secret)")

        key_id, encoded = item.split(":", 1)
        key_id = key_id.strip()
        if not key_id:
            raise AuditChainError("HMAC keyring entry missing key_id")
        if len(key_id) > MAX_HMAC_KEY_ID_LENGTH or not re.fullmatch(r"[A-Za-z0-9._-]+", key_id):
            raise AuditChainError("Invalid HMAC key_id; use 1-64 letters, digits, dots, underscores, or hyphens")
        if key_id in keyring:
            raise AuditChainError(f"Duplicate HMAC key_id={key_id!r}")
        if len(keyring) >= MAX_HMAC_KEYS:
            raise AuditChainError(f"HMAC keyring cannot contain more than {MAX_HMAC_KEYS} keys")

        try:
            secret = base64.b64decode(encoded.strip(), validate=True)
        except Exception as exc:
            raise AuditChainError(f"Invalid base64 secret for key_id={key_id!r}") from exc
        if len(secret) < MIN_HMAC_KEY_BYTES:
            raise AuditChainError(
                f"HMAC secret for key_id={key_id!r} must be at least {MIN_HMAC_KEY_BYTES} bytes"
            )
        keyring[key_id] = secret

    return keyring


def strict_keyed_enabled(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    return source.get("AUDIT_CHAIN_STRICT_KEYED", "").strip().lower() in {"1", "true", "yes", "on"}


def canonical_payload(entry: Mapping[str, Any]) -> bytes:
    """Serialize authenticated entry data, excluding only mutable chain linkage/digest."""
    payload = {k: v for k, v in entry.items() if k not in {"entry_hash", "prev_hash"}}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_entry_digest(
    entry: Mapping[str, Any], *, chain_mode: str, prev_hash: str,
    key_id: str | None = None, keyring: Mapping[str, bytes] | None = None,
) -> str:
    if chain_mode == "sha256":
        # Preserve the original standalone audit_chain SHA-256 format.
        payload = {k: v for k, v in entry.items() if k not in {"entry_hash", "chain_mode", "key_id", "prev_hash"}}
        message = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"|" + prev_hash.encode("utf-8")
        return hashlib.sha256(message).hexdigest()
    if chain_mode != "hmac-sha256":
        raise AuditChainError(f"Unsupported chain_mode={chain_mode!r}")
    if not key_id:
        raise AuditChainError("key_id is required for hmac-sha256 entries")
    if not keyring or key_id not in keyring:
        raise AuditChainError(f"Missing HMAC key for key_id={key_id!r}")
    secret = keyring[key_id]
    if len(secret) < MIN_HMAC_KEY_BYTES:
        raise AuditChainError(f"HMAC key {key_id!r} is shorter than {MIN_HMAC_KEY_BYTES} bytes")
    # The authenticated payload includes both chain_mode and key_id, preventing metadata edits/downgrades.
    message = b"SentinelNet-Audit-v1\0" + canonical_payload({**entry, "chain_mode": chain_mode, "key_id": key_id}) + b"\0" + prev_hash.encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def sign_entry(
    entry: Mapping[str, Any], *, prev_hash: str, chain_mode: str = "sha256",
    active_key_id: str | None = None, keyring: Mapping[str, bytes] | None = None,
) -> dict[str, Any]:
    if chain_mode not in SUPPORTED_MODES:
        raise AuditChainError(f"Unsupported chain_mode={chain_mode!r}")
    signed = dict(entry)
    signed["prev_hash"] = prev_hash
    signed["chain_mode"] = chain_mode
    if chain_mode == "hmac-sha256":
        if not active_key_id:
            raise AuditChainError("active_key_id is required when signing with hmac-sha256")
        signed["key_id"] = active_key_id
    else:
        signed.pop("key_id", None)
    signed["entry_hash"] = compute_entry_digest(
        signed, chain_mode=chain_mode, prev_hash=prev_hash,
        key_id=signed.get("key_id"), keyring=keyring,
    )
    return signed


def verify_chain(
    entries: list[Mapping[str, Any]], *, genesis_prev_hash: str = GENESIS_PREV_HASH,
    keyring: Mapping[str, bytes] | None = None, strict_keyed: bool | None = None,
) -> tuple[bool, str]:
    enforce_strict = strict_keyed_enabled() if strict_keyed is None else strict_keyed
    expected_prev = genesis_prev_hash
    seen_hmac = False
    for idx, entry in enumerate(entries):
        mode = entry.get("chain_mode", "sha256")
        if mode not in SUPPORTED_MODES:
            return False, f"entry[{idx}]: Unsupported chain_mode={mode!r}"
        if seen_hmac and mode != "hmac-sha256":
            return False, f"entry[{idx}]: rejected downgrade from keyed to unkeyed chain"
        if enforce_strict and mode != "hmac-sha256":
            return False, f"entry[{idx}]: rejected non-keyed chain_mode={mode!r} in strict mode"
        if entry.get("prev_hash") != expected_prev:
            return False, f"entry[{idx}]: prev_hash mismatch"
        try:
            expected_digest = compute_entry_digest(
                entry, chain_mode=mode, prev_hash=expected_prev,
                key_id=entry.get("key_id"), keyring=keyring,
            )
        except AuditChainError as exc:
            return False, f"entry[{idx}]: {exc}"
        actual = entry.get("entry_hash")
        if not isinstance(actual, str) or not hmac.compare_digest(actual, expected_digest):
            return False, f"entry[{idx}]: digest verification failed"
        if mode == "hmac-sha256":
            seen_hmac = True
        expected_prev = actual
    return True, "ok"
