from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any, Mapping

GENESIS_PREV_HASH = "GENESIS"
SUPPORTED_MODES = ("sha256", "hmac-sha256")


class AuditChainError(Exception):
    """Raised when an audit chain entry fails signing or verification."""


def parse_hmac_keyring(raw: str | None = None) -> dict[str, bytes]:
    """Parse AUDIT_HMAC_KEYS into a {key_id: secret_bytes} mapping.

    Expected format: comma-separated key_id:base64_secret pairs, e.g.:
        k2026a:c2VjcmV0LWE=,k2026b:c2VjcmV0LWI=
    """
    value = os.environ.get("AUDIT_HMAC_KEYS", "") if raw is None else raw
    keyring: dict[str, bytes] = {}
    if not value.strip():
        return keyring

    for part in value.split(","):
        item = part.strip()
        if not item:
            continue
        if ":" not in item:
            raise AuditChainError(f"Malformed HMAC keyring entry (expected key_id:b64_secret): {item!r}")
        key_id, encoded = item.split(":", 1)
        key_id = key_id.strip()
        if not key_id:
            raise AuditChainError("HMAC keyring entry missing key_id")
        try:
            secret = base64.b64decode(encoded.strip(), validate=True)
        except Exception as exc:
            raise AuditChainError(f"Invalid base64 secret for key_id={key_id!r}") from exc
        if not secret:
            raise AuditChainError(f"Empty secret for key_id={key_id!r}")
        keyring[key_id] = secret

    return keyring


def strict_keyed_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return True when AUDIT_CHAIN_STRICT_KEYED rejects legacy sha256 entries."""
    source = os.environ if env is None else env
    flag = source.get("AUDIT_CHAIN_STRICT_KEYED", "").strip().lower()
    return flag in {"1", "true", "yes", "on"}


def canonical_payload(entry: Mapping[str, Any]) -> bytes:
    """Deterministically serialize entry fields excluding chain metadata."""
    excluded = {"entry_hash", "chain_mode", "key_id", "prev_hash"}
    payload = {k: v for k, v in entry.items() if k not in excluded}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_entry_digest(
    entry: Mapping[str, Any],
    *,
    chain_mode: str,
    prev_hash: str,
    key_id: str | None = None,
    keyring: Mapping[str, bytes] | None = None,
) -> str:
    """Compute SHA-256 or HMAC-SHA-256 hex digest for an audit entry."""
    message = canonical_payload(entry) + b"|" + prev_hash.encode("utf-8")

    if chain_mode == "sha256":
        return hashlib.sha256(message).hexdigest()

    if chain_mode == "hmac-sha256":
        if not key_id:
            raise AuditChainError("key_id is required for hmac-sha256 entries")
        if not keyring or key_id not in keyring:
            raise AuditChainError(f"Missing HMAC key for key_id={key_id!r}")
        return hmac.new(keyring[key_id], message, hashlib.sha256).hexdigest()

    raise AuditChainError(f"Unsupported chain_mode={chain_mode!r}")


def sign_entry(
    entry: Mapping[str, Any],
    *,
    prev_hash: str,
    chain_mode: str = "sha256",
    active_key_id: str | None = None,
    keyring: Mapping[str, bytes] | None = None,
) -> dict[str, Any]:
    """Return a new audit entry populated with chain metadata and entry_hash."""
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
        signed,
        chain_mode=chain_mode,
        prev_hash=prev_hash,
        key_id=signed.get("key_id"),
        keyring=keyring,
    )
    return signed


def verify_chain(
    entries: list[Mapping[str, Any]],
    *,
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    keyring: Mapping[str, bytes] | None = None,
    strict_keyed: bool | None = None,
) -> tuple[bool, str]:
    """Verify hash-chain links and digests across legacy and HMAC-keyed entries."""
    enforce_strict = strict_keyed_enabled() if strict_keyed is None else strict_keyed
    expected_prev = genesis_prev_hash

    for idx, entry in enumerate(entries):
        mode = entry.get("chain_mode", "sha256")
        if enforce_strict and mode != "hmac-sha256":
            return False, f"entry[{idx}]: rejected non-keyed chain_mode={mode!r} in strict mode"

        actual_prev = entry.get("prev_hash")
        if actual_prev != expected_prev:
            return False, f"entry[{idx}]: prev_hash mismatch"

        key_id = entry.get("key_id")
        try:
            expected_digest = compute_entry_digest(
                entry,
                chain_mode=mode,
                prev_hash=expected_prev,
                key_id=key_id,
                keyring=keyring,
            )
        except AuditChainError as exc:
            return False, f"entry[{idx}]: {exc}"

        actual_digest = str(entry.get("entry_hash", ""))
        if not hmac.compare_digest(actual_digest, expected_digest):
            return False, f"entry[{idx}]: digest verification failed"

        expected_prev = actual_digest

    return True, "ok"
