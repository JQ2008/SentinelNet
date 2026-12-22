from __future__ import annotations

import base64
import pytest

from src.audit_chain import (
    AuditChainError,
    GENESIS_PREV_HASH,
    parse_hmac_keyring,
    sign_entry,
    verify_chain,
)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def test_legacy_sha256_chain_verifies_when_not_strict() -> None:
    e0 = sign_entry({"seq": 1, "actor": "admin", "action": "login"}, prev_hash=GENESIS_PREV_HASH)
    e1 = sign_entry({"seq": 2, "actor": "admin", "action": "export"}, prev_hash=e0["entry_hash"])

    ok, reason = verify_chain([e0, e1], strict_keyed=False)
    assert ok is True, reason


def test_mixed_mode_chain_with_overlap_key_rotation() -> None:
    key_v1 = b"key-material-v1-32bytes-minimum!"
    key_v2 = b"key-material-v2-32bytes-minimum!"
    keyring_v1_only = {"k1": key_v1}
    keyring_overlap = {"k1": key_v1, "k2": key_v2}

    e0 = sign_entry({"seq": 1, "action": "baseline"}, prev_hash=GENESIS_PREV_HASH, chain_mode="sha256")
    e1 = sign_entry(
        {"seq": 2, "action": "rotate-prep"},
        prev_hash=e0["entry_hash"],
        chain_mode="hmac-sha256",
        active_key_id="k1",
        keyring=keyring_v1_only,
    )
    e2 = sign_entry(
        {"seq": 3, "action": "post-rotation"},
        prev_hash=e1["entry_hash"],
        chain_mode="hmac-sha256",
        active_key_id="k2",
        keyring=keyring_overlap,
    )

    ok, reason = verify_chain([e0, e1, e2], keyring=keyring_overlap, strict_keyed=False)
    assert ok is True, reason



def test_keyed_chain_rejects_downgrade_to_sha256() -> None:
    keyring = {"k1": b"k" * 32}
    keyed = sign_entry(
        {"seq": 1, "action": "keyed"},
        prev_hash=GENESIS_PREV_HASH,
        chain_mode="hmac-sha256",
        active_key_id="k1",
        keyring=keyring,
    )
    downgraded = sign_entry(
        {"seq": 2, "action": "unkeyed"},
        prev_hash=keyed["entry_hash"],
        chain_mode="sha256",
    )

    ok, reason = verify_chain(
        [keyed, downgraded], keyring=keyring, strict_keyed=False
    )
    assert ok is False
    assert "downgrade" in reason.lower()

def test_strict_keyed_rejects_legacy_sha256_entry() -> None:
    legacy = sign_entry({"seq": 1, "action": "legacy"}, prev_hash=GENESIS_PREV_HASH, chain_mode="sha256")
    ok, reason = verify_chain([legacy], keyring={"k1": b"secret"}, strict_keyed=True)
    assert ok is False
    assert "strict mode" in reason


def test_missing_key_fails_closed() -> None:
    signed = sign_entry(
        {"seq": 1, "action": "policy_change"},
        prev_hash=GENESIS_PREV_HASH,
        chain_mode="hmac-sha256",
        active_key_id="k-missing",
        keyring={"k-missing": b"s" * 32},
    )

    ok, reason = verify_chain([signed], keyring={}, strict_keyed=True)
    assert ok is False
    assert "Missing HMAC key" in reason


def test_tampered_payload_fails_verification() -> None:
    keyring = {"k1": b"s" * 32}
    signed = sign_entry(
        {"seq": 1, "action": "grant_admin", "target": "user-a"},
        prev_hash=GENESIS_PREV_HASH,
        chain_mode="hmac-sha256",
        active_key_id="k1",
        keyring=keyring,
    )
    tampered = dict(signed, target="user-root")

    ok, reason = verify_chain([tampered], keyring=keyring, strict_keyed=True)
    assert ok is False
    assert "digest verification failed" in reason


def test_sign_entry_requires_active_key_id_for_hmac() -> None:
    with pytest.raises(AuditChainError):
        sign_entry({"seq": 1}, prev_hash=GENESIS_PREV_HASH, chain_mode="hmac-sha256")


def test_parse_hmac_keyring_and_reject_malformed() -> None:
    key1 = b"a" * 32
    key2 = b"b" * 32
    encoded = f"k1:{_b64(key1)},k2:{_b64(key2)}"
    parsed = parse_hmac_keyring(encoded)
    assert parsed == {"k1": key1, "k2": key2}

    with pytest.raises(AuditChainError):
        parse_hmac_keyring("k1:not-valid-base64!!!")


def test_key_id_tampering_fails_verification() -> None:
    keyring = {"k1": b"a" * 32, "k2": b"b" * 32}
    signed = sign_entry({"seq": 1}, prev_hash=GENESIS_PREV_HASH,
                        chain_mode="hmac-sha256", active_key_id="k1", keyring=keyring)
    tampered = dict(signed, key_id="k2")
    ok, reason = verify_chain([tampered], keyring=keyring, strict_keyed=True)
    assert not ok and "digest verification failed" in reason


def test_chain_mode_downgrade_fails_verification() -> None:
    keyring = {"k1": b"a" * 32}
    signed = sign_entry({"seq": 1}, prev_hash=GENESIS_PREV_HASH,
                        chain_mode="hmac-sha256", active_key_id="k1", keyring=keyring)
    tampered = dict(signed, chain_mode="sha256")
    ok, _ = verify_chain([tampered], keyring=keyring, strict_keyed=False)
    assert not ok


def test_duplicate_key_ids_rejected() -> None:
    encoded = f"k1:{_b64(b'a' * 32)},k1:{_b64(b'b' * 32)}"
    with pytest.raises(AuditChainError, match="Duplicate"):
        parse_hmac_keyring(encoded)


def test_short_hmac_keys_rejected() -> None:
    with pytest.raises(AuditChainError, match="at least 32 bytes"):
        parse_hmac_keyring(f"k1:{_b64(b'short')}")


def test_hmac_keyring_rejects_oversized_configuration() -> None:
    from src.audit_chain import MAX_HMAC_KEYRING_CHARS

    with pytest.raises(AuditChainError, match="maximum configured size"):
        parse_hmac_keyring("x" * (MAX_HMAC_KEYRING_CHARS + 1))


def test_hmac_keyring_rejects_too_many_keys() -> None:
    from src.audit_chain import MAX_HMAC_KEYS

    encoded_secret = _b64(b"k" * 32)
    raw = ",".join(
        f"k{i}:{encoded_secret}" for i in range(MAX_HMAC_KEYS + 1)
    )

    with pytest.raises(AuditChainError, match="cannot contain more than"):
        parse_hmac_keyring(raw)


@pytest.mark.parametrize("key_id", ["bad key", "bad/key", "bad@id"])
def test_hmac_keyring_rejects_invalid_key_id_characters(key_id: str) -> None:
    with pytest.raises(AuditChainError, match="Invalid HMAC key_id"):
        parse_hmac_keyring(f"{key_id}:{_b64(b'k' * 32)}")


def test_hmac_keyring_rejects_overlong_key_id() -> None:
    key_id = "k" * 65

    with pytest.raises(AuditChainError, match="Invalid HMAC key_id"):
        parse_hmac_keyring(f"{key_id}:{_b64(b'k' * 32)}")
