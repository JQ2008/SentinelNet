import json
import os

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src import enrichment


@pytest.fixture
def signed_feed(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    public_path = tmp_path / "intel_public.pem"
    public_path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    target = tmp_path / "threat_intel.json"
    monkeypatch.setattr(enrichment, "INTEL_PUBKEY_FILE", public_path)
    monkeypatch.setattr(enrichment, "ALLOW_UNSIGNED_FEEDS", False)
    enrichment.reset_intel_cache()

    def write_feed(cidr="192.0.2.0/24"):
        feed_bytes = json.dumps(
            {"feeds": [{"cidr": cidr, "tag": "test"}]}
        ).encode("utf-8")
        target.write_bytes(feed_bytes)
        signature = private_key.sign(feed_bytes).hex()
        target.with_name(target.name + ".sig").write_text(
            signature + "\n", encoding="ascii"
        )

    yield target, write_feed

    enrichment.reset_intel_cache()


def test_load_feeds_accepts_valid_ed25519_signature(signed_feed):
    target, write_feed = signed_feed
    write_feed()

    feeds, status = enrichment._load_feeds(target)

    assert status == "ed25519_verified"
    assert len(feeds) == 1
    assert str(feeds[0]["network"]) == "192.0.2.0/24"


def test_load_feeds_rejects_tampered_feed(signed_feed):
    target, write_feed = signed_feed
    write_feed()
    target.write_text(
        json.dumps({"feeds": [{"cidr": "198.51.100.0/24"}]}),
        encoding="utf-8",
    )

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "signature_mismatch"


def test_load_feeds_parses_the_exact_bytes_that_were_verified(
    signed_feed, monkeypatch
):
    target, write_feed = signed_feed
    write_feed("192.0.2.0/24")

    original_verify = enrichment._verify_feed_bytes

    def verify_then_replace(feed_bytes, sig_bytes, key_bytes):
        result = original_verify(feed_bytes, sig_bytes, key_bytes)
        target.write_text(
            json.dumps({"feeds": [{"cidr": "198.51.100.0/24"}]}),
            encoding="utf-8",
        )
        return result

    monkeypatch.setattr(enrichment, "_verify_feed_bytes", verify_then_replace)

    feeds, status = enrichment._load_feeds(target)

    assert status == "ed25519_verified"
    assert len(feeds) == 1
    assert str(feeds[0]["network"]) == "192.0.2.0/24"


def test_load_feeds_rejects_oversized_feed(signed_feed, monkeypatch):
    target, _ = signed_feed
    target.write_bytes(b"x" * 32)
    monkeypatch.setattr(enrichment, "MAX_INTEL_FILE_BYTES", 16)

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "feed_too_large"


def test_load_feeds_rejects_oversized_signature(signed_feed):
    target, write_feed = signed_feed
    write_feed()
    target.with_name(target.name + ".sig").write_bytes(b"x" * 257)

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "signature_read_error"


def test_load_feeds_rejects_malformed_public_key(signed_feed):
    target, write_feed = signed_feed
    write_feed()
    enrichment.INTEL_PUBKEY_FILE.write_bytes(b"not a valid PEM public key")

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "invalid_public_key"



def test_load_feeds_rejects_unsupported_public_key_algorithm(
    signed_feed, monkeypatch
):
    target, write_feed = signed_feed
    write_feed()

    def reject_key_algorithm(_key_bytes):
        raise UnsupportedAlgorithm("unsupported public-key algorithm")

    monkeypatch.setattr(
        enrichment.serialization,
        "load_pem_public_key",
        reject_key_algorithm,
    )

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "invalid_public_key"

def test_load_feeds_clears_cache_on_feed_read_error(signed_feed, monkeypatch):
    target, write_feed = signed_feed
    write_feed()

    feeds, status = enrichment._load_feeds(target)
    assert status == "ed25519_verified"
    assert len(feeds) == 1

    original_read = enrichment._read_bounded

    def fail_feed_read(path, limit):
        if path == target:
            raise PermissionError("simulated read failure")
        return original_read(path, limit)

    monkeypatch.setattr(enrichment, "_read_bounded", fail_feed_read)

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "invalid"
    assert enrichment._CACHE_KEY is None
    assert enrichment._PARSED_FEEDS == []


def test_load_feeds_invalidates_cache_when_signature_changes_without_mtime_change(
    signed_feed,
):
    target, write_feed = signed_feed
    write_feed()

    feeds, status = enrichment._load_feeds(target)
    assert status == "ed25519_verified"
    assert len(feeds) == 1

    signature_path = target.with_name(target.name + ".sig")
    original_stat = signature_path.stat()
    signature = signature_path.read_text(encoding="ascii")
    replacement = ("0" if signature[0] != "0" else "1") + signature[1:]
    signature_path.write_text(replacement, encoding="ascii")
    os.utime(
        signature_path,
        ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns),
    )

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "signature_mismatch"


def test_load_feeds_invalidates_cache_when_public_key_changes_without_mtime_change(
    signed_feed,
):
    target, write_feed = signed_feed
    write_feed()

    feeds, status = enrichment._load_feeds(target)
    assert status == "ed25519_verified"
    assert len(feeds) == 1

    public_key_path = enrichment.INTEL_PUBKEY_FILE
    original_stat = public_key_path.stat()
    replacement_key = Ed25519PrivateKey.generate().public_key()
    public_key_path.write_bytes(
        replacement_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    os.utime(
        public_key_path,
        ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns),
    )

    feeds, status = enrichment._load_feeds(target)

    assert feeds == []
    assert status == "signature_mismatch"
