import hashlib
import ipaddress
import json
import threading
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

INTEL_FILE = Path("data/threat_intel.json")
INTEL_PUBKEY_FILE = Path("data/intel_public.pem")
INTEL_PRIVKEY_FILE = Path.home() / ".sentinelnet" / "intel_private.pem"
ALLOW_UNSIGNED_FEEDS = False
MAX_INTEL_FILE_BYTES = 1024 * 1024
MAX_INTEL_SIGNATURE_BYTES = 256
MAX_INTEL_PUBLIC_KEY_BYTES = 16384
MAX_INTEL_ENTRIES = 10000
MIN_VALID_EPOCH = 1700000000.0

_LOCK = threading.Lock()
_CACHE_KEY: tuple | None = None
_PARSED_FEEDS: list[dict] = []

def reset_intel_cache() -> None:
    global _CACHE_KEY, _PARSED_FEEDS
    with _LOCK:
        _CACHE_KEY = None
        _PARSED_FEEDS = []

def sign_feed_file(
    target: Path,
    key_path: Path | None = None,
    password: bytes | None = None,
) -> Path:
    import os
    kf = key_path or INTEL_PRIVKEY_FILE
    if not kf.exists():
        raise FileNotFoundError(f"Private signing key not found: {kf}")
    if password is None and os.environ.get("SENTINELNET_SIGNING_PASS"):
        password = os.environ["SENTINELNET_SIGNING_PASS"].encode("utf-8")
    private_key = serialization.load_pem_private_key(kf.read_bytes(), password=password)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("Expected an Ed25519 private key.")
    sig_hex = private_key.sign(target.read_bytes()).hex()
    sig_file = Path(f"{target}.sig")
    sig_file.write_text(sig_hex + "\n", encoding="utf-8")
    return sig_file

def _read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file_too_large")
    return data


def _verify_feed_bytes(
    feed_bytes: bytes,
    sig_bytes: bytes | None,
    key_bytes: bytes | None,
) -> tuple[bool, str]:
    if sig_bytes is None or key_bytes is None:
        return (True, "unsigned") if ALLOW_UNSIGNED_FEEDS else (False, "unsigned_rejected")

    try:
        public_key = serialization.load_pem_public_key(key_bytes)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return False, "invalid_public_key"

    if not isinstance(public_key, Ed25519PublicKey):
        return False, "invalid_public_key"

    try:
        sig_hex = sig_bytes.decode("ascii").strip()
        if len(sig_hex) != 128:
            return False, "signature_mismatch"
        signature = bytes.fromhex(sig_hex)
        if len(signature) != 64:
            return False, "signature_mismatch"

        public_key.verify(signature, feed_bytes)
        return True, "ed25519_verified"
    except (InvalidSignature, ValueError, UnicodeDecodeError):
        return False, "signature_mismatch"
    except (TypeError,):
        return False, "signature_read_error"


def verify_feed_authenticity(target: Path, key_path: Path | None = None) -> tuple[bool, str]:
    sig_file = Path(f"{target}.sig")
    key_file = key_path or INTEL_PUBKEY_FILE

    try:
        feed_bytes = _read_bounded(target, MAX_INTEL_FILE_BYTES)
    except ValueError:
        return False, "feed_too_large"
    except OSError:
        return False, "signature_read_error"

    try:
        sig_bytes = (
            _read_bounded(sig_file, MAX_INTEL_SIGNATURE_BYTES)
            if sig_file.exists() else None
        )
        key_bytes = (
            _read_bounded(key_file, MAX_INTEL_PUBLIC_KEY_BYTES)
            if key_file.exists() else None
        )
    except (OSError, ValueError):
        return False, "signature_read_error"

    return _verify_feed_bytes(feed_bytes, sig_bytes, key_bytes)


def _load_feeds(path: Path | None = None) -> tuple[list[dict], str]:
    global _CACHE_KEY, _PARSED_FEEDS
    target = path or INTEL_FILE
    sig_file = Path(f"{target}.sig")

    with _LOCK:
        try:
            feed_bytes = _read_bounded(target, MAX_INTEL_FILE_BYTES)
        except FileNotFoundError:
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return [], "missing"
        except ValueError:
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return [], "feed_too_large"
        except OSError:
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return [], "invalid"

        try:
            sig_bytes = (
                _read_bounded(sig_file, MAX_INTEL_SIGNATURE_BYTES)
                if sig_file.exists() else None
            )
            key_bytes = (
                _read_bounded(INTEL_PUBKEY_FILE, MAX_INTEL_PUBLIC_KEY_BYTES)
                if INTEL_PUBKEY_FILE.exists() else None
            )
        except (OSError, ValueError):
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return [], "signature_read_error"

        feed_digest = hashlib.sha256(feed_bytes).digest()
        sig_digest = hashlib.sha256(sig_bytes).digest() if sig_bytes is not None else None
        key_digest = hashlib.sha256(key_bytes).digest() if key_bytes is not None else None
        cache_key = (
            str(target.resolve()),
            feed_digest,
            sig_digest,
            key_digest,
            ALLOW_UNSIGNED_FEEDS,
        )
        if _CACHE_KEY is not None and _CACHE_KEY[:-1] == cache_key:
            return list(_PARSED_FEEDS), _CACHE_KEY[-1]

        authentic, trust_status = _verify_feed_bytes(feed_bytes, sig_bytes, key_bytes)
        if not authentic:
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return [], trust_status

        try:
            raw = json.loads(feed_bytes)
            if not isinstance(raw, dict) or not isinstance(raw.get("feeds"), list):
                raise ValueError("Invalid threat intel feed schema")

            parsed: list[dict] = []
            for entry in raw["feeds"][:MAX_INTEL_ENTRIES]:
                if not isinstance(entry, dict):
                    continue
                cidr = entry.get("cidr")
                tag = entry.get("tag", "KNOWN_BAD")
                if not isinstance(cidr, str) or not isinstance(tag, str) or not cidr.strip():
                    continue
                try:
                    net = ipaddress.ip_network(cidr.strip(), strict=False)
                    conf = float(entry.get("confidence", 0.85))
                except (ValueError, TypeError):
                    continue
                if not (0.0 <= conf <= 1.0):
                    continue
                raw_exp = entry.get("expires_at")
                exp_wall: float | None = None
                if raw_exp is not None:
                    try:
                        exp_wall = float(raw_exp)
                    except (ValueError, TypeError):
                        continue
                parsed.append({
                    "network": net,
                    "tag": tag.strip().upper() or "KNOWN_BAD",
                    "confidence": conf,
                    "expires_at": exp_wall,
                    "source": str(entry.get("source", "local")).strip()[:48],
                })

            _CACHE_KEY = (*cache_key, trust_status)
            _PARSED_FEEDS = parsed
            return list(parsed), trust_status
        except (json.JSONDecodeError, ValueError, TypeError):
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return [], "invalid"


def lookup_ip_matches(ip_str: str, path: Path | None = None, now: float | None = None) -> list[dict]:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return []
    now_wall = time.time() if now is None else now
    clock_unreliable = now is None and now_wall < MIN_VALID_EPOCH
    feeds, trust_status = _load_feeds(path)
    best_by_tag: dict[str, dict] = {}
    for item in feeds:
        exp = item.get("expires_at")
        if exp is not None and not clock_unreliable and exp <= now_wall:
            continue
        net = item["network"]
        if ip_obj.version == net.version and ip_obj in net:
            tag = item["tag"]
            existing = best_by_tag.get(tag)
            if existing is None or item["confidence"] > existing["confidence"]:
                best_by_tag[tag] = {
                    "tag": tag,
                    "confidence": item["confidence"],
                    "source": item["source"],
                    "trust": trust_status,
                }
    return list(best_by_tag.values())

def lookup_ip_tags(ip_str: str, path: Path | None = None, now: float | None = None) -> list[str]:
    return [m["tag"] for m in lookup_ip_matches(ip_str, path=path, now=now)]

def enrich_alert(alert: dict, path: Path | None = None, now: float | None = None) -> dict:
    src_ip = str(alert.get("source_ip", "")).strip()
    matches = lookup_ip_matches(src_ip, path=path, now=now)
    if matches:
        max_conf = max(m["confidence"] for m in matches)
        verified = any(m["trust"] == "ed25519_verified" for m in matches)
        alert["intel_tags"] = [m["tag"] for m in matches]
        alert["intel_confidence"] = round(max_conf, 2)
        alert["intel_verified"] = verified
        if max_conf >= 0.8:
            alert["known_bad"] = True
            if alert.get("severity") == "MEDIUM":
                alert["severity"] = "HIGH"
    return alert
