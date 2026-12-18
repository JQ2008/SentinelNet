import hashlib
import ipaddress
import json
import threading
import time
from pathlib import Path

INTEL_FILE = Path("data/threat_intel.json")
_LOCK = threading.Lock()
_CACHE_KEY: tuple[str, int, int, str] | None = None
_PARSED_FEEDS: list[dict] = []

def reset_intel_cache() -> None:
    global _CACHE_KEY, _PARSED_FEEDS
    with _LOCK:
        _CACHE_KEY = None
        _PARSED_FEEDS = []

def verify_feed_authenticity(target: Path) -> tuple[bool, str]:
    sig_file = Path(f"{target}.sha256")
    if not sig_file.exists():
        return True, "unsigned"
    try:
        expected = sig_file.read_text(encoding="utf-8").strip().split()[0].lower()
        actual = hashlib.sha256(target.read_bytes()).hexdigest().lower()
        if len(expected) != 64 or expected != actual:
            return False, "sha256_mismatch"
        return True, "sha256_verified"
    except (OSError, IndexError):
        return False, "sha256_read_error"

def _load_feeds(path: Path | None = None) -> tuple[list[dict], str]:
    global _CACHE_KEY, _PARSED_FEEDS
    target = path or INTEL_FILE
    with _LOCK:
        if not target.exists():
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return [], "missing"
        try:
            st = target.stat()
            authentic, trust_status = verify_feed_authenticity(target)
            if not authentic:
                _CACHE_KEY = None
                _PARSED_FEEDS = []
                return [], trust_status

            cache_key = (str(target.resolve()), st.st_mtime_ns, st.st_size, trust_status)
            if _CACHE_KEY == cache_key:
                return list(_PARSED_FEEDS), trust_status

            raw = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not isinstance(raw.get("feeds"), list):
                raise ValueError("Invalid threat intel feed schema")

            parsed: list[dict] = []
            for entry in raw["feeds"]:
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

            _CACHE_KEY = cache_key
            _PARSED_FEEDS = parsed
            return list(parsed), trust_status
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            return [], "invalid"

def lookup_ip_matches(ip_str: str, path: Path | None = None, now: float | None = None) -> list[dict]:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return []
    now_wall = time.time() if now is None else now
    feeds, trust_status = _load_feeds(path)
    matches: list[dict] = []
    seen_tags: set[str] = set()
    for item in feeds:
        exp = item.get("expires_at")
        if exp is not None and exp <= now_wall:
            continue
        net = item["network"]
        if ip_obj.version == net.version and ip_obj in net and item["tag"] not in seen_tags:
            seen_tags.add(item["tag"])
            matches.append({
                "tag": item["tag"],
                "confidence": item["confidence"],
                "source": item["source"],
                "trust": trust_status,
            })
    return matches

def lookup_ip_tags(ip_str: str, path: Path | None = None, now: float | None = None) -> list[str]:
    return [m["tag"] for m in lookup_ip_matches(ip_str, path=path, now=now)]

def enrich_alert(alert: dict, path: Path | None = None, now: float | None = None) -> dict:
    src_ip = str(alert.get("source_ip", "")).strip()
    matches = lookup_ip_matches(src_ip, path=path, now=now)
    if matches:
        max_conf = max(m["confidence"] for m in matches)
        verified = any(m["trust"] == "sha256_verified" for m in matches)
        alert["intel_tags"] = [m["tag"] for m in matches]
        alert["intel_confidence"] = round(max_conf, 2)
        alert["intel_verified"] = verified
        if max_conf >= 0.8:
            alert["known_bad"] = True
            if alert.get("severity") == "MEDIUM":
                alert["severity"] = "HIGH"
    return alert
