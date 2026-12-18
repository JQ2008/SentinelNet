import hashlib
import ipaddress
import json
import threading
import time
from pathlib import Path

INTEL_FILE = Path("data/threat_intel.json")
_LOCK = threading.Lock()
_CACHE_KEY: tuple[str, int, int] | None = None
_PARSED_FEEDS: list[dict] = []

def reset_intel_cache() -> None:
    global _CACHE_KEY, _PARSED_FEEDS
    with _LOCK:
        _CACHE_KEY = None
        _PARSED_FEEDS = []

def verify_feed_authenticity(target: Path) -> tuple[bool, str]:
    """Verifies optional <feed>.sha256 sidecar digest when present."""
    sig_file = Path(f"{target}.sha256")
    if not sig_file.exists():
        return True, "unsigned_local_feed"
    try:
        expected = sig_file.read_text(encoding="utf-8").strip().split()[0].lower()
        actual = hashlib.sha256(target.read_bytes()).hexdigest().lower()
        if len(expected) != 64 or expected != actual:
            return False, "sha256_mismatch"
        return True, "sha256_verified"
    except (OSError, IndexError):
        return False, "sha256_read_error"

def _load_feeds(path: Path | None = None) -> list[dict]:
    global _CACHE_KEY, _PARSED_FEEDS
    target = path or INTEL_FILE
    with _LOCK:
        if not target.exists():
            _CACHE_KEY = None
            _PARSED_FEEDS = []
            return []
        try:
            st = target.stat()
            cache_key = (str(target.resolve()), st.st_mtime_ns, st.st_size)
            if _CACHE_KEY == cache_key:
                return list(_PARSED_FEEDS)

            authentic, _ = verify_feed_authenticity(target)
            if not authentic:
                _CACHE_KEY = cache_key
                _PARSED_FEEDS = []
                return []

            raw = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not isinstance(raw.get("feeds"), list):
                raise ValueError("Invalid threat intel feed schema")

            now_wall = time.time()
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
                except ValueError:
                    continue
                try:
                    conf = float(entry.get("confidence", 0.85))
                except (ValueError, TypeError):
                    continue
                if not (0.0 <= conf <= 1.0):
                    continue
                exp = entry.get("expires_at")
                if exp is not None:
                    try:
                        if float(exp) <= now_wall:
                            continue
                    except (ValueError, TypeError):
                        continue
                parsed.append({
                    "network": net,
                    "tag": tag.strip().upper() or "KNOWN_BAD",
                    "confidence": conf,
                    "source": str(entry.get("source", "local")).strip()[:48],
                })

            _CACHE_KEY = cache_key
            _PARSED_FEEDS = parsed
            return list(parsed)
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            return []

def lookup_ip_matches(ip_str: str, path: Path | None = None) -> list[dict]:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return []
    matches: list[dict] = []
    seen_tags: set[str] = set()
    for item in _load_feeds(path):
        net = item["network"]
        if ip_obj.version == net.version and ip_obj in net and item["tag"] not in seen_tags:
            seen_tags.add(item["tag"])
            matches.append({
                "tag": item["tag"],
                "confidence": item["confidence"],
                "source": item["source"],
            })
    return matches

def lookup_ip_tags(ip_str: str, path: Path | None = None) -> list[str]:
    return [m["tag"] for m in lookup_ip_matches(ip_str, path=path)]

def enrich_alert(alert: dict, path: Path | None = None) -> dict:
    src_ip = str(alert.get("source_ip", "")).strip()
    matches = lookup_ip_matches(src_ip, path=path)
    if matches:
        max_conf = max(m["confidence"] for m in matches)
        alert["intel_tags"] = [m["tag"] for m in matches]
        alert["intel_confidence"] = round(max_conf, 2)
        if max_conf >= 0.8:
            alert["known_bad"] = True
            if alert.get("severity") == "MEDIUM":
                alert["severity"] = "HIGH"
    return alert
