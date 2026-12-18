import ipaddress
import json
import threading
from pathlib import Path

INTEL_FILE = Path("data/threat_intel.json")
_LOCK = threading.Lock()
_CACHE_MTIME: float | None = None
_PARSED_NETWORKS: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []


def reset_intel_cache() -> None:
    global _CACHE_MTIME, _PARSED_NETWORKS
    with _LOCK:
        _CACHE_MTIME = None
        _PARSED_NETWORKS = []


def _load_networks(path: Path = INTEL_FILE) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
    global _CACHE_MTIME, _PARSED_NETWORKS
    with _LOCK:
        if not path.exists():
            _CACHE_MTIME = None
            _PARSED_NETWORKS = []
            return []
        try:
            mtime = path.stat().st_mtime
            if _CACHE_MTIME == mtime and _PARSED_NETWORKS:
                return list(_PARSED_NETWORKS)
            raw = json.loads(path.read_text(encoding="utf-8"))
            parsed = []
            for entry in raw.get("feeds", []):
                cidr = str(entry.get("cidr", "")).strip()
                tag = str(entry.get("tag", "KNOWN_BAD")).strip().upper()
                if not cidr:
                    continue
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    parsed.append((net, tag or "KNOWN_BAD"))
                except ValueError:
                    continue
            _CACHE_MTIME = mtime
            _PARSED_NETWORKS = parsed
            return list(parsed)
        except (OSError, json.JSONDecodeError):
            return []


def lookup_ip_tags(ip_str: str, path: Path = INTEL_FILE) -> list[str]:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return []
    tags = []
    for net, tag in _load_networks(path):
        if ip_obj.version == net.version and ip_obj in net and tag not in tags:
            tags.append(tag)
    return tags


def enrich_alert(alert: dict, path: Path = INTEL_FILE) -> dict:
    src_ip = str(alert.get("source_ip", "")).strip()
    tags = lookup_ip_tags(src_ip, path=path)
    if tags:
        alert["intel_tags"] = tags
        alert["known_bad"] = True
        if alert.get("severity") == "MEDIUM":
            alert["severity"] = "HIGH"
    return alert
