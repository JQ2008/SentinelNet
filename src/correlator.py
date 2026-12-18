import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

CORRELATION_WINDOW = 300.0
CORRELATION_COOLDOWN = 60.0
MAX_TRACKED_HOSTS = 2000
NON_CORRELATABLE_TACTICS = {"INTRUSION_CHAIN", "ARP_SPOOF"}

_LOCK = threading.Lock()
_HOST_TACTICS: OrderedDict[str, dict[str, dict]] = OrderedDict()
_CHAIN_COOLDOWN: OrderedDict[str, float] = OrderedDict()
_LAST_PRUNE: float = 0.0

def reset_correlator() -> None:
    global _LAST_PRUNE
    with _LOCK:
        _HOST_TACTICS.clear()
        _CHAIN_COOLDOWN.clear()
        _LAST_PRUNE = 0.0

def prune_stale_entries(now: float | None = None) -> int:
    ts = time.monotonic() if now is None else now
    removed = 0
    with _LOCK:
        empty_hosts = []
        for host, tactics in _HOST_TACTICS.items():
            stale = [t for t, meta in tactics.items() if (ts - meta["ts"]) > CORRELATION_WINDOW]
            for t in stale:
                del tactics[t]
                removed += 1
            if not tactics:
                empty_hosts.append(host)
        for host in empty_hosts:
            del _HOST_TACTICS[host]
        expired_cd = [h for h, last in _CHAIN_COOLDOWN.items() if (ts - last) > CORRELATION_COOLDOWN]
        for h in expired_cd:
            del _CHAIN_COOLDOWN[h]
    return removed

def record_tactic(
    src_ip: str,
    tactic: str,
    now: float | None = None,
    context: str = "",
    verified_source: bool = False,
) -> dict | None:
    """Correlates multi-stage tactics per IP while strictly excluding ARP_SPOOF so gateway IPs cannot be chain-blocked."""
    global _LAST_PRUNE
    clean_ip = str(src_ip or "").strip()
    clean_tactic = str(tactic or "").strip().upper()
    clean_ctx = str(context or "general").strip()[:48]
    if not clean_ip or not clean_tactic or clean_tactic in NON_CORRELATABLE_TACTICS:
        return None

    ts = time.monotonic() if now is None else now
    if (ts - _LAST_PRUNE) > 60.0:
        prune_stale_entries(ts)
        _LAST_PRUNE = ts

    with _LOCK:
        tactics = _HOST_TACTICS.get(clean_ip)
        if tactics is None:
            while len(_HOST_TACTICS) >= MAX_TRACKED_HOSTS:
                _HOST_TACTICS.popitem(last=False)
            tactics = {}
            _HOST_TACTICS[clean_ip] = tactics
        else:
            _HOST_TACTICS.move_to_end(clean_ip)

        stale = [t for t, meta in tactics.items() if (ts - meta["ts"]) > CORRELATION_WINDOW]
        for t in stale:
            del tactics[t]

        prev_ver = bool(tactics.get(clean_tactic, {}).get("verified", False))
        tactics[clean_tactic] = {"ts": ts, "context": clean_ctx, "verified": bool(verified_source or prev_ver)}
        if len(tactics) < 2:
            return None

        last_chain = _CHAIN_COOLDOWN.get(clean_ip)
        if last_chain is not None and (ts - last_chain) <= CORRELATION_COOLDOWN:
            return None

        while len(_CHAIN_COOLDOWN) >= MAX_TRACKED_HOSTS:
            _CHAIN_COOLDOWN.popitem(last=False)
        _CHAIN_COOLDOWN[clean_ip] = ts

        ordered = sorted(tactics.items(), key=lambda item: item[1]["ts"])
        ordered_stages = [t for t, _ in ordered]
        contexts = sorted({m["context"] for _, m in ordered if m.get("context")})
        has_verified = any(bool(m.get("verified")) for _, m in ordered)

    return {
        "verified_source": has_verified,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "INTRUSION_CHAIN",
        "severity": "CRITICAL",
        "service": "correlation-engine",
        "source_ip": clean_ip,
        "stages": ordered_stages,
        "contexts": contexts,
        "summary": f"Multi-stage attack chain ({' -> '.join(ordered_stages)}) within {int(CORRELATION_WINDOW)}s",
    }
