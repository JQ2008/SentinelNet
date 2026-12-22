import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

CORRELATION_WINDOW = 300.0
CORRELATION_COOLDOWN = 60.0
MAX_TRACKED_HOSTS = 2000
NON_CORRELATABLE_TACTICS = {"INTRUSION_CHAIN", "ARP_SPOOF"}

_LOCK = threading.Lock()
_HOST_TACTICS: OrderedDict[tuple[str, str], dict[str, dict]] = OrderedDict()
_CHAIN_COOLDOWN: OrderedDict[tuple[str, str], float] = OrderedDict()
_LAST_PRUNE: float = 0.0

def reset_correlator() -> None:
    global _LAST_PRUNE
    with _LOCK:
        _HOST_TACTICS.clear()
        _CHAIN_COOLDOWN.clear()
        _LAST_PRUNE = 0.0

def _prune_stale_entries_locked(ts: float) -> int:
    """Prune expired correlation state. Caller must hold _LOCK."""
    removed = 0
    empty_keys = []

    for key, tactics in _HOST_TACTICS.items():
        stale = [
            tactic for tactic, meta in tactics.items()
            if (ts - meta["ts"]) > CORRELATION_WINDOW
        ]
        for tactic in stale:
            del tactics[tactic]
            removed += 1
        if not tactics:
            empty_keys.append(key)

    for key in empty_keys:
        del _HOST_TACTICS[key]

    expired_cd = [
        key for key, last in _CHAIN_COOLDOWN.items()
        if (ts - last) > CORRELATION_COOLDOWN
    ]
    for key in expired_cd:
        del _CHAIN_COOLDOWN[key]

    return removed


def prune_stale_entries(now: float | None = None) -> int:
    ts = time.monotonic() if now is None else now
    with _LOCK:
        removed = _prune_stale_entries_locked(ts)
        return removed

def record_tactic(
    src_ip: str,
    tactic: str,
    now: float | None = None,
    context: str = "",
    verified_source: bool = False,
    dst_ip: str = "",
) -> dict | None:
    """Correlates multi-stage tactics per (src_ip, dst_ip) and requires all stages to be verified for auto-block eligibility."""
    global _LAST_PRUNE
    clean_ip = str(src_ip or "").strip()
    clean_dst = str(dst_ip or "*").strip()
    clean_tactic = str(tactic or "").strip().upper()
    clean_ctx = str(context or "general").strip()[:48]
    if not clean_ip or not clean_tactic or clean_tactic in NON_CORRELATABLE_TACTICS:
        return None

    ts = time.monotonic() if now is None else now
    corr_key = (clean_ip, clean_dst)

    with _LOCK:
        # Keep the prune schedule and both state tables under one lock.
        if (ts - _LAST_PRUNE) > 60.0:
            _prune_stale_entries_locked(ts)
            _LAST_PRUNE = ts

        tactics = _HOST_TACTICS.get(corr_key)
        if tactics is None:
            # Reclaim expired state before refusing a new host.
            if len(_HOST_TACTICS) >= MAX_TRACKED_HOSTS:
                _prune_stale_entries_locked(ts)
            # Never evict active correlation evidence.
            if len(_HOST_TACTICS) >= MAX_TRACKED_HOSTS:
                return None
            tactics = {}
            _HOST_TACTICS[corr_key] = tactics
        else:
            _HOST_TACTICS.move_to_end(corr_key)

        stale = [t for t, meta in tactics.items() if (ts - meta["ts"]) > CORRELATION_WINDOW]
        for t in stale:
            del tactics[t]

        # Do not inherit verification from earlier observations of the same tactic
        tactics[clean_tactic] = {"ts": ts, "context": clean_ctx, "verified": bool(verified_source)}
        if len(tactics) < 2:
            return None

        last_chain = _CHAIN_COOLDOWN.get(corr_key)
        if last_chain is not None and (ts - last_chain) <= CORRELATION_COOLDOWN:
            return None

        if len(_CHAIN_COOLDOWN) >= MAX_TRACKED_HOSTS:
            _prune_stale_entries_locked(ts)
        # Do not emit a chain unless its cooldown can be recorded.
        if len(_CHAIN_COOLDOWN) >= MAX_TRACKED_HOSTS:
            return None
        _CHAIN_COOLDOWN[corr_key] = ts

        ordered = sorted(tactics.items(), key=lambda item: item[1]["ts"])
        ordered_stages = [t for t, _ in ordered]
        contexts = sorted({m["context"] for _, m in ordered if m.get("context")})
        all_verified = len(ordered) >= 2 and all(bool(m.get("verified")) for _, m in ordered)

    return {
        "verified_source": all_verified,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "INTRUSION_CHAIN",
        "severity": "CRITICAL",
        "service": "correlation-engine",
        "source_ip": clean_ip,
        "target_ip": clean_dst if clean_dst != "*" else None,
        "stages": ordered_stages,
        "contexts": contexts,
        "summary": f"Multi-stage attack chain ({' -> '.join(ordered_stages)}) within {int(CORRELATION_WINDOW)}s",
    }
