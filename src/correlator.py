import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

CORRELATION_WINDOW = 300.0  # 5 minutes
CORRELATION_COOLDOWN = 60.0
MAX_TRACKED_HOSTS = 2000

_LOCK = threading.Lock()
# Maps src_ip -> {tactic: last_seen_monotonic}
_HOST_TACTICS: OrderedDict[str, dict[str, float]] = OrderedDict()
_CHAIN_COOLDOWN: OrderedDict[str, float] = OrderedDict()


def reset_correlator() -> None:
    with _LOCK:
        _HOST_TACTICS.clear()
        _CHAIN_COOLDOWN.clear()


def record_tactic(src_ip: str, tactic: str, now: float | None = None) -> dict | None:
    """Records a detected tactic for src_ip and emits a CRITICAL INTRUSION_CHAIN alert
    if 2+ distinct tactics occur from the same IP within CORRELATION_WINDOW."""
    clean_ip = str(src_ip or "").strip()
    clean_tactic = str(tactic or "").strip().upper()
    if not clean_ip or not clean_tactic or clean_tactic == "INTRUSION_CHAIN":
        return None

    ts = time.monotonic() if now is None else now
    with _LOCK:
        tactics = _HOST_TACTICS.get(clean_ip)
        if tactics is None:
            while len(_HOST_TACTICS) >= MAX_TRACKED_HOSTS:
                _HOST_TACTICS.popitem(last=False)
            tactics = {}
            _HOST_TACTICS[clean_ip] = tactics
        else:
            _HOST_TACTICS.move_to_end(clean_ip)

        # Prune stale tactics outside the sliding window
        stale = [t for t, seen in tactics.items() if (ts - seen) > CORRELATION_WINDOW]
        for t in stale:
            del tactics[t]

        tactics[clean_tactic] = ts
        if len(tactics) < 2:
            return None

        last_chain = _CHAIN_COOLDOWN.get(clean_ip)
        if last_chain is not None and (ts - last_chain) <= CORRELATION_COOLDOWN:
            return None

        while len(_CHAIN_COOLDOWN) >= MAX_TRACKED_HOSTS:
            _CHAIN_COOLDOWN.popitem(last=False)
        _CHAIN_COOLDOWN[clean_ip] = ts

        ordered_stages = [t for t, _ in sorted(tactics.items(), key=lambda item: item[1])]

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "INTRUSION_CHAIN",
        "severity": "CRITICAL",
        "service": "correlation-engine",
        "source_ip": clean_ip,
        "stages": ordered_stages,
        "summary": f"Multi-stage attack chain ({' -> '.join(ordered_stages)}) within {int(CORRELATION_WINDOW)}s",
    }
