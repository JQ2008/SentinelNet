import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

CORRELATION_WINDOW = 300.0  # 5 minutes
CORRELATION_COOLDOWN = 60.0
MAX_TRACKED_HOSTS = 2000

_LOCK = threading.Lock()
# Maps src_ip -> {tactic: {"ts": float, "context": str}}
_HOST_TACTICS: OrderedDict[str, dict[str, dict]] = OrderedDict()
_CHAIN_COOLDOWN: OrderedDict[str, float] = OrderedDict()

def reset_correlator() -> None:
    with _LOCK:
        _HOST_TACTICS.clear()
        _CHAIN_COOLDOWN.clear()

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
) -> dict | None:
    """Records a detected tactic for src_ip and emits a CRITICAL INTRUSION_CHAIN alert
    when 2+ distinct tactics occur within CORRELATION_WINDOW."""
    clean_ip = str(src_ip or "").strip()
    clean_tactic = str(tactic or "").strip().upper()
    clean_ctx = str(context or "general").strip()[:48]
    if not clean_ip or not clean_tactic or clean_tactic == "INTRUSION_CHAIN":
        return None

    ts = time.monotonic() if now is None else now
    with _LOCK:
        if len(_HOST_TACTICS) > (MAX_TRACKED_HOSTS // 2):
            for host in list(_HOST_TACTICS.keys())[:100]:
                t_map = _HOST_TACTICS.get(host, {})
                for t in [k for k, m in t_map.items() if (ts - m["ts"]) > CORRELATION_WINDOW]:
                    del t_map[t]
                if not t_map:
                    _HOST_TACTICS.pop(host, None)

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

        tactics[clean_tactic] = {"ts": ts, "context": clean_ctx}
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

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "INTRUSION_CHAIN",
        "severity": "CRITICAL",
        "service": "correlation-engine",
        "source_ip": clean_ip,
        "stages": ordered_stages,
        "contexts": contexts,
        "summary": f"Multi-stage attack chain ({' -> '.join(ordered_stages)}) within {int(CORRELATION_WINDOW)}s",
    }
