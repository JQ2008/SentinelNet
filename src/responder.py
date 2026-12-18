import ipaddress
import json
import os
import platform
import shutil
import socket
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ALLOWLIST = {"127.0.0.1", "::1", "0.0.0.0"}
ALLOWLIST_FILE = Path("logs/allowlist.json")
STATE_FILE = Path("logs/firewall_state.json")
MAX_ACTIVE_BLOCKS = 250
MAX_BLOCKS_PER_MINUTE = 30
DEFAULT_BLOCK_TTL = 900  # 15 minutes

_ALLOWLIST_LOCK = threading.Lock()
_BLOCKED_LOCK = threading.Lock()
_IP_LOCKS_GUARD = threading.Lock()
_IP_LOCKS: dict[str, threading.Lock] = {}

_BLOCKED_IPS: set[str] = set()
_BLOCK_EXPIRATIONS: dict[str, float | None] = {}
_BLOCK_TIMESTAMPS: deque[float] = deque()

@dataclass
class BlockResult:
    ip: str
    action: str
    reason: str
    expires_in: int | None = None

def _get_ip_lock(ip_str: str) -> threading.Lock:
    with _IP_LOCKS_GUARD:
        lock = _IP_LOCKS.get(ip_str)
        if lock is None:
            lock = threading.Lock()
            _IP_LOCKS[ip_str] = lock
        return lock

def resolve_firewall_backend(system_name: str | None = None) -> tuple[str | None, str]:
    """Returns (backend_key, human_label). backend_key is None when no supported firewall exists."""
    os_name = (system_name or platform.system()).lower()
    if os_name == "windows":
        return "netsh", "Windows Firewall (netsh)"
    if shutil.which("ufw"):
        return "ufw", "UFW"
    if shutil.which("iptables"):
        return "iptables", "iptables"
    return None, "None (Unavailable)"

def get_firewall_backend(system_name: str | None = None) -> str:
    _, label = resolve_firewall_backend(system_name)
    return label

def get_local_interface_ips() -> set[str]:
    local_ips = set(DEFAULT_ALLOWLIST)
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            local_ips.add(info[4][0].split("%")[0])
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ips.add(s.getsockname()[0])
    except OSError:
        pass
    return local_ips

def load_allowlist(path: Path = ALLOWLIST_FILE) -> set[str]:
    with _ALLOWLIST_LOCK:
        if not path.exists():
            return set()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return {str(item).strip() for item in data if str(item).strip()}
        except (json.JSONDecodeError, OSError):
            pass
        return set()

def save_allowlist(ips: set[str], path: Path = ALLOWLIST_FILE) -> None:
    with _ALLOWLIST_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        clean = sorted({str(ip).strip() for ip in ips if str(ip).strip()})
        path.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")

def _save_state_unlocked(path: Path | None = None) -> None:
    target = path or STATE_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    now_mono = time.monotonic()
    now_wall = time.time()
    records = {}
    for ip in sorted(_BLOCKED_IPS):
        exp_mono = _BLOCK_EXPIRATIONS.get(ip)
        if exp_mono is None:
            records[ip] = None
        else:
            remaining = max(0.0, exp_mono - now_mono)
            records[ip] = now_wall + remaining
    target.write_text(json.dumps({"blocks": records}, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass

def reset_blocked_cache(clear_state_file: bool = False) -> None:
    with _BLOCKED_LOCK:
        _BLOCKED_IPS.clear()
        _BLOCK_EXPIRATIONS.clear()
        _BLOCK_TIMESTAMPS.clear()
        if clear_state_file and STATE_FILE.exists():
            STATE_FILE.unlink(missing_ok=True)

def is_safe_to_block(ip_str: str, allowlist: set[str] | None = None) -> tuple[bool, str]:
    clean_ip = ip_str.strip()
    allowed = DEFAULT_ALLOWLIST | get_local_interface_ips() | load_allowlist() | (allowlist or set())
    if clean_ip in allowed:
        return False, "IP is in explicit or local interface allowlist"
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return False, "Invalid IP address format"

    if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_link_local:
        return False, "Protected system/loopback/link-local address"

    return True, "Eligible for firewall rule"

def build_firewall_command(ip_str: str, system_name: str | None = None) -> list[str]:
    backend, _ = resolve_firewall_backend(system_name)
    if backend == "netsh":
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name=SentinelNet_Block_{ip_str}",
            "dir=in", "action=block", f"remoteip={ip_str}",
        ]
    if backend == "ufw":
        return ["ufw", "deny", "from", ip_str]
    if backend == "iptables":
        return ["iptables", "-I", "INPUT", "-s", ip_str, "-j", "DROP"]
    raise RuntimeError("No supported firewall backend (netsh, ufw, or iptables) is available")

def build_unblock_command(ip_str: str, system_name: str | None = None) -> list[str]:
    backend, _ = resolve_firewall_backend(system_name)
    if backend == "netsh":
        return [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name=SentinelNet_Block_{ip_str}",
        ]
    if backend == "ufw":
        return ["ufw", "delete", "deny", "from", ip_str]
    if backend == "iptables":
        return ["iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"]
    raise RuntimeError("No supported firewall backend (netsh, ufw, or iptables) is available")

def block_ip(
    ip_str: str,
    dry_run: bool = True,
    allowlist: set[str] | None = None,
    force: bool = False,
    ttl_seconds: int | None = DEFAULT_BLOCK_TTL,
    max_active_blocks: int = MAX_ACTIVE_BLOCKS,
    max_per_minute: int = MAX_BLOCKS_PER_MINUTE,
) -> BlockResult:
    if ttl_seconds is not None and ttl_seconds < 0:
        raise ValueError("ttl_seconds must be >= 0 (use 0 for permanent session block)")

    clean_ip = ip_str.strip()
    safe, reason = is_safe_to_block(clean_ip, allowlist)
    if not safe:
        return BlockResult(ip=clean_ip, action="SKIPPED", reason=reason)

    effective_ttl = ttl_seconds if (ttl_seconds is not None and ttl_seconds > 0) else None
    ip_lock = _get_ip_lock(clean_ip)

    with ip_lock:
        now = time.monotonic()
        with _BLOCKED_LOCK:
            if not dry_run and not force and clean_ip in _BLOCKED_IPS:
                exp = _BLOCK_EXPIRATIONS.get(clean_ip)
                rem = max(0, int(exp - now)) if exp is not None else None
                return BlockResult(ip=clean_ip, action="ALREADY_BLOCKED", reason="Firewall rule already applied", expires_in=rem)

            while _BLOCK_TIMESTAMPS and (now - _BLOCK_TIMESTAMPS[0]) > 60.0:
                _BLOCK_TIMESTAMPS.popleft()

            if len(_BLOCKED_IPS) >= max_active_blocks:
                return BlockResult(ip=clean_ip, action="RATE_LIMITED", reason=f"Active block cap ({max_active_blocks}) reached")
            if len(_BLOCK_TIMESTAMPS) >= max_per_minute:
                return BlockResult(ip=clean_ip, action="RATE_LIMITED", reason=f"Block rate limit ({max_per_minute}/min) exceeded")

        try:
            cmd = build_firewall_command(clean_ip)
        except RuntimeError as exc:
            return BlockResult(ip=clean_ip, action="UNAVAILABLE", reason=str(exc))

        if dry_run:
            return BlockResult(ip=clean_ip, action="DRY_RUN_BLOCK", reason=f"Would execute: {' '.join(cmd)}", expires_in=effective_ttl)

        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            applied_at = time.monotonic()
            with _BLOCKED_LOCK:
                _BLOCKED_IPS.add(clean_ip)
                _BLOCK_EXPIRATIONS[clean_ip] = (applied_at + effective_ttl) if effective_ttl else None
                _BLOCK_TIMESTAMPS.append(applied_at)
                _save_state_unlocked()
            return BlockResult(ip=clean_ip, action="BLOCKED", reason=f"Applied firewall rule via {cmd[0]}", expires_in=effective_ttl)
        except (FileNotFoundError, subprocess.CalledProcessError) as exc:
            return BlockResult(ip=clean_ip, action="ERROR", reason=str(exc))

def unblock_ip(ip_str: str, dry_run: bool = False) -> BlockResult:
    clean_ip = ip_str.strip()
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return BlockResult(ip=clean_ip, action="SKIPPED", reason="Invalid IP address format")

    ip_lock = _get_ip_lock(clean_ip)
    with ip_lock:
        try:
            cmd = build_unblock_command(clean_ip)
        except RuntimeError as exc:
            return BlockResult(ip=clean_ip, action="UNAVAILABLE", reason=str(exc))

        if dry_run:
            with _BLOCKED_LOCK:
                _BLOCKED_IPS.discard(clean_ip)
                _BLOCK_EXPIRATIONS.pop(clean_ip, None)
                _save_state_unlocked()
            return BlockResult(ip=clean_ip, action="DRY_RUN_UNBLOCK", reason=f"Would execute: {' '.join(cmd)}")

        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            with _BLOCKED_LOCK:
                _BLOCKED_IPS.discard(clean_ip)
                _BLOCK_EXPIRATIONS.pop(clean_ip, None)
                _save_state_unlocked()
            return BlockResult(ip=clean_ip, action="UNBLOCKED", reason=f"Removed firewall rule via {cmd[0]}")
        except (FileNotFoundError, subprocess.CalledProcessError) as exc:
            return BlockResult(ip=clean_ip, action="ERROR", reason=str(exc))

def reconcile_persisted_blocks(path: Path | None = None, dry_run: bool = False) -> dict[str, list[str]]:
    path = path or STATE_FILE
    """Loads persisted firewall blocks on startup and immediately removes any that expired offline."""
    restored: list[str] = []
    expired_ips: list[str] = []
    if not path.exists():
        return {"restored": restored, "expired": expired_ips}

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        blocks = payload.get("blocks", {}) if isinstance(payload, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {"restored": restored, "expired": expired_ips}

    now_wall = time.time()
    now_mono = time.monotonic()
    with _BLOCKED_LOCK:
        for ip, exp_wall in blocks.items():
            try:
                clean_ip = str(ipaddress.ip_address(str(ip).strip()))
            except ValueError:
                continue
            if exp_wall is not None and float(exp_wall) <= now_wall:
                expired_ips.append(clean_ip)
            else:
                _BLOCKED_IPS.add(clean_ip)
                _BLOCK_EXPIRATIONS[clean_ip] = (
                    now_mono + (float(exp_wall) - now_wall) if exp_wall is not None else None
                )
                restored.append(clean_ip)
        _save_state_unlocked(path)

    for ip in expired_ips:
        unblock_ip(ip, dry_run=dry_run)

    return {"restored": sorted(restored), "expired": sorted(expired_ips)}

def get_active_blocks(now: float | None = None) -> list[dict]:
    ts = time.monotonic() if now is None else now
    with _BLOCKED_LOCK:
        items = []
        for ip in sorted(_BLOCKED_IPS):
            exp = _BLOCK_EXPIRATIONS.get(ip)
            rem = max(0, int(exp - ts)) if exp is not None else None
            items.append({"ip": ip, "remaining_seconds": rem})
        return items

def reap_expired_blocks(now: float | None = None) -> list[str]:
    ts = time.monotonic() if now is None else now
    with _BLOCKED_LOCK:
        expired = [
            ip for ip, exp in _BLOCK_EXPIRATIONS.items()
            if exp is not None and ts >= exp
        ]
    unblocked = []
    for ip in expired:
        res = unblock_ip(ip, dry_run=False)
        if res.action == "UNBLOCKED":
            unblocked.append(ip)
    return unblocked

def cleanup_session_blocks() -> int:
    with _BLOCKED_LOCK:
        ips = sorted(_BLOCKED_IPS)
    removed = 0
    for ip in ips:
        if unblock_ip(ip, dry_run=False).action == "UNBLOCKED":
            removed += 1
    return removed
