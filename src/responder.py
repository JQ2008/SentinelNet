import ipaddress
import json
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
MAX_ACTIVE_BLOCKS = 250
MAX_BLOCKS_PER_MINUTE = 30
DEFAULT_BLOCK_TTL = 900  # 15 minutes

_ALLOWLIST_LOCK = threading.Lock()
_BLOCKED_LOCK = threading.Lock()
_BLOCKED_IPS: set[str] = set()
_BLOCK_EXPIRATIONS: dict[str, float | None] = {}
_BLOCK_TIMESTAMPS: deque[float] = deque()

@dataclass
class BlockResult:
    ip: str
    action: str
    reason: str
    expires_in: int | None = None

def get_firewall_backend(system_name: str | None = None) -> str:
    os_name = (system_name or platform.system()).lower()
    if os_name == "windows":
        return "Windows Firewall (netsh)"
    if shutil.which("ufw"):
        return "UFW"
    if shutil.which("iptables"):
        return "iptables"
    return "None (Unavailable)"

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

def reset_blocked_cache() -> None:
    with _BLOCKED_LOCK:
        _BLOCKED_IPS.clear()
        _BLOCK_EXPIRATIONS.clear()
        _BLOCK_TIMESTAMPS.clear()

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
    os_name = (system_name or platform.system()).lower()
    if os_name == "windows":
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name=SentinelNet_Block_{ip_str}",
            "dir=in", "action=block", f"remoteip={ip_str}",
        ]
    if shutil.which("ufw") or not shutil.which("iptables"):
        return ["ufw", "deny", "from", ip_str]
    return ["iptables", "-I", "INPUT", "-s", ip_str, "-j", "DROP"]

def build_unblock_command(ip_str: str, system_name: str | None = None) -> list[str]:
    os_name = (system_name or platform.system()).lower()
    if os_name == "windows":
        return [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name=SentinelNet_Block_{ip_str}",
        ]
    if shutil.which("ufw") or not shutil.which("iptables"):
        return ["ufw", "delete", "deny", "from", ip_str]
    return ["iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"]

def block_ip(
    ip_str: str,
    dry_run: bool = True,
    allowlist: set[str] | None = None,
    force: bool = False,
    ttl_seconds: int | None = DEFAULT_BLOCK_TTL,
    max_active_blocks: int = MAX_ACTIVE_BLOCKS,
    max_per_minute: int = MAX_BLOCKS_PER_MINUTE,
) -> BlockResult:
    clean_ip = ip_str.strip()
    safe, reason = is_safe_to_block(clean_ip, allowlist)
    if not safe:
        return BlockResult(ip=clean_ip, action="SKIPPED", reason=reason)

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

    cmd = build_firewall_command(clean_ip)
    effective_ttl = ttl_seconds if (ttl_seconds and ttl_seconds > 0) else None
    if dry_run:
        return BlockResult(ip=clean_ip, action="DRY_RUN_BLOCK", reason=f"Would execute: {' '.join(cmd)}", expires_in=effective_ttl)

    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        applied_at = time.monotonic()
        with _BLOCKED_LOCK:
            _BLOCKED_IPS.add(clean_ip)
            _BLOCK_EXPIRATIONS[clean_ip] = (applied_at + effective_ttl) if effective_ttl else None
            _BLOCK_TIMESTAMPS.append(applied_at)
        return BlockResult(ip=clean_ip, action="BLOCKED", reason=f"Applied firewall rule via {cmd[0]}", expires_in=effective_ttl)
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        return BlockResult(ip=clean_ip, action="ERROR", reason=str(exc))

def unblock_ip(ip_str: str, dry_run: bool = False) -> BlockResult:
    clean_ip = ip_str.strip()
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return BlockResult(ip=clean_ip, action="SKIPPED", reason="Invalid IP address format")

    cmd = build_unblock_command(clean_ip)
    if dry_run:
        with _BLOCKED_LOCK:
            _BLOCKED_IPS.discard(clean_ip)
            _BLOCK_EXPIRATIONS.pop(clean_ip, None)
        return BlockResult(ip=clean_ip, action="DRY_RUN_UNBLOCK", reason=f"Would execute: {' '.join(cmd)}")

    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        with _BLOCKED_LOCK:
            _BLOCKED_IPS.discard(clean_ip)
            _BLOCK_EXPIRATIONS.pop(clean_ip, None)
        return BlockResult(ip=clean_ip, action="UNBLOCKED", reason=f"Removed firewall rule via {cmd[0]}")
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        return BlockResult(ip=clean_ip, action="ERROR", reason=str(exc))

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
