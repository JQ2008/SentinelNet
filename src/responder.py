import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

_LOGGER = logging.getLogger(__name__)

DEFAULT_ALLOWLIST = {"127.0.0.1", "::1", "0.0.0.0", "::"}
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
ALLOWLIST_FILE = Path("logs/allowlist.json")
STATE_FILE = Path("logs/firewall_state.json")
MAX_ACTIVE_BLOCKS = 250
MAX_FIREWALL_STATE_BYTES = 1024 * 1024
MAX_BLOCKS_PER_MINUTE = 30
DEFAULT_BLOCK_TTL = 900
SUBPROCESS_TIMEOUT = 10.0
RULE_OWNER_PREFIX = "SentinelNet"

_ALLOWLIST_LOCK = threading.Lock()
_BLOCKED_LOCK = threading.Lock()
_IP_LOCKS_GUARD = threading.Lock()
# Maps clean_ip -> [threading.Lock, ref_count]
_IP_LOCKS: dict[str, list] = {}

_ACTIVE_RULES: dict[str, dict] = {}
_BLOCK_TIMESTAMPS: deque[float] = deque()

@dataclass
class BlockResult:
    ip: str
    action: str
    reason: str
    expires_in: int | None = None
    rule_id: str | None = None

class _RefCountedIPLock:
    def __init__(self, ip_str: str):
        self.ip_str = ip_str
        self._lock: threading.Lock | None = None

    def __enter__(self):
        with _IP_LOCKS_GUARD:
            entry = _IP_LOCKS.get(self.ip_str)
            if entry is None:
                entry = [threading.Lock(), 0]
                _IP_LOCKS[self.ip_str] = entry
            entry[1] += 1
            self._lock = entry[0]
        self._lock.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._lock is not None:
            self._lock.release()
        with _IP_LOCKS_GUARD:
            entry = _IP_LOCKS.get(self.ip_str)
            if entry is not None:
                entry[1] -= 1
                if entry[1] <= 0:
                    _IP_LOCKS.pop(self.ip_str, None)

def _is_ufw_active() -> bool:
    if not shutil.which("ufw"):
        return False
    try:
        res = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=3.0)
        return "status: active" in (res.stdout or "").lower()
    except (OSError, subprocess.SubprocessError):
        _LOGGER.debug("Unable to determine whether UFW is active", exc_info=True)
        return False

def resolve_firewall_backend(system_name: str | None = None) -> tuple[str | None, str]:
    """Returns (backend_key, human_label). Verifies UFW is actually active on Linux."""
    os_name = (system_name or platform.system()).lower()
    if os_name == "windows":
        return "netsh", "Windows Firewall (netsh)"
    if _is_ufw_active():
        return "ufw", "UFW (Active)"
    if shutil.which("iptables"):
        return "iptables", "iptables"
    return None, "None (Unavailable)"

def get_firewall_backend(system_name: str | None = None) -> str:
    _, label = resolve_firewall_backend(system_name)
    return label

def get_default_gateway_ips() -> set[str]:
    gateways: set[str] = set()
    os_name = platform.system().lower()
    if os_name == "windows":
        try:
            result = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=3.0)
            out = getattr(result, "stdout", "") or ""
            for match in re.findall(r"Default Gateway[.\s]*:\s*([0-9a-fA-F:.]+)", out):
                norm = _normalize_ip(match)
                if norm and norm not in ("0.0.0.0", "::"):
                    gateways.add(norm)
        except (OSError, subprocess.SubprocessError):
            _LOGGER.debug("Windows gateway discovery failed", exc_info=True)
        return gateways

    route_file = Path("/proc/net/route")
    if route_file.exists():
        try:
            for line in route_file.read_text(encoding="utf-8").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw_int = int(parts[2], 16)
                    gateways.add(socket.inet_ntoa(gw_int.to_bytes(4, "little")))
        except (OSError, ValueError, IndexError, OverflowError):
            _LOGGER.debug("Linux IPv4 route discovery failed", exc_info=True)
    if shutil.which("ip"):
        try:
            result = subprocess.run(["ip", "-6", "route", "show", "default"], capture_output=True, text=True, timeout=3.0)
            out6 = getattr(result, "stdout", "") or ""
            for match in re.findall(r"default via ([0-9a-fA-F:]+)", out6):
                norm = _normalize_ip(match)
                if norm:
                    gateways.add(norm)
        except (OSError, subprocess.SubprocessError):
            _LOGGER.debug("Linux IPv6 route discovery failed", exc_info=True)
    return gateways

def _normalize_ip(ip_str: str) -> str | None:
    try:
        return str(ipaddress.ip_address(str(ip_str or "").strip()))
    except ValueError:
        return None

def get_local_interface_ips() -> set[str]:
    local_ips = set(DEFAULT_ALLOWLIST) | get_default_gateway_ips()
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

def load_allowlist(path: Path | None = None, strict: bool = True) -> set[str]:
    target = path or ALLOWLIST_FILE
    with _ALLOWLIST_LOCK:
        if not target.exists():
            return set()
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                raise ValueError("Allowlist JSON must be a list of IP addresses")
            return {norm for item in data if (norm := _normalize_ip(str(item)))}
        except (json.JSONDecodeError, OSError, ValueError) as exc:
            if strict:
                raise RuntimeError(f"Corrupted or unreadable allowlist file ({target}): {exc}") from exc
            return set()

def _fsync_dir(directory: Path) -> None:
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        dfd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass

def update_allowlist_atomic(add_ips: set[str] | None = None, path: Path | None = None) -> set[str]:
    target = path or ALLOWLIST_FILE
    with _ALLOWLIST_LOCK:
        current: set[str] = set()
        if target.exists():
            raw_text = target.read_text(encoding="utf-8")
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Refusing to overwrite corrupted allowlist at {target}; manual recovery required"
                ) from exc
            if not isinstance(data, list):
                raise ValueError(
                    f"Invalid allowlist format at {target}; expected JSON list"
                )
            current = {norm for item in data if (norm := _normalize_ip(str(item)))}
        for raw in (add_ips or set()):
            norm = _normalize_ip(raw)
            if not norm:
                raise ValueError(f"Invalid IP address: {raw!r}")
            current.add(norm)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".allowlist_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
                tmp_f.write(json.dumps(sorted(current), indent=2) + "\n")
                tmp_f.flush()
                os.fsync(tmp_f.fileno())
            os.replace(tmp_name, target)
            _fsync_dir(target.parent)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return set(current)

def save_allowlist(ips: set[str], path: Path | None = None) -> None:
    target = path or ALLOWLIST_FILE
    with _ALLOWLIST_LOCK:
        clean = sorted({norm for ip in ips if (norm := _normalize_ip(ip))})
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".allowlist_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
                tmp_f.write(json.dumps(clean, indent=2) + "\n")
            os.replace(tmp_name, target)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

def _save_state_unlocked(path: Path | None = None) -> None:
    target = path or STATE_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    now_mono = time.monotonic()
    now_wall = time.time()
    records: dict[str, dict] = {}
    for ip, meta in sorted(_ACTIVE_RULES.items()):
        exp_mono = meta.get("expires_mono")
        exp_wall = (now_wall + max(0.0, exp_mono - now_mono)) if exp_mono is not None else None
        records[ip] = {"expires_at": exp_wall, "rule_id": meta.get("rule_id", ""), "backend": meta.get("backend")}
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".fwstate_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            tmp_f.write(json.dumps({"version": 2, "blocks": records}, indent=2) + "\n")
        os.replace(tmp_name, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)

def reset_blocked_cache(clear_state_file: bool = False) -> None:
    with _BLOCKED_LOCK:
        _ACTIVE_RULES.clear()
        _BLOCK_TIMESTAMPS.clear()
        if clear_state_file and STATE_FILE.exists():
            STATE_FILE.unlink(missing_ok=True)

def is_safe_to_block(
    ip_str: str,
    allowlist: set[str] | None = None,
    allow_private: bool = False,
) -> tuple[bool, str]:
    clean_ip = _normalize_ip(ip_str)
    if not clean_ip:
        return False, "Invalid IP address format"

    try:
        disk_allowlist = load_allowlist(strict=True)
    except RuntimeError as exc:
        return False, str(exc)
    allowed = DEFAULT_ALLOWLIST | get_local_interface_ips() | disk_allowlist | (allowlist or set())
    if clean_ip in allowed:
        return False, "IP is in explicit, gateway, or local interface allowlist"

    ip_obj = ipaddress.ip_address(clean_ip)
    if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_reserved:
        return False, "Protected system/loopback/link-local/reserved address"

    if not allow_private:
        if ip_obj.is_private or (ip_obj.version == 4 and ip_obj in CGNAT_NETWORK):
            return False, "Protected private/CGNAT address (pass --allow-private-block to override)"

    return True, "Eligible for inbound firewall rule"

def _iptables_bin_for_ip(ip_str: str) -> str:
    bin_name = "ip6tables" if ipaddress.ip_address(ip_str).version == 6 else "iptables"
    if not shutil.which(bin_name):
        raise RuntimeError(f"Required firewall binary {bin_name!r} is not installed")
    return bin_name

def _validate_rule_id(rule_id: str) -> str:
    if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,16}", rule_id):
        raise ValueError("Invalid firewall rule ID")
    return rule_id


def build_firewall_command(ip_str: str, rule_id: str = "manual", system_name: str | None = None, backend_override: str | None = None) -> list[str]:
    rule_id = _validate_rule_id(rule_id)
    clean_ip = _normalize_ip(ip_str)
    if not clean_ip:
        raise ValueError(f"Invalid IP address: {ip_str!r}")
    owner_tag = f"{RULE_OWNER_PREFIX}:{rule_id}"
    backend = backend_override or resolve_firewall_backend(system_name)[0]
    if backend == "netsh":
        return ["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_OWNER_PREFIX}_Block_{clean_ip}_{rule_id}", "dir=in", "action=block", f"remoteip={clean_ip}"]
    if backend == "ufw":
        return ["ufw", "deny", "from", clean_ip, "comment", owner_tag]
    if backend == "iptables":
        return [_iptables_bin_for_ip(clean_ip), "-I", "INPUT", "-s", clean_ip, "-m", "comment", "--comment", owner_tag, "-j", "DROP"]
    raise RuntimeError("No active supported firewall backend (netsh, ufw, or iptables) is available")

def build_unblock_command(ip_str: str, rule_id: str = "manual", system_name: str | None = None, backend_override: str | None = None) -> list[str]:
    rule_id = _validate_rule_id(rule_id)
    clean_ip = _normalize_ip(ip_str)
    if not clean_ip:
        raise ValueError(f"Invalid IP address: {ip_str!r}")
    owner_tag = f"{RULE_OWNER_PREFIX}:{rule_id}"
    backend = backend_override or resolve_firewall_backend(system_name)[0]
    if backend == "netsh":
        return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_OWNER_PREFIX}_Block_{clean_ip}_{rule_id}"]
    if backend == "ufw":
        return ["ufw", "delete", "deny", "from", clean_ip, "comment", owner_tag]
    if backend == "iptables":
        return [_iptables_bin_for_ip(clean_ip), "-D", "INPUT", "-s", clean_ip, "-m", "comment", "--comment", owner_tag, "-j", "DROP"]
    raise RuntimeError("No active supported firewall backend (netsh, ufw, or iptables) is available")

def _rollback_reservation(clean_ip: str, reserved_ts: float | None) -> None:
    with _BLOCKED_LOCK:
        _ACTIVE_RULES.pop(clean_ip, None)
        if reserved_ts is not None:
            try:
                _BLOCK_TIMESTAMPS.remove(reserved_ts)
            except ValueError:
                pass

def block_ip(
    ip_str: str,
    dry_run: bool = True,
    allowlist: set[str] | None = None,
    force: bool = False,
    allow_private: bool = False,
    ttl_seconds: int | None = DEFAULT_BLOCK_TTL,
    max_active_blocks: int = MAX_ACTIVE_BLOCKS,
    max_per_minute: int = MAX_BLOCKS_PER_MINUTE,
) -> BlockResult:
    if ttl_seconds is not None and ttl_seconds < 0:
        raise ValueError("ttl_seconds must be >= 0 (use 0 for permanent session block)")

    clean_ip = _normalize_ip(ip_str)
    if not clean_ip:
        return BlockResult(ip=str(ip_str), action="SKIPPED", reason="Invalid IP address format")

    safe, reason = is_safe_to_block(clean_ip, allowlist=allowlist, allow_private=allow_private)
    if not safe:
        return BlockResult(ip=clean_ip, action="SKIPPED", reason=reason)

    effective_ttl = ttl_seconds if (ttl_seconds is not None and ttl_seconds > 0) else None

    with _RefCountedIPLock(clean_ip):
        now = time.monotonic()
        reserved_ts: float | None = None
        with _BLOCKED_LOCK:
            existing = _ACTIVE_RULES.get(clean_ip)
            if existing is not None:
                if force and not dry_run:
                    prev_exp = existing.get("expires_mono")
                    existing["expires_mono"] = (now + effective_ttl) if effective_ttl else None
                    try:
                        _save_state_unlocked()
                    except OSError as exc:
                        existing["expires_mono"] = prev_exp
                        return BlockResult(ip=clean_ip, action="ERROR", reason=f"State persistence failed: {exc}")
                exp = existing.get("expires_mono")
                rem = max(0, int(exp - now)) if exp is not None else None
                return BlockResult(ip=clean_ip, action="ALREADY_BLOCKED", reason="Owned firewall rule already active", expires_in=rem, rule_id=existing.get("rule_id"))

            while _BLOCK_TIMESTAMPS and (now - _BLOCK_TIMESTAMPS[0]) > 60.0:
                _BLOCK_TIMESTAMPS.popleft()

            if len(_ACTIVE_RULES) >= max_active_blocks:
                return BlockResult(ip=clean_ip, action="RATE_LIMITED", reason=f"Active block cap ({max_active_blocks}) reached")
            if len(_BLOCK_TIMESTAMPS) >= max_per_minute:
                return BlockResult(ip=clean_ip, action="RATE_LIMITED", reason=f"Block rate limit ({max_per_minute}/min) exceeded")

            rule_id = secrets.token_hex(4)
            backend_key, _ = resolve_firewall_backend()
            if not dry_run:
                _ACTIVE_RULES[clean_ip] = {"expires_mono": None, "rule_id": rule_id, "backend": backend_key}
                _BLOCK_TIMESTAMPS.append(now)
                reserved_ts = now

        try:
            cmd = build_firewall_command(clean_ip, rule_id=rule_id, backend_override=backend_key)
        except RuntimeError as exc:
            if reserved_ts is not None:
                _rollback_reservation(clean_ip, reserved_ts)
            return BlockResult(ip=clean_ip, action="UNAVAILABLE", reason=str(exc))

        if dry_run:
            return BlockResult(ip=clean_ip, action="DRY_RUN_BLOCK", reason=f"Would execute: {' '.join(cmd)}", expires_in=effective_ttl, rule_id=rule_id)

        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as exc:
            _rollback_reservation(clean_ip, reserved_ts)
            _LOGGER.warning("Firewall block command failed", exc_info=True)
            return BlockResult(ip=clean_ip, action="ERROR", reason=str(exc))

        applied_at = time.monotonic()
        try:
            with _BLOCKED_LOCK:
                _ACTIVE_RULES[clean_ip] = {"expires_mono": (applied_at + effective_ttl) if effective_ttl else None, "rule_id": rule_id, "backend": backend_key}
                _save_state_unlocked()
        except OSError as exc:
            # Roll back OS rule if persistence fails and verify rollback succeeded
            rollback_ok = False
            try:
                undo_cmd = build_unblock_command(clean_ip, rule_id=rule_id, backend_override=backend_key)
                undo_res = subprocess.run(undo_cmd, check=False, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT)
                rollback_ok = (undo_res is None) or (getattr(undo_res, "returncode", 0) == 0)
            except (OSError, subprocess.SubprocessError, RuntimeError):
                _LOGGER.warning("Firewall rollback failed after state persistence error", exc_info=True)
                rollback_ok = False

            if rollback_ok:
                _rollback_reservation(clean_ip, reserved_ts)
                return BlockResult(ip=clean_ip, action="ERROR", reason=f"Rolled back OS rule after state write failure: {exc}")

            with _BLOCKED_LOCK:
                _ACTIVE_RULES[clean_ip] = {
                    "expires_mono": (applied_at + effective_ttl) if effective_ttl else None,
                    "rule_id": rule_id,
                    "backend": backend_key,
                    "orphaned": True,
                }
            return BlockResult(
                ip=clean_ip,
                action="ORPHANED_RULE",
                reason=f"State persistence and OS rollback both failed; retained recovery record for {RULE_OWNER_PREFIX}:{rule_id}: {exc}",
                rule_id=rule_id,
            )

        return BlockResult(ip=clean_ip, action="BLOCKED", reason=f"Applied owned rule {RULE_OWNER_PREFIX}:{rule_id} via {cmd[0]}", expires_in=effective_ttl, rule_id=rule_id)

def unblock_ip(
    ip_str: str,
    dry_run: bool = False,
    state_path: Path | None = None,
) -> BlockResult:
    clean_ip = _normalize_ip(ip_str)
    if not clean_ip:
        return BlockResult(ip=str(ip_str), action="SKIPPED", reason="Invalid IP address format")

    with _RefCountedIPLock(clean_ip):
        with _BLOCKED_LOCK:
            existing = _ACTIVE_RULES.get(clean_ip)
        if existing is None:
            return BlockResult(ip=clean_ip, action="NOT_OWNED", reason="No SentinelNet-owned rule recorded for IP")

        rule_id = existing.get("rule_id", "manual")
        try:
            cmd = build_unblock_command(clean_ip, rule_id=rule_id, backend_override=existing.get("backend"))
        except RuntimeError as exc:
            return BlockResult(ip=clean_ip, action="UNAVAILABLE", reason=str(exc))

        if dry_run:
            return BlockResult(ip=clean_ip, action="DRY_RUN_UNBLOCK", reason=f"Would execute: {' '.join(cmd)} (state preserved)", rule_id=rule_id)

        with _BLOCKED_LOCK:
            prev_meta = _ACTIVE_RULES.get(clean_ip)

        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT)
            with _BLOCKED_LOCK:
                _ACTIVE_RULES.pop(clean_ip, None)
                try:
                    _save_state_unlocked(state_path)
                except Exception as save_exc:
                    _LOGGER.error(
                        "Firewall rule was removed, but state persistence failed; reconciliation is pending",
                        exc_info=True,
                    )
                    reconcile_entry = dict(prev_meta) if isinstance(prev_meta, dict) else {"rule_id": rule_id}
                    reconcile_entry["reconcile_pending"] = True
                    reconcile_entry["reconcile_reason"] = f"unblock_state_save_failed: {save_exc}"
                    reconcile_entry["reconcile_recorded_at"] = time.time()
                    _ACTIVE_RULES[clean_ip] = reconcile_entry
                    return BlockResult(
                        ip=clean_ip,
                        action="ERROR",
                        reason=f"Removed OS rule, but state save failed (reconciliation pending): {save_exc}",
                        rule_id=rule_id,
                    )
            return BlockResult(ip=clean_ip, action="UNBLOCKED", reason=f"Removed owned rule {RULE_OWNER_PREFIX}:{rule_id}", rule_id=rule_id)
        except (OSError, subprocess.SubprocessError) as exc:
            _LOGGER.warning("Firewall unblock command failed", exc_info=True)
            return BlockResult(ip=clean_ip, action="ERROR", reason=str(exc))

def _discover_owned_os_rules() -> tuple[dict[str, tuple[str, str]], list[str]]:
    """Return recovered SentinelNet rules and errors from incomplete backend scans."""
    recovered: dict[str, tuple[str, str]] = {}
    errors: list[str] = []

    def scan_failed(label: str, result) -> bool:
        returncode = getattr(result, "returncode", 0)
        if returncode != 0:
            errors.append(f"{label} discovery exited with status {returncode}")
            _LOGGER.warning("%s firewall discovery returned status %s", label, returncode)
            return True
        return False

    if platform.system().lower() == "windows":
        try:
            result = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
                capture_output=True, text=True, timeout=5.0,
            )
            if not scan_failed("netsh", result):
                out = getattr(result, "stdout", "") or ""
                for match in re.finditer(
                    r"Rule Name:\s*SentinelNet_Block_([0-9a-fA-F:.]+)_([0-9a-fA-F]+)",
                    out,
                ):
                    if (ip := _normalize_ip(match.group(1))):
                        recovered[ip] = (match.group(2), "netsh")
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"netsh discovery failed: {type(exc).__name__}")
            _LOGGER.warning("Windows firewall rule discovery failed", exc_info=True)
        return recovered, errors

    if shutil.which("ufw"):
        try:
            result = subprocess.run(
                ["ufw", "status"], capture_output=True, text=True, timeout=4.0
            )
            if not scan_failed("UFW", result):
                out = getattr(result, "stdout", "") or ""
                for match in re.finditer(
                    r"\bDENY(?:\s+IN)?\s+([0-9a-fA-F:.]+)\b.*?#\s*SentinelNet:([0-9a-fA-F]+)\b",
                    out,
                ):
                    if (ip := _normalize_ip(match.group(1))):
                        recovered[ip] = (match.group(2), "ufw")
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"UFW discovery failed: {type(exc).__name__}")
            _LOGGER.warning("UFW rule discovery failed", exc_info=True)

    for bin_name in ("iptables", "ip6tables"):
        if not shutil.which(bin_name):
            continue
        try:
            result = subprocess.run(
                [bin_name, "-S", "INPUT"],
                capture_output=True, text=True, timeout=4.0,
            )
            if scan_failed(bin_name, result):
                continue
            out = getattr(result, "stdout", "") or ""
            for line in out.splitlines():
                ip_match = re.search(r"-s\s+([0-9a-fA-F:.]+)", line)
                id_match = re.search(
                    r'--comment\s+"?SentinelNet:([0-9a-fA-F]+)"?', line
                )
                if ip_match and id_match and (ip := _normalize_ip(ip_match.group(1))):
                    recovered.setdefault(ip, (id_match.group(1), "iptables"))
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"{bin_name} discovery failed: {type(exc).__name__}")
            _LOGGER.warning("%s rule discovery failed", bin_name, exc_info=True)

    return recovered, errors

def reconcile_persisted_blocks(path: Path | None = None, dry_run: bool = False) -> dict[str, list[str]]:
    target = path or STATE_FILE

    # F-04: drain pending unblock reconciliations before re-applying persisted blocks
    with _BLOCKED_LOCK:
        pending_records = {
            ip: dict(meta)
            for ip, meta in _ACTIVE_RULES.items()
            if isinstance(meta, dict) and meta.get("reconcile_pending")
        }
        pending_ips = list(pending_records)
        for ip in pending_ips:
            _ACTIVE_RULES.pop(ip, None)
        if pending_ips:
            try:
                _save_state_unlocked(target)
            except Exception:
                _LOGGER.error(
                    "Failed to persist pending firewall reconciliation records",
                    exc_info=True,
                )
                _ACTIVE_RULES.update(pending_records)
                return {
                    "restored": [],
                    "expired": [],
                    "retained": sorted(pending_ips),
                    "corrupted_backups": [],
                    "persistence_errors": ["Unable to persist pending firewall reconciliation state"],
                    "discovery_errors": [],
                    "capacity_errors": [],
                }

    restored: list[str] = []
    expired_removed: list[str] = []
    expired_retained: list[str] = []
    backups: list[str] = []
    persistence_errors: list[str] = []
    discovery_errors: list[str] = []
    capacity_errors: list[str] = []
    capacity_retained: list[str] = []
    corrupted = False
    missing_state = not target.exists()

    if missing_state:
        blocks = {}
    else:
        try:
            with target.open("rb") as state_file:
                state_bytes = state_file.read(MAX_FIREWALL_STATE_BYTES + 1)
            if len(state_bytes) > MAX_FIREWALL_STATE_BYTES:
                raise ValueError("Firewall state file exceeds size limit")
            payload = json.loads(state_bytes.decode("utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("blocks"), dict):
                raise ValueError("Invalid firewall state schema")
            blocks = payload["blocks"]
        except Exception:
            corrupted = True
            blocks = {}

    now_wall = time.time()
    now_mono = time.monotonic()
    to_unblock: list[str] = []

    with _BLOCKED_LOCK:
        active_snapshot = {
            ip: dict(meta) for ip, meta in _ACTIVE_RULES.items()
        }
        candidate_ips: set[str] = set()

        for raw_ip, entry in blocks.items():
            clean_ip = _normalize_ip(str(raw_ip))
            if not clean_ip or not isinstance(entry, dict):
                corrupted = True
                continue
            raw_exp = entry.get("expires_at")
            raw_rule_id = entry.get("rule_id")
            rule_id = secrets.token_hex(4) if raw_rule_id in (None, "") else raw_rule_id
            if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,16}", rule_id):
                corrupted = True
                continue

            raw_backend = entry.get("backend")
            if raw_backend is not None and raw_backend not in ("netsh", "ufw", "iptables"):
                corrupted = True
                continue
            rec_be = raw_backend
            try:
                exp_wall = float(raw_exp) if raw_exp is not None else None
            except (ValueError, TypeError):
                corrupted = True
                continue

            candidate_ips.add(clean_ip)
            if exp_wall is not None and exp_wall <= now_wall:
                _ACTIVE_RULES[clean_ip] = {"expires_mono": now_mono, "rule_id": rule_id, "backend": rec_be}
                to_unblock.append(clean_ip)
            else:
                exp_mono = (now_mono + (exp_wall - now_wall)) if exp_wall is not None else None
                _ACTIVE_RULES[clean_ip] = {"expires_mono": exp_mono, "rule_id": rule_id, "backend": rec_be}
                restored.append(clean_ip)

        if corrupted:
            backup_path = target.with_name(f"{target.name}.corrupt.{int(now_wall)}")
            try:
                os.replace(target, backup_path)
                backups.append(str(backup_path))
            except OSError:
                _LOGGER.warning("Unable to back up corrupted firewall state", exc_info=True)

        # Discover owned OS rules on every startup, including when persisted
        # state is valid. Never remove records based on an incomplete scan.
        discovery_result = _discover_owned_os_rules()
        if (
            isinstance(discovery_result, tuple)
            and len(discovery_result) == 2
            and isinstance(discovery_result[0], dict)
        ):
            discovered_rules, discovery_errors = discovery_result
        else:
            discovered_rules = discovery_result
        for os_ip, info in discovered_rules.items():
            os_rule_id, os_backend = info if isinstance(info, tuple) else (info, resolve_firewall_backend()[0])
            candidate_ips.add(os_ip)
            if os_ip not in _ACTIVE_RULES:
                _ACTIVE_RULES[os_ip] = {
                    "expires_mono": None,
                    "rule_id": os_rule_id,
                    "backend": os_backend,
                }
                restored.append(os_ip)

        if len(_ACTIVE_RULES) > MAX_ACTIVE_BLOCKS:
            capacity_errors.append(
                f"Firewall reconciliation requires {len(_ACTIVE_RULES)} active rules, "
                f"exceeding the configured capacity of {MAX_ACTIVE_BLOCKS}"
            )
            capacity_retained = sorted(candidate_ips - set(active_snapshot))
            _ACTIVE_RULES.clear()
            _ACTIVE_RULES.update(active_snapshot)
            restored.clear()
            to_unblock.clear()
        elif _ACTIVE_RULES:
            try:
                _save_state_unlocked(target)
            except Exception:
                _LOGGER.exception("Failed to persist reconciled firewall state")
                persistence_errors.append("Unable to persist reconciled firewall state")

    for ip in to_unblock:
        res = unblock_ip(ip, dry_run=dry_run, state_path=target)
        if res.action == "UNBLOCKED":
            expired_removed.append(ip)
        else:
            expired_retained.append(ip)

    return {
        "restored": sorted(restored),
        "expired": sorted(expired_removed),
        "retained": sorted(set(expired_retained) | set(capacity_retained)),
        "corrupted_backups": backups,
        "persistence_errors": persistence_errors,
        "discovery_errors": discovery_errors,
        "capacity_errors": capacity_errors,
    }

def get_active_blocks(now: float | None = None) -> list[dict]:
    ts = time.monotonic() if now is None else now
    with _BLOCKED_LOCK:
        return [
            {
                "ip": ip,
                "remaining_seconds": max(0, int(meta["expires_mono"] - ts)) if meta.get("expires_mono") is not None else None,
                "rule_id": meta.get("rule_id", ""),
            }
            for ip, meta in sorted(_ACTIVE_RULES.items())
        ]

def reap_expired_blocks(now: float | None = None) -> list[str]:
    ts = time.monotonic() if now is None else now
    with _BLOCKED_LOCK:
        expired = [ip for ip, meta in _ACTIVE_RULES.items() if meta.get("expires_mono") is not None and ts >= meta["expires_mono"]]
    return [ip for ip in expired if unblock_ip(ip, dry_run=False).action == "UNBLOCKED"]

def cleanup_session_blocks() -> dict[str, list[str]]:
    with _BLOCKED_LOCK:
        ips = sorted(_ACTIVE_RULES.keys())
    removed, failed = [], []
    for ip in ips:
        (removed if unblock_ip(ip, dry_run=False).action == "UNBLOCKED" else failed).append(ip)
    return {"removed": removed, "failed": failed}

