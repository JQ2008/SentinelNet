import ipaddress
import subprocess
from dataclasses import dataclass

DEFAULT_ALLOWLIST = {"127.0.0.1", "::1", "0.0.0.0"}

@dataclass
class BlockResult:
    ip: str
    action: str
    reason: str

def is_safe_to_block(ip_str: str, allowlist: set[str] | None = None) -> tuple[bool, str]:
    allowed = DEFAULT_ALLOWLIST | (allowlist or set())
    if ip_str in allowed:
        return False, "IP is in explicit allowlist"
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "Invalid IP address format"

    if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
        return False, "Protected system/loopback address"

    return True, "Eligible for firewall rule"

def block_ip(ip_str: str, dry_run: bool = True, allowlist: set[str] | None = None) -> BlockResult:
    safe, reason = is_safe_to_block(ip_str, allowlist)
    if not safe:
        return BlockResult(ip=ip_str, action="SKIPPED", reason=reason)

    if dry_run:
        return BlockResult(ip=ip_str, action="DRY_RUN_BLOCK", reason=f"Would execute: ufw deny from {ip_str}")

    try:
        subprocess.run(["ufw", "deny", "from", ip_str], check=True, capture_output=True, text=True)
        return BlockResult(ip=ip_str, action="BLOCKED", reason="Added UFW deny rule")
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        return BlockResult(ip=ip_str, action="ERROR", reason=str(exc))
