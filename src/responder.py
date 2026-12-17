import ipaddress
import platform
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

def build_firewall_command(ip_str: str, system_name: str | None = None) -> list[str]:
    os_name = (system_name or platform.system()).lower()
    if os_name == "windows":
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name=SentinelNet_Block_{ip_str}",
            "dir=in", "action=block", f"remoteip={ip_str}",
        ]
    return ["ufw", "deny", "from", ip_str]

def block_ip(ip_str: str, dry_run: bool = True, allowlist: set[str] | None = None) -> BlockResult:
    safe, reason = is_safe_to_block(ip_str, allowlist)
    if not safe:
        return BlockResult(ip=ip_str, action="SKIPPED", reason=reason)

    cmd = build_firewall_command(ip_str)
    if dry_run:
        return BlockResult(ip=ip_str, action="DRY_RUN_BLOCK", reason=f"Would execute: {' '.join(cmd)}")

    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        return BlockResult(ip=ip_str, action="BLOCKED", reason=f"Applied firewall rule via {cmd[0]}")
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        return BlockResult(ip=ip_str, action="ERROR", reason=str(exc))
