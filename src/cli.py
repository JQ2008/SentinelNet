import argparse
import json
import logging
import os
import platform
import re
import signal
import sys
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from rich.console import Console
from rich.live import Live
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table
from src import detector, honeypot, responder

console = Console()
_LOGGER = logging.getLogger(__name__)
LOG_FILE = Path("logs/alerts.jsonl")
TOKEN_FILE = Path("logs/.session_token")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

MAX_TRACKED_RESPONSES = 2000
MAX_EVENTS_PER_SOURCE = 32
MAX_RECENT_ALERT_BYTES = 256 * 1024
CORROBORATION_WINDOW = 600.0
REQUIRED_SCAN_CORROBORATIONS = 2
REQUIRED_HONEYPOT_CORROBORATIONS = 2

_RESPONSE_STATUS: OrderedDict[str, str] = OrderedDict()
_DETECTION_HISTORY: OrderedDict[str, deque[float]] = OrderedDict()
_RESPONSE_STATE_LOCK = threading.RLock()

def reset_response_state() -> None:
    with _RESPONSE_STATE_LOCK:
        _RESPONSE_STATUS.clear()
        _DETECTION_HISTORY.clear()

def _set_response_status(ip_str: str, status: str) -> None:
    with _RESPONSE_STATE_LOCK:
        if ip_str in _RESPONSE_STATUS:
            _RESPONSE_STATUS.move_to_end(ip_str)
        _RESPONSE_STATUS[ip_str] = status
        while len(_RESPONSE_STATUS) > MAX_TRACKED_RESPONSES:
            _RESPONSE_STATUS.popitem(last=False)

def _get_response_status(ip_str: str) -> str | None:
    with _RESPONSE_STATE_LOCK:
        return _RESPONSE_STATUS.get(ip_str)

def _record_corroboration(key: str, ts: float) -> int:
    with _RESPONSE_STATE_LOCK:
        # Expire stale evidence globally before considering a new source.
        expired = [
            source for source, events in _DETECTION_HISTORY.items()
            if not events or (ts - events[-1]) > CORROBORATION_WINDOW
        ]
        for source in expired:
            _DETECTION_HISTORY.pop(source, None)

        dq = _DETECTION_HISTORY.get(key)
        if dq is None:
            # Never evict valid evidence to admit another source.
            if len(_DETECTION_HISTORY) >= MAX_TRACKED_RESPONSES:
                return 0
            dq = deque(maxlen=MAX_EVENTS_PER_SOURCE)
            _DETECTION_HISTORY[key] = dq
        else:
            _DETECTION_HISTORY.move_to_end(key)

        dq.append(ts)
        while dq and (ts - dq[0]) > CORROBORATION_WINDOW:
            dq.popleft()
        return len(dq)

def sanitize_display(value: object, max_len: int = 80) -> str:
    cleaned = _CTRL_CHARS_RE.sub("", str(value or ""))
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."
    return rich_escape(cleaned)

def load_recent_alerts(limit: int = 12) -> list[dict]:
    if limit <= 0 or not LOG_FILE.exists():
        return []

    try:
        with LOG_FILE.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            start = max(0, size - MAX_RECENT_ALERT_BYTES)
            stream.seek(start)
            data = stream.read(MAX_RECENT_ALERT_BYTES)

            # Discard an incomplete first line without reading beyond the limit.
            if start:
                newline = data.find(b"\n")
                data = data[newline + 1:] if newline >= 0 else b""
    except OSError:
        _LOGGER.exception("Unable to read recent alert log entries")
        return []

    lines = data.decode("utf-8", errors="replace").splitlines()
    alerts = []
    for line in lines[-limit:]:
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                alerts.append(obj)
        except json.JSONDecodeError:
            continue
    return list(reversed(alerts))

def is_high_confidence_for_autoblock(alert: dict, now: float | None = None) -> tuple[bool, str]:
    """Policy gate requiring corroborated or verified high-confidence evidence before firewall blocking."""
    if alert.get("simulated"):
        return False, "SIMULATED_ONLY"

    atype = str(alert.get("type", "")).strip().upper()
    src_ip = str(alert.get("source_ip", "")).strip()
    ts = time.monotonic() if now is None else now

    if atype == "ARP_SPOOF" or alert.get("auto_block") is False:
        return False, "ARP_INVESTIGATE"

    if atype == "INTRUSION_CHAIN":
        raw_stages = [str(s).upper() for s in alert.get("stages", [])]
        if "ARP_SPOOF" in raw_stages:
            return False, "ARP_INVESTIGATE"
        stages = [s for s in raw_stages if s != "INTRUSION_CHAIN"]
        if len(set(stages)) >= 2 and alert.get("verified_source") is True:
            return True, "INTRUSION_CHAIN"
        return False, "UNVERIFIED_CHAIN"

    if atype == "HONEYPOT_HIT":
        is_cred_attempt = alert.get("credential_attempt") is True
        hits = _record_corroboration(f"HP:{src_ip}", ts)
        if is_cred_attempt or hits >= REQUIRED_HONEYPOT_CORROBORATIONS:
            return True, "CORROBORATED_HONEYPOT"
        return False, "CONFIDENCE_HOLD"

    if atype == "DNS_TUNNEL":
        return False, "CONFIDENCE_HOLD"

    if atype == "PORT_SCAN":
        hits = _record_corroboration(f"SCAN:{src_ip}", ts)
        verified_intel = alert.get("known_bad") is True and alert.get("intel_verified") is True
        verified_src = alert.get("verified_source") is True
        if verified_intel and hits >= 1:
            return True, "VERIFIED_INTEL_SCAN"
        if verified_src and hits >= REQUIRED_SCAN_CORROBORATIONS:
            return True, "CORROBORATED_SCAN"
        if hits >= REQUIRED_SCAN_CORROBORATIONS:
            return False, "UNVERIFIED_SCAN_HOLD"
        return False, "CONFIDENCE_HOLD"

    return False, "CONFIDENCE_HOLD"

def evaluate_alert_response(
    alert: dict,
    dry_run: bool,
    ttl_seconds: int = responder.DEFAULT_BLOCK_TTL,
    allow_private: bool = False,
    now: float | None = None,
) -> str | None:
    src_ip = str(alert.get("source_ip", "")).strip()
    if not src_ip:
        return None

    eligible, hold_reason = is_high_confidence_for_autoblock(alert, now=now)
    if not eligible:
        _set_response_status(src_ip, hold_reason)
        return hold_reason

    shared_allowlist = responder.load_allowlist()
    res = responder.block_ip(
        src_ip,
        dry_run=dry_run,
        allowlist=shared_allowlist,
        allow_private=allow_private,
        ttl_seconds=ttl_seconds,
    )
    _set_response_status(src_ip, res.action)
    return res.action

def process_new_alerts(
    dry_run: bool,
    stop_event: threading.Event,
    ttl_seconds: int = responder.DEFAULT_BLOCK_TTL,
    allow_private: bool = False,
) -> None:
    """Rotation-aware alert tailer with retries for temporary filesystem errors."""
    f = None
    current_inode = None

    try:
        while not stop_event.is_set():
            if f is None:
                try:
                    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
                    LOG_FILE.touch(exist_ok=True)
                    f = LOG_FILE.open("r", encoding="utf-8", errors="replace")
                    f.seek(0, 2)
                    current_inode = os.fstat(f.fileno()).st_ino
                except OSError:
                    _LOGGER.exception("Unable to open alert log; retrying")
                    if f is not None:
                        f.close()
                        f = None
                    stop_event.wait(1.0)
                    continue

            try:
                line = f.readline()
            except (OSError, ValueError):
                _LOGGER.exception("Unable to read alert log; reopening")
                f.close()
                f = None
                stop_event.wait(0.25)
                continue

            if line:
                try:
                    alert = json.loads(line)
                    if isinstance(alert, dict):
                        evaluate_alert_response(
                            alert,
                            dry_run=dry_run,
                            ttl_seconds=ttl_seconds,
                            allow_private=allow_private,
                        )
                except json.JSONDecodeError:
                    _LOGGER.warning("Ignoring malformed alert log entry")
                except Exception:
                    _LOGGER.exception("Unexpected error while processing an alert")
                continue

            try:
                st = LOG_FILE.stat()
                if st.st_ino != current_inode or st.st_size < f.tell():
                    f.close()
                    f = None
                    continue
            except OSError:
                _LOGGER.exception("Unable to inspect alert log; retrying")
                f.close()
                f = None
                stop_event.wait(0.25)
                continue

            stop_event.wait(0.25)
    finally:
        if f is not None:
            f.close()

def ttl_reaper_loop(stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        try:
            unblocked = responder.reap_expired_blocks()
            for ip in unblocked:
                _set_response_status(ip, "EXPIRED_UNBLOCKED")
        except Exception:
            _LOGGER.exception("Unexpected error in firewall TTL reaper")
        stop_event.wait(2.0)

def build_dashboard(
    iface: str | None,
    port: int,
    dry_run: bool,
    honeypot_host: str,
    backend_name: str | None = None,
) -> Panel:
    backend = backend_name or responder.get_firewall_backend()
    mode_label = (
        "[yellow]DRY-RUN (Safe Mode)[/yellow]"
        if dry_run
        else f"[red]ACTIVE BLOCKING ({rich_escape(backend)})[/red]"
    )
    sniffer_state = detector.SNIFFER_STATUS.get("state", "UNKNOWN")
    sniffer_color = "green" if sniffer_state == "RUNNING" else "red"

    table = Table(expand=True, border_style="cyan")
    table.add_column("Timestamp (UTC)", style="dim", width=20)
    table.add_column("Type", style="bold red", width=15)
    table.add_column("Source IP", style="bold white", width=15)
    table.add_column("Details", style="green")
    table.add_column("Response", style="yellow", width=18)

    shared_allowlist = responder.load_allowlist()
    active_ttl = {item["ip"]: item["remaining_seconds"] for item in responder.get_active_blocks()}

    for alert in load_recent_alerts():
        ts = sanitize_display(alert.get("timestamp", "")[:19].replace("T", " "), max_len=24)
        atype = sanitize_display(alert.get("type", "UNKNOWN"), max_len=24)
        raw_ip = str(alert.get("source_ip", "?"))
        src_ip = sanitize_display(raw_ip, max_len=45)

        raw_type = alert.get("type", "UNKNOWN")
        if raw_type == "HONEYPOT_HIT":
            svc = sanitize_display(alert.get("service", "decoy"), max_len=20)
            pay = sanitize_display(alert.get("payload", ""), max_len=60)
            details = f"[{svc}] Payload: {pay}"
        elif raw_type == "PORT_SCAN":
            ports = sanitize_display(alert.get("sample_ports", [])[:5], max_len=45)
            details = f"Probed {alert.get('unique_ports_count')} ports: {ports}"
        elif raw_type == "ARP_SPOOF":
            orig = sanitize_display(alert.get("original_mac", "?"), max_len=24)
            spoof = sanitize_display(alert.get("spoofed_mac", "?"), max_len=24)
            details = f"MAC conflict: pinned {orig} vs {spoof}"
        elif raw_type == "DNS_TUNNEL":
            q = sanitize_display(alert.get("query", ""), max_len=34)
            details = f"Entropy {alert.get('entropy')} bits | {q}"
        elif raw_type == "INTRUSION_CHAIN":
            details = sanitize_display(alert.get("summary", "Multi-stage attack"), max_len=70)
        else:
            details = sanitize_display(alert, max_len=70)

        if alert.get("intel_tags"):
            tags = sanitize_display(",".join(alert["intel_tags"]), max_len=40)
            details += f" [bold magenta][{tags}][/bold magenta]"
        if alert.get("pcap_evidence"):
            details += " [cyan](PCAP saved)[/cyan]"

        response_status = _get_response_status(raw_ip)
        if alert.get("simulated"):
            status = "SIMULATED_ONLY"
        elif raw_ip in active_ttl:
            rem = active_ttl[raw_ip]
            status = f"BLOCKED ({max(1, rem // 60)}m)" if rem is not None else "BLOCKED (PERM)"
        elif response_status is not None:
            status = response_status
        elif raw_ip in shared_allowlist:
            status = "ALLOWLISTED"
        else:
            status = "HISTORICAL"

        table.add_row(ts, atype, src_ip, details, status)

    header = (
        f"Interface: [bold cyan]{rich_escape(str(iface or 'auto'))}[/bold cyan] "
        f"([{sniffer_color}]{rich_escape(sniffer_state)}[/{sniffer_color}]) | "
        f"Decoys ({rich_escape(honeypot_host)}): [bold cyan]SSH:{port} HTTP:8080 Telnet:2323[/bold cyan] | "
        f"Defense: {mode_label}"
    )
    return Panel(table, title=f"[bold green]SentinelNet v{__version__} — IDS, Deception & Forensics[/bold green]", subtitle=header)

def validate_startup_config(
    honeypot_host: str,
    ssh_port: int,
    http_port: int = honeypot.HTTP_PORT,
    telnet_port: int = honeypot.TELNET_PORT,
    web_enabled: bool = False,
    web_port: int = 8000,
) -> list[str]:
    import ipaddress
    errors: list[str] = []
    try:
        ipaddress.ip_address(honeypot_host)
    except ValueError:
        errors.append(f"Invalid --honeypot-host IP address: {honeypot_host!r}")

    ports = [("ssh", ssh_port), ("http", http_port), ("telnet", telnet_port)]
    if web_enabled:
        ports.append(("web", web_port))
    seen: dict[int, str] = {}
    for name, port in ports:
        if not (1 <= int(port) <= 65535):
            errors.append(f"Port for {name} ({port}) must be between 1 and 65535")
        elif port in seen:
            errors.append(f"Port collision between {seen[port]} and {name} on port {port}")
        else:
            seen[port] = name
    return errors

def get_system_health() -> dict:
    from src import enrichment
    _, intel_status = enrichment.verify_feed_authenticity(enrichment.INTEL_FILE)
    backend_key, backend_label = responder.resolve_firewall_backend()
    return {
        "sniffer": dict(detector.SNIFFER_STATUS),
        "honeypots": dict(honeypot.LISTENER_STATUS),
        "firewall": {"backend": backend_key, "label": backend_label, "active_blocks": len(responder.get_active_blocks())},
        "threat_intel": {"status": intel_status},
        "evidence": detector.get_evidence_health(),
    }

def _has_firewall_privileges() -> bool:
    if platform.system().lower() == "windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0

def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelNet Local IDS & Honeypot Daemon")
    default_iface = None if platform.system() == "Windows" else "lo"
    parser.add_argument("--iface", default=default_iface, help="Network interface to sniff (default: lo on Linux, auto on Windows)")
    parser.add_argument("--honeypot-host", default="127.0.0.1", help="Bind address for honeypots (default: 127.0.0.1)")
    parser.add_argument("--expose-lan", action="store_true", help="Bind honeypots to 0.0.0.0 across all interfaces (use only on trusted lab networks)")
    parser.add_argument("--honeypot-port", type=int, default=2222, help="Decoy SSH port (default: 2222)")
    parser.add_argument("--active-block", action="store_true", help="Enable live OS firewall blocking (off by default)")
    parser.add_argument("--allow-private-block", action="store_true", help="Allow active firewall blocking of RFC1918 private LAN IPs")
    parser.add_argument("--block-ttl", type=int, default=responder.DEFAULT_BLOCK_TTL, help="Auto-unblock TTL in seconds (default: 900; 0 = permanent)")
    parser.add_argument("--cleanup-on-exit", action="store_true", help="Remove session firewall rules when exiting")
    parser.add_argument("--web", action="store_true", help="Start local FastAPI Web SOC UI on port 8000")
    args = parser.parse_args()

    if args.block_ttl < 0:
        console.print("[bold red][!] ERROR: --block-ttl must be >= 0 (use 0 for permanent session blocks).[/bold red]")
        sys.exit(2)

    bind_host = "0.0.0.0" if args.expose_lan else args.honeypot_host
    if bind_host == "0.0.0.0":
        console.print("[bold yellow][!] WARNING: Honeypots bound to 0.0.0.0 (all interfaces). Ensure network isolation.[/bold yellow]")

    cfg_errors = validate_startup_config(bind_host, args.honeypot_port, web_enabled=args.web)
    if cfg_errors:
        for err in cfg_errors:
            console.print(f"[bold red][!] CONFIG ERROR: {err}[/bold red]")
        sys.exit(2)

    dry_run = not args.active_block
    backend_key, backend_label = responder.resolve_firewall_backend()
    if not dry_run:
        if backend_key is None:
            console.print("[bold red][!] ERROR: --active-block requested, but no supported firewall backend (netsh, ufw, iptables) was found.[/bold red]")
            sys.exit(2)
        if not _has_firewall_privileges():
            console.print("[bold red][!] ERROR: --active-block requires root (sudo) on Linux or Administrator privileges on Windows.[/bold red]")
            sys.exit(2)

    reconciled = responder.reconcile_persisted_blocks(dry_run=dry_run)
    persistence_errors = reconciled.get("persistence_errors", [])
    if persistence_errors:
        for error in persistence_errors:
            if dry_run:
                console.print(f"[bold yellow][!] WARNING: {error}[/bold yellow]")
            else:
                console.print(f"[bold red][!] FIREWALL STATE ERROR: {error}[/bold red]")
        if not dry_run:
            console.print(
                "[bold red][!] Refusing active-blocking startup because firewall state "
                "could not be persisted.[/bold red]"
            )
            sys.exit(2)

    capacity_errors = reconciled.get("capacity_errors", [])
    if capacity_errors:
        for error in capacity_errors:
            if dry_run:
                console.print(f"[bold yellow][!] WARNING: {error}[/bold yellow]")
            else:
                console.print(f"[bold red][!] FIREWALL CAPACITY ERROR: {error}[/bold red]")
        if not dry_run:
            console.print(
                "[bold red][!] Refusing active-blocking startup because firewall "
                "reconciliation exceeds the configured capacity.[/bold red]"
            )
            sys.exit(2)

    for error in reconciled.get("discovery_errors", []):
        console.print(f"[bold yellow][!] WARNING: Firewall rule discovery was incomplete: {error}[/bold yellow]")

    if reconciled["restored"] or reconciled["expired"] or reconciled["retained"]:
        console.print(
            f"[bold cyan][*] Reconciled firewall state: {len(reconciled['restored'])} active, "
            f"{len(reconciled['expired'])} expired/reaped, {len(reconciled['retained'])} retained.[/bold cyan]"
        )


    stop_event = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop_event.set())

    watcher_t = threading.Thread(
        target=process_new_alerts,
        args=(dry_run, stop_event, args.block_ttl, args.allow_private_block),
        daemon=True,
    )
    watcher_t.start()
    reaper_t = threading.Thread(target=ttl_reaper_loop, args=(stop_event,), daemon=True)
    reaper_t.start()
    honeypot.start_all_honeypots(host=bind_host, ssh_port=args.honeypot_port, stop_event=stop_event)
    sniffer_t = threading.Thread(target=detector.start_sniffer, args=(args.iface, stop_event), daemon=True)
    sniffer_t.start()

    if args.web:
        import uvicorn
        import src.web as web_mod
        from src.web import SESSION_TOKEN, app as web_app
        web_mod.ACTIVE_BLOCK_MODE = not dry_run
        web_mod.BLOCK_TTL_SECONDS = args.block_ttl
        TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
        TOKEN_FILE.write_text(SESSION_TOKEN + "\n", encoding="utf-8")
        try:
            os.chmod(TOKEN_FILE, 0o600)
        except OSError:
            pass
        console.print(f"[bold cyan][*] Web SOC listening on http://127.0.0.1:8000 (Startup token written to {TOKEN_FILE})[/bold cyan]")
        threading.Thread(
            target=uvicorn.run,
            kwargs={"app": web_app, "host": "127.0.0.1", "port": 8000, "log_level": "error"},
            daemon=True,
        ).start()

    try:
        with Live(build_dashboard(args.iface, args.honeypot_port, dry_run, bind_host, backend_label), refresh_per_second=2, console=console) as live:
            while not stop_event.is_set():
                time.sleep(0.5)
                live.update(build_dashboard(args.iface, args.honeypot_port, dry_run, bind_host, backend_label))
    finally:
        stop_event.set()
        honeypot.stop_all_honeypots()
        sniffer_t.join(timeout=2.0)
        if args.cleanup_on_exit and not dry_run:
            report = responder.cleanup_session_blocks()
            console.print(
                f"[bold cyan][*] Cleanup complete: {len(report['removed'])} removed, {len(report['failed'])} failed.[/bold cyan]"
            )
        console.print("\n[bold yellow][*] SentinelNet stopped cleanly.[/bold yellow]")

if __name__ == "__main__":
    main()
