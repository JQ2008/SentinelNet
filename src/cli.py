import argparse
import json
import platform
import re
import signal
import sys
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from rich.console import Console
from rich.live import Live
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table
from src import detector, honeypot, responder

console = Console()
LOG_FILE = Path("logs/alerts.jsonl")
_RESPONSE_STATUS: dict[str, str] = {}
_DETECTION_HISTORY: dict[str, deque[float]] = defaultdict(deque)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

CORROBORATION_WINDOW = 600.0
REQUIRED_SCAN_CORROBORATIONS = 2

def reset_response_state() -> None:
    _RESPONSE_STATUS.clear()
    _DETECTION_HISTORY.clear()

def sanitize_display(value: object, max_len: int = 80) -> str:
    cleaned = _CTRL_CHARS_RE.sub("", str(value or ""))
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."
    return rich_escape(cleaned)

def load_recent_alerts(limit: int = 12) -> list[dict]:
    if not LOG_FILE.exists():
        return []
    lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
    alerts = []
    for line in lines[-limit:]:
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return list(reversed(alerts))

def is_high_confidence_for_autoblock(alert: dict, now: float | None = None) -> tuple[bool, str]:
    """Prevents single spoofed UDP/SYN packets from triggering automatic firewall rules."""
    atype = str(alert.get("type", "")).strip().upper()
    src_ip = str(alert.get("source_ip", "")).strip()
    ts = time.monotonic() if now is None else now

    if atype == "ARP_SPOOF" or alert.get("auto_block") is False:
        return False, "ARP_INVESTIGATE"

    if atype in ("HONEYPOT_HIT", "INTRUSION_CHAIN"):
        return True, "HIGH_CONFIDENCE"

    if alert.get("known_bad") is True:
        return True, "THREAT_INTEL_CONFIRMED"

    if atype == "DNS_TUNNEL":
        return False, "CONFIDENCE_HOLD"

    if atype == "PORT_SCAN":
        history = _DETECTION_HISTORY[src_ip]
        history.append(ts)
        while history and (ts - history[0]) > CORROBORATION_WINDOW:
            history.popleft()
        if len(history) >= REQUIRED_SCAN_CORROBORATIONS:
            return True, "CORROBORATED_SCAN"
        return False, "CONFIDENCE_HOLD"

    return False, "CONFIDENCE_HOLD"

def evaluate_alert_response(
    alert: dict,
    dry_run: bool,
    ttl_seconds: int = responder.DEFAULT_BLOCK_TTL,
    now: float | None = None,
) -> str | None:
    src_ip = str(alert.get("source_ip", "")).strip()
    if not src_ip:
        return None

    eligible, hold_reason = is_high_confidence_for_autoblock(alert, now=now)
    if not eligible:
        _RESPONSE_STATUS[src_ip] = hold_reason
        return hold_reason

    shared_allowlist = responder.load_allowlist()
    res = responder.block_ip(
        src_ip,
        dry_run=dry_run,
        allowlist=shared_allowlist,
        ttl_seconds=ttl_seconds,
    )
    _RESPONSE_STATUS[src_ip] = res.action
    return res.action

def process_new_alerts(
    dry_run: bool,
    stop_event: threading.Event,
    ttl_seconds: int = responder.DEFAULT_BLOCK_TTL,
) -> None:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    LOG_FILE.touch(exist_ok=True)
    with LOG_FILE.open("r", encoding="utf-8") as f:
        f.seek(0, 2)
        while not stop_event.is_set():
            line = f.readline()
            if not line:
                time.sleep(0.25)
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue
            evaluate_alert_response(alert, dry_run=dry_run, ttl_seconds=ttl_seconds)

def ttl_reaper_loop(stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        unblocked = responder.reap_expired_blocks()
        for ip in unblocked:
            _RESPONSE_STATUS[ip] = "EXPIRED_UNBLOCKED"
        stop_event.wait(2.0)

def build_dashboard(
    iface: str,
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
            details = f"MAC changed: {orig} -> {spoof}"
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

        if raw_ip in active_ttl:
            rem = active_ttl[raw_ip]
            status = f"BLOCKED ({max(1, rem // 60)}m)" if rem is not None else "BLOCKED (PERM)"
        elif raw_ip in _RESPONSE_STATUS:
            status = _RESPONSE_STATUS[raw_ip]
        elif raw_ip in shared_allowlist:
            status = "ALLOWLISTED"
        else:
            status = "HISTORICAL"

        table.add_row(ts, atype, src_ip, details, status)

    header = (
        f"Interface: [bold cyan]{rich_escape(iface or 'auto')}[/bold cyan] | "
        f"Decoys ({rich_escape(honeypot_host)}): [bold cyan]SSH:{port} HTTP:8080 Telnet:2323[/bold cyan] | "
        f"Defense: {mode_label}"
    )
    return Panel(table, title="[bold green]SentinelNet v2.3 — IDS, Deception & Forensics[/bold green]", subtitle=header)

def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelNet Local IDS & Honeypot Daemon")
    default_iface = None if platform.system() == "Windows" else "lo"
    parser.add_argument("--iface", default=default_iface, help="Network interface to sniff (default: lo on Linux, auto on Windows)")
    parser.add_argument("--honeypot-host", default="127.0.0.1", help="Bind address for honeypots (default: 127.0.0.1)")
    parser.add_argument("--expose-lan", action="store_true", help="Bind honeypots to 0.0.0.0 across all interfaces (use only on trusted lab networks)")
    parser.add_argument("--honeypot-port", type=int, default=2222, help="Decoy SSH port (default: 2222)")
    parser.add_argument("--active-block", action="store_true", help="Enable live OS firewall blocking (off by default)")
    parser.add_argument("--block-ttl", type=int, default=responder.DEFAULT_BLOCK_TTL, help="Auto-unblock TTL in seconds (default: 900; 0 = permanent)")
    parser.add_argument("--cleanup-on-exit", action="store_true", help="Remove session firewall rules when exiting")
    parser.add_argument("--web", action="store_true", help="Start local FastAPI Web SOC UI on port 8000")
    args = parser.parse_args()

    if args.block_ttl < 0:
        console.print("[bold red][!] ERROR: --block-ttl must be >= 0 (use 0 for permanent session blocks).[/bold red]")
        sys.exit(2)

    dry_run = not args.active_block
    backend_key, backend_label = responder.resolve_firewall_backend()
    if not dry_run and backend_key is None:
        console.print("[bold red][!] ERROR: --active-block requested, but no supported firewall backend (netsh, ufw, iptables) was found.[/bold red]")
        sys.exit(2)

    reconciled = responder.reconcile_persisted_blocks(dry_run=dry_run)
    if reconciled["restored"] or reconciled["expired"]:
        console.print(
            f"[bold cyan][*] Reconciled firewall state: {len(reconciled['restored'])} active, "
            f"{len(reconciled['expired'])} expired/reaped.[/bold cyan]"
        )

    bind_host = "0.0.0.0" if args.expose_lan else args.honeypot_host
    if bind_host == "0.0.0.0":
        console.print("[bold yellow][!] WARNING: Honeypots bound to 0.0.0.0 (all interfaces). Ensure network isolation.[/bold yellow]")

    stop_event = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop_event.set())

    threading.Thread(target=process_new_alerts, args=(dry_run, stop_event, args.block_ttl), daemon=True).start()
    threading.Thread(target=ttl_reaper_loop, args=(stop_event,), daemon=True).start()
    honeypot.start_all_honeypots(host=bind_host, ssh_port=args.honeypot_port)
    threading.Thread(target=detector.start_sniffer, args=(args.iface,), daemon=True).start()

    if args.web:
        import uvicorn
        import src.web as web_mod
        from src.web import SESSION_TOKEN, app as web_app
        web_mod.ACTIVE_BLOCK_MODE = not dry_run
        web_mod.BLOCK_TTL_SECONDS = args.block_ttl
        console.print(f"[bold cyan][*] Web SOC listening on http://127.0.0.1:8000 (Token: {SESSION_TOKEN})[/bold cyan]")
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
        if args.cleanup_on_exit and not dry_run:
            removed = responder.cleanup_session_blocks()
            console.print(f"[bold cyan][*] Removed {removed} session firewall rule(s).[/bold cyan]")
        console.print("\n[bold yellow][*] SentinelNet stopped cleanly.[/bold yellow]")

if __name__ == "__main__":
    main()

def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelNet Local IDS & Honeypot Daemon")
    default_iface = None if platform.system() == "Windows" else "lo"
    parser.add_argument("--iface", default=default_iface, help="Network interface to sniff (default: lo on Linux, auto on Windows)")
    parser.add_argument("--honeypot-host", default="127.0.0.1", help="Bind address for honeypots (default: 127.0.0.1)")
    parser.add_argument("--expose-lan", action="store_true", help="Bind honeypots to 0.0.0.0 across all interfaces (use only on trusted lab networks)")
    parser.add_argument("--honeypot-port", type=int, default=2222, help="Decoy SSH port (default: 2222)")
    parser.add_argument("--active-block", action="store_true", help="Enable live OS firewall blocking (off by default)")
    parser.add_argument("--block-ttl", type=int, default=responder.DEFAULT_BLOCK_TTL, help="Auto-unblock TTL in seconds (default: 900; 0 = permanent)")
    parser.add_argument("--cleanup-on-exit", action="store_true", help="Remove session firewall rules when exiting")
    parser.add_argument("--web", action="store_true", help="Start local FastAPI Web SOC UI on port 8000")
    args = parser.parse_args()

    if args.block_ttl < 0:
        console.print("[bold red][!] ERROR: --block-ttl must be >= 0 (use 0 for permanent session blocks).[/bold red]")
        sys.exit(2)

    dry_run = not args.active_block
    backend_key, backend_label = responder.resolve_firewall_backend()
    if not dry_run and backend_key is None:
        console.print("[bold red][!] ERROR: --active-block requested, but no supported firewall backend (netsh, ufw, iptables) was found.[/bold red]")
        sys.exit(2)

    reconciled = responder.reconcile_persisted_blocks(dry_run=dry_run)
    if reconciled["restored"] or reconciled["expired"]:
        console.print(
            f"[bold cyan][*] Reconciled firewall state: {len(reconciled['restored'])} active, "
            f"{len(reconciled['expired'])} expired/reaped.[/bold cyan]"
        )

    bind_host = "0.0.0.0" if args.expose_lan else args.honeypot_host
    if bind_host == "0.0.0.0":
        console.print("[bold yellow][!] WARNING: Honeypots bound to 0.0.0.0 (all interfaces). Ensure network isolation.[/bold yellow]")

    stop_event = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop_event.set())

    threading.Thread(target=process_new_alerts, args=(dry_run, stop_event, args.block_ttl), daemon=True).start()
    threading.Thread(target=ttl_reaper_loop, args=(stop_event,), daemon=True).start()
    honeypot.start_all_honeypots(host=bind_host, ssh_port=args.honeypot_port)
    threading.Thread(target=detector.start_sniffer, args=(args.iface,), daemon=True).start()

    if args.web:
        import uvicorn
        import src.web as web_mod
        from src.web import SESSION_TOKEN, app as web_app
        web_mod.ACTIVE_BLOCK_MODE = not dry_run
        web_mod.BLOCK_TTL_SECONDS = args.block_ttl
        console.print(f"[bold cyan][*] Web SOC listening on http://127.0.0.1:8000 (Token: {SESSION_TOKEN})[/bold cyan]")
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
        if args.cleanup_on_exit and not dry_run:
            removed = responder.cleanup_session_blocks()
            console.print(f"[bold cyan][*] Removed {removed} session firewall rule(s).[/bold cyan]")
        console.print("\n[bold yellow][*] SentinelNet stopped cleanly.[/bold yellow]")

if __name__ == "__main__":
    main()
