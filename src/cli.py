import argparse
import json
import platform
import threading
import time
from pathlib import Path
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from src import detector, honeypot, responder

console = Console()
LOG_FILE = Path("logs/alerts.jsonl")
_RESPONSE_STATUS: dict[str, str] = {}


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


def process_new_alerts(dry_run: bool, stop_event: threading.Event) -> None:
    """Watches for newly appended alerts and triggers firewall response once per alert."""
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    LOG_FILE.touch(exist_ok=True)

    with LOG_FILE.open("r", encoding="utf-8") as f:
        # Seek to EOF so historical alerts on boot do NOT trigger firewall actions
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

            src_ip = str(alert.get("source_ip", "")).strip()
            if not src_ip:
                continue

            shared_allowlist = responder.load_allowlist()
            res = responder.block_ip(src_ip, dry_run=dry_run, allowlist=shared_allowlist)
            _RESPONSE_STATUS[src_ip] = res.action


def build_dashboard(iface: str, port: int, dry_run: bool, honeypot_host: str) -> Panel:
    mode_label = "[yellow]DRY-RUN (Safe Mode)[/yellow]" if dry_run else "[red]ACTIVE BLOCKING (UFW)[/red]"
    table = Table(expand=True, border_style="cyan")
    table.add_column("Timestamp (UTC)", style="dim", width=20)
    table.add_column("Type", style="bold red", width=15)
    table.add_column("Source IP", style="bold white", width=15)
    table.add_column("Details", style="green")
    table.add_column("Response", style="yellow", width=16)

    shared_allowlist = responder.load_allowlist()
    for alert in load_recent_alerts():
        ts = alert.get("timestamp", "")[:19].replace("T", " ")
        atype = alert.get("type", "UNKNOWN")
        src_ip = alert.get("source_ip", "?")

        if atype == "HONEYPOT_HIT":
            details = f"[{alert.get('service', 'decoy')}] Payload: {alert.get('payload', '')!r}"
        elif atype == "PORT_SCAN":
            details = f"Probed {alert.get('unique_ports_count')} ports: {alert.get('sample_ports', [])[:5]}"
        elif atype == "ARP_SPOOF":
            details = f"MAC changed: {alert.get('original_mac')} -> {alert.get('spoofed_mac')}"
        elif atype == "DNS_TUNNEL":
            details = f"Entropy {alert.get('entropy')} bits | {alert.get('query', '')[:34]}..."
        else:
            details = str(alert)

        if alert.get("pcap_evidence"):
            details += " [cyan](PCAP saved)[/cyan]"

        if src_ip in _RESPONSE_STATUS:
            status = _RESPONSE_STATUS[src_ip]
        elif src_ip in shared_allowlist:
            status = "ALLOWLISTED"
        else:
            status = "HISTORICAL"

        table.add_row(ts, atype, src_ip, details, status)

    header = (
        f"Interface: [bold cyan]{iface or 'auto'}[/bold cyan] | "
        f"Decoys ({honeypot_host}): [bold cyan]SSH:{port} HTTP:8080 Telnet:2323[/bold cyan] | "
        f"Defense: {mode_label}"
    )
    return Panel(table, title="[bold green]SentinelNet v2.0 — IDS, Deception & Forensics[/bold green]", subtitle=header)


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelNet Local IDS & Honeypot Daemon")
    default_iface = None if platform.system() == "Windows" else "lo"
    parser.add_argument("--iface", default=default_iface, help="Network interface to sniff (default: lo on Linux, auto on Windows)")
    parser.add_argument("--honeypot-host", default="127.0.0.1", help="Bind address for honeypots (default: 127.0.0.1)")
    parser.add_argument("--expose-lan", action="store_true", help="Bind honeypots to 0.0.0.0 across all interfaces (use only on trusted lab networks)")
    parser.add_argument("--honeypot-port", type=int, default=2222, help="Decoy SSH port (default: 2222)")
    parser.add_argument("--active-block", action="store_true", help="Enable live UFW firewall blocking (off by default)")
    parser.add_argument("--web", action="store_true", help="Start local FastAPI Web SOC UI on port 8000")
    args = parser.parse_args()

    dry_run = not args.active_block
    bind_host = "0.0.0.0" if args.expose_lan else args.honeypot_host
    if bind_host == "0.0.0.0":
        console.print("[bold yellow][!] WARNING: Honeypots bound to 0.0.0.0 (all interfaces). Ensure network isolation.[/bold yellow]")

    stop_event = threading.Event()
    threading.Thread(target=process_new_alerts, args=(dry_run, stop_event), daemon=True).start()
    honeypot.start_all_honeypots(host=bind_host, ssh_port=args.honeypot_port)
    threading.Thread(target=detector.start_sniffer, args=(args.iface,), daemon=True).start()

    if args.web:
        import uvicorn
        from src.web import app as web_app
        threading.Thread(
            target=uvicorn.run,
            kwargs={"app": web_app, "host": "127.0.0.1", "port": 8000, "log_level": "error"},
            daemon=True,
        ).start()

    try:
        with Live(build_dashboard(args.iface, args.honeypot_port, dry_run, bind_host), refresh_per_second=2, console=console) as live:
            while True:
                time.sleep(0.5)
                live.update(build_dashboard(args.iface, args.honeypot_port, dry_run, bind_host))
    except KeyboardInterrupt:
        stop_event.set()
        console.print("\n[bold yellow][*] SentinelNet stopped cleanly.[/bold yellow]")


if __name__ == "__main__":
    main()
