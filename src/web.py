import hmac
import ipaddress
import json
import secrets
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

try:
    from scapy.all import IP, TCP, UDP, DNS, DNSQR
except ImportError:
    IP = TCP = UDP = DNS = DNSQR = None

from src import detector, honeypot, responder

LOG_FILE = Path("logs/alerts.jsonl")
TEMPLATE_FILE = Path(__file__).parent / "dashboard.html"
SESSION_TOKEN = secrets.token_urlsafe(16)
ACTIVE_BLOCK_MODE = False
BLOCK_TTL_SECONDS = responder.DEFAULT_BLOCK_TTL
app = FastAPI(title="SentinelNet Interactive Web SOC")


class IpAction(BaseModel):
    ip: str
    ttl_seconds: int | None = None


def verify_token(x_sentinel_token: str | None = None, query_token: str | None = None) -> None:
    provided = (x_sentinel_token or query_token or "").encode("utf-8")
    expected = SESSION_TOKEN.encode("utf-8")
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid or missing session token")


def read_alerts(limit: int = 200) -> list[dict]:
    if not LOG_FILE.exists():
        return []
    alerts = []
    for line in LOG_FILE.read_text(encoding="utf-8").splitlines():
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return list(reversed(alerts[-limit:]))


def list_pcaps() -> list[dict]:
    if not detector.EVIDENCE_DIR.exists():
        return []
    files = sorted(detector.EVIDENCE_DIR.glob("*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True)
    return [
        {
            "filename": p.name,
            "size_kb": round(p.stat().st_size / 1024, 2),
            "modified": datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat()[:19].replace("T", " "),
        }
        for p in files[:50]
    ]


@app.get("/api/alerts")
def get_alerts(
    threat_type: str = "ALL",
    q: str = "",
    x_sentinel_token: str | None = Header(default=None),
    token: str | None = Query(default=None),
):
    verify_token(x_sentinel_token, token)
    alerts = read_alerts(limit=200)
    by_type = Counter(a.get("type", "UNKNOWN") for a in alerts)
    by_ip = Counter(a.get("source_ip", "unknown") for a in alerts)

    filtered = alerts
    if threat_type != "ALL":
        filtered = [a for a in filtered if a.get("type") == threat_type]
    if q.strip():
        needle = q.strip().lower()
        filtered = [a for a in filtered if needle in json.dumps(a).lower()]

    shared_allowlist = sorted(responder.load_allowlist())
    return {
        "total": len(alerts),
        "by_type": dict(by_type),
        "top_attackers": by_ip.most_common(5),
        "allowlist": shared_allowlist,
        "active_blocks": responder.get_active_blocks(),
        "active_block_mode": ACTIVE_BLOCK_MODE,
        "arp_table": [{"ip": ip, "mac": mac} for ip, mac in sorted(detector.arp_table.items())],
        "pcaps": list_pcaps(),
        "alerts": filtered[:40],
    }


@app.post("/api/simulate/{scenario}")
def simulate_attack(scenario: str, x_sentinel_token: str | None = Header(default=None)):
    verify_token(x_sentinel_token)
    if scenario == "port_scan":
        if IP is None:
            raise HTTPException(status_code=503, detail="Scapy unavailable for packet simulation")
        detector.port_history.clear()
        detector.last_alerted.pop(("PORT_SCAN", "198.51.100.77"), None)
        for port in range(4000, 4012):
            detector.analyze_packet(IP(src="198.51.100.77", dst="10.0.0.1") / TCP(dport=port, flags="S"))
        return {"status": "ok", "simulated": "PORT_SCAN"}

    if scenario == "dns_tunnel":
        if IP is None:
            raise HTTPException(status_code=503, detail="Scapy unavailable for packet simulation")
        detector.last_alerted.pop(("DNS_TUNNEL", "198.51.100.88"), None)
        qname = "x9k8m7n6b5v4c3x2z1a9s8d7f6g5h4j3k2l1p0o9i8u7.c2-exfil.example.net"
        detector.analyze_packet(IP(src="198.51.100.88", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=qname)))
        return {"status": "ok", "simulated": "DNS_TUNNEL"}

    if scenario == "honeypot":
        honeypot.log_alert("fake-ssh", "198.51.100.99", 51422, "SSH-2.0-OpenSSH_Probe")
        return {"status": "ok", "simulated": "HONEYPOT_HIT"}

    raise HTTPException(status_code=400, detail="Unknown simulation scenario")


@app.post("/api/allowlist")
def add_allowlist(item: IpAction, x_sentinel_token: str | None = Header(default=None)):
    verify_token(x_sentinel_token)
    try:
        normalized = str(ipaddress.ip_address(item.ip.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IPv4 or IPv6 address")
    current = responder.load_allowlist()
    current.add(normalized)
    responder.save_allowlist(current)
    return {"status": "ok", "allowlist": sorted(current)}


@app.post("/api/block")
def manual_block(item: IpAction, x_sentinel_token: str | None = Header(default=None)):
    verify_token(x_sentinel_token)
    try:
        normalized = str(ipaddress.ip_address(item.ip.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IPv4 or IPv6 address")
    ttl = item.ttl_seconds if item.ttl_seconds is not None else BLOCK_TTL_SECONDS
    res = responder.block_ip(
        normalized,
        dry_run=not ACTIVE_BLOCK_MODE,
        allowlist=responder.load_allowlist(),
        ttl_seconds=ttl,
    )
    if res.action == "SKIPPED":
        raise HTTPException(status_code=400, detail=res.reason)
    return {"status": "ok", "ip": res.ip, "action": res.action, "reason": res.reason, "expires_in": res.expires_in}


@app.post("/api/unblock")
def manual_unblock(item: IpAction, x_sentinel_token: str | None = Header(default=None)):
    verify_token(x_sentinel_token)
    try:
        normalized = str(ipaddress.ip_address(item.ip.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IPv4 or IPv6 address")
    res = responder.unblock_ip(normalized, dry_run=not ACTIVE_BLOCK_MODE)
    return {"status": "ok", "ip": res.ip, "action": res.action, "reason": res.reason}


@app.post("/api/alerts/clear")
def clear_alerts(x_sentinel_token: str | None = Header(default=None)):
    verify_token(x_sentinel_token)
    if LOG_FILE.exists():
        LOG_FILE.write_text("", encoding="utf-8")
    return {"status": "cleared"}


@app.get("/api/pcap/{filename}")
def download_pcap(
    filename: str,
    x_sentinel_token: str | None = Header(default=None),
    token: str | None = Query(default=None),
):
    verify_token(x_sentinel_token, token)
    evidence_root = detector.EVIDENCE_DIR.resolve()
    candidate = (evidence_root / filename).resolve()
    if candidate.parent != evidence_root or candidate.suffix.lower() != ".pcap":
        raise HTTPException(status_code=400, detail="Invalid PCAP filename")
    if not candidate.exists():
        raise HTTPException(status_code=404, detail="PCAP file not found")
    return FileResponse(path=candidate, filename=candidate.name, media_type="application/vnd.tcpdump.pcap")


@app.get("/api/report")
def export_report(
    x_sentinel_token: str | None = Header(default=None),
    token: str | None = Query(default=None),
):
    verify_token(x_sentinel_token, token)
    alerts = read_alerts(limit=500)
    return JSONResponse(
        content={"project": "SentinelNet v2.2.0", "alert_count": len(alerts), "incidents": alerts},
        headers={"Content-Disposition": "attachment; filename=sentinelnet_incident_report.json"},
    )


@app.get("/", response_class=HTMLResponse)
def index():
    html = TEMPLATE_FILE.read_text(encoding="utf-8")
    return html.replace("__SESSION_TOKEN__", SESSION_TOKEN)
