import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
import os
from src.chain_lock import chain_exclusive_lock
from src.audit_chain import AuditChainError, parse_hmac_keyring, sign_entry, compute_entry_digest, strict_keyed_enabled
from fastapi import Query, Cookie, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

try:
    from scapy.all import IP, TCP, UDP, DNS, DNSQR
except ImportError:
    IP = TCP = UDP = DNS = DNSQR = None

from src import __version__, detector, honeypot, responder

LOG_FILE = Path("logs/alerts.jsonl")
ADMIN_AUDIT_FILE = Path("logs/admin_audit.jsonl")
TRUSTED_PROXIES = {"127.0.0.1", "::1"}
TEMPLATE_FILE = Path(__file__).parent / "dashboard.html"
SESSION_TOKEN = secrets.token_urlsafe(24)
ACTIVE_BLOCK_MODE = False
BLOCK_TTL_SECONDS = responder.DEFAULT_BLOCK_TTL

SESSION_TTL_SECONDS = 3600.0
MAX_SESSIONS = 32
MAX_RATE_CLIENTS = 2048

_RATE_LOCK = threading.Lock()
_REQUEST_TIMES: OrderedDict[str, deque[float]] = OrderedDict()
_FAILED_LOGINS: OrderedDict[str, deque[float]] = OrderedDict()
# Maps session_cookie_id -> {"csrf": str, "expires_mono": float}
_SESSIONS: OrderedDict[str, dict] = OrderedDict()

app = FastAPI(title="SentinelNet Interactive Web SOC")
_STATIC_DIR = Path(__file__).resolve().parent / "static"
if _STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


LOGIN_PAGE_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>SentinelNet SOC Login</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0f17;color:#e2e8f0;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
.box{background:#111827;border:1px solid #1f2937;padding:28px;border-radius:10px;width:340px}
h2{margin:0 0 8px;color:#38bdf8;font-size:1.25rem}p{color:#94a3b8;font-size:0.85rem;margin:0 0 16px}
input{width:100%;box-sizing:border-box;padding:10px;background:#1e293b;border:1px solid #334155;border-radius:6px;color:#fff;margin-bottom:12px}
button{width:100%;padding:10px;background:#0284c7;border:none;border-radius:6px;color:#fff;font-weight:600;cursor:pointer}
.err{color:#fca5a5;font-size:0.82rem;margin-top:10px}</style></head>
<body><div class="box"><h2>SentinelNet SOC</h2><p>Enter the local startup session token (saved to logs/.session_token).</p>
<form id="f"><input id="tok" type="password" maxlength="256" placeholder="Session Token" required autocomplete="off">
<button type="submit">Unlock Dashboard</button><div id="err" class="err"></div></form></div>
<script src="/static/login.js" defer></script></body></html>"""

class IpAction(BaseModel):
    ip: str = Field(..., max_length=64)
    ttl_seconds: int | None = None

class LoginRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=256)

def _track_rate_bucket(
    store: OrderedDict[str, deque[float]], key: str, now: float
) -> deque[float] | None:
    dq = store.get(key)
    if dq is None:
        if len(store) >= MAX_RATE_CLIENTS:
            # Expire inactive clients before considering new state.
            expired = [
                client for client, events in store.items()
                if not events or (now - events[-1]) > 60.0
            ]
            for client in expired:
                store.pop(client, None)

        # Never evict an active client's security history to admit a new key.
        if len(store) >= MAX_RATE_CLIENTS:
            return None

        dq = deque()
        store[key] = dq
    else:
        store.move_to_end(key)

    while dq and (now - dq[0]) > 60.0:
        dq.popleft()
    return dq

def _get_valid_session(session_id: str | None) -> dict | None:
    if not session_id:
        return None
    now = time.monotonic()
    with _RATE_LOCK:
        meta = _SESSIONS.get(session_id)
        if meta is None:
            return None
        if now >= meta["expires_mono"]:
            _SESSIONS.pop(session_id, None)
            return None
        _SESSIONS.move_to_end(session_id)
        return dict(meta)

@app.middleware("http")
async def security_headers_and_rate_limit(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _RATE_LOCK:
        dq = _track_rate_bucket(_REQUEST_TIMES, client_ip, now)
        if dq is None:
            return JSONResponse(status_code=429, content={"detail": "Rate limit capacity reached"})
        if len(dq) >= 120:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
        dq.append(now)

    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    return response

def verify_auth(
    x_sentinel_token: str | None = None,
    sentinel_session: str | None = None,
    require_csrf_for_cookie: bool = True,
) -> None:
    sess = _get_valid_session(sentinel_session)
    if x_sentinel_token:
        provided = x_sentinel_token.encode("utf-8")
        if hmac.compare_digest(provided, SESSION_TOKEN.encode("utf-8")):
            return
        if sess and hmac.compare_digest(provided, sess["csrf"].encode("utf-8")):
            return

    if not require_csrf_for_cookie and sess is not None:
        return

    raise HTTPException(status_code=403, detail="Unauthorized: valid session or X-Sentinel-Token required")

def read_alerts(limit: int | None = 200) -> tuple[list[dict], int]:
    candidates = [Path(f"{LOG_FILE}.{i}") for i in range(3, 0, -1)] + [LOG_FILE]
    alerts = []
    corrupted = 0
    for path in candidates:
        if not path.exists():
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    alerts.append(obj)
                else:
                    corrupted += 1
            except json.JSONDecodeError:
                corrupted += 1
    if limit is None:
        sliced = alerts
    elif limit <= 0:
        sliced = []
    else:
        sliced = alerts[-limit:]
    return list(reversed(sliced)), corrupted

MAX_AUDIT_PAGE_LIMIT = 1000

def _paginate_items(items: list, limit: int | None, offset: int = 0) -> tuple[list, int, bool]:
    safe_offset = max(0, int(offset))
    total = len(items)
    if safe_offset >= total:
        return [], total, False
    if limit is None:
        return items[safe_offset:], total, False
    safe_limit = max(1, min(int(limit), MAX_AUDIT_PAGE_LIMIT))
    end = safe_offset + safe_limit
    return items[safe_offset:end], total, end < total

def list_pcaps() -> list[dict]:
    if not detector.EVIDENCE_DIR.exists():
        return []
    entries = []
    for p in sorted(detector.EVIDENCE_DIR.glob("20*.pcap"), key=lambda x: x.name, reverse=True)[:50]:
        try:
            st = p.stat()
            entries.append({
                "filename": p.name,
                "size_kb": round(st.st_size / 1024, 2),
                "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()[:19].replace("T", " "),
            })
        except OSError:
            continue
    return entries

_AUDIT_CHAIN_LOCK = threading.Lock()

def _compute_audit_entry_hash(entry_body: dict, prev_hash: str) -> str:
    payload = json.dumps(entry_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(prev_hash.encode("utf-8") + b"|" + payload).hexdigest()

def _read_last_audit_hash(audit_file: Path) -> str:
    if not audit_file.exists():
        return "GENESIS"
    try:
        lines = [ln for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError:
        return "GENESIS"
    if not lines:
        return "GENESIS"
    try:
        last = json.loads(lines[-1])
        if isinstance(last, dict) and isinstance(last.get("entry_hash"), str):
            return last["entry_hash"]
    except json.JSONDecodeError:
        pass
    return "GENESIS"

def _audit_key_config() -> tuple[dict[str, bytes], str | None, bool]:
    keyring = parse_hmac_keyring()
    active_key_id = os.environ.get("AUDIT_HMAC_ACTIVE_KEY_ID", "").strip() or None
    strict = strict_keyed_enabled()
    if active_key_id and active_key_id not in keyring:
        raise AuditChainError(f"Active audit HMAC key {active_key_id!r} is not configured")
    if strict and not active_key_id:
        raise AuditChainError("AUDIT_CHAIN_STRICT_KEYED requires AUDIT_HMAC_ACTIVE_KEY_ID")
    return keyring, active_key_id, strict


def verify_admin_audit_chain(audit_file: Path | None = None) -> tuple[bool, str]:
    target = audit_file or ADMIN_AUDIT_FILE
    if not target.exists():
        return True, "empty"
    prev_hash = "GENESIS"
    seen_hmac = False
    try:
        lines = [ln for ln in target.read_text(encoding="utf-8").splitlines() if ln.strip()]
        keyring, _, strict = _audit_key_config()
    except (OSError, AuditChainError) as exc:
        return False, f"audit configuration/read error: {exc}"
    for idx, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return False, f"corrupt json at line {idx}"
        if not isinstance(record, dict):
            return False, f"invalid record type at line {idx}"
        if record.get("prev_hash") != prev_hash:
            return False, f"broken prev_hash link at line {idx}"
        mode = record.get("chain_mode")
        effective_mode = mode or "sha256"
        if seen_hmac and effective_mode != "hmac-sha256":
            return False, f"keyed-to-unkeyed downgrade rejected at line {idx}"
        if mode is None:
            if strict:
                return False, f"legacy unkeyed record rejected in strict mode at line {idx}"
            body = {k: v for k, v in record.items() if k != "entry_hash"}
            expected = _compute_audit_entry_hash(body, prev_hash)
        else:
            if mode not in {"sha256", "hmac-sha256"}:
                return False, f"unsupported chain mode at line {idx}"
            if strict and mode != "hmac-sha256":
                return False, f"non-keyed record rejected in strict mode at line {idx}"
            try:
                expected = compute_entry_digest(record, chain_mode=mode, prev_hash=prev_hash,
                                                key_id=record.get("key_id"), keyring=keyring)
            except AuditChainError as exc:
                return False, f"line {idx}: {exc}"
        claimed = record.get("entry_hash")
        if not isinstance(claimed, str) or not hmac.compare_digest(claimed, expected):
            return False, f"hash mismatch at line {idx}"
        if effective_mode == "hmac-sha256":
            seen_hmac = True
        prev_hash = claimed
    return True, f"verified {len(lines)} entries"


def _record_admin_audit(action: str, client_ip: str = "local", target: str = "", outcome: str = "ok") -> None:
    try:
        with _AUDIT_CHAIN_LOCK, chain_exclusive_lock(ADMIN_AUDIT_FILE):
            ADMIN_AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
            ok, detail = verify_admin_audit_chain(ADMIN_AUDIT_FILE)
            if not ok:
                raise RuntimeError(f"Refusing to append to invalid admin audit chain: {detail}")
            prev_hash = _read_last_audit_hash(ADMIN_AUDIT_FILE)
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": action,
                "client_ip": str(client_ip)[:64],
                "target": str(target)[:128],
                "outcome": str(outcome)[:64],
            }
            keyring, active_key_id, strict = _audit_key_config()
            if active_key_id:
                signed = sign_entry(entry, prev_hash=prev_hash, chain_mode="hmac-sha256",
                                    active_key_id=active_key_id, keyring=keyring)
            elif strict:
                raise AuditChainError("Strict keyed mode requires an active HMAC key")
            else:
                existing_lines = [
                    line for line in ADMIN_AUDIT_FILE.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ] if ADMIN_AUDIT_FILE.exists() else []
                if existing_lines:
                    last_record = json.loads(existing_lines[-1])
                    if last_record.get("chain_mode") == "hmac-sha256":
                        raise RuntimeError(
                            "Refusing keyed-to-unkeyed downgrade: active HMAC key is unavailable"
                        )
                # Preserve the historic on-disk format until keyed mode is explicitly configured.
                entry["prev_hash"] = prev_hash
                entry["entry_hash"] = _compute_audit_entry_hash(entry, prev_hash)
                signed = entry
            with ADMIN_AUDIT_FILE.open("a", encoding="utf-8") as af:
                af.write(json.dumps(signed, sort_keys=True) + "\n")
                af.flush()
                os.fsync(af.fileno())
            try:
                os.chmod(ADMIN_AUDIT_FILE, 0o600)
            except OSError:
                pass
    except (OSError, AuditChainError) as exc:
        raise RuntimeError(f"Failed to write admin audit log: {exc}") from exc

@app.post("/api/login")
def login(payload: LoginRequest, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _RATE_LOCK:
        fails = _track_rate_bucket(_FAILED_LOGINS, client_ip, now)
        if fails is None:
            raise HTTPException(status_code=429, detail="Login rate-limit capacity reached")
        if len(fails) >= 5:
            raise HTTPException(status_code=429, detail="Too many failed login attempts")

    if not payload.token or not hmac.compare_digest(payload.token.encode("utf-8"), SESSION_TOKEN.encode("utf-8")):
        with _RATE_LOCK:
            failed_bucket = _track_rate_bucket(_FAILED_LOGINS, client_ip, now)
            if failed_bucket is None:
                raise HTTPException(status_code=429, detail="Login rate-limit capacity reached")
            failed_bucket.append(now)
        raise HTTPException(status_code=403, detail="Invalid session token")

    session_id = secrets.token_urlsafe(24)
    csrf_token = secrets.token_urlsafe(16)
    with _RATE_LOCK:
        # Reclaim expired sessions, but never evict an active user's session.
        expired_sessions = [
            sid for sid, meta in _SESSIONS.items()
            if now >= meta["expires_mono"]
        ]
        for sid in expired_sessions:
            _SESSIONS.pop(sid, None)

        if len(_SESSIONS) >= MAX_SESSIONS:
            raise HTTPException(
                status_code=429,
                detail="Session capacity reached; try again later",
            )

        _SESSIONS[session_id] = {
            "csrf": csrf_token,
            "expires_mono": now + SESSION_TTL_SECONDS,
        }

    trusted_proxy = client_ip in TRUSTED_PROXIES
    is_https = request.url.scheme == "https" or (trusted_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https")
    response.set_cookie(
        key="sentinel_session",
        value=session_id,
        httponly=True,
        samesite="strict",
        secure=is_https,
        max_age=int(SESSION_TTL_SECONDS),
        path="/",
    )
    _record_admin_audit("LOGIN", client_ip=client_ip, outcome="authenticated")
    return {"status": "authenticated"}

@app.post("/api/logout")
def logout(response: Response, x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=True)
    if sentinel_session:
        with _RATE_LOCK:
            _SESSIONS.pop(sentinel_session, None)
    response.delete_cookie("sentinel_session", path="/")
    _record_admin_audit("LOGOUT", outcome="logged_out")
    return {"status": "logged_out"}

@app.get("/api/alerts")
def get_alerts(
    threat_type: str = "ALL",
    q: str = "",
    include_simulated: bool = True,
    limit: int | None = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    x_sentinel_token: str | None = Header(default=None),
    sentinel_session: str | None = Cookie(default=None),
):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=False)
    alerts, corrupted_lines = read_alerts(limit=None)
    prod_alerts = [a for a in alerts if not a.get("simulated")]
    sim_count = len(alerts) - len(prod_alerts)

    by_type = Counter(a.get("type", "UNKNOWN") for a in prod_alerts)
    by_ip = Counter(a.get("source_ip", "unknown") for a in prod_alerts)

    filtered = alerts if include_simulated else prod_alerts
    if threat_type != "ALL":
        filtered = [a for a in filtered if a.get("type") == threat_type]
    if q.strip():
        needle = q.strip().lower()
        filtered = [a for a in filtered if needle in json.dumps(a).lower()]
    paged_alerts, total_matching, has_more = _paginate_items(filtered, limit=limit, offset=offset)

    return {
        "total": len(prod_alerts),
        "simulated_total": sim_count,
        "corrupted_lines": corrupted_lines,
            "total_matching": total_matching,
            "offset": max(0, offset),
            "limit": limit,
            "has_more": has_more,
        "by_type": dict(by_type),
        "top_attackers": by_ip.most_common(5),
        "allowlist": sorted(responder.load_allowlist()),
        "active_blocks": responder.get_active_blocks(),
        "active_block_mode": ACTIVE_BLOCK_MODE,
        "arp_table": [
            {"ip": ip, "mac": meta["mac"], "status": meta.get("status", "OBSERVED")}
            for ip, meta in sorted(detector.get_arp_snapshot().items())
        ],
        "pcaps": list_pcaps(),
        "evidence_health": detector.get_evidence_health(),
        "alerts": paged_alerts,
    }

@app.post("/api/simulate/{scenario}")
def simulate_attack(scenario: str, x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=True)
    if scenario == "port_scan":
        if IP is None:
            raise HTTPException(status_code=503, detail="Scapy unavailable for packet simulation")
        detector.reset_port_history("198.51.100.77")
        for port in range(4000, 4012):
            detector.analyze_packet(IP(src="198.51.100.77", dst="10.0.0.1") / TCP(dport=port, flags="S"), simulated=True)
        return {"status": "ok", "simulated": "PORT_SCAN"}
    if scenario == "dns_tunnel":
        if IP is None:
            raise HTTPException(status_code=503, detail="Scapy unavailable for packet simulation")
        detector.clear_cooldown("DNS_TUNNEL", "198.51.100.88")
        qname = "x9k8m7n6b5v4c3x2z1a9s8d7f6g5h4j3k2l1p0o9i8u7.c2-exfil.example.net"
        detector.analyze_packet(IP(src="198.51.100.88", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=qname)), simulated=True)
        return {"status": "ok", "simulated": "DNS_TUNNEL"}
    if scenario == "honeypot":
        honeypot.log_alert("fake-ssh", "198.51.100.99", 51422, "SSH-2.0-OpenSSH_Probe", simulated=True)
        return {"status": "ok", "simulated": "HONEYPOT_HIT"}
    raise HTTPException(status_code=400, detail="Unknown simulation scenario")

@app.post("/api/allowlist")
def add_allowlist(item: IpAction, x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=True)
    try:
        updated = responder.update_allowlist_atomic({item.ip})
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IPv4 or IPv6 address")
    _record_admin_audit("ALLOWLIST_ADD", target=item.ip, outcome="ok")
    return {"status": "ok", "allowlist": sorted(updated)}

@app.post("/api/block")
def manual_block(item: IpAction, x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=True)
    ttl = item.ttl_seconds if item.ttl_seconds is not None else BLOCK_TTL_SECONDS
    if ttl < 0:
        raise HTTPException(status_code=400, detail="ttl_seconds must be >= 0")
    res = responder.block_ip(item.ip, dry_run=not ACTIVE_BLOCK_MODE, allowlist=responder.load_allowlist(), ttl_seconds=ttl)
    if res.action in ("SKIPPED", "UNAVAILABLE"):
        raise HTTPException(status_code=400, detail=res.reason)
    _record_admin_audit("MANUAL_BLOCK", target=res.ip, outcome=res.action)
    return {"status": "ok", "ip": res.ip, "action": res.action, "reason": res.reason, "expires_in": res.expires_in}

@app.post("/api/unblock")
def manual_unblock(item: IpAction, x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=True)
    res = responder.unblock_ip(item.ip, dry_run=not ACTIVE_BLOCK_MODE)
    if res.action in ("SKIPPED", "UNAVAILABLE"):
        raise HTTPException(status_code=400, detail=res.reason)
    _record_admin_audit("MANUAL_UNBLOCK", target=res.ip, outcome=res.action)
    return {"status": "ok", "ip": res.ip, "action": res.action, "reason": res.reason}

@app.post("/api/alerts/clear")
def clear_alerts(x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=True)
    with honeypot._LOG_LOCK:
        for rotated in LOG_FILE.parent.glob(f"{LOG_FILE.name}.*"):
            rotated.unlink(missing_ok=True)
        if LOG_FILE.exists():
            LOG_FILE.write_text("", encoding="utf-8")
    _record_admin_audit("ALERTS_CLEAR", outcome="cleared")
    return {"status": "cleared"}

@app.get("/api/evidence/health")
def evidence_health(x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=False)
    return detector.get_evidence_health()

@app.get("/api/pcap/{filename}")
def download_pcap(filename: str, x_sentinel_token: str | None = Header(default=None), sentinel_session: str | None = Cookie(default=None)):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=False)
    evidence_root = detector.EVIDENCE_DIR.resolve()
    candidate = (evidence_root / filename).resolve()
    if candidate.parent != evidence_root or candidate.suffix.lower() != ".pcap":
        raise HTTPException(status_code=400, detail="Invalid PCAP filename")
    try:
        with candidate.open("rb"):
            pass
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="PCAP file not found")
    except OSError:
        raise HTTPException(status_code=400, detail="Unable to access PCAP file")
    return FileResponse(path=candidate, filename=candidate.name, media_type="application/vnd.tcpdump.pcap")

@app.get("/api/report")
def export_report(
    limit: int | None = Query(default=None, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    x_sentinel_token: str | None = Header(default=None),
    sentinel_session: str | None = Cookie(default=None),
):
    verify_auth(x_sentinel_token, sentinel_session, require_csrf_for_cookie=False)
    alerts, corrupted_lines = read_alerts(limit=None)
    prod_all = [a for a in alerts if not a.get("simulated")]
    sim_all = [a for a in alerts if a.get("simulated")]
    prod_page, total_prod, prod_has_more = _paginate_items(prod_all, limit=limit, offset=offset)
    sim_page, total_sim, sim_has_more = _paginate_items(sim_all, limit=limit, offset=offset)
    return JSONResponse(
        content={
            "project": f"SentinelNet v{__version__}",
            "production_alert_count": len(prod_all),
            "simulated_alert_count": len(sim_all),
            "total_matching": len(prod_all) + len(sim_all),
            "offset": max(0, offset),
            "limit": limit,
            "has_more": prod_has_more or sim_has_more,
            "corrupted_lines": corrupted_lines,
            "incidents": prod_page,
            "simulations": sim_page,
        },
        headers={"Content-Disposition": "attachment; filename=sentinelnet_incident_report.json"},
    )

@app.get("/", response_class=HTMLResponse)
def index(sentinel_session: str | None = Cookie(default=None)):
    sess = _get_valid_session(sentinel_session)
    if not sess:
        return HTMLResponse(content=LOGIN_PAGE_HTML, status_code=200)
    html = TEMPLATE_FILE.read_text(encoding="utf-8")
    return HTMLResponse(content=html.replace("__SESSION_TOKEN__", sess["csrf"]), status_code=200)
