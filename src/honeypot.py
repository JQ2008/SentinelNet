import json
import logging
import os
import re
import socket
import threading
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit
from src import correlator, enrichment

HOST = "127.0.0.1"
SSH_PORT = 2222
HTTP_PORT = 8080
TELNET_PORT = 2323
LOG_RAW_CREDS = False
REDACT_USERNAMES = True
MAX_HTTP_BODY = 8192
MAX_HTTP_DURATION = 5.0

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SENSITIVE_KEYS = ("pass", "pwd", "secret", "token", "key", "auth", "cred")

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
HTTP_LOGIN_PAGE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"Server: nginx/1.18.0 (Ubuntu)\r\n"
    b"Connection: close\r\n\r\n"
    b"<!DOCTYPE html><html><head><title>Gateway Admin Login</title>"
    b"<style>body{font-family:sans-serif;background:#111;color:#eee;display:flex;justify-content:center;margin-top:80px}"
    b"form{background:#1e1e1e;padding:24px;border-radius:8px;border:1px solid #333;width:280px}"
    b"input{width:100%;padding:8px;margin:8px 0;box-sizing:border-box;background:#2a2a2a;border:1px solid #444;color:#fff}"
    b"button{width:100%;padding:10px;background:#0d6efd;color:#fff;border:none;border-radius:4px;cursor:pointer}</style></head>"
    b"<body><form method='POST' action='/login'><h3>Admin Gateway</h3>"
    b"<input name='username' placeholder='Username' required>"
    b"<input name='password' type='password' placeholder='Password' required>"
    b"<button type='submit'>Sign In</button></form></body></html>"
)
HTTP_DENIED_PAGE = (
    b"HTTP/1.1 401 Unauthorized\r\n"
    b"Content-Type: text/plain\r\n"
    b"Connection: close\r\n\r\n"
    b"Invalid administrator credentials.\r\n"
)

LOG_FILE = Path("logs/alerts.jsonl")
MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_GLOBAL_CONNECTIONS = 25
MAX_CONNECTIONS_PER_SERVICE = 10
CONN_SEMAPHORE = threading.BoundedSemaphore(MAX_GLOBAL_CONNECTIONS)
_LOG_LOCK = threading.Lock()
_LISTENERS_LOCK = threading.Lock()
_LISTENER_SOCKETS: list[socket.socket] = []
_ACTIVE_CLIENT_SOCKETS: set[socket.socket] = set()
LISTENER_STATUS: dict[str, dict] = {}

def sanitize_payload(text: object, max_len: int = 256) -> str:
    cleaned = _CTRL_CHARS_RE.sub("", str(text or ""))
    return cleaned[:max_len]

def _is_sensitive_key(key: str) -> bool:
    low = str(key or "").lower()
    if any(tok in low for tok in _SENSITIVE_KEYS):
        return True
    if REDACT_USERNAMES and ("user" in low or "login" in low):
        return True
    return False

def _is_credential_field(key: str) -> bool:
    low = str(key or "").lower()
    return _is_sensitive_key(low) or ("user" in low or "login" in low)

def _redact_json_obj(obj: object) -> tuple[object, bool]:
    if isinstance(obj, dict):
        found = False
        out = {}
        for k, v in obj.items():
            ks = str(k)
            if _is_credential_field(ks):
                found = True
            if _is_sensitive_key(ks):
                out[ks] = "[REDACTED]"
            else:
                rv, sub_found = _redact_json_obj(v)
                out[ks] = rv
                found = found or sub_found
        return out, found
    if isinstance(obj, list):
        found = False
        out_list = []
        for item in obj:
            ri, sub_found = _redact_json_obj(item)
            out_list.append(ri)
            found = found or sub_found
        return out_list, found
    return obj, False

def sanitize_request_line(request_line: str, log_raw: bool = LOG_RAW_CREDS) -> str:
    parts = request_line.split(" ")
    if len(parts) < 2 or log_raw:
        return sanitize_payload(request_line, max_len=160)
    method, target = parts[0], parts[1]
    proto = parts[2] if len(parts) > 2 else "HTTP/1.1"
    parsed = urlsplit(target)
    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_q = [(k, "[REDACTED]" if _is_sensitive_key(k) else v) for k, v in pairs]
        clean_target = urlunsplit(("", "", parsed.path, unquote_plus(urlencode(redacted_q)), ""))
    else:
        clean_target = parsed.path
    return sanitize_payload(f"{method} {clean_target} {proto}", max_len=160)

def inspect_and_sanitize_http_body(body: str, content_type: str = "", log_raw: bool = LOG_RAW_CREDS) -> tuple[str, bool]:
    raw = body.strip()
    if not raw:
        return "", False
    ct = content_type.lower()
    if "application/json" in ct or raw.startswith("{") or raw.startswith("["):
        try:
            parsed = json.loads(raw)
            redacted_obj, has_creds = _redact_json_obj(parsed)
            return (sanitize_payload(raw) if log_raw else sanitize_payload(json.dumps(redacted_obj, separators=(",", ":")))), has_creds
        except json.JSONDecodeError:
            return "[REDACTED_MALFORMED_JSON]", False
    if "multipart/form-data" in ct:
        fields = re.findall(r'name="([^"]+)"\r?\n\r?\n([^\r\n-]*)', body)
        if not fields:
            return "[REDACTED_MULTIPART_BODY]", False
        has_creds = any(_is_credential_field(k) for k, _ in fields)
        redacted = fields if log_raw else [(k, "[REDACTED]" if _is_sensitive_key(k) else v) for k, v in fields]
        return sanitize_payload(unquote_plus(urlencode(redacted))), has_creds
    if "application/x-www-form-urlencoded" in ct or ("=" in raw and "&" in raw) or "=" in raw:
        pairs = parse_qsl(raw, keep_blank_values=True)
        if pairs and all(k for k, _ in pairs):
            has_creds = any(_is_credential_field(k) for k, _ in pairs)
            redacted = pairs if log_raw else [(k, "[REDACTED]" if _is_sensitive_key(k) else v) for k, v in pairs]
            return sanitize_payload(unquote_plus(urlencode(redacted))), has_creds
    return "[REDACTED_UNPARSED_BODY]", False

def sanitize_http_body(body: str, content_type: str = "", log_raw: bool = LOG_RAW_CREDS) -> str:
    return inspect_and_sanitize_http_body(body, content_type=content_type, log_raw=log_raw)[0]

def _get_alert_logger() -> logging.Logger:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("sentinelnet.alerts")
    if logger.handlers and getattr(logger.handlers[0], "baseFilename", "") != str(LOG_FILE.resolve()):
        for h in list(logger.handlers):
            logger.removeHandler(h)
            h.close()
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = RotatingFileHandler(
            LOG_FILE, maxBytes=MAX_LOG_BYTES, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    if LOG_FILE.exists():
        try:
            os.chmod(LOG_FILE, 0o600)
        except OSError:
            pass
    return logger

def log_alert(service: str, client_ip: str, client_port: int, payload: str, simulated: bool = False, credential_attempt: bool = False) -> None:
    clean_service = sanitize_payload(service, max_len=32)
    clean_ip = sanitize_payload(client_ip, max_len=45)
    clean_payload = sanitize_payload(payload, max_len=256)
    alert = enrichment.enrich_alert({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "HONEYPOT_HIT",
        "severity": "MEDIUM",
        "service": clean_service,
        "source_ip": clean_ip,
        "source_port": int(client_port),
        "payload": clean_payload,
        "credential_attempt": bool(credential_attempt),
        "simulated": bool(simulated),
    })
    print(f"\033[91m[ALERT][{clean_service}]\033[0m Hit from {clean_ip}:{client_port} | Data: {clean_payload!r}")
    with _LOG_LOCK:
        logger = _get_alert_logger()
        logger.info(json.dumps(alert))
        if not simulated:
            chain = correlator.record_tactic(clean_ip, "HONEYPOT_HIT", context=clean_service, verified_source=True)
            if chain:
                print(f"\033[95m[CRITICAL][INTRUSION_CHAIN]\033[0m {clean_ip}: {chain['summary']}")
                logger.info(json.dumps(chain))

def _read_bounded_http_request(conn: socket.socket) -> tuple[str, dict[str, str], str]:
    deadline = time.monotonic() + MAX_HTTP_DURATION
    buf = bytearray()
    while b"\r\n\r\n" not in buf and len(buf) < MAX_HTTP_BODY:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP header read deadline exceeded")
        conn.settimeout(min(2.0, remaining))
        chunk = conn.recv(1024)
        if not chunk:
            break
        buf.extend(chunk)
    raw_bytes = bytes(buf)
    header_blob, sep, body_bytes = raw_bytes.partition(b"\r\n\r\n")
    header_lines = header_blob.decode("utf-8", errors="replace").splitlines()
    request_line = header_lines[0] if header_lines else "<empty request>"
    headers: dict[str, str] = {}
    for line in header_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if sep and "content-length" in headers:
        try:
            target_len = min(MAX_HTTP_BODY, max(0, int(headers["content-length"])))
        except ValueError:
            target_len = 0
        while len(body_bytes) < target_len:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP body read deadline exceeded")
            conn.settimeout(min(2.0, remaining))
            chunk = conn.recv(min(1024, target_len - len(body_bytes)))
            if not chunk:
                break
            body_bytes += chunk

    body_text = body_bytes[:MAX_HTTP_BODY].decode("utf-8", errors="replace")
    return request_line, headers, body_text

def handle_ssh_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    client_ip, client_port = addr
    conn.settimeout(5.0)
    try:
        conn.sendall(SSH_BANNER)
        raw_data = conn.recv(256)
        first_line = raw_data.decode("utf-8", errors="replace").splitlines()[0].strip() if raw_data else ""
        if first_line.startswith("SSH-"):
            payload = sanitize_payload(first_line, max_len=128)
        elif first_line:
            payload = f"<non-ssh-client:{len(raw_data)}B>"
        else:
            payload = "<empty>"
    except OSError:
        payload = "<no payload / timeout>"
    finally:
        conn.close()
    log_alert("fake-ssh", client_ip, client_port, payload)

def handle_telnet_client(conn: socket.socket, addr: tuple[str, int], log_raw: bool = LOG_RAW_CREDS) -> None:
    client_ip, client_port = addr
    conn.settimeout(5.0)
    has_nonempty_creds = False
    try:
        conn.sendall(b"Ubuntu 22.04.3 LTS\r\nlogin: ")
        raw_user = sanitize_payload(conn.recv(256).decode("utf-8", errors="replace").strip(), max_len=64)
        user = "[REDACTED]" if (REDACT_USERNAMES and not log_raw) else raw_user
        conn.sendall(b"Password: ")
        pw = sanitize_payload(conn.recv(256).decode("utf-8", errors="replace").strip(), max_len=64)
        logged_pw = pw if log_raw else "[REDACTED]"
        has_nonempty_creds = bool(raw_user) and bool(pw)
        payload = f"user={user!r}, pass={logged_pw!r}" if has_nonempty_creds else "<empty telnet credentials>"
    except OSError:
        payload = "<telnet probe / timeout>"
    finally:
        conn.close()
    log_alert("fake-telnet", client_ip, client_port, payload, credential_attempt=has_nonempty_creds)

def handle_http_client(conn: socket.socket, addr: tuple[str, int], log_raw: bool = LOG_RAW_CREDS) -> None:
    client_ip, client_port = addr
    conn.settimeout(5.0)
    try:
        raw_line, headers, body = _read_bounded_http_request(conn)
        clean_line = sanitize_request_line(raw_line, log_raw=log_raw)
        cred_attempt = False
        if raw_line.upper().startswith("POST "):
            safe_body, cred_attempt = inspect_and_sanitize_http_body(body, content_type=headers.get("content-type", ""), log_raw=log_raw)
            if not cred_attempt and body.strip() and any(tok in clean_line.lower() for tok in ("/login", "/auth", "/signin")):
                cred_attempt = True
            payload = f"{clean_line} | {'creds' if cred_attempt else 'body'}={safe_body}"
            conn.sendall(HTTP_DENIED_PAGE)
        else:
            payload = clean_line
            conn.sendall(HTTP_LOGIN_PAGE)
    except OSError:
        payload = "<http probe / timeout>"
        cred_attempt = False
    finally:
        conn.close()
    log_alert("fake-http-admin", client_ip, client_port, payload, credential_attempt=cred_attempt)

def _serve_tcp(
    host: str,
    port: int,
    handler,
    label: str,
    stop_event: threading.Event | None = None,
    ready_event: threading.Event | None = None,
) -> None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    server = socket.socket(family, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.settimeout(1.0)
    LISTENER_STATUS[label] = {"state": "STARTING", "host": host, "port": port, "detail": ""}
    try:
        server.bind((host, port))
        server.listen(15)
    except OSError as exc:
        LISTENER_STATUS[label] = {"state": "ERROR", "host": host, "port": port, "detail": str(exc)}
        server.close()
        if ready_event is not None:
            ready_event.set()
        return
    LISTENER_STATUS[label] = {"state": "RUNNING", "host": host, "port": port, "detail": ""}
    with _LISTENERS_LOCK:
        _LISTENER_SOCKETS.append(server)
    if ready_event is not None:
        ready_event.set()
    print(f"[*] SentinelNet {label} listening on {host}:{port}...")

    service_semaphore = threading.BoundedSemaphore(MAX_CONNECTIONS_PER_SERVICE)

    def _guarded(c, a):
        with _LISTENERS_LOCK:
            _ACTIVE_CLIENT_SOCKETS.add(c)
        try:
            handler(c, a)
        finally:
            with _LISTENERS_LOCK:
                _ACTIVE_CLIENT_SOCKETS.discard(c)
            try:
                c.close()
            except OSError:
                pass
            service_semaphore.release()
            CONN_SEMAPHORE.release()

    try:
        while stop_event is None or not stop_event.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            if not service_semaphore.acquire(blocking=False):
                conn.close()
                continue

            if not CONN_SEMAPHORE.acquire(blocking=False):
                service_semaphore.release()
                conn.close()
                continue

            try:
                worker = threading.Thread(
                    target=_guarded,
                    args=(conn, addr),
                    daemon=True,
                )
                worker.start()
            except BaseException:
                service_semaphore.release()
                CONN_SEMAPHORE.release()
                conn.close()
                raise
    finally:
        with _LISTENERS_LOCK:
            if server in _LISTENER_SOCKETS:
                _LISTENER_SOCKETS.remove(server)
        if LISTENER_STATUS.get(label, {}).get("state") == "RUNNING":
            LISTENER_STATUS[label]["state"] = "STOPPED"
        try:
            server.close()
        except OSError:
            pass

def start_honeypot(host: str = HOST, port: int = SSH_PORT, stop_event: threading.Event | None = None) -> None:
    _serve_tcp(host, port, handle_ssh_client, "SSH-Banner Emulator", stop_event=stop_event)

def start_all_honeypots(
    host: str = HOST,
    ssh_port: int = SSH_PORT,
    http_port: int = HTTP_PORT,
    telnet_port: int = TELNET_PORT,
    stop_event: threading.Event | None = None,
    strict: bool = True,
) -> list[threading.Thread]:
    specs = [
        (ssh_port, handle_ssh_client, "SSH-Banner Emulator"),
        (http_port, handle_http_client, "HTTP-Login Emulator"),
        (telnet_port, handle_telnet_client, "Telnet-Prompt Emulator"),
    ]
    threads = []
    ready_events = []
    for p, fn, lbl in specs:
        LISTENER_STATUS[lbl] = {
            "state": "STARTING",
            "host": host,
            "port": p,
            "detail": "",
        }
    for p, fn, lbl in specs:
        ev = threading.Event()
        ready_events.append((lbl, ev))
        t = threading.Thread(target=_serve_tcp, args=(host, p, fn, lbl, stop_event, ev), daemon=True)
        t.start()
        threads.append(t)
    for lbl, ev in ready_events:
        ev.wait(timeout=2.0)
        st = LISTENER_STATUS.get(lbl, {})
        if strict and st.get("state") != "RUNNING":
            raise RuntimeError(f"Honeypot listener {lbl} failed to start: {st.get('detail', 'timeout')}")
    return threads

def stop_all_honeypots() -> None:
    with _LISTENERS_LOCK:
        sockets = list(_LISTENER_SOCKETS) + list(_ACTIVE_CLIENT_SOCKETS)
    for sock in sockets:
        try:
            sock.close()
        except OSError:
            pass
