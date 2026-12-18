from src import enrichment
from src import correlator
import json
import logging
import os
import re
import socket
import threading
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlencode

HOST = "127.0.0.1"
SSH_PORT = 2222
HTTP_PORT = 8080
TELNET_PORT = 2323
LOG_RAW_CREDS = False

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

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
CONN_SEMAPHORE = threading.Semaphore(25)


def sanitize_payload(text: object, max_len: int = 256) -> str:
    cleaned = _CTRL_CHARS_RE.sub("", str(text or ""))
    return cleaned[:max_len]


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


def sanitize_http_body(body: str, log_raw: bool = LOG_RAW_CREDS) -> str:
    """Redacts sensitive form fields (passwords, tokens, secrets) unless raw logging is enabled."""
    if log_raw:
        return sanitize_payload(unquote_plus(body.strip()))
    pairs = parse_qsl(body.strip(), keep_blank_values=True)
    if not pairs:
        return "[REDACTED_BODY]" if body.strip() else ""
    redacted = []
    for k, v in pairs:
        if any(tok in k.lower() for tok in ("pass", "pwd", "secret", "token", "key")):
            redacted.append((k, "[REDACTED]"))
        else:
            redacted.append((k, v))
    return sanitize_payload(unquote_plus(urlencode(redacted)))


def log_alert(service: str, client_ip: str, client_port: int, payload: str) -> None:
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
    })
    print(f"\033[91m[ALERT][{clean_service}]\033[0m Hit from {clean_ip}:{client_port} | Data: {clean_payload!r}")
    logger = _get_alert_logger()
    logger.info(json.dumps(alert))
    chain = correlator.record_tactic(clean_ip, "HONEYPOT_HIT")
    if chain:
        print(f"\033[95m[CRITICAL][INTRUSION_CHAIN]\033[0m {clean_ip}: {chain['summary']}")
        logger.info(json.dumps(chain))


def handle_ssh_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    client_ip, client_port = addr
    conn.settimeout(5.0)
    try:
        conn.sendall(SSH_BANNER)
        raw_data = conn.recv(1024)
        payload = sanitize_payload(raw_data.decode("utf-8", errors="replace").strip()) or "<empty>"
    except (socket.timeout, ConnectionResetError, BrokenPipeError):
        payload = "<no payload / timeout>"
    finally:
        conn.close()
    log_alert("fake-ssh", client_ip, client_port, payload)


def handle_telnet_client(conn: socket.socket, addr: tuple[str, int], log_raw: bool = LOG_RAW_CREDS) -> None:
    client_ip, client_port = addr
    conn.settimeout(5.0)
    try:
        conn.sendall(b"Ubuntu 22.04.3 LTS\r\nlogin: ")
        user = sanitize_payload(conn.recv(256).decode("utf-8", errors="replace").strip(), max_len=64)
        conn.sendall(b"Password: ")
        pw = sanitize_payload(conn.recv(256).decode("utf-8", errors="replace").strip(), max_len=64)
        logged_pw = pw if log_raw else "[REDACTED]"
        payload = f"user={user!r}, pass={logged_pw!r}"
    except (socket.timeout, ConnectionResetError, BrokenPipeError):
        payload = "<telnet probe / timeout>"
    finally:
        conn.close()
    log_alert("fake-telnet", client_ip, client_port, payload)


def handle_http_client(conn: socket.socket, addr: tuple[str, int], log_raw: bool = LOG_RAW_CREDS) -> None:
    client_ip, client_port = addr
    conn.settimeout(5.0)
    try:
        raw_req = conn.recv(4096).decode("utf-8", errors="replace")
        lines = raw_req.splitlines()
        request_line = sanitize_payload(lines[0], max_len=160) if lines else "<empty request>"
        if request_line.startswith("POST "):
            body = raw_req.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in raw_req else ""
            safe_body = sanitize_http_body(body, log_raw=log_raw)
            payload = f"{request_line} | creds={safe_body}"
            conn.sendall(HTTP_DENIED_PAGE)
        else:
            payload = request_line
            conn.sendall(HTTP_LOGIN_PAGE)
    except (socket.timeout, ConnectionResetError, BrokenPipeError):
        payload = "<http probe / timeout>"
    finally:
        conn.close()
    log_alert("fake-http-admin", client_ip, client_port, payload)


def _serve_tcp(host: str, port: int, handler, label: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(15)
        print(f"[*] SentinelNet {label} listening on {host}:{port}...")

        def _guarded(c, a):
            try:
                handler(c, a)
            finally:
                CONN_SEMAPHORE.release()

        while True:
            conn, addr = server.accept()
            if not CONN_SEMAPHORE.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=_guarded, args=(conn, addr), daemon=True).start()


def start_honeypot(host: str = HOST, port: int = SSH_PORT) -> None:
    _serve_tcp(host, port, handle_ssh_client, "SSH-Banner Emulator")


def start_all_honeypots(
    host: str = HOST,
    ssh_port: int = SSH_PORT,
    http_port: int = HTTP_PORT,
    telnet_port: int = TELNET_PORT,
) -> None:
    threading.Thread(target=_serve_tcp, args=(host, ssh_port, handle_ssh_client, "SSH-Banner Emulator"), daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(host, http_port, handle_http_client, "HTTP-Login Emulator"), daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(host, telnet_port, handle_telnet_client, "Telnet-Prompt Emulator"), daemon=True).start()


if __name__ == "__main__":
    try:
        start_all_honeypots()
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n[*] Honeypots stopped.")
