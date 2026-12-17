# Security Policy & Operational Guardrails

## Threat Model
SentinelNet v2.0 is a host-based Intrusion Detection System (IDS), multi-service honeypot, forensic packet recorder, and local Web SOC designed for Linux monitoring and authorized lab testing.

## Built-In Safety & Hardening Controls
- **Dry-Run Firewall Default:** Automated `ufw` blocking is disabled by default (`--active-block` must be explicitly passed).
- **Protected Allowlist & Input Validation:** Loopback (`127.0.0.0/8`, `::1`), multicast, unspecified addresses, and user-defined allowlists are strictly excluded from firewall rules, and allowlist entries are validated via Python's `ipaddress` module.
- **Localhost Control Plane & Session Token:** The FastAPI Web SOC binds strictly to `127.0.0.1` and enforces a cryptographically random per-session `X-Sentinel-Token` (`secrets.token_urlsafe`) on all state-changing endpoints.
- **Stored XSS Mitigation:** All untrusted network payloads, domain queries, and IP strings are HTML-escaped prior to DOM rendering in `src/dashboard.html`.
- **Resource & DoS Bounds:** Concurrent honeypot sessions are capped via `threading.Semaphore(25)`, `alerts.jsonl` rotates at 5 MB, in-memory IP tracking tables are bounded (`MAX_TRACKED_IPS = 5000`), and `.pcap` evidence captures automatically rotate (`MAX_PCAP_FILES = 100`).
- **Low-Interaction Deception:** Decoy services (`2222`, `8080`, `2323`) never execute shell commands or authenticate against system PAM accounts.
