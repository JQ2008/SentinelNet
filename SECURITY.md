# Security Policy & Operational Guardrails

## Threat Model & Scope
SentinelNet v2.0 is a host-based Intrusion Detection System (IDS), low-interaction deception emulator suite, forensic packet recorder, and local Web SOC designed for host monitoring and authorized lab testing.
- **Low-Interaction Protocol Emulation:** The SSH (`2222`), HTTP (`8080`), and Telnet (`2323`) listeners are lightweight banner, login-form, and prompt emulators—not full OpenSSH, nginx, or Telnet server implementations. They never execute shell commands or authenticate against OS PAM accounts.
- **Network Isolation:** Decoy listeners bind to `127.0.0.1` by default. Passing `--expose-lan` (`0.0.0.0`) exposes decoy ports across active network interfaces and should only be used on isolated lab networks you own or have explicit authorization to monitor.

## Built-In Safety & Hardening Controls
- **Event-Driven Dry-Run Firewall Default:** Automated firewall blocking is disabled by default (`--active-block` must be explicitly passed). When enabled, rules are triggered once per newly observed alert via an event-driven log tailer, deduplicated per session (`ALREADY_BLOCKED`), and never fired from UI refresh loops or historical logs on startup.
- **Shared Allowlist & Host Interface Protection:** Loopback (`127.0.0.0/8`, `::1`), link-local, multicast, unspecified addresses, active local host interface IPs, and the shared CLI/Web allowlist (`logs/allowlist.json`) are strictly excluded from firewall rules.
- **Credential Redaction & Log Permissions:** Captured HTTP form secrets and Telnet passwords are redacted (`[REDACTED]`) by default before writing to `logs/alerts.jsonl`, which is restricted to owner-only read/write permissions (`0o600`) and capped via `RotatingFileHandler` (5 MB max, 3 backups).
- **Authenticated Control Plane & Path-Traversal Defense:** The FastAPI Web SOC binds strictly to `127.0.0.1` and enforces a cryptographically random per-session `X-Sentinel-Token` (`secrets.compare_digest`) across all read and state-changing routes (`/api/alerts`, `/api/report`, `/api/pcap/*`, `/api/simulate/*`, `/api/allowlist`). PCAP downloads validate canonical paths via `Path.resolve()` to block directory traversal.
- **Zero-`innerHTML` XSS Mitigation:** `src/dashboard.html` constructs all dynamic table rows and badges via `document.createElement()` and `.textContent` rather than raw `innerHTML` string interpolation.
- **Resource & DoS Bounds:** Concurrent emulator sessions are capped via `threading.Semaphore(25)` with `5.0s` socket timeouts, alert-state tracking (`last_alerted`) is bounded via an LRU `OrderedDict` (`MAX_TRACKED_IPS = 5000`), and source-filtered `.pcap` captures use microsecond + random hex filenames with automatic rotation (`MAX_PCAP_FILES = 100`).
