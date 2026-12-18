# Changelog

All notable security, reliability, and feature updates to **SentinelNet** are documented in this file.

## - 2026-12-17
### Security & Reliability Hardening
- **Authenticated Web SOC Data & Exports (`src/web.py`, `src/dashboard.html`):** Injected the session token via `<meta name="sentinel-token">`, attached `X-Sentinel-Token` headers to `/api/alerts` polling requests, and converted PCAP downloads and JSON incident exports to authenticated `fetch()` + `Blob` downloads so tokens never leak in URLs.
- **Zero-`innerHTML` DOM Construction (`src/dashboard.html`):** Removed all `innerHTML` string interpolation across alert rows, ARP tables, PCAP evidence lists, and top attacker summaries in favor of `document.createElement()` and `.textContent`.
- **ARP Spoofing Non-Blocking Guardrail (`src/detector.py`, `src/cli.py`):** Marked `ARP_SPOOF` alerts with `"auto_block": false` (`ARP_INVESTIGATE`) so spoofed gateway ARP replies cannot trick SentinelNet into blocking the local router's IP address.
- **Platform-Aware Firewall Backend Status (`src/responder.py`, `src/cli.py`):** Replaced hardcoded `UFW` CLI banner text with dynamic backend detection (`Windows Firewall (netsh)`, `UFW`, or `iptables`).
- **Flood & Log Injection Controls (`src/responder.py`, `src/detector.py`, `src/honeypot.py`):** Added active firewall rule caps (`250` max, `30/min`), optional `--cleanup-on-exit` rule flushing, a `50 MB` PCAP disk ceiling alongside `MAX_PCAP_FILES = 100`, and ANSI/ASCII control-character stripping across untrusted network payloads.
- **Scapy-Free Test Collection & Regression Coverage (`tests/conftest.py`, `tests/test_security.py`):** Added graceful `@pytest.mark.scapy` test skipping when Scapy is absent and expanded the suite to **21 passing security tests**.

## - 2026-12-17
### Initial Security & Architecture Release
- Event-driven firewall watcher decoupled from UI refresh loops and startup historical logs.
- Per-session firewall block deduplication and shared CLI/Web IP allowlisting (`logs/allowlist.json`).
- Default credential redaction (`[REDACTED]`) for HTTP POST bodies and Telnet logins, plus `0o600` rotating alert logs.
- Per-subdomain Shannon entropy DNS tunneling detection and dynamic ARP MAC baseline updates.
- Source-IP-filtered `.pcap` evidence captures with collision-resistant filenames and canonical path-traversal validation.
- Localhost (`127.0.0.1`) default binding for SSH (`2222`), HTTP (`8080`), and Telnet (`2323`) protocol emulators.
