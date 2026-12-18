# SentinelNet v2.9.2

![Version](https://img.shields.io/badge/version-2.9.2-blue) ![Tests](https://img.shields.io/badge/tests-29%20passed%2C%2010%20skipped-informational) ![Python](https://img.shields.io/badge/python-3.10%2B-blue)

A lightweight, cross-platform **Host Intrusion Detection System (IDS), Low-Interaction Protocol Emulator Suite, Forensic Packet Recorder & Local Web SOC** built in Python for **Linux and Windows**.

SentinelNet inspects TCP, ARP, and DNS packets with `scapy`, runs low-interaction deception listeners (SSH banner, HTTP login form, and Telnet prompt emulators), writes SHA-256-indexed `.pcap` evidence captures, enforces ownership-tagged OS firewall rules (`ufw`/`iptables`/`ip6tables` on Linux, `netsh` on Windows), correlates multi-stage attack chains, and provides both a `rich` CLI dashboard and a session-authenticated FastAPI Web SOC.

## Core Capabilities
- **TCP SYN Port-Scan Detection (`src/detector.py`):** Tracks unique destination ports probed per IPv4/IPv6 source over a sliding 5-second window with bounded per-source packet history.
- **ARP Spoofing & Baseline Pinning (`src/detector.py`):** Records observed IP-to-MAC bindings (`OBSERVED`), pins trusted/initial MACs (`TRUSTED` / `SPOOF_SUSPECT`) so spoofed ARP packets cannot poison the baseline, and marks `ARP_SPOOF` alerts `"auto_block": false` (`ARP_INVESTIGATE`) to prevent gateway self-DoS.
- **Per-Label Shannon Entropy DNS Tunneling Detector (`src/detector.py`):** Evaluates individual subdomain labels on UDP port `53` for high entropy (`H >= 3.7` bits) indicative of encoded exfiltration or C2 tunneling.
- **Multi-Stage Intrusion Chain Correlator (`src/correlator.py`):** Tracks per-IP tactics and service context over a sliding 5-minute window with periodic stale-entry pruning, escalating multi-tactic hosts into `CRITICAL` `INTRUSION_CHAIN` alerts.
- **Schema-Validated Threat-Intel Enrichment (`src/enrichment.py`):** Matches source IPs against local CIDR feeds (`data/threat_intel.json`) verified with Ed25519 detached signatures (`data/intel_public.pem` + `data/threat_intel.json.sig`), confidence/expiration checks, and `(path, mtime_ns, size)` caching.
- **L7-Redacted, Tamper-Evident PCAP Recorder (`src/detector.py`):** Strips L7 payloads above `TCP`/`UDP` by default (`[REDACTED_L7_PAYLOAD]`), captures source-filtered `.pcap` evidence (`0o600` files inside `0o700` `logs/evidence/`), rotates managed files (`100` files / `50 MB` cap), and records hash-chained HMAC-SHA256 entries in `logs/evidence/manifest.jsonl` for local tamper detection.
- **Low-Interaction Protocol Emulators (`src/honeypot.py`):** Emulates an SSH banner (`2222`), HTTP login page (`8080`), and Telnet prompt (`2323`) bound to `127.0.0.1` by default, with recursive JSON/form/multipart/query-param credential redaction, bounded 8 KB HTTP body parsing, `5.0s` timeouts, `Semaphore(25)` concurrency caps, and `0o600` rotating logs.
- **Ownership-Tagged, Confidence-Gated Firewall Response (`src/responder.py` & `src/cli.py`):** Tags every created rule (`SentinelNet:<rule_id>`), reserves global capacity (`250` active, `30/min`) atomically under per-IP locks, protects loopback/private RFC1918/gateway/allowlisted IPs, requires high-confidence or corroborated events before auto-blocking, persists state atomically (`logs/firewall_state.json`), and auto-unblocks expired rules (`--block-ttl 900`).
- **Session-Authenticated Local Web SOC (`src/web.py` & `src/dashboard.html`):** Requires local login against the startup token (`logs/.session_token`, `0o600`) to issue an `HttpOnly; SameSite=Strict` session cookie + CSRF header (`X-Sentinel-Token`), renders all DOM nodes via `textContent` (zero `innerHTML`), sets `Cache-Control: no-store`, and separates `simulated` events from production alert metrics.

## Known Limitations & Scope
- **Not a Production Enterprise IPS:** SentinelNet is designed for host-level monitoring, cybersecurity education, and isolated lab testing—not high-throughput enterprise perimeter inspection.
- **Stateless Spoofing & NAT Constraints:** Single stateless UDP/SYN packets can be spoofed; SentinelNet mitigates this with `CONFIDENCE_HOLD` gating, though shared NAT gateways can still group distinct clients behind one public IP.
- **Encrypted DNS & Low-Interaction Honeypots:** DNS inspection covers plaintext UDP port `53` (not DoH/DoT), and the SSH/HTTP/Telnet listeners are banner/form emulators rather than full protocol daemons.
- **OS Firewall Reconciliation:** Persisted state tracks SentinelNet-owned rule IDs across restarts, but external manual edits made directly via `ufw`/`iptables`/`netsh` outside SentinelNet are not continuously polled.

- **Local Evidence Manifest Trust Boundary:** `logs/evidence/manifest.jsonl` uses a host-local HMAC key (`logs/evidence/.manifest_key`) to detect accidental or unauthorized local tampering; an attacker with root/write access to the evidence directory could regenerate both key and manifest, so ship or externally sign exports for independent chain of custody.

## Quick Start
```bash
git clone https://github.com/JQ2008/SentinelNet.git
cd SentinelNet
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run the automated security & packet-synthesis test suite (39 collected; 10 scapy tests skip without Scapy)
pytest -v

# Start the unified CLI dashboard + Web SOC on loopback (safe dry-run mode)
sudo ./venv/bin/python -m src.cli --iface lo --web
```

## CLI Options
- `--iface <name>`: Network interface to monitor (default: `lo` on Linux, auto-detected on Windows).
- `--honeypot-host <ip>`: Bind address for decoy listeners (default: `127.0.0.1`).
- `--expose-lan`: Bind decoy listeners to `0.0.0.0` across all interfaces (use only on isolated lab networks).
- `--honeypot-port <port>`: Port for the SSH-banner emulator (default: `2222`; HTTP runs on `8080`, Telnet on `2323`).
- `--web`: Launch the FastAPI Web SOC UI at `http://127.0.0.1:8000` (writes one-time login token to `logs/.session_token`).
- `--active-block`: Enable live OS firewall blocking (`ufw`/`iptables`/`ip6tables` on Linux, `netsh` on Windows; disabled by default).
- `--allow-private-block`: Permit active blocking of RFC1918 private LAN addresses (protected by default).
- `--block-ttl <sec>`: Auto-unblock TTL in seconds (`>= 0`; default: `900` / 15 minutes; `0` = permanent for session).
- `--cleanup-on-exit`: Remove SentinelNet-owned firewall rules cleanly when exiting.

## Security & Contact
See [SECURITY.md](SECURITY.md) for the threat model, trust boundaries, and audit chaining details.

Maintained by **JQ2008** via GitHub.
