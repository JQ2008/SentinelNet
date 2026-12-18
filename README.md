# SentinelNet v2.2.0

[![SentinelNet CI](https://github.com)](https://github.com)

A lightweight, cross-platform **Intrusion Detection System (IDS), Low-Interaction Protocol Emulator Suite, Forensic Packet Recorder & Interactive Web SOC** built in Python for **Linux and Windows**.

SentinelNet combines real-time packet dissection (`scapy`), low-interaction deception listeners (SSH-banner, HTTP-login, and Telnet-prompt emulators), source-filtered Wireshark `.pcap` evidence capture, event-driven OS firewall enforcement (`ufw` on Linux / `netsh` on Windows), and dual live dashboards (a `rich` terminal UI and a token-hardened FastAPI Web SOC).

## Core Capabilities
- **TCP SYN Port-Scan Detection (`src/detector.py`):** Tracks unique destination ports probed per source IP over a sliding 5-second window to detect stealth and connect scans.
- **ARP Spoofing / Baseline Tracking (`src/detector.py`):** Maintains a dynamic IP-to-MAC baseline table, alerts on abrupt MAC transitions, and updates the learned baseline to prevent alert loops after legitimate DHCP changes.
- **Per-Label Shannon Entropy DNS Tunneling Detector (`src/detector.py`):** Evaluates individual subdomain labels on UDP port `53` for high entropy (H >= 3.7 bits) indicative of covert data exfiltration or C2 beaconing.
- **Multi-Stage Intrusion Chain Correlator (`src/correlator.py`):** Correlates per-IP tactics over a sliding 5-minute window and escalates multi-stage attacks (e.g., `PORT_SCAN` -> `HONEYPOT_HIT`) into `CRITICAL` `INTRUSION_CHAIN` alerts.
- **Offline Threat-Intel CIDR Enrichment (`src/enrichment.py`):** Matches source IPs against local CIDR indicator feeds (`data/threat_intel.json`), tagging `[KNOWN_BAD]` hits and escalating severity automatically.
- **Multi-Stage Intrusion Chain Correlator (`src/correlator.py`):** Correlates per-IP tactics over a sliding 5-minute window and escalates multi-stage attacks (e.g., `PORT_SCAN` -> `HONEYPOT_HIT`) into `CRITICAL` `INTRUSION_CHAIN` alerts.
- **Offline Threat-Intel CIDR Enrichment (`src/enrichment.py`):** Matches source IPs against local CIDR indicator feeds (`data/threat_intel.json`), tagging `[KNOWN_BAD]` hits and escalating severity automatically.
- **Source-Filtered PCAP Flight Recorder (`src/detector.py`):** Maintains a bounded 500-packet ring buffer in memory and dumps collision-free, microsecond-stamped `.pcap` files (`logs/evidence/*.pcap`) filtered strictly to packets matching the triggering IP.
- **Low-Interaction Protocol Emulators (`src/honeypot.py`):** Emulates an SSH banner (`2222`), an HTTP Gateway Login page (`8080`), and a Telnet login prompt (`2323`)—not full OS daemons—bound to `127.0.0.1` by default, with automatic password redaction (`[REDACTED]`), `5.0s` socket timeouts, connection semaphores, and rotating `0o600` logs.
- **Event-Driven Cross-Platform Firewall Response (`src/responder.py` & `src/cli.py`):** Dynamically detects the host firewall backend (`ufw`/`iptables` on Linux, `netsh` on Windows), excludes `ARP_SPOOF` alerts from automatic IP blocking to prevent gateway self-DoS, caps active rules against spoofed SYN floods (`250` max, `30/min`), automatically unblocks expired rules via a background TTL reaper (`--block-ttl 900`), and deduplicates active blocks per session (`--dry-run` by default).
- **Dual Live Dashboards (`src/cli.py` & `src/web.py`):** Provides both a real-time `rich` CLI dashboard and an optional `--web` FastAPI Security Operations Center (`http://127.0.0.1:8000`) with per-session `X-Sentinel-Token` authentication across all read and write routes, strict DOM `textContent` rendering (zero `innerHTML`), ARP/PCAP inspection tabs, and one-click JSON incident report export.

## Quick Start

### Linux (Ubuntu / Debian)
```bash
git clone https://github.com
cd SentinelNet
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run the automated security test suite (25 tests, no root required)
pytest -v

# Start the unified CLI dashboard + Web SOC on loopback (safe dry-run mode)
sudo ./venv/bin/python -m src.cli --iface lo --web
```

### Windows 10 / 11
1. Install **[Npcap](https://npcap.com)** (with *WinPcap API-compatible Mode* checked) so `scapy` can capture packets on Windows network adapters.
2. Open **PowerShell** or **Command Prompt** (run as Administrator for live packet sniffing):
```powershell
git clone https://github.com
cd SentinelNet
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt

# Run the automated security test suite
pytest -v

# Start the unified CLI dashboard + Web SOC
python -m src.cli --web
```

## CLI Options
- `--iface <name>`: Network interface to monitor (default: `lo` on Linux, auto-detected on Windows; e.g., `wlan0` or `"Wi-Fi"`).
- `--honeypot-host <ip>`: Bind address for decoy listeners (default: `127.0.0.1`).
- `--expose-lan`: Bind decoy listeners to `0.0.0.0` across all interfaces (use only on isolated lab networks you control).
- `--honeypot-port <port>`: Port for the SSH-banner emulator (default: `2222`; HTTP runs on `8080`, Telnet on `2323`).
- `--web`: Launch the FastAPI Web SOC UI at `http://127.0.0.1:8000`.
- `--active-block`: Enable live OS firewall blocking (`ufw`/`iptables` on Linux, `netsh` on Windows; disabled by default).
- `--block-ttl <sec>`: Auto-unblock TTL in seconds (default: `900` / 15 minutes; `0` = permanent for session).
- `--block-ttl <sec>`: Auto-unblock TTL in seconds (default: `900` / 15 minutes; `0` = permanent for session).
- `--cleanup-on-exit`: Remove session-added firewall rules cleanly when exiting.

## Project Structure
```text
sentinelnet/
├── data/
│   └── threat_intel.json # Offline CIDR threat-intelligence feeds
├── data/
│   └── threat_intel.json # Offline CIDR threat-intelligence feeds
├── src/
│   ├── cli.py          # Unified Rich terminal dashboard, TTL reaper & responder loop
│   ├── correlator.py   # Sliding-window multi-stage attack chain correlator
│   ├── dashboard.html  # DOM-safe (textContent) multi-tab Web SOC front-end
│   ├── detector.py     # Scapy TCP SYN, ARP baseline, per-label DNS entropy & PCAP recorder
│   ├── enrichment.py   # Zero-dependency offline CIDR threat-intel enrichment
│   ├── enrichment.py   # Zero-dependency offline CIDR threat-intel enrichment
│   ├── honeypot.py     # Low-interaction SSH, HTTP & Telnet protocol emulators with redaction
│   ├── responder.py    # Shared-allowlist, idempotent UFW/Netsh firewall responder
│   └── web.py          # Token-authenticated FastAPI Web SOC & path-validated PCAP API
├── tests/
│   ├── conftest.py
│   └── test_security.py
├── SECURITY.md
├── pyproject.toml
└── requirements.txt
```

## Development Environment & Acknowledgments
- **Hardware & OS:** Built, benchmarked, and tested on an **HP 250 G3** laptop (Intel Core i3 processor) running **Ubuntu Linux**, engineered for low CPU and bounded-memory overhead across Linux and Windows.
- **AI Assistance:** Architecture design, iterative hardening, and test suite development were completed with AI assistance from **Google Gemini**.
