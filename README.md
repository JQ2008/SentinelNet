# SentinelNet v2.3.0

[![SentinelNet CI](https://github.com)](https://github.com)

A lightweight, cross-platform **Intrusion Detection System (IDS), Low-Interaction Protocol Emulator Suite, Forensic Packet Recorder & Interactive Web SOC** built in Python for **Linux and Windows**.

SentinelNet combines real-time packet dissection (`scapy`), low-interaction deception listeners (SSH-banner, HTTP-login, and Telnet-prompt emulators), source-filtered Wireshark `.pcap` evidence capture, persistent TTL-managed OS firewall enforcement (`ufw`/`iptables` on Linux, `netsh` on Windows), multi-stage intrusion-chain correlation, offline CIDR threat-intelligence enrichment, and dual live dashboards (a `rich` terminal UI and a header-authenticated FastAPI Web SOC).

## Core Capabilities
- **TCP SYN Port-Scan Detection (`src/detector.py`):** Tracks unique destination ports probed per source IP over a sliding 5-second window to detect stealth and connect scans.
- **ARP Spoofing / Baseline Tracking (`src/detector.py`):** Maintains a dynamic IP-to-MAC baseline table, alerts on abrupt MAC transitions, updates the learned baseline after legitimate DHCP changes, and excludes `ARP_SPOOF` alerts from automatic IP blocking (`ARP_INVESTIGATE`) to prevent gateway self-DoS.
- **Per-Label Shannon Entropy DNS Tunneling Detector (`src/detector.py`):** Evaluates individual subdomain labels on UDP port `53` for high entropy (H >= 3.7 bits) indicative of covert data exfiltration or C2 beaconing.
- **Multi-Stage Intrusion Chain Correlator (`src/correlator.py`):** Tracks per-IP tactics over a sliding 5-minute window and escalates hosts combining multiple tactics (e.g., `PORT_SCAN` -> `HONEYPOT_HIT`) into `CRITICAL` `INTRUSION_CHAIN` alerts.
- **Offline Threat-Intel CIDR Enrichment (`src/enrichment.py`):** Matches source IPs against local CIDR indicator feeds (`data/threat_intel.json`), tagging `[KNOWN_BAD]` hits and escalating alert severity automatically.
- **Source-Filtered PCAP Flight Recorder (`src/detector.py`):** Maintains a bounded 500-packet ring buffer in memory and dumps collision-free, microsecond-stamped `.pcap` files (`logs/evidence/*.pcap`) capped at 100 files / 50 MB.
- **Low-Interaction Protocol Emulators (`src/honeypot.py`):** Emulates an SSH banner (`2222`), an HTTP Gateway Login page (`8080`), and a Telnet login prompt (`2323`) bound to `127.0.0.1` by default, with automatic password redaction (`[REDACTED]`), `5.0s` socket timeouts, connection semaphores, ANSI/control-char sanitization, and `0o600` rotating logs.
- **Persistent, Confidence-Gated Firewall Response (`src/responder.py` & `src/cli.py`):** Uses a unified backend selector (`ufw`, `iptables`, or Windows `netsh`), persists active blocks and expiration timestamps to `logs/firewall_state.json` across restarts, requires high-confidence or corroborated detections before auto-blocking, enforces per-IP atomic locks and rule caps (`250` max, `30/min`), and auto-unblocks expired rules (`--block-ttl 900`).
- **Dual Live Dashboards (`src/cli.py` & `src/web.py`):** Provides a `rich` CLI dashboard and a FastAPI Web SOC (`http://127.0.0.1:8000`) protected by header-only `X-Sentinel-Token` authentication, strict DOM `textContent` rendering (zero `innerHTML`), authenticated `Blob` exports, and one-click manual Block/Unblock controls.

## Quick Start

### Linux (Ubuntu / Debian)
```bash
git clone https://github.com
cd SentinelNet
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run the complete automated security test suite (29 tests, no root required)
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
- `--block-ttl <sec>`: Auto-unblock TTL in seconds (`>= 0`; default: `900` / 15 minutes; `0` = permanent for session).
- `--cleanup-on-exit`: Remove session-added firewall rules cleanly when exiting.

## Project Structure
```text
sentinelnet/
├── .github/
│   └── workflows/
│       └── ci.yml            # GitHub Actions CI running full Scapy-enabled pytest suite
├── data/
│   └── threat_intel.json     # Offline CIDR threat-intelligence feeds
├── src/
│   ├── __init__.py
│   ├── cli.py                # Unified Rich terminal dashboard, confidence gate & TTL reaper
│   ├── correlator.py         # Sliding-window multi-stage attack chain correlator
│   ├── dashboard.html        # DOM-safe (zero-innerHTML) multi-tab Web SOC front-end
│   ├── detector.py           # Scapy TCP SYN, ARP baseline, per-label DNS entropy & PCAP recorder
│   ├── enrichment.py         # Zero-dependency offline CIDR threat-intel enrichment
│   ├── honeypot.py           # Low-interaction SSH, HTTP & Telnet protocol emulators with redaction
│   ├── responder.py          # Persistent, thread-safe UFW/iptables/Netsh firewall responder
│   └── web.py                # Header-authenticated FastAPI Web SOC & path-validated PCAP API
├── tests/
│   ├── conftest.py           # Optional Scapy test marker configuration
│   └── test_security.py      # 29 automated unit & integration security regression tests
├── CHANGELOG.md
├── SECURITY.md
├── pyproject.toml
└── requirements.txt
```

## Development Environment & Acknowledgments
- **Hardware & OS:** Built, benchmarked, and tested on an **HP 250 G3** laptop (Intel Core i3 processor) running **Ubuntu Linux**, engineered for low CPU and bounded-memory overhead across Linux and Windows.
- **AI Assistance:** Architecture design, iterative hardening, and test suite development were completed with AI assistance from **Google Gemini**.
