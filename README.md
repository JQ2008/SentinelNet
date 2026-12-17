# SentinelNet v2.0

[![SentinelNet CI](https://github.com)](https://github.com)

A lightweight, cross-platform **Intrusion Detection System (IDS), Multi-Service Honeypot, Forensic Packet Recorder & Interactive Web SOC** built in Python for **Linux and Windows**.

SentinelNet combines real-time packet dissection (`scapy`), multi-protocol deception engineering (SSH, HTTP Admin Portal, and Telnet decoys), automated Wireshark `.pcap` evidence capture, guarded OS firewall enforcement (`ufw` on Linux / `netsh` on Windows), and dual live dashboards (a `rich` terminal UI and a token-hardened FastAPI Web SOC).

## Core Capabilities
- **TCP SYN Port-Scan Detection (`src/detector.py`):** Tracks unique destination ports probed per source IP over a sliding 5-second window to detect stealth and connect scans.
- **ARP Spoofing / MITM Detection (`src/detector.py`):** Maintains a dynamic IP-to-MAC binding table and fires high-severity alerts when an IP address abruptly changes its hardware MAC address.
- **Shannon Entropy DNS Tunneling Detector (`src/detector.py`):** Evaluates UDP port `53` queries for high-entropy, long subdomains (H ≥ 3.7 bits) indicative of covert data exfiltration or C2 beaconing.
- **Forensic PCAP Flight Recorder (`src/detector.py`):** Maintains a bounded 200-packet ring buffer in memory and dumps rotating `.pcap` files (`logs/evidence/*.pcap`) whenever an intrusion alert triggers for immediate inspection in Wireshark.
- **Multi-Service Honeypot (`src/honeypot.py`):** Emulates an OpenSSH server (`2222`), an HTTP Router/Gateway Admin Login Portal (`8080`), and a Telnet prompt (`2323`), protected by connection semaphores and log rotation.
- **Guarded Cross-Platform Firewall Response (`src/responder.py`):** Validates attacker IPs against a strict allowlist before issuing `ufw` (Linux) or `netsh advfirewall` (Windows) block rules, defaulting to safe `--dry-run` mode.
- **Dual Live Dashboards (`src/cli.py` & `src/web.py`):** Provides both a real-time `rich` CLI dashboard and an optional `--web` FastAPI Security Operations Center (`http://127.0.0.1:8000`) with startup session-token authentication (`X-Sentinel-Token`), XSS escaping, ARP/PCAP inspection tabs, and one-click JSON incident report export.

## Quick Start

### Linux (Ubuntu / Debian)
```bash
git clone https://github.com
cd SentinelNet
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run the automated security test suite (no root required)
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
- `--honeypot-port <port>`: Port for the decoy SSH service (default: `2222`; HTTP runs on `8080`, Telnet on `2323`).
- `--web`: Launch the FastAPI Web SOC UI at `http://127.0.0.1:8000`.
- `--active-block`: Enable live OS firewall blocking (`ufw` / `netsh`, disabled by default).

## Project Structure
```text
sentinelnet/
├── src/
│   ├── cli.py          # Unified Rich terminal dashboard & thread orchestrator
│   ├── dashboard.html  # XSS-escaped multi-tab Web SOC front-end
│   ├── detector.py     # Scapy TCP SYN, ARP spoof, DNS entropy & PCAP recorder
│   ├── honeypot.py     # Multi-threaded SSH, HTTP Admin & Telnet decoy listeners
│   ├── responder.py    # Cross-platform allowlist-guarded UFW/Netsh responder
│   └── web.py          # Token-hardened FastAPI Web SOC & PCAP download API
├── tests/
│   └── test_security.py
├── SECURITY.md
├── pyproject.toml
└── requirements.txt
```

## Development Environment & Acknowledgments
- **Hardware & OS:** Built, benchmarked, and tested on an **HP 250 G3** laptop (Intel Core i3 processor) running **Ubuntu Linux**, engineered for low CPU and bounded-memory overhead across Linux and Windows.
- **AI Assistance:** Architecture design, iterative hardening, and test suite development were completed with AI assistance from **Google Gemini**.
