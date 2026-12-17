import json
import math
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from scapy.all import sniff, wrpcap, IP, TCP, ARP, DNS, DNSQR

LOG_FILE = Path("logs/alerts.jsonl")
EVIDENCE_DIR = Path("logs/evidence")
SCAN_THRESHOLD = 10      # Unique ports hit within WINDOW_SECONDS to trigger alert
WINDOW_SECONDS = 5.0     # Sliding time window in seconds
COOLDOWN_SECONDS = 15.0  # Avoid spamming duplicate alerts for the same IP
DNS_MIN_LEN = 35         # Minimum subdomain length to evaluate for tunneling
DNS_ENTROPY_LIMIT = 3.7  # Shannon entropy threshold (bits/char)
MAX_PCAP_FILES = 100     # Prevent disk exhaustion from alert floods
MAX_TRACKED_IPS = 5000   # Bound RAM usage against spoofed IP floods

# Tracks {src_ip: deque[(timestamp, dst_port)]}
port_history: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
last_alerted: dict[tuple[str, str], float] = {}
arp_table: dict[str, str] = {}
packet_ring_buffer: deque = deque(maxlen=200)

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())

def save_pcap_evidence(alert_type: str, src_ip: str) -> str | None:
    if not packet_ring_buffer:
        return None
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_ip = src_ip.replace(":", "_").replace(".", "-")
    pcap_path = EVIDENCE_DIR / f"{ts}_{alert_type.lower()}_{safe_ip}.pcap"
    wrpcap(str(pcap_path), list(packet_ring_buffer))
    existing = sorted(EVIDENCE_DIR.glob("*.pcap"), key=lambda p: p.stat().st_mtime)
    for stale in existing[:-MAX_PCAP_FILES]:
        stale.unlink(missing_ok=True)
    return str(pcap_path)

def write_alert(alert: dict) -> None:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    pcap_file = save_pcap_evidence(alert["type"], alert["source_ip"])
    if pcap_file:
        alert["pcap_evidence"] = pcap_file
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")

def log_scan_alert(src_ip: str, ports_hit: list[int]) -> None:
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "PORT_SCAN",
        "severity": "MEDIUM",
        "service": "network-ids",
        "source_ip": src_ip,
        "unique_ports_count": len(ports_hit),
        "sample_ports": sorted(ports_hit)[:15],
    }
    print(f"\033[91m[ALERT][PORT_SCAN]\033[0m {src_ip} probed {len(ports_hit)} ports")
    write_alert(alert)

def log_arp_alert(claimed_ip: str, original_mac: str, new_mac: str) -> None:
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "ARP_SPOOF",
        "severity": "HIGH",
        "service": "network-ids",
        "source_ip": claimed_ip,
        "original_mac": original_mac,
        "spoofed_mac": new_mac,
    }
    print(f"\033[91m[ALERT][ARP_SPOOF]\033[0m IP {claimed_ip} MAC changed: {original_mac} -> {new_mac}")
    write_alert(alert)

def log_dns_alert(src_ip: str, qname: str, entropy: float) -> None:
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "DNS_TUNNEL",
        "severity": "HIGH",
        "service": "dns-ids",
        "source_ip": src_ip,
        "query": qname,
        "entropy": round(entropy, 3),
    }
    print(f"\033[91m[ALERT][DNS_TUNNEL]\033[0m {src_ip} high-entropy query ({entropy:.2f} bits): {qname[:45]}...")
    write_alert(alert)

def handle_arp(pkt) -> None:
    arp = pkt[ARP]
    if arp.op != 2 or not arp.psrc or not arp.hwsrc:
        return

    src_ip = str(arp.psrc)
    src_mac = str(arp.hwsrc).lower()
    now = time.monotonic()

    if src_ip not in arp_table:
        if len(arp_table) >= MAX_TRACKED_IPS:
            arp_table.pop(next(iter(arp_table)))
        arp_table[src_ip] = src_mac
        return

    known_mac = arp_table[src_ip]
    if known_mac != src_mac:
        key = ("ARP_SPOOF", src_ip)
        if now - last_alerted.get(key, 0.0) > COOLDOWN_SECONDS:
            last_alerted[key] = now
            log_arp_alert(src_ip, known_mac, src_mac)

def handle_dns(pkt) -> None:
    if not (pkt.haslayer(IP) and pkt.haslayer(DNS) and pkt.haslayer(DNSQR)):
        return
    dns = pkt[DNS]
    if dns.qr != 0:  # Only inspect DNS queries, not responses
        return

    raw_qname = pkt[DNSQR].qname
    qname = raw_qname.decode("utf-8", errors="replace").rstrip(".")
    labels = qname.split(".")
    if len(labels) < 3:
        return

    subdomain = "".join(labels[:-2])
    entropy = shannon_entropy(subdomain)
    if len(subdomain) >= DNS_MIN_LEN and entropy >= DNS_ENTROPY_LIMIT:
        src_ip = pkt[IP].src
        now = time.monotonic()
        key = ("DNS_TUNNEL", src_ip)
        if now - last_alerted.get(key, 0.0) > COOLDOWN_SECONDS:
            last_alerted[key] = now
            log_dns_alert(src_ip, qname, entropy)

def analyze_packet(pkt) -> None:
    packet_ring_buffer.append(pkt)

    if pkt.haslayer(ARP):
        handle_arp(pkt)
        return

    if pkt.haslayer(DNS):
        handle_dns(pkt)
        return

    if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
        return

    tcp = pkt[TCP]
    if tcp.flags != "S":
        return

    src_ip = pkt[IP].src
    dst_port = int(tcp.dport)
    now = time.monotonic()

    if src_ip not in port_history and len(port_history) >= MAX_TRACKED_IPS:
        port_history.pop(next(iter(port_history)))
    history = port_history[src_ip]
    history.append((now, dst_port))

    while history and (now - history[0][0]) > WINDOW_SECONDS:
        history.popleft()

    unique_ports = {port for _, port in history}
    if len(unique_ports) >= SCAN_THRESHOLD:
        key = ("PORT_SCAN", src_ip)
        if now - last_alerted.get(key, 0.0) > COOLDOWN_SECONDS:
            last_alerted[key] = now
            log_scan_alert(src_ip, list(unique_ports))

def start_sniffer(iface: str | None = None) -> None:
    target = iface or "all interfaces"
    print(f"[*] SentinelNet Packet Detector (TCP + ARP + DNS) listening on {target}...")
    sniff(iface=iface, filter="tcp or arp or udp port 53", prn=analyze_packet, store=False)

if __name__ == "__main__":
    try:
        start_sniffer(iface="lo")
    except PermissionError:
        print("\033[93m[ERROR]\033[0m Packet sniffing requires root. Run with: sudo ./venv/bin/python -m src.detector")
    except KeyboardInterrupt:
        print("\n[*] Packet detector stopped.")
