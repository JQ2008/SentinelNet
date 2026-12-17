import json
import socket
import threading
import time
from pathlib import Path
from fastapi.testclient import TestClient
from scapy.all import IP, TCP, UDP, ARP, DNS, DNSQR
from src import detector, honeypot, responder, web

def test_port_scan_detection(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    detector.port_history.clear()
    detector.last_alerted.clear()

    for port in range(5000, 5012):
        pkt = IP(src="192.168.1.99", dst="192.168.1.10") / TCP(dport=port, flags="S")
        detector.analyze_packet(pkt)

    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["type"] == "PORT_SCAN"
    assert alerts[0]["source_ip"] == "192.168.1.99"

def test_arp_spoof_detection(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    detector.arp_table.clear()
    detector.last_alerted.clear()

    legit_pkt = ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:11:22:33")
    spoof_pkt = ARP(op=2, psrc="192.168.1.1", hwsrc="de:ad:be:ef:00:01")
    detector.analyze_packet(legit_pkt)
    detector.analyze_packet(spoof_pkt)

    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["type"] == "ARP_SPOOF"

def test_honeypot_captures_payload(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(honeypot, "LOG_FILE", log_file)

    test_port = 2229
    threading.Thread(target=honeypot.start_honeypot, args=("127.0.0.1", test_port), daemon=True).start()
    time.sleep(0.1)

    with socket.create_connection(("127.0.0.1", test_port), timeout=2.0) as client:
        banner = client.recv(1024)
        assert b"OpenSSH" in banner
        client.sendall(b"root:secret123\n")

    time.sleep(0.1)
    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["type"] == "HONEYPOT_HIT"
    assert alerts[0]["payload"] == "root:secret123"

def test_responder_protects_loopback_and_allowlist():
    assert responder.block_ip("127.0.0.1", dry_run=False).action == "SKIPPED"
    assert responder.block_ip("192.168.1.1", dry_run=False, allowlist={"192.168.1.1"}).action == "SKIPPED"
    assert responder.block_ip("203.0.113.42", dry_run=True).action == "DRY_RUN_BLOCK"

def test_dns_tunneling_and_pcap_evidence(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    detector.last_alerted.clear()
    detector.packet_ring_buffer.clear()

    exfil_domain = "a9f8d7c6b5e43210fedcba9876543210x9y8z7w6v5u4.evil-c2.org"
    pkt = IP(src="10.0.0.55", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=exfil_domain))
    detector.analyze_packet(pkt)

    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["type"] == "DNS_TUNNEL"
    assert Path(alerts[0]["pcap_evidence"]).exists()

def test_http_admin_honeypot_captures_post_credentials(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(honeypot, "LOG_FILE", log_file)

    http_port = 18080
    threading.Thread(
        target=honeypot._serve_tcp,
        args=("127.0.0.1", http_port, honeypot.handle_http_client, "Test HTTP"),
        daemon=True,
    ).start()
    time.sleep(0.1)

    body = "username=admin&password=SuperSecret99"
    req = f"POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()

    with socket.create_connection(("127.0.0.1", http_port), timeout=2.0) as client:
        client.sendall(req)
        assert b"401 Unauthorized" in client.recv(1024)

    time.sleep(0.1)
    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["service"] == "fake-http-admin"
    assert "SuperSecret99" not in alerts[0]["payload"] and "[REDACTED]" in alerts[0]["payload"]

def test_interactive_web_soc_simulation_and_filtering(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(web, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)

    client = TestClient(web.app)
    resp = client.post("/api/simulate/dns_tunnel", headers={"X-Sentinel-Token": web.SESSION_TOKEN})
    assert resp.status_code == 200

    filtered = client.get("/api/alerts?threat_type=DNS_TUNNEL", headers={"X-Sentinel-Token": web.SESSION_TOKEN}).json()
    assert filtered["total"] == 1
    assert filtered["alerts"][0]["type"] == "DNS_TUNNEL"

def test_web_soc_rejects_unauthorized_simulation_without_token():
    client = TestClient(web.app)
    resp = client.post("/api/simulate/port_scan")
    assert resp.status_code == 403

def test_pcap_rotation_caps_disk_usage(tmp_path, monkeypatch):
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    monkeypatch.setattr(detector, "MAX_PCAP_FILES", 3)
    detector.packet_ring_buffer.clear()
    for i in range(5):
        detector.packet_ring_buffer.append(IP(src=f"198.51.100.{i}", dst="2.2.2.2") / TCP(dport=80, flags="S"))
        detector.save_pcap_evidence("PORT_SCAN", f"198.51.100.{i}")
        time.sleep(0.01)

    assert len(list(evidence_dir.glob("*.pcap"))) == 3

def test_web_soc_rejects_invalid_allowlist_ip():
    client = TestClient(web.app)
    resp = client.post(
        "/api/allowlist",
        json={"ip": "not-an-ip; rm -rf /"},
        headers={"X-Sentinel-Token": web.SESSION_TOKEN},
    )
    assert resp.status_code == 400

def test_dashboard_html_escapes_untrusted_payloads():
    html = Path("src/dashboard.html").read_text(encoding="utf-8")
    assert "function esc(s)" in html
    assert "esc(detail)" in html

def test_cross_platform_firewall_command_generation():
    assert responder.build_firewall_command("203.0.113.5", "Linux") == ["ufw", "deny", "from", "203.0.113.5"]
    win_cmd = responder.build_firewall_command("203.0.113.5", "Windows")
    assert win_cmd[0] == "netsh"
    assert "remoteip=203.0.113.5" in win_cmd


def test_web_soc_enforces_token_across_read_routes():
    client = TestClient(web.app)
    assert client.get("/api/alerts").status_code == 403
    assert client.get("/api/report").status_code == 403
    assert client.get("/api/pcap/sample.pcap").status_code == 403

def test_web_soc_blocks_pcap_path_traversal(tmp_path, monkeypatch):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    client = TestClient(web.app)
    resp = client.get("/api/pcap/..%2F..%2Fetc%2Fpasswd", headers={"X-Sentinel-Token": web.SESSION_TOKEN})
    assert resp.status_code in (400, 404)
    assert client.get("/api/pcap/alerts.jsonl", headers={"X-Sentinel-Token": web.SESSION_TOKEN}).status_code == 400

def test_responder_deduplicates_firewall_blocks(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache()
    calls = []
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: calls.append(cmd))
    assert responder.block_ip("203.0.113.42", dry_run=False).action == "BLOCKED"
    assert responder.block_ip("203.0.113.42", dry_run=False).action == "ALREADY_BLOCKED"
    assert len(calls) == 1

def test_alert_state_tracking_is_bounded(monkeypatch):
    monkeypatch.setattr(detector, "MAX_TRACKED_IPS", 5)
    detector.last_alerted.clear()
    for i in range(10):
        assert detector.should_alert("PORT_SCAN", f"198.51.100.{i}", now=float(i + 1)) is True
    assert len(detector.last_alerted) == 5
