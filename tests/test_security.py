import json
import socket
import threading
import time
from pathlib import Path
from fastapi.testclient import TestClient
import pytest
try:
    from scapy.all import IP, TCP, UDP, ARP, DNS, DNSQR
    HAS_SCAPY = True
except ImportError:
    IP = TCP = UDP = ARP = DNS = DNSQR = None
    HAS_SCAPY = False
from src import detector, honeypot, responder, web

@pytest.mark.scapy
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

@pytest.mark.scapy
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

@pytest.mark.scapy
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

@pytest.mark.scapy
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

@pytest.mark.scapy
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

def test_dashboard_html_uses_zero_innerhtml_and_safe_dom():
    html = Path("src/dashboard.html").read_text(encoding="utf-8")
    assert "innerHTML" not in html
    assert "textContent" in html
    assert "X-Sentinel-Token" in html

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


def test_dashboard_initial_load_and_authenticated_exports(tmp_path, monkeypatch):
    import re
    log_file = tmp_path / "alerts.jsonl"
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    sample_pcap = evidence_dir / "sample_test.pcap"
    sample_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    log_file.write_text('{"type": "HONEYPOT_HIT", "source_ip": "198.51.100.10"}\n', encoding="utf-8")

    monkeypatch.setattr(web, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)

    client = TestClient(web.app)
    index_resp = client.get("/")
    assert index_resp.status_code == 200
    match = re.search(r'<meta name="sentinel-token" content="([^"]+)"', index_resp.text)
    assert match is not None
    extracted_token = match.group(1)

    headers = {"X-Sentinel-Token": extracted_token}
    alerts_resp = client.get("/api/alerts", headers=headers)
    assert alerts_resp.status_code == 200
    assert alerts_resp.json()["total"] == 1

    report_resp = client.get("/api/report", headers=headers)
    assert report_resp.status_code == 200
    assert report_resp.json()["alert_count"] == 1

    pcap_resp = client.get("/api/pcap/sample_test.pcap", headers=headers)
    assert pcap_resp.status_code == 200


def test_arp_spoof_never_triggers_firewall_block(monkeypatch):
    from src import cli
    cli._RESPONSE_STATUS.clear()
    blocked_calls = []
    monkeypatch.setattr(responder, "block_ip", lambda ip, **kw: blocked_calls.append(ip))

    arp_alert = {
        "type": "ARP_SPOOF",
        "source_ip": "192.168.1.1",
        "claimed_ip": "192.168.1.1",
        "original_mac": "aa:bb:cc:11:22:33",
        "spoofed_mac": "de:ad:be:ef:00:01",
        "auto_block": False,
    }
    action = cli.evaluate_alert_response(arp_alert, dry_run=False)
    assert action == "ARP_INVESTIGATE"
    assert blocked_calls == []


def test_cli_firewall_status_label_is_platform_aware(monkeypatch):
    from src import cli
    assert responder.get_firewall_backend("Windows") == "Windows Firewall (netsh)"
    panel = cli.build_dashboard("auto", 2222, dry_run=False, honeypot_host="127.0.0.1", backend_name="Windows Firewall (netsh)")
    assert "Windows Firewall (netsh)" in str(panel.subtitle)
    assert "UFW" not in str(panel.subtitle)


def test_responder_enforces_active_block_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache()
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: None)

    assert responder.block_ip("203.0.113.10", dry_run=False, max_active_blocks=2).action == "BLOCKED"
    assert responder.block_ip("203.0.113.11", dry_run=False, max_active_blocks=2).action == "BLOCKED"
    capped = responder.block_ip("203.0.113.12", dry_run=False, max_active_blocks=2)
    assert capped.action == "RATE_LIMITED"


def test_ansi_control_chars_stripped_from_logs(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(honeypot, "LOG_FILE", log_file)
    honeypot.log_alert("fake-ssh", "198.51.100.50", 4444, "evil\x1b[31m\r\ninjected")
    logged = log_file.read_text(encoding="utf-8")
    assert "\x1b" not in logged
    assert "evil[31minjected" in logged


def test_firewall_ttl_reaper_unblocks_expired_ip(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache()
    cmds = []
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: cmds.append(cmd))

    res = responder.block_ip("203.0.113.77", dry_run=False, ttl_seconds=10)
    assert res.action == "BLOCKED"
    assert len(responder.get_active_blocks()) == 1

    # Advance clock past expiration and run reaper
    future = time.monotonic() + 20.0
    expired = responder.reap_expired_blocks(now=future)
    assert expired == ["203.0.113.77"]
    assert responder.get_active_blocks() == []
    assert any("delete" in c for c in cmds)


def test_web_soc_manual_block_and_unblock_endpoints(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    monkeypatch.setattr(web, "ACTIVE_BLOCK_MODE", True)
    responder.reset_blocked_cache()
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: None)

    client = TestClient(web.app)
    headers = {"X-Sentinel-Token": web.SESSION_TOKEN}

    blk = client.post("/api/block", json={"ip": "203.0.113.88", "ttl_seconds": 300}, headers=headers)
    assert blk.status_code == 200
    assert blk.json()["action"] == "BLOCKED"

    # Loopback must still be rejected by manual block endpoint
    loop = client.post("/api/block", json={"ip": "127.0.0.1"}, headers=headers)
    assert loop.status_code == 400

    unblk = client.post("/api/unblock", json={"ip": "203.0.113.88"}, headers=headers)
    assert unblk.status_code == 200
    assert unblk.json()["action"] == "UNBLOCKED"


def test_multi_stage_intrusion_chain_correlation(tmp_path, monkeypatch):
    from src import correlator
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(honeypot, "LOG_FILE", log_file)
    correlator.reset_correlator()

    assert correlator.record_tactic("198.51.100.44", "PORT_SCAN") is None
    honeypot.log_alert("fake-ssh", "198.51.100.44", 5555, "SSH-2.0-Scanner")

    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    types = [a["type"] for a in alerts]
    assert "HONEYPOT_HIT" in types
    assert "INTRUSION_CHAIN" in types
    chain = [a for a in alerts if a["type"] == "INTRUSION_CHAIN"][0]
    assert chain["severity"] == "CRITICAL"


def test_offline_threat_intel_cidr_enrichment(tmp_path, monkeypatch):
    from src import enrichment
    intel_file = tmp_path / "threat_intel.json"
    intel_file.write_text('{"feeds": [{"cidr": "198.51.100.0/24", "tag": "KNOWN_SCANNER_NET"}]}', encoding="utf-8")
    monkeypatch.setattr(enrichment, "INTEL_FILE", intel_file)
    enrichment.reset_intel_cache()

    alert = {"type": "PORT_SCAN", "severity": "MEDIUM", "source_ip": "198.51.100.25"}
    enrichment.enrich_alert(alert)
    assert alert["known_bad"] is True
    assert "KNOWN_SCANNER_NET" in alert["intel_tags"]
    assert alert["severity"] == "HIGH"

def test_firewall_state_persistence_and_startup_reconciliation(tmp_path, monkeypatch):
    state_file = tmp_path / "firewall_state.json"
    monkeypatch.setattr(responder, "STATE_FILE", state_file)
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache(clear_state_file=True)

    cmds = []
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: cmds.append(cmd))

    assert responder.block_ip("203.0.113.21", dry_run=False, ttl_seconds=600).action == "BLOCKED"
    assert responder.block_ip("203.0.113.22", dry_run=False, ttl_seconds=1).action == "BLOCKED"
    assert state_file.exists()

    # Simulate process restart where 203.0.113.22 expired while offline
    raw = json.loads(state_file.read_text(encoding="utf-8"))
    raw["blocks"]["203.0.113.22"] = time.time() - 10.0
    state_file.write_text(json.dumps(raw), encoding="utf-8")

    responder.reset_blocked_cache(clear_state_file=False)
    result = responder.reconcile_persisted_blocks(path=state_file, dry_run=False)
    assert result["restored"] == ["203.0.113.21"]
    assert result["expired"] == ["203.0.113.22"]
    assert any("delete" in c and "203.0.113.22" in " ".join(c) for c in cmds)

def test_unified_firewall_backend_refuses_when_unavailable(monkeypatch):
    monkeypatch.setattr(responder.platform, "system", lambda: "Linux")
    monkeypatch.setattr(responder.shutil, "which", lambda name: None)
    assert responder.get_firewall_backend() == "None (Unavailable)"
    res = responder.block_ip("203.0.113.30", dry_run=False)
    assert res.action == "UNAVAILABLE"

def test_confidence_based_autoblock_holds_spoofable_single_alerts(monkeypatch):
    from src import cli
    cli.reset_response_state()
    blocked = []
    monkeypatch.setattr(responder, "block_ip", lambda ip, **kw: blocked.append(ip) or responder.BlockResult(ip, "BLOCKED", "ok"))

    # Single stateless DNS alert must be held
    assert cli.evaluate_alert_response({"type": "DNS_TUNNEL", "source_ip": "198.51.100.40"}, dry_run=False) == "CONFIDENCE_HOLD"
    assert blocked == []

    # First uncorroborated PORT_SCAN must be held; second corroborating scan blocks
    assert cli.evaluate_alert_response({"type": "PORT_SCAN", "source_ip": "198.51.100.41"}, dry_run=False, now=100.0) == "CONFIDENCE_HOLD"
    assert blocked == []
    assert cli.evaluate_alert_response({"type": "PORT_SCAN", "source_ip": "198.51.100.41"}, dry_run=False, now=120.0) == "BLOCKED"
    assert blocked == ["198.51.100.41"]

def test_web_soc_rejects_query_param_tokens_and_negative_ttl():
    import pytest
    client = TestClient(web.app)
    assert client.get(f"/api/alerts?token={web.SESSION_TOKEN}").status_code == 403
    assert client.get(f"/api/report?token={web.SESSION_TOKEN}").status_code == 403
    assert client.get(f"/api/pcap/test.pcap?token={web.SESSION_TOKEN}").status_code == 403

    with pytest.raises(ValueError):
        responder.block_ip("203.0.113.90", dry_run=True, ttl_seconds=-5)

    resp = client.post(
        "/api/block",
        json={"ip": "203.0.113.90", "ttl_seconds": -5},
        headers={"X-Sentinel-Token": web.SESSION_TOKEN},
    )
    assert resp.status_code == 400
