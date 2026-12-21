import concurrent.futures
import json
import os
import re
import socket
import threading
import time
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

try:
    from scapy.all import ARP, DNS, DNSQR, IP, IPv6, TCP, UDP
    HAS_SCAPY = True
except ImportError:
    ARP = DNS = DNSQR = IP = IPv6 = TCP = UDP = None
    HAS_SCAPY = False

from src import cli, correlator, detector, enrichment, honeypot, responder, web

@pytest.mark.scapy
def test_port_scan_detection(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    detector.reset_port_history()
    for port in range(5000, 5012):
        pkt = IP(src="192.168.1.99", dst="192.168.1.10") / TCP(dport=port, flags="S")
        detector.analyze_packet(pkt)

    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["type"] == "PORT_SCAN"
    assert alerts[0]["source_ip"] == "192.168.1.99"

@pytest.mark.scapy


def test_arp_spoof_detection_and_baseline_pinning(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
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
    assert alerts[0]["auto_block"] is False
    # Baseline must remain pinned to the original MAC rather than overwritten by attacker
    snap = detector.get_arp_snapshot()
    assert snap["192.168.1.1"]["mac"] == "aa:bb:cc:11:22:33"
    assert snap["192.168.1.1"]["status"] == "SPOOF_SUSPECT"

def test_honeypot_captures_payload(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(honeypot, "LOG_FILE", log_file)

    test_port = 2229
    stop_ev = threading.Event()
    threading.Thread(target=honeypot.start_honeypot, args=("127.0.0.1", test_port, stop_ev), daemon=True).start()
    time.sleep(0.1)

    with socket.create_connection(("127.0.0.1", test_port), timeout=2.0) as client:
        banner = client.recv(1024)
        assert b"OpenSSH" in banner
        client.sendall(b"root:secret123\n")

    time.sleep(0.1)
    stop_ev.set()
    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["type"] == "HONEYPOT_HIT"
    assert alerts[0]["payload"] == "<non-ssh-client:15B>"

def test_responder_protects_loopback_private_and_allowlist(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    assert responder.block_ip("127.0.0.1", dry_run=False).action == "SKIPPED"
    assert responder.block_ip("192.168.1.50", dry_run=False).action == "SKIPPED"
    assert responder.block_ip("93.184.216.1", dry_run=False, allowlist={"93.184.216.1"}).action == "SKIPPED"
    assert responder.block_ip("93.184.216.42", dry_run=True).action == "DRY_RUN_BLOCK"

@pytest.mark.scapy
def test_dns_tunneling_and_pcap_sha256_manifest(tmp_path, monkeypatch):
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
    pcap_path = Path(alerts[0]["pcap_evidence"])
    assert pcap_path.exists()
    manifest = evidence_dir / "manifest.jsonl"
    assert manifest.exists()
    m_entry = json.loads(manifest.read_text().splitlines()[0])
    assert len(m_entry["sha256"]) == 64

def test_http_honeypot_redacts_json_query_and_form_credentials(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(honeypot, "LOG_FILE", log_file)

    assert "password=[REDACTED]" in honeypot.sanitize_request_line("GET /login?user=admin&password=123 HTTP/1.1")
    redacted_json = honeypot.sanitize_http_body('{"username":"admin","password":"Secret!"}', "application/json")
    assert "Secret!" not in redacted_json and "[REDACTED]" in redacted_json

    http_port = 18080
    stop_ev = threading.Event()
    threading.Thread(
        target=honeypot._serve_tcp,
        args=("127.0.0.1", http_port, honeypot.handle_http_client, "Test HTTP", stop_ev),
        daemon=True,
    ).start()
    time.sleep(0.1)

    body = "username=admin&password=SuperSecret99"
    req = f"POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()
    with socket.create_connection(("127.0.0.1", http_port), timeout=2.0) as client:
        client.sendall(req)
        assert b"401 Unauthorized" in client.recv(1024)

    time.sleep(0.1)
    stop_ev.set()
    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert "SuperSecret99" not in alerts[0]["payload"] and "[REDACTED]" in alerts[0]["payload"]

@pytest.mark.scapy
def test_web_soc_session_login_simulation_separation_and_filtering(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(web, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", tmp_path / "admin_audit.jsonl")
    client = TestClient(web.app)
    # Unauthenticated root serves login form and never leaks SESSION_TOKEN
    unauth_home = client.get("/")
    assert unauth_home.status_code == 200
    assert web.SESSION_TOKEN not in unauth_home.text
    assert client.get("/api/alerts").status_code == 403

    # Authenticate with startup token to receive HttpOnly session cookie + CSRF token
    login_resp = client.post("/api/login", json={"token": web.SESSION_TOKEN})
    assert login_resp.status_code == 200
    auth_home = client.get("/")
    csrf = re.search(r'<meta name="sentinel-token" content="([^"]+)"', auth_home.text).group(1)
    headers = {"X-Sentinel-Token": csrf}

    resp = client.post("/api/simulate/dns_tunnel", headers=headers)
    assert resp.status_code == 200

    feed = client.get("/api/alerts?threat_type=DNS_TUNNEL", headers=headers).json()
    assert feed["total"] == 0
    assert feed["simulated_total"] == 1
    assert feed["alerts"][0]["simulated"] is True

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

    assert len(list(evidence_dir.glob("20*.pcap"))) == 3

def test_dashboard_html_uses_zero_innerhtml_and_safe_dom():
    import re

    html = Path("src/dashboard.html").read_text(encoding="utf-8")
    js = Path("src/static/dashboard.js").read_text(encoding="utf-8")

    assert "innerHTML" not in html
    assert "URLSearchParams" not in html
    assert "/static/dashboard.js" in html
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, flags=re.I)
    assert "innerHTML" not in js
    assert "textContent" in js

def test_cross_platform_and_ipv6_firewall_ownership_commands(monkeypatch):
    ufw_cmd = responder.build_firewall_command("93.184.216.5", rule_id="abcd1234", system_name="Linux")
    assert ufw_cmd == ["ufw", "deny", "from", "93.184.216.5", "comment", "SentinelNet:abcd1234"]

    win_cmd = responder.build_firewall_command("93.184.216.5", rule_id="abcd1234", system_name="Windows")
    assert win_cmd[0] == "netsh" and "name=SentinelNet_Block_93.184.216.5_abcd1234" in win_cmd

    monkeypatch.setattr(responder, "resolve_firewall_backend", lambda s=None: ("iptables", "iptables"))
    monkeypatch.setattr(responder.shutil, "which", lambda binary: f"/sbin/{binary}" if binary in ("iptables", "ip6tables") else None)
    v6_cmd = responder.build_firewall_command("2001:db8::99", rule_id="v6id", system_name="Linux")
    assert v6_cmd[0] == "ip6tables" and "SentinelNet:v6id" in v6_cmd

def test_firewall_ownership_dry_run_preservation_and_corrupted_state_recovery(tmp_path, monkeypatch):
    state_file = tmp_path / "firewall_state.json"
    monkeypatch.setattr(responder, "STATE_FILE", state_file)
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache(clear_state_file=True)
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: None)

    # Unowned IP cannot be unblocked
    assert responder.unblock_ip("93.184.216.50", dry_run=False).action == "NOT_OWNED"

    # Block with force=True remains idempotent
    r1 = responder.block_ip("93.184.216.51", dry_run=False, ttl_seconds=600)
    r2 = responder.block_ip("93.184.216.51", dry_run=False, force=True, ttl_seconds=600)
    assert r1.action == "BLOCKED" and r2.action == "ALREADY_BLOCKED"
    assert len(responder.get_active_blocks()) == 1

    # Dry-run unblock must preserve persisted state
    assert responder.unblock_ip("93.184.216.51", dry_run=True).action == "DRY_RUN_UNBLOCK"
    assert len(responder.get_active_blocks()) == 1

    # Corrupted state file must be backed up (never overwritten) and surviving OS rules recovered
    state_file.write_text("{corrupted-json", encoding="utf-8")
    responder.reset_blocked_cache(clear_state_file=False)
    monkeypatch.setattr(responder, "_discover_owned_os_rules", lambda: {"93.184.216.51": ("deadbeef", "iptables")})
    rec = responder.reconcile_persisted_blocks(path=state_file, dry_run=False)
    assert len(rec["corrupted_backups"]) == 1 and Path(rec["corrupted_backups"][0]).exists()
    assert rec["restored"] == ["93.184.216.51"]

def test_concurrent_firewall_cap_and_confidence_gating(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "STATE_FILE", tmp_path / "firewall_state.json")
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache(clear_state_file=True)
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: None)

    def _try_block(idx: int) -> str:
        return responder.block_ip(f"93.184.216.{idx}", dry_run=False, max_active_blocks=5).action

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_try_block, range(10, 22)))
    assert results.count("BLOCKED") == 5
    assert results.count("RATE_LIMITED") == 7

    # Confidence gate: empty honeypot probe and single DNS alert are held
    cli.reset_response_state()
    assert cli.evaluate_alert_response({"type": "HONEYPOT_HIT", "source_ip": "198.51.100.60", "payload": "<empty>"}, dry_run=True) == "CONFIDENCE_HOLD"
    assert cli.evaluate_alert_response({"type": "DNS_TUNNEL", "source_ip": "198.51.100.61"}, dry_run=True) == "CONFIDENCE_HOLD"

def test_web_soc_enforces_session_auth_cache_headers_and_negative_ttl(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", tmp_path / "admin_audit.jsonl")
    client = TestClient(web.app)
    r_alerts = client.get("/api/alerts")
    assert r_alerts.status_code == 403
    assert "no-store" in r_alerts.headers.get("cache-control", "")
    assert client.get("/api/report").status_code == 403
    assert client.get("/api/pcap/sample.pcap").status_code == 403

    with pytest.raises(ValueError):
        responder.block_ip("93.184.216.90", dry_run=True, ttl_seconds=-1)

    login = client.post("/api/login", json={"token": web.SESSION_TOKEN})
    assert login.status_code == 200
    csrf = re.search(r'<meta name="sentinel-token" content="([^"]+)"', client.get("/").text).group(1)
    bad_ttl = client.post("/api/block", json={"ip": "93.184.216.90", "ttl_seconds": -5}, headers={"X-Sentinel-Token": csrf})
    assert bad_ttl.status_code == 400

def _write_test_ed25519_keypair(tmp_path: Path) -> tuple[Path, Path]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.generate()
    priv_path = tmp_path / "intel_private.pem"
    pub_path = tmp_path / "intel_public.pem"
    priv_path.write_bytes(priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    pub_path.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return priv_path, pub_path


def test_threat_intel_schema_validation_and_ed25519_authenticity(tmp_path, monkeypatch):
    feed = tmp_path / "intel.json"
    priv_key, pub_key = _write_test_ed25519_keypair(tmp_path)
    monkeypatch.setattr(enrichment, "INTEL_FILE", feed)
    monkeypatch.setattr(enrichment, "INTEL_PUBKEY_FILE", pub_key)

    valid_bytes = b'{"feeds": [{"cidr": "93.184.216.0/24", "tag": "VERIFIED_BAD", "confidence": 0.95}]}'
    feed.write_bytes(valid_bytes)
    # Unsigned feed must be rejected by default
    enrichment.reset_intel_cache()
    assert enrichment.lookup_ip_tags("93.184.216.34", path=feed) == []

    # Signed feed loads cleanly; tampering invalidates it
    sig_file = enrichment.sign_feed_file(feed, key_path=priv_key)
    enrichment.reset_intel_cache()
    assert enrichment.lookup_ip_tags("93.184.216.34", path=feed) == ["VERIFIED_BAD"]

    sig_file.write_text("0" * 128 + "\n", encoding="utf-8")
    enrichment.reset_intel_cache()
    assert enrichment.lookup_ip_tags("93.184.216.34", path=feed) == []

def test_allowlist_atomic_validation_and_unavailable_backend(tmp_path, monkeypatch):
    al_file = tmp_path / "allowlist.json"
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", al_file)
    al_file.write_text('["93.184.216.10", "not-an-ip; rm -rf /"]', encoding="utf-8")
    assert responder.load_allowlist(al_file) == {"93.184.216.10"}

    updated = responder.update_allowlist_atomic({"93.184.216.11"}, path=al_file)
    assert updated == {"93.184.216.10", "93.184.216.11"}

    monkeypatch.setattr(responder, "resolve_firewall_backend", lambda s=None: (None, "None (Unavailable)"))
    assert responder.block_ip("93.184.216.30", dry_run=False).action == "UNAVAILABLE"

def test_arp_cannot_bypass_autoblock_via_intrusion_chain(monkeypatch):
    correlator.reset_correlator()
    cli.reset_response_state()
    assert correlator.record_tactic("192.168.1.1", "ARP_SPOOF") is None
    assert correlator.record_tactic("192.168.1.1", "HONEYPOT_HIT") is None

    # Even a forged chain containing ARP_SPOOF must be blocked from auto-response
    forged_chain = {"type": "INTRUSION_CHAIN", "source_ip": "192.168.1.1", "stages": ["ARP_SPOOF", "HONEYPOT_HIT"]}
    assert cli.evaluate_alert_response(forged_chain, dry_run=True) == "ARP_INVESTIGATE"

def test_cgnat_protection_and_os_rollback_on_state_write_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    monkeypatch.setattr(responder, "STATE_FILE", tmp_path / "firewall_state.json")
    responder.reset_blocked_cache(clear_state_file=True)

    assert responder.block_ip("100.64.0.1", dry_run=False).action == "SKIPPED"

    cmds = []
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: cmds.append(cmd))
    monkeypatch.setattr(responder, "_save_state_unlocked", lambda path=None: (_ for _ in ()).throw(OSError("disk full")))

    res = responder.block_ip("93.184.216.95", dry_run=False)
    assert res.action == "ERROR"
    fw_cmds = [c for c in cmds if c[0] in ("ufw", "iptables", "ip6tables", "netsh")]
    assert len(fw_cmds) == 2 and "delete" in " ".join(fw_cmds[1])
    assert responder.get_active_blocks() == []

def test_threat_intel_expiration_evaluated_dynamically(tmp_path, monkeypatch):
    feed = tmp_path / "intel.json"
    feed.write_text('{"feeds": [{"cidr": "93.184.216.0/24", "tag": "TEMP_BAD", "expires_at": 1500}]}', encoding="utf-8")
    priv_key, pub_key = _write_test_ed25519_keypair(tmp_path)
    monkeypatch.setattr(enrichment, "INTEL_FILE", feed)
    monkeypatch.setattr(enrichment, "INTEL_PUBKEY_FILE", pub_key)
    enrichment.sign_feed_file(feed, key_path=priv_key)
    enrichment.reset_intel_cache()

    assert enrichment.lookup_ip_tags("93.184.216.34", path=feed, now=1000.0) == ["TEMP_BAD"]
    assert enrichment.lookup_ip_tags("93.184.216.34", path=feed, now=2000.0) == []

def test_honeypot_get_probe_held_and_web_session_logout(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", tmp_path / "admin_audit.jsonl")
    cli.reset_response_state()
    assert cli.evaluate_alert_response({"type": "HONEYPOT_HIT", "source_ip": "93.184.216.70", "payload": "GET / HTTP/1.1"}, dry_run=True) == "CONFIDENCE_HOLD"
    assert cli.evaluate_alert_response({"type": "HONEYPOT_HIT", "source_ip": "93.184.216.71", "payload": "POST /login HTTP/1.1 | creds=password=[REDACTED]", "credential_attempt": True}, dry_run=True) == "DRY_RUN_BLOCK"

    client = TestClient(web.app)
    assert client.post("/api/logout").status_code == 403
    assert client.post("/api/login", json={"token": web.SESSION_TOKEN}).status_code == 200
    assert client.post("/api/logout").status_code == 403
    csrf = re.search(r'<meta name="sentinel-token" content="([^"]+)"', client.get("/").text).group(1)
    assert client.post("/api/logout", headers={"X-Sentinel-Token": csrf}).status_code == 200
    assert client.get("/api/alerts").status_code == 403

def test_unverified_spoofable_chain_and_non_credential_http_post_are_held():
    correlator.reset_correlator()
    cli.reset_response_state()

    # Stateless DNS + SYN scan without TCP handshake cannot auto-block via chain
    assert correlator.record_tactic("93.184.216.120", "DNS_TUNNEL", verified_source=False) is None
    chain = correlator.record_tactic("93.184.216.120", "PORT_SCAN", verified_source=False)
    assert chain is not None and chain["verified_source"] is False
    assert cli.evaluate_alert_response(chain, dry_run=True) == "UNVERIFIED_CHAIN"

    # Non-credential HTTP POST must not be treated as a credential attempt
    sanitized, has_creds = honeypot.inspect_and_sanitize_http_body('{"ping": 1}', "application/json")
    assert has_creds is False
    assert cli.evaluate_alert_response({"type": "HONEYPOT_HIT", "source_ip": "93.184.216.121", "payload": f"POST /health HTTP/1.1 | body={sanitized}", "credential_attempt": has_creds}, dry_run=True) == "CONFIDENCE_HOLD"

    # Actual credential submission sets credential_attempt=True and qualifies
    _, has_login_creds = honeypot.inspect_and_sanitize_http_body('{"username": "admin", "password": "pw"}', "application/json")
    assert has_login_creds is True
    assert cli.evaluate_alert_response({"type": "HONEYPOT_HIT", "source_ip": "93.184.216.122", "credential_attempt": True}, dry_run=True) == "DRY_RUN_BLOCK"

@pytest.mark.scapy
def test_pcap_minimizes_l7_payload_and_manifest_detects_tampering(tmp_path, monkeypatch):
    from scapy.all import Raw
    from scapy.layers.http import HTTP, HTTPRequest

    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    detector.packet_ring_buffer.clear()

    # IPv4 Raw HTTP credentials + Authorization header
    pkt_raw = IP(src="93.184.216.150", dst="10.0.0.1") / TCP(dport=80, flags="PA") / Raw(
        load=b"POST /login HTTP/1.1\r\nAuthorization: Bearer SecretToken123\r\n\r\nuser=admin&password=MyPassword99"
    )
    # Non-Raw decoded Scapy HTTP layer
    pkt_http = IP(src="93.184.216.150", dst="10.0.0.1") / TCP(dport=80, flags="PA") / HTTP() / HTTPRequest(
        Path=b"/api/secret?api_key=TopSecretKey", Authorization=b"Basic YWRtaW46cGFzcw=="
    )
    # DNS query layer above UDP
    pkt_dns = IP(src="93.184.216.150", dst="8.8.8.8") / UDP(dport=53) / DNS(
        rd=1, qd=DNSQR(qname="sensitive-internal-host.corp.local")
    )
    # IPv6 TCP payload
    pkt_v6 = IPv6(src="2001:db8::150", dst="2001:db8::1") / TCP(dport=443, flags="PA") / Raw(
        load=b"SessionCookie=SuperSecretIPv6Cookie"
    )

    detector.packet_ring_buffer.extend([pkt_raw, pkt_http, pkt_dns, pkt_v6])

    saved = detector.save_pcap_evidence("PORT_SCAN", "93.184.216.150")
    assert saved is not None
    raw_bytes = Path(saved).read_bytes()
    for secret in (b"SecretToken123", b"MyPassword99", b"TopSecretKey", b"YWRtaW46cGFzcw==", b"sensitive-internal-host"):
        assert secret not in raw_bytes
    assert b"[REDACTED_L7_PAYLOAD]" in raw_bytes

    saved_v6 = detector.save_pcap_evidence("PORT_SCAN", "2001:db8::150")
    assert saved_v6 is not None
    assert b"SuperSecretIPv6Cookie" not in Path(saved_v6).read_bytes()

    ok, msg = detector.verify_evidence_manifest(evidence_dir)
    assert ok is True and msg == "verified"

    # Tampering with the PCAP file must fail manifest HMAC/hash verification
    Path(saved).write_bytes(b"tampered")
    ok2, _ = detector.verify_evidence_manifest(evidence_dir)
    assert ok2 is False

def test_encrypted_ed25519_private_key_signing(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.generate()
    priv_path = tmp_path / "enc_priv.pem"
    pub_path = tmp_path / "enc_pub.pem"
    passphrase = b"CorrectHorseBatteryStaple!"

    priv_path.write_bytes(priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    ))
    pub_path.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    feed = tmp_path / "intel.json"
    feed.write_bytes(b'{"feeds": [{"cidr": "93.184.216.0/24", "tag": "ENC_KEY_BAD", "confidence": 0.95}]}')
    monkeypatch.setattr(enrichment, "INTEL_FILE", feed)
    monkeypatch.setattr(enrichment, "INTEL_PUBKEY_FILE", pub_path)

    enrichment.sign_feed_file(feed, key_path=priv_path, password=passphrase)
    enrichment.reset_intel_cache()
    assert enrichment.lookup_ip_tags("93.184.216.34", path=feed) == ["ENC_KEY_BAD"]

def test_spoofed_syn_scan_cannot_trigger_autoblock_without_verification():
    cli.reset_response_state()
    scan_alert = {"type": "PORT_SCAN", "source_ip": "8.8.4.4", "unique_ports_count": 12}
    assert cli.evaluate_alert_response(scan_alert, dry_run=True, now=100.0) == "CONFIDENCE_HOLD"
    assert cli.evaluate_alert_response(scan_alert, dry_run=True, now=120.0) == "UNVERIFIED_SCAN_HOLD"

    verified_scan = {"type": "PORT_SCAN", "source_ip": "93.184.216.88", "verified_source": True}
    assert cli.evaluate_alert_response(verified_scan, dry_run=True, now=100.0) == "CONFIDENCE_HOLD"
    assert cli.evaluate_alert_response(verified_scan, dry_run=True, now=120.0) == "DRY_RUN_BLOCK"

@pytest.mark.scapy
def test_manifest_chain_remains_valid_after_pcap_retention_pruning(tmp_path, monkeypatch):
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    monkeypatch.setattr(detector, "MAX_PCAP_FILES", 2)
    detector.packet_ring_buffer.clear()

    for i in range(4):
        detector.packet_ring_buffer.append(IP(src=f"198.51.100.{200 + i}", dst="10.0.0.1") / TCP(dport=80, flags="S"))
        detector.save_pcap_evidence("PORT_SCAN", f"198.51.100.{200 + i}")
        time.sleep(0.01)

    assert len(list(evidence_dir.glob("20*.pcap"))) == 2
    ok, msg = detector.verify_evidence_manifest(evidence_dir)
    assert ok is True and msg == "verified"

def test_firewall_backend_persists_across_backend_changes(tmp_path, monkeypatch):
    state_file = tmp_path / "firewall_state.json"
    monkeypatch.setattr(responder, "STATE_FILE", state_file)
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache(clear_state_file=True)

    executed: list[list[str]] = []
    monkeypatch.setattr(responder.subprocess, "run", lambda cmd, **kw: executed.append(cmd))
    monkeypatch.setattr(responder.shutil, "which", lambda b: f"/sbin/{b}" if b in ("iptables", "ufw") else None)

    monkeypatch.setattr(responder, "resolve_firewall_backend", lambda s=None: ("iptables", "iptables"))
    assert responder.block_ip("93.184.216.210", dry_run=False, ttl_seconds=600).action == "BLOCKED"
    assert executed[-1][0] == "iptables"

    monkeypatch.setattr(responder, "resolve_firewall_backend", lambda s=None: ("ufw", "UFW (Active)"))
    assert responder.unblock_ip("93.184.216.210", dry_run=False).action == "UNBLOCKED"
    assert executed[-1][0] == "iptables"

@pytest.mark.scapy
def test_dns_tunnel_alert_redacts_high_entropy_label_by_default(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    monkeypatch.setattr(detector, "RAW_DNS_LOGGING", False)
    detector.last_alerted.clear()

    secret_sub = "a9f8d7c6b5e43210fedcba9876543210x9y8z7w6v5u4"
    pkt = IP(src="10.0.0.77", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=f"{secret_sub}.evil-c2.org"))
    detector.analyze_packet(pkt)

    alerts = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(alerts) == 1
    assert secret_sub not in alerts[0]["query"]
    assert "[REDACTED:" in alerts[0]["query"] and alerts[0]["query"].endswith(".evil-c2.org")

def test_web_soc_reads_all_rotated_logs_and_sets_csp_headers(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(web, "LOG_FILE", log_file)
    for idx in (3, 2, 1):
        Path(f"{log_file}.{idx}").write_text(
            json.dumps({"timestamp": f"2026-12-18T00:0{4-idx}:00Z", "type": "PORT_SCAN", "source_ip": f"198.51.100.{idx}"}) + "\n",
            encoding="utf-8",
        )
    log_file.write_text(
        json.dumps({"timestamp": "2026-12-18T00:04:00Z", "type": "PORT_SCAN", "source_ip": "198.51.100.4"}) + "\n",
        encoding="utf-8",
    )

    alerts, corrupted = web.read_alerts(limit=10)
    assert corrupted == 0
    assert [a["source_ip"] for a in alerts] == ["198.51.100.4", "198.51.100.1", "198.51.100.2", "198.51.100.3"]

    resp = TestClient(web.app).get("/")
    assert "frame-ancestors 'none'" in resp.headers.get("content-security-policy", "")
    assert resp.headers.get("x-frame-options") == "DENY"

def test_mixed_trust_intrusion_chain_and_sticky_verification_prevented():
    correlator.reset_correlator()
    cli.reset_response_state()

    # Verified honeypot hit + unverified SYN scan from same IP must NOT produce a verified chain
    assert correlator.record_tactic("93.184.216.130", "HONEYPOT_HIT", now=100.0, verified_source=True, dst_ip="10.0.0.5") is None
    chain = correlator.record_tactic("93.184.216.130", "PORT_SCAN", now=110.0, verified_source=False, dst_ip="10.0.0.5")
    assert chain is not None and chain["verified_source"] is False
    assert cli.evaluate_alert_response(chain, dry_run=True, now=110.0) == "UNVERIFIED_CHAIN"

    # Later unverified HONEYPOT_HIT must not inherit prior verified=True
    correlator.reset_correlator()
    assert correlator.record_tactic("93.184.216.131", "HONEYPOT_HIT", now=100.0, verified_source=True, dst_ip="10.0.0.5") is None
    assert correlator.record_tactic("93.184.216.131", "HONEYPOT_HIT", now=105.0, verified_source=False, dst_ip="10.0.0.5") is None
    chain2 = correlator.record_tactic("93.184.216.131", "PORT_SCAN", now=110.0, verified_source=True, dst_ip="10.0.0.5")
    assert chain2 is not None and chain2["verified_source"] is False

@pytest.mark.scapy
def test_port_scan_is_bound_per_destination_ip(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(detector, "LOG_FILE", log_file)
    detector.reset_port_history()

    # 12 probes spread across 12 distinct destinations (1 port each) must NOT alert as a port scan
    for idx in range(12):
        pkt = IP(src="93.184.216.140", dst=f"10.0.1.{idx + 1}") / TCP(dport=8000 + idx, flags="S")
        detector.analyze_packet(pkt)
    assert not log_file.exists() or log_file.read_text(encoding="utf-8").strip() == ""

def test_allowlist_corruption_fails_closed_and_missing_state_recovers_backend(tmp_path, monkeypatch):
    al_file = tmp_path / "allowlist.json"
    state_file = tmp_path / "firewall_state.json"
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", al_file)
    monkeypatch.setattr(responder, "STATE_FILE", state_file)
    responder.reset_blocked_cache(clear_state_file=True)

    # Corrupted allowlist must fail closed (block refused with ERROR)
    al_file.write_text("{corrupt-allowlist", encoding="utf-8")
    res = responder.block_ip("93.184.216.145", dry_run=True)
    assert res.action == "SKIPPED" and "Corrupted" in res.reason

    # Missing state file still recovers live OS firewall rules with their backend
    al_file.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(responder, "_discover_owned_os_rules", lambda: {"93.184.216.146": ("cafebabe", "iptables")})
    rec = responder.reconcile_persisted_blocks(path=state_file, dry_run=False)
    assert rec["restored"] == ["93.184.216.146"]
    saved = json.loads(state_file.read_text(encoding="utf-8"))
    assert saved["blocks"]["93.184.216.146"]["backend"] == "iptables"

def test_failed_rollback_retains_orphaned_recovery_record(tmp_path, monkeypatch):
    state_file = tmp_path / "firewall_state.json"
    monkeypatch.setattr(responder, "STATE_FILE", state_file)
    monkeypatch.setattr(responder, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    responder.reset_blocked_cache(clear_state_file=True)

    class _FakeProc:
        def __init__(self, rc):
            self.returncode = rc

    def _fake_run(cmd, **kw):
        # First call applies rule (rc=0); rollback delete fails (rc=1)
        return _FakeProc(1 if ("delete" in cmd or "-D" in cmd) else 0)

    monkeypatch.setattr(responder.subprocess, "run", _fake_run)
    monkeypatch.setattr(responder, "_save_state_unlocked", lambda path=None: (_ for _ in ()).throw(OSError("disk full")))

    res = responder.block_ip("93.184.216.149", dry_run=False)
    assert res.action == "ORPHANED_RULE"
    assert any(b["ip"] == "93.184.216.149" for b in responder.get_active_blocks())

def test_honeypot_ssh_banner_and_empty_telnet_credentials(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(honeypot, "LOG_FILE", log_file)

    ssh_port, telnet_port = 12229, 12329
    stop_ev = threading.Event()
    ssh_ready, tel_ready = threading.Event(), threading.Event()
    threading.Thread(
        target=honeypot._serve_tcp,
        args=("127.0.0.1", ssh_port, honeypot.handle_ssh_client, "Test SSH", stop_ev, ssh_ready),
        daemon=True,
    ).start()
    threading.Thread(
        target=honeypot._serve_tcp,
        args=("127.0.0.1", telnet_port, honeypot.handle_telnet_client, "Test Telnet", stop_ev, tel_ready),
        daemon=True,
    ).start()
    ssh_ready.wait(timeout=2.0)
    tel_ready.wait(timeout=2.0)

    with socket.create_connection(("127.0.0.1", ssh_port), timeout=2.0) as s:
        s.recv(1024)
        s.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")

    with socket.create_connection(("127.0.0.1", telnet_port), timeout=2.0) as t:
        t.recv(1024)
        t.sendall(b"\r\n")
        t.recv(1024)
        t.sendall(b"\r\n")

    time.sleep(0.15)
    stop_ev.set()
    alerts = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    ssh_alert = next(a for a in alerts if a["service"] == "fake-ssh")
    tel_alert = next(a for a in alerts if a["service"] == "fake-telnet")
    assert ssh_alert["payload"] == "SSH-2.0-OpenSSH_9.6"
    assert tel_alert["credential_attempt"] is False

def test_threat_intel_aggregates_highest_confidence_and_enforces_size_limit(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.generate()
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    priv_path.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pub_path.write_bytes(priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    feed = tmp_path / "intel.json"
    monkeypatch.setattr(enrichment, "INTEL_FILE", feed)
    monkeypatch.setattr(enrichment, "INTEL_PUBKEY_FILE", pub_path)

    # Lower-confidence broad CIDR followed by higher-confidence specific CIDR with same tag
    payload = {
        "feeds": [
            {"cidr": "93.184.0.0/16", "tag": "BOTNET", "confidence": 0.55},
            {"cidr": "93.184.216.0/24", "tag": "BOTNET", "confidence": 0.96},
        ]
    }
    feed.write_text(json.dumps(payload), encoding="utf-8")
    enrichment.sign_feed_file(feed, key_path=priv_path)
    enrichment.reset_intel_cache()

    matches = enrichment.lookup_ip_matches("93.184.216.44", path=feed)
    assert len(matches) == 1 and matches[0]["confidence"] == 0.96

    # Oversized feed must be rejected cleanly
    monkeypatch.setattr(enrichment, "MAX_INTEL_FILE_BYTES", 32)
    enrichment.reset_intel_cache()
    assert enrichment.lookup_ip_matches("93.184.216.44", path=feed) == []

@pytest.mark.scapy
def test_ring_buffer_minimizes_packets_in_memory_and_reports_evidence_health(tmp_path, monkeypatch):
    from scapy.all import Raw
    evidence_dir = tmp_path / "evidence"
    monkeypatch.setattr(detector, "EVIDENCE_DIR", evidence_dir)
    detector.packet_ring_buffer.clear()

    assert detector.get_evidence_health(evidence_dir)["status"] == "EMPTY"

    pkt = IP(src="93.184.216.175", dst="10.0.0.1") / TCP(dport=80, flags="PA") / Raw(load=b"Authorization: Bearer InMemorySecret99")
    detector.analyze_packet(pkt)
    assert len(detector.packet_ring_buffer) == 1
    assert b"InMemorySecret99" not in bytes(detector.packet_ring_buffer[0])

    detector.save_pcap_evidence("PORT_SCAN", "93.184.216.175")
    health = detector.get_evidence_health(evidence_dir)
    assert health["status"] == "VERIFIED" and health["verified"] is True

def test_admin_audit_trail_persists_across_alert_clearing(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    audit_file = tmp_path / "admin_audit.jsonl"
    monkeypatch.setattr(web, "LOG_FILE", log_file)
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", audit_file)
    log_file.write_text('{"type":"PORT_SCAN","source_ip":"93.184.216.1"}\n', encoding="utf-8")

    client = TestClient(web.app)
    assert client.post("/api/login", json={"token": web.SESSION_TOKEN}).status_code == 200
    csrf = re.search(r'<meta name="sentinel-token" content="([^"]+)"', client.get("/").text).group(1)
    headers = {"X-Sentinel-Token": csrf}

    assert client.post("/api/alerts/clear", headers=headers).status_code == 200
    assert log_file.read_text(encoding="utf-8") == ""

    audit_entries = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    actions = [e["action"] for e in audit_entries]
    assert "LOGIN" in actions and "ALERTS_CLEAR" in actions
    assert client.get("/api/evidence/health", headers=headers).status_code == 200

def test_startup_preflight_validation_and_unified_service_health():
    # Reject invalid IP, out-of-range ports, and port collisions
    errs_ip = cli.validate_startup_config("not-an-ip", 2222)
    assert any("Invalid --honeypot-host" in e for e in errs_ip)

    errs_collision = cli.validate_startup_config("127.0.0.1", 8080)
    assert any("collision" in e for e in errs_collision)

    errs_web = cli.validate_startup_config("127.0.0.1", 8000, web_enabled=True, web_port=8000)
    assert any("collision" in e for e in errs_web)

    assert cli.validate_startup_config("127.0.0.1", 2222, web_enabled=True) == []

    health = cli.get_system_health()
    for section in ("sniffer", "honeypots", "firewall", "threat_intel", "evidence"):
        assert section in health

def test_honeypot_strict_startup_reports_port_collision():
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 19222))
    blocker.listen(1)
    stop_ev = threading.Event()
    try:
        with pytest.raises(RuntimeError, match="failed to start"):
            honeypot.start_all_honeypots(
                host="127.0.0.1",
                ssh_port=19222,
                http_port=19880,
                telnet_port=19323,
                stop_event=stop_ev,
                strict=True,
            )
    finally:
        stop_ev.set()
        honeypot.stop_all_honeypots()
        blocker.close()

def test_manifest_key_rejects_invalid_length(tmp_path):
    evidence_dir = tmp_path / "evidence"
    key_file = tmp_path / ".manifest_key"
    key_file.write_bytes(b"too-short")

    with pytest.raises(RuntimeError, match="exactly 32 bytes"):
        detector._get_manifest_key(evidence_dir)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission test")
def test_manifest_key_rejects_permissive_permissions(tmp_path):
    evidence_dir = tmp_path / "evidence"
    key_file = tmp_path / ".manifest_key"
    key_file.write_bytes(b"K" * 32)
    key_file.chmod(0o644)

    with pytest.raises(RuntimeError, match="permissions are too permissive"):
        detector._get_manifest_key(evidence_dir)


def test_manifest_key_rejects_symlink(tmp_path):
    evidence_dir = tmp_path / "evidence"
    key_file = tmp_path / ".manifest_key"
    target = tmp_path / "external_key"
    target.write_bytes(b"K" * 32)

    try:
        key_file.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are unavailable")

    with pytest.raises(RuntimeError, match="not a symlink"):
        detector._get_manifest_key(evidence_dir)


def test_existing_manifest_with_missing_key_fails_closed(tmp_path):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()

    detector._append_manifest_record(
        {"timestamp": "t1", "event": "TEST"}, evidence_dir
    )

    manifest = evidence_dir / "manifest.jsonl"
    key_file = tmp_path / ".manifest_key"
    assert manifest.exists()
    assert key_file.exists()

    key_file.unlink()

    ok, detail = detector.verify_evidence_manifest(evidence_dir)

    assert ok is False
    assert "key is missing" in detail.lower()
    assert not key_file.exists()



def test_manifest_rejects_pcap_symlink(tmp_path):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()

    pcap = evidence_dir / "capture.pcap"
    pcap.write_bytes(b"legitimate capture")
    detector._append_manifest_record(
        {
            "timestamp": "t1",
            "event": "PCAP_CAPTURED",
            "filename": pcap.name,
            "sha256": __import__("hashlib").sha256(pcap.read_bytes()).hexdigest(),
        },
        evidence_dir,
    )

    outside_file = tmp_path / "outside.pcap"
    outside_file.write_bytes(pcap.read_bytes())
    pcap.unlink()

    try:
        pcap.symlink_to(outside_file)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are unavailable")

    ok, detail = detector.verify_evidence_manifest(evidence_dir)

    assert ok is False
    assert "symlink" in detail.lower()


def test_manifest_append_refuses_corrupt_existing_chain(tmp_path):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    detector._append_manifest_record({"timestamp": "t1", "event": "TEST"}, evidence_dir)
    manifest = evidence_dir / "manifest.jsonl"
    record = json.loads(manifest.read_text(encoding="utf-8").splitlines()[0])
    record["event"] = "TAMPERED"
    manifest.write_text(json.dumps(record) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Refusing to append"):
        detector._append_manifest_record({"timestamp": "t2", "event": "SHOULD_NOT_APPEND"}, evidence_dir)
    assert len(manifest.read_text(encoding="utf-8").splitlines()) == 1

def test_admin_audit_chain_verifies_and_detects_tampering(tmp_path, monkeypatch):
    audit_file = tmp_path / "admin_audit.jsonl"
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", audit_file)

    web._record_admin_audit("LOGIN", client_ip="127.0.0.1", outcome="authenticated")
    web._record_admin_audit("BLOCK_IP", client_ip="127.0.0.1", target="93.184.216.10", outcome="ok")
    web._record_admin_audit("LOGOUT", client_ip="127.0.0.1", outcome="ok")

    ok, detail = web.verify_admin_audit_chain(audit_file)
    assert ok is True, detail
    assert "3 entries" in detail

    lines = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3

    # 1. Tamper with a recorded field without recomputing entry_hash
    tampered_payload = lines.copy()
    rec1 = json.loads(tampered_payload[1])
    rec1["target"] = "198.51.100.99"
    tampered_payload[1] = json.dumps(rec1)
    payload_file = tmp_path / "tampered_payload.jsonl"
    payload_file.write_text("\n".join(tampered_payload) + "\n", encoding="utf-8")
    ok, detail = web.verify_admin_audit_chain(payload_file)
    assert ok is False
    assert "hash mismatch" in detail

    # 2. Break the prev_hash chain link
    broken_link = lines.copy()
    rec2 = json.loads(broken_link[2])
    rec2["prev_hash"] = "0" * 64
    broken_link[2] = json.dumps(rec2)
    link_file = tmp_path / "broken_link.jsonl"
    link_file.write_text("\n".join(broken_link) + "\n", encoding="utf-8")
    ok, detail = web.verify_admin_audit_chain(link_file)
    assert ok is False
    assert "broken prev_hash link" in detail

    # 3. Corrupt JSON tail
    corrupt_file = tmp_path / "corrupt_tail.jsonl"
    corrupt_file.write_text(lines[0] + "\n{not-json\n", encoding="utf-8")
    ok, detail = web.verify_admin_audit_chain(corrupt_file)
    assert ok is False
    assert "corrupt json" in detail


def test_admin_audit_hmac_mode_and_metadata_tampering(tmp_path, monkeypatch):
    audit_file = tmp_path / "admin_audit_hmac.jsonl"
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", audit_file)
    key = b"k" * 32
    import base64
    monkeypatch.setenv("AUDIT_HMAC_KEYS", "active:" + base64.b64encode(key).decode("ascii") + ",other:" + base64.b64encode(b"z" * 32).decode("ascii"))
    monkeypatch.setenv("AUDIT_HMAC_ACTIVE_KEY_ID", "active")
    monkeypatch.setenv("AUDIT_CHAIN_STRICT_KEYED", "true")

    web._record_admin_audit("POLICY_CHANGE", client_ip="127.0.0.1", outcome="ok")
    ok, detail = web.verify_admin_audit_chain(audit_file)
    assert ok, detail
    record = json.loads(audit_file.read_text(encoding="utf-8").splitlines()[0])
    assert record["chain_mode"] == "hmac-sha256"
    assert record["key_id"] == "active"

    record["key_id"] = "other"
    tampered = tmp_path / "tampered_key_id.jsonl"
    tampered.write_text(json.dumps(record) + "\n", encoding="utf-8")
    ok, detail = web.verify_admin_audit_chain(tampered)
    assert not ok
    assert "hash mismatch" in detail



def test_admin_audit_rejects_hmac_to_sha256_downgrade(tmp_path, monkeypatch):
    audit_file = tmp_path / "admin_audit_downgrade.jsonl"
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", audit_file)

    import base64
    key = b"k" * 32
    monkeypatch.setenv(
        "AUDIT_HMAC_KEYS",
        "active:" + base64.b64encode(key).decode("ascii"),
    )
    monkeypatch.setenv("AUDIT_HMAC_ACTIVE_KEY_ID", "active")
    monkeypatch.setenv("AUDIT_CHAIN_STRICT_KEYED", "false")

    web._record_admin_audit("KEYED_EVENT")
    keyed = json.loads(audit_file.read_text(encoding="utf-8").splitlines()[0])

    legacy = {
        "timestamp": "2026-12-21T00:00:00+00:00",
        "action": "UNKEYED_EVENT",
        "client_ip": "local",
        "target": "",
        "outcome": "ok",
        "prev_hash": keyed["entry_hash"],
    }
    legacy["entry_hash"] = web._compute_audit_entry_hash(
        {k: v for k, v in legacy.items() if k != "entry_hash"},
        legacy["prev_hash"],
    )

    with audit_file.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(legacy, sort_keys=True) + "\n")

    ok, detail = web.verify_admin_audit_chain(audit_file)
    assert ok is False
    assert "downgrade" in detail.lower()


def test_admin_audit_writer_refuses_hmac_to_legacy_fallback(tmp_path, monkeypatch):
    audit_file = tmp_path / "admin_audit_no_downgrade.jsonl"
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", audit_file)

    import base64
    key = b"k" * 32
    monkeypatch.setenv(
        "AUDIT_HMAC_KEYS",
        "active:" + base64.b64encode(key).decode("ascii"),
    )
    monkeypatch.setenv("AUDIT_HMAC_ACTIVE_KEY_ID", "active")
    monkeypatch.setenv("AUDIT_CHAIN_STRICT_KEYED", "false")

    web._record_admin_audit("KEYED_EVENT")

    monkeypatch.setenv("AUDIT_HMAC_ACTIVE_KEY_ID", "")

    with pytest.raises(RuntimeError, match="downgrade"):
        web._record_admin_audit("SHOULD_NOT_APPEND")

    records = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(records) == 1

def test_admin_audit_append_refuses_corrupt_existing_chain(tmp_path, monkeypatch):
    audit_file = tmp_path / "admin_audit_corrupt.jsonl"
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", audit_file)
    audit_file.write_text('{"not":"a valid chain"}\n', encoding="utf-8")
    with pytest.raises(RuntimeError, match="Refusing to append"):
        web._record_admin_audit("SHOULD_NOT_APPEND")
    assert len(audit_file.read_text(encoding="utf-8").splitlines()) == 1


def test_alerts_and_report_pagination_bounds(tmp_path, monkeypatch):
    log_file = tmp_path / "alerts.jsonl"
    audit_file = tmp_path / "admin_audit.jsonl"
    monkeypatch.setattr(web, "LOG_FILE", log_file)
    monkeypatch.setattr(web, "ADMIN_AUDIT_FILE", audit_file)

    records = [
        {"type": "PORT_SCAN", "source_ip": f"93.184.216.{i}", "simulated": False}
        for i in range(1, 6)
    ] + [
        {"type": "DNS_TUNNEL", "source_ip": "198.51.100.10", "simulated": True},
        {"type": "DNS_TUNNEL", "source_ip": "198.51.100.11", "simulated": True},
    ]
    log_file.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    client = TestClient(web.app)
    login = client.post("/api/login", json={"token": web.SESSION_TOKEN})
    assert login.status_code == 200
    csrf = login.json().get("csrf_token") or login.json().get("csrf")
    headers = {"X-Sentinel-Token": csrf} if csrf else {}

    # /api/alerts bounded page + metadata
    page = client.get("/api/alerts?limit=2&offset=1", headers=headers)
    assert page.status_code == 200
    body = page.json()
    assert body["total_matching"] == 7
    assert body["offset"] == 1
    assert body["limit"] == 2
    assert body["has_more"] is True
    assert len(body["alerts"]) == 2

    # Offset past end returns empty slice and has_more=False
    past = client.get("/api/alerts?limit=2&offset=50", headers=headers)
    assert past.status_code == 200
    assert past.json()["alerts"] == []
    assert past.json()["has_more"] is False

    # /api/report bounded slices while preserving full counts
    report = client.get("/api/report?limit=2&offset=0", headers=headers)
    assert report.status_code == 200
    rep = report.json()
    assert rep["production_alert_count"] == 5
    assert rep["simulated_alert_count"] == 2
    assert rep["total_matching"] == 7
    assert len(rep["incidents"]) == 2
    assert len(rep["simulations"]) == 2
    assert rep["has_more"] is True

    # Out-of-range query parameters fail closed with 422
    for bad_qs in ("limit=0", "limit=1001", "limit=5000", "offset=-1"):
        assert client.get(f"/api/alerts?{bad_qs}", headers=headers).status_code == 422
        assert client.get(f"/api/report?{bad_qs}", headers=headers).status_code == 422


def test_dashboard_html_has_no_inline_event_handlers():
    import re
    from pathlib import Path

    html_path = Path(__file__).resolve().parent.parent / "src" / "dashboard.html"
    content = html_path.read_text(encoding="utf-8")

    pattern = re.compile(
        r"""(?is)<\s*[a-z0-9:-]+[^>]*\bon(?:click|change|submit|load|error|input|keydown|keyup|mouseover|focus|blur)\s*=""",
    )
    matches = pattern.findall(content)
    assert not matches, f"Found inline event handler(s) in src/dashboard.html: {matches}"
