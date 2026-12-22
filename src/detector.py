from src.chain_lock import chain_exclusive_lock
import hashlib
import hmac
import json
import logging
import math
import stat
import os
import re
import secrets
import threading
import time
from collections import Counter, OrderedDict, defaultdict, deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from src import correlator, enrichment

try:
    from scapy.all import AsyncSniffer, get_if_list, sniff, wrpcap, ARP, DNS, DNSQR, Ether, IP, IPv6, Raw, TCP, UDP
except ImportError:
    get_if_list = sniff = wrpcap = ARP = DNS = DNSQR = Ether = IP = IPv6 = Raw = TCP = None

LOG_FILE = Path("logs/alerts.jsonl")
EVIDENCE_DIR = Path("logs/evidence")
SCAN_THRESHOLD = 10
WINDOW_SECONDS = 5.0
COOLDOWN_SECONDS = 15.0
DNS_MIN_LEN = 20
DNS_ENTROPY_LIMIT = 3.7
MAX_PCAP_FILES = 100
MAX_PCAP_BYTES = 50 * 1024 * 1024
MAX_TRACKED_IPS = 5000
MAX_EVENTS_PER_IP = 128
EVIDENCE_PACKET_WINDOW = 60
ARP_TTL_SECONDS = 1800.0
STRIP_PCAP_PAYLOADS = True
RAW_DNS_LOGGING = False

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_STATE_LOCK = threading.Lock()
_EVIDENCE_LOCK = threading.Lock()

port_history: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
last_alerted: OrderedDict[tuple[str, str], float] = OrderedDict()
# Maps ip -> {"mac": str, "status": "OBSERVED" | "TRUSTED" | "SPOOF_SUSPECT"}
arp_table: dict[str, dict[str, str]] = {}
packet_ring_buffer: deque = deque(maxlen=500)
SNIFFER_STATUS: dict[str, str] = {"state": "STOPPED", "detail": ""}

def sanitize_untrusted(text: object, max_len: int = 256) -> str:
    cleaned = _CTRL_CHARS_RE.sub("", str(text or ""))
    return cleaned[:max_len]

def reset_port_history(ip_str: str | None = None) -> None:
    with _STATE_LOCK:
        if ip_str:
            for key in [k for k in port_history if k[0] == ip_str]:
                port_history.pop(key, None)
            for key in [k for k in last_alerted if k[0] == "PORT_SCAN" and k[1].startswith(f"{ip_str}->")]:
                last_alerted.pop(key, None)
        else:
            port_history.clear()
            last_alerted.clear()

def clear_cooldown(alert_type: str, ip_str: str) -> None:
    with _STATE_LOCK:
        last_alerted.pop((alert_type, ip_str), None)

def seed_trusted_arp(ip_str: str, mac_str: str) -> None:
    safe_ip = sanitize_untrusted(ip_str, 45)
    safe_mac = sanitize_untrusted(mac_str, 32).lower()

    with _STATE_LOCK:
        # Permit updates, but reject new trusted entries at capacity.
        if safe_ip not in arp_table and len(arp_table) >= MAX_TRACKED_IPS:
            return

        arp_table[safe_ip] = {
            "mac": safe_mac,
            "status": "TRUSTED",
        }

def get_arp_snapshot() -> dict[str, dict[str, str]]:
    with _STATE_LOCK:
        return {ip: dict(meta) for ip, meta in arp_table.items()}

def _get_alert_logger() -> logging.Logger:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("sentinelnet.alerts")
    if logger.handlers and getattr(logger.handlers[0], "baseFilename", "") != str(LOG_FILE.resolve()):
        for h in list(logger.handlers):
            logger.removeHandler(h)
            h.close()
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = RotatingFileHandler(
            LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    if LOG_FILE.exists():
        try:
            os.chmod(LOG_FILE, 0o600)
        except OSError:
            pass
    return logger

def should_alert(alert_type: str, src_ip: str, now: float | None = None) -> bool:
    """Rate-limit alerts without evicting active cooldown state."""
    ts = time.monotonic() if now is None else now
    key = (alert_type, src_ip)
    with _STATE_LOCK:
        prev = last_alerted.get(key)
        if prev is not None and (ts - prev) <= COOLDOWN_SECONDS:
            return False

        # Expire stale cooldowns before considering a new allocation.
        expired = [
            tracked_key
            for tracked_key, last_seen in last_alerted.items()
            if (ts - last_seen) > COOLDOWN_SECONDS
        ]
        for tracked_key in expired:
            last_alerted.pop(tracked_key, None)

        # Preserve active cooldowns; suppress new alerts at capacity.
        if key not in last_alerted and len(last_alerted) >= MAX_TRACKED_IPS:
            return False

        last_alerted[key] = ts
    return True

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())

def _extract_ip_endpoints(pkt) -> tuple[str | None, str | None]:
    if IP is not None and pkt.haslayer(IP):
        return str(pkt[IP].src), str(pkt[IP].dst)
    if IPv6 is not None and pkt.haslayer(IPv6):
        return str(pkt[IPv6].src), str(pkt[IPv6].dst)
    return None, None

def _minimize_packet_for_evidence(pkt):
    """Return a payload-minimized packet, or None if redaction cannot be guaranteed."""
    if not STRIP_PCAP_PAYLOADS or Raw is None:
        return None

    try:
        clone = pkt.copy()

        for transport in (TCP, UDP):
            if transport is not None and clone.haslayer(transport):
                if clone[transport].payload:
                    clone[transport].remove_payload()
                    clone[transport].add_payload(
                        Raw(load=b"[REDACTED_L7_PAYLOAD]")
                    )
                return clone

        if clone.haslayer(Raw):
            clone[Raw].load = b"[REDACTED_L7_PAYLOAD]"

        return clone
    except Exception:
        _LOGGER.exception("Unable to sanitize packet for evidence")
        return None

def _packet_matches_ip(pkt, target_ip: str) -> bool:
    src, dst = _extract_ip_endpoints(pkt)
    if src == target_ip or dst == target_ip:
        return True
    if ARP is not None and pkt.haslayer(ARP) and (str(pkt[ARP].psrc) == target_ip or str(pkt[ARP].pdst) == target_ip):
        return True
    return False

def _manifest_key_path(target_dir: Path | None = None) -> Path:
    return (target_dir or EVIDENCE_DIR).parent / ".manifest_key"

def _verify_evidence_manifest_unlocked(
    target_dir: Path, manifest: Path
) -> tuple[bool, str, str]:
    """Verify the evidence manifest HMAC chain and referenced PCAP files.

    The caller must hold the manifest's exclusive lock.
    """
    key = _get_manifest_key(target_dir, allow_create=False)
    try:
        raw_lines = manifest.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        return False, f"Unable to read evidence manifest: {exc}", "0" * 64

    entries = []
    for idx, line in enumerate(raw_lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return False, f"Corrupt JSON at record {idx}", "0" * 64
        if not isinstance(entry, dict):
            return False, f"Invalid record format at record {idx}", "0" * 64
        entries.append(entry)

    pruned = {
        filename
        for entry in entries
        if entry.get("event") == "PRUNE_CHECKPOINT"
        for filename in entry.get("pruned_files", [])
        if isinstance(filename, str)
    }
    prev_hmac = "0" * 64

    for idx, original in enumerate(entries, 1):
        entry = dict(original)
        claimed = entry.pop("chain_hmac", "")
        if entry.get("prev_hmac") != prev_hmac:
            return False, f"Broken chain link at record {idx}", prev_hmac

        canonical = json.dumps(
            entry, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
        if not isinstance(claimed, str) or not hmac.compare_digest(claimed, expected):
            return False, f"HMAC tamper detected at record {idx}", prev_hmac

        if entry.get("event", "PCAP_CAPTURED") == "PCAP_CAPTURED":
            filename = entry.get("filename", "")
            if filename not in pruned:
                if not filename or Path(filename).name != filename:
                    return False, f"Invalid evidence filename at record {idx}", prev_hmac
                pcap_file = target_dir / filename
                fd = None
                try:
                    path_stat = pcap_file.lstat()
                    if not stat.S_ISREG(path_stat.st_mode):
                        return False, f"PCAP is not a regular file (symlink rejected) at record {idx}", prev_hmac

                    flags = os.O_RDONLY
                    if hasattr(os, "O_NOFOLLOW"):
                        flags |= os.O_NOFOLLOW
                    fd = os.open(pcap_file, flags)

                    file_stat = os.fstat(fd)
                    if not stat.S_ISREG(file_stat.st_mode):
                        return False, f"PCAP is not a regular file at record {idx}", prev_hmac
                    if (
                        path_stat.st_ino and file_stat.st_ino
                        and (path_stat.st_dev, path_stat.st_ino)
                        != (file_stat.st_dev, file_stat.st_ino)
                    ):
                        return False, f"PCAP changed during verification at record {idx}", prev_hmac

                    with os.fdopen(fd, "rb") as pcap_handle:
                        fd = None
                        digest = hashlib.sha256(pcap_handle.read()).hexdigest()
                except OSError:
                    return False, f"PCAP missing or unreadable at record {idx}", prev_hmac
                finally:
                    if fd is not None:
                        os.close(fd)
                if digest != entry.get("sha256"):
                    return False, f"PCAP missing or hash mismatch at record {idx}", prev_hmac

        prev_hmac = claimed

    return True, "verified", prev_hmac

def _append_manifest_record(payload: dict, target_dir: Path | None = None) -> None:
    base = target_dir or EVIDENCE_DIR
    manifest = base / "manifest.jsonl"
    with chain_exclusive_lock(manifest):
        prev_hmac = "0" * 64
        if manifest.exists():
            ok, detail, prev_hmac = _verify_evidence_manifest_unlocked(base, manifest)
            if not ok:
                raise RuntimeError(f"Refusing to append to invalid evidence manifest: {detail}")
        rec = dict(payload, prev_hmac=prev_hmac)
        canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        rec["chain_hmac"] = hmac.new(_get_manifest_key(base), canonical, hashlib.sha256).hexdigest()
        with manifest.open("a", encoding="utf-8") as mf:
            mf.write(json.dumps(rec) + "\n")
            mf.flush()
            os.fsync(mf.fileno())
    try:
        os.chmod(manifest, 0o600)
    except OSError:
        pass

def enforce_pcap_limits() -> None:
    if not EVIDENCE_DIR.exists():
        return
    items = sorted(
        [(p.stat().st_mtime, p.stat().st_size, p) for p in EVIDENCE_DIR.glob("20*.pcap") if p.exists()],
        key=lambda t: t[0],
    )
    to_remove: list[Path] = []
    while len(items) > MAX_PCAP_FILES:
        _, _, oldest = items.pop(0)
        to_remove.append(oldest)
    total_bytes = sum(sz for _, sz, _ in items)
    while items and total_bytes > MAX_PCAP_BYTES:
        _, sz, oldest = items.pop(0)
        to_remove.append(oldest)
        total_bytes -= sz
    if to_remove:
        try:
            _append_manifest_record({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "PRUNE_CHECKPOINT",
                "pruned_files": sorted(p.name for p in to_remove),
            })
        except (OSError, json.JSONDecodeError, RuntimeError) as exc:
            print(f"[WARNING] Evidence pruning skipped: {exc}")
            return
        for oldest in to_remove:
            oldest.unlink(missing_ok=True)

def _get_manifest_key(
    target_dir: Path | None = None, *, allow_create: bool = True
) -> bytes:
    key_file = _manifest_key_path(target_dir)

    if (
        not key_file.exists()
        and target_dir is not None
        and (target_dir / ".manifest_key").exists()
    ):
        key_file = target_dir / ".manifest_key"

    with chain_exclusive_lock(key_file):
        key_file.parent.mkdir(parents=True, exist_ok=True)

        if not key_file.exists() and not key_file.is_symlink():
            if not allow_create:
                raise RuntimeError(
                    "Manifest signing key is missing; refusing to create a replacement"
                )

            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW

            try:
                fd = os.open(key_file, flags, 0o600)
            except FileExistsError:
                pass
            else:
                try:
                    key = secrets.token_bytes(32)
                    with os.fdopen(fd, "wb") as key_handle:
                        fd = -1
                        key_handle.write(key)
                        key_handle.flush()
                        os.fsync(key_handle.fileno())
                finally:
                    if fd >= 0:
                        os.close(fd)

        if key_file.is_symlink():
            raise RuntimeError("Manifest key must be a regular file, not a symlink")

        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        try:
            fd = os.open(key_file, flags)
        except OSError as exc:
            raise RuntimeError(f"Unable to safely open manifest key: {exc}") from exc

        try:
            file_stat = os.fstat(fd)

            if not stat.S_ISREG(file_stat.st_mode):
                raise RuntimeError("Manifest key must be a regular file")

            with os.fdopen(fd, "rb") as key_handle:
                fd = -1
                key = key_handle.read(33)

            if len(key) != 32:
                raise RuntimeError("Manifest key must contain exactly 32 bytes")

            if os.name == "posix":
                mode = stat.S_IMODE(file_stat.st_mode)
                if mode & 0o077:
                    raise RuntimeError(
                        "Manifest key permissions are too permissive; expected 0600"
                    )
        finally:
            if fd >= 0:
                os.close(fd)

        return key


def _record_evidence_manifest(pcap_path: Path, alert_type: str, src_ip: str, pkt_count: int) -> None:
    try:
        _append_manifest_record({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "PCAP_CAPTURED",
            "filename": pcap_path.name,
            "sha256": hashlib.sha256(pcap_path.read_bytes()).hexdigest(),
            "alert_type": alert_type,
            "source_ip": src_ip,
            "packet_count": pkt_count,
        })
    except (OSError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"[WARNING] Evidence manifest recording failed: {exc}")


def verify_evidence_manifest(evidence_dir: Path | None = None) -> tuple[bool, str]:
    target_dir = evidence_dir or EVIDENCE_DIR
    manifest = target_dir / "manifest.jsonl"
    if not manifest.exists():
        return True, "empty"
    try:
        with chain_exclusive_lock(manifest):
            ok, detail, _ = _verify_evidence_manifest_unlocked(target_dir, manifest)
            return ok, detail
    except Exception as exc:
        return False, f"Manifest verification error: {exc}"


def get_evidence_health(evidence_dir: Path | None = None) -> dict:
    target_dir = evidence_dir or EVIDENCE_DIR
    manifest = target_dir / "manifest.jsonl"
    if not manifest.exists():
        return {"status": "EMPTY", "verified": None, "detail": "No manifest recorded yet", "record_count": 0}
    try:
        lines = [ln for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError as exc:
        return {"status": "FAILED", "verified": False, "detail": f"Manifest unreadable: {exc}", "record_count": 0}
    ok, msg = verify_evidence_manifest(target_dir)
    return {
        "status": "VERIFIED" if ok else "FAILED",
        "verified": ok,
        "detail": msg,
        "record_count": len(lines),
    }

def save_pcap_evidence(alert_type: str, src_ip: str) -> str | None:
    if wrpcap is None:
        return None
    with _STATE_LOCK:
        if not packet_ring_buffer:
            return None
        snapshot = list(packet_ring_buffer)[-EVIDENCE_PACKET_WINDOW:]

    relevant_pkts = []
    for pkt in snapshot:
        if not _packet_matches_ip(pkt, src_ip):
            continue
        minimized = _minimize_packet_for_evidence(pkt)
        if minimized is not None:
            relevant_pkts.append(minimized)

    if not relevant_pkts:
        return None

    with _EVIDENCE_LOCK:
        try:
            EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(EVIDENCE_DIR, 0o700)
            except OSError:
                pass
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
            nonce = secrets.token_hex(3)
            safe_ip = re.sub(r"[^0-9A-Za-z_-]", "-", src_ip)[:48]
            pcap_path = EVIDENCE_DIR / f"{ts}_{nonce}_{alert_type.lower()}_{safe_ip}.pcap"
            wrpcap(str(pcap_path), relevant_pkts)
            try:
                os.chmod(pcap_path, 0o600)
            except OSError:
                pass
            _record_evidence_manifest(pcap_path, alert_type, src_ip, len(relevant_pkts))
            enforce_pcap_limits()
            return str(pcap_path)
        except OSError:
            return None

def write_alert(alert: dict) -> None:
    enrichment.enrich_alert(alert)
    pcap_file = save_pcap_evidence(alert["type"], alert["source_ip"])
    if pcap_file:
        alert["pcap_evidence"] = pcap_file
    logger = _get_alert_logger()
    logger.info(json.dumps(alert))
    if not alert.get("simulated"):
        chain = correlator.record_tactic(
            alert.get("source_ip", ""),
            alert.get("type", ""),
            context=str(alert.get("service", "")),
            verified_source=bool(alert.get("verified_source", False)),
            dst_ip=str(alert.get("target_ip", "")),
        )
        if chain:
            print(f"\033[95m[CRITICAL][INTRUSION_CHAIN]\033[0m {chain['source_ip']}: {chain['summary']}")
            logger.info(json.dumps(chain))

def log_scan_alert(src_ip: str, ports_hit: list[int], simulated: bool = False, dst_ip: str = "") -> None:
    clean_ip = sanitize_untrusted(src_ip, max_len=45)
    clean_dst = sanitize_untrusted(dst_ip, max_len=45)
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "PORT_SCAN",
        "severity": "MEDIUM",
        "service": "network-ids",
        "source_ip": clean_ip,
        "target_ip": clean_dst or None,
        "unique_ports_count": len(ports_hit),
        "sample_ports": sorted(ports_hit)[:15],
        "simulated": bool(simulated),
    }
    print(f"\033[91m[ALERT][PORT_SCAN]\033[0m {clean_ip} probed {len(ports_hit)} ports")
    write_alert(alert)

def log_arp_alert(claimed_ip: str, original_mac: str, new_mac: str, simulated: bool = False) -> None:
    clean_ip = sanitize_untrusted(claimed_ip, max_len=45)
    clean_orig = sanitize_untrusted(original_mac, max_len=32)
    clean_new = sanitize_untrusted(new_mac, max_len=32)
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "ARP_SPOOF",
        "severity": "HIGH",
        "service": "network-ids",
        "source_ip": clean_ip,
        "claimed_ip": clean_ip,
        "original_mac": clean_orig,
        "spoofed_mac": clean_new,
        "auto_block": False,
        "simulated": bool(simulated),
    }
    print(f"\033[91m[ALERT][ARP_SPOOF]\033[0m IP {clean_ip} MAC conflict: pinned {clean_orig} vs {clean_new}")
    write_alert(alert)

def sanitize_dns_query_for_alert(qname: str, suspicious_label: str = "") -> tuple[str, str]:
    clean_qname = sanitize_untrusted(qname, max_len=253)
    clean_label = sanitize_untrusted(suspicious_label, max_len=63)
    if RAW_DNS_LOGGING or not clean_label:
        return clean_qname, clean_label
    digest = hashlib.sha256(clean_label.encode("utf-8")).hexdigest()[:8]
    redacted = f"[REDACTED:{len(clean_label)}B:{digest}]"
    parts = [redacted if part == clean_label else part for part in clean_qname.split(".")]
    return ".".join(parts), redacted

def log_dns_alert(src_ip: str, qname: str, entropy: float, suspicious_label: str = "", simulated: bool = False) -> None:
    clean_ip = sanitize_untrusted(src_ip, max_len=45)
    logged_qname, logged_label = sanitize_dns_query_for_alert(qname, suspicious_label)
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "DNS_TUNNEL",
        "severity": "HIGH",
        "service": "dns-ids",
        "source_ip": clean_ip,
        "query": logged_qname,
        "suspicious_label": logged_label,
        "suspicious_label_len": len(suspicious_label),
        "entropy": round(entropy, 3),
        "simulated": bool(simulated),
    }
    print(f"\033[91m[ALERT][DNS_TUNNEL]\033[0m {clean_ip} high-entropy label ({entropy:.2f} bits): {logged_qname[:60]}")
    write_alert(alert)

def handle_arp(pkt, simulated: bool = False) -> None:
    arp = pkt[ARP]
    if arp.op not in (1, 2) or not arp.psrc or not arp.hwsrc:
        return

    src_ip = sanitize_untrusted(arp.psrc, max_len=45)
    src_mac = sanitize_untrusted(arp.hwsrc, max_len=32).lower()
    if src_ip in ("0.0.0.0", "255.255.255.255") or src_mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return

    now = time.monotonic()
    if Ether is not None and pkt.haslayer(Ether):
        eth_src = sanitize_untrusted(pkt[Ether].src, max_len=32).lower()
        if eth_src and eth_src != src_mac:
            if should_alert("ARP_SPOOF", src_ip, now):
                log_arp_alert(src_ip, eth_src, src_mac, simulated=simulated)
            return

    with _STATE_LOCK:
        entry = arp_table.get(src_ip)
        if entry is not None and entry.get("status") != "TRUSTED":
            seen_at = float(entry.get("seen_at", now))
            if (now - seen_at) > ARP_TTL_SECONDS:
                arp_table.pop(src_ip, None)
                entry = None

        if entry is None:
            if len(arp_table) >= MAX_TRACKED_IPS:
                # Reclaim expired observations, but never evict active or trusted entries.
                expired_keys = []
                for tracked_ip, tracked_entry in arp_table.items():
                    if tracked_entry.get("status") == "TRUSTED":
                        continue
                    try:
                        seen_at = float(tracked_entry.get("seen_at", now))
                    except (TypeError, ValueError):
                        seen_at = now
                    if (now - seen_at) > ARP_TTL_SECONDS:
                        expired_keys.append(tracked_ip)

                for tracked_ip in expired_keys:
                    arp_table.pop(tracked_ip, None)

            if len(arp_table) >= MAX_TRACKED_IPS:
                return

            arp_table[src_ip] = {"mac": src_mac, "status": "OBSERVED", "seen_at": str(now)}
            return

        known_mac = entry["mac"]
        if known_mac == src_mac:
            entry["seen_at"] = str(now)
            return
        if entry.get("status") != "TRUSTED":
            entry["status"] = "SPOOF_SUSPECT"

    if should_alert("ARP_SPOOF", src_ip, now):
        log_arp_alert(src_ip, known_mac, src_mac, simulated=simulated)

def handle_dns(pkt, simulated: bool = False) -> None:
    src_ip, _ = _extract_ip_endpoints(pkt)
    if not src_ip or not (pkt.haslayer(DNS) and pkt.haslayer(DNSQR)):
        return
    dns = pkt[DNS]
    if dns.qr != 0:
        return

    raw_qname = pkt[DNSQR].qname
    decoded = raw_qname.decode("utf-8", errors="replace").rstrip(".")
    qname = sanitize_untrusted(decoded, max_len=253)
    labels = qname.split(".")
    if len(labels) < 3:
        return

    subdomain_labels = labels[:-2]
    max_entropy = 0.0
    flagged_label = ""
    for label in subdomain_labels:
        if len(label) >= DNS_MIN_LEN:
            ent = shannon_entropy(label)
            if ent > max_entropy:
                max_entropy = ent
                flagged_label = label

    if flagged_label and max_entropy >= DNS_ENTROPY_LIMIT:
        now = time.monotonic()
        if should_alert("DNS_TUNNEL", src_ip, now):
            log_dns_alert(src_ip, qname, max_entropy, flagged_label, simulated=simulated)

def analyze_packet(pkt, simulated: bool = False) -> None:
    buffered = _minimize_packet_for_evidence(pkt)
    if buffered is not None:
        with _STATE_LOCK:
            packet_ring_buffer.append(buffered)

    if ARP is not None and pkt.haslayer(ARP):
        handle_arp(pkt, simulated=simulated)
        return

    if DNS is not None and pkt.haslayer(DNS):
        handle_dns(pkt, simulated=simulated)
        return

    src_ip, dst_ip = _extract_ip_endpoints(pkt)
    if not src_ip or TCP is None or not pkt.haslayer(TCP):
        return

    tcp = pkt[TCP]
    flags_val = int(tcp.flags)
    if (flags_val & 0x02) == 0 or (flags_val & 0x10) != 0:
        return

    dst_port = int(tcp.dport)
    now = time.monotonic()
    flow_key = (src_ip, dst_ip or "*")

    with _STATE_LOCK:
        history = port_history.get(flow_key)

        if history is None:
            # Remove expired flow histories before allocating new state.
            expired_flows = [
                tracked_flow
                for tracked_flow, events in port_history.items()
                if not events or (now - events[-1][0]) > WINDOW_SECONDS
            ]
            for tracked_flow in expired_flows:
                port_history.pop(tracked_flow, None)

            # Never evict active scan evidence to admit a new flow.
            if len(port_history) >= MAX_TRACKED_IPS:
                return

            history = deque()
            port_history[flow_key] = history

        history.append((now, dst_port))
        while len(history) > MAX_EVENTS_PER_IP:
            history.popleft()
        while history and (now - history[0][0]) > WINDOW_SECONDS:
            history.popleft()
        unique_ports = {port for _, port in history}

    if len(unique_ports) >= SCAN_THRESHOLD:
        if should_alert("PORT_SCAN", f"{src_ip}->{dst_ip or '*'}", now):
            log_scan_alert(src_ip, list(unique_ports), simulated=simulated, dst_ip=dst_ip or "")

def start_sniffer(iface: str | list[str] | None = None, stop_event: threading.Event | None = None) -> None:
    if sniff is None:
        SNIFFER_STATUS["state"] = "UNAVAILABLE"
        SNIFFER_STATUS["detail"] = "Scapy not installed"
        raise RuntimeError("Scapy is not installed; live packet capture is unavailable.")

    target = iface
    if target is None and get_if_list is not None:
        try:
            target = get_if_list()
        except Exception:
            target = None

    SNIFFER_STATUS["state"] = "RUNNING"
    SNIFFER_STATUS["detail"] = str(target or "default")
    print(f"[*] SentinelNet Packet Detector (TCP + ARP + DNS) listening on {SNIFFER_STATUS['detail']}...")
    try:
        if AsyncSniffer is not None and stop_event is not None:
            sniffer = AsyncSniffer(iface=target, filter="tcp or arp or udp port 53", prn=analyze_packet, store=False)
            sniffer.start()
            while not stop_event.is_set():
                stop_event.wait(timeout=0.5)
            sniffer.stop()
        elif stop_event is not None:
            while not stop_event.is_set():
                sniff(iface=target, filter="tcp or arp or udp port 53", prn=analyze_packet, store=False, timeout=0.5)
        else:
            sniff(iface=target, filter="tcp or arp or udp port 53", prn=analyze_packet, store=False)
        SNIFFER_STATUS["state"] = "STOPPED"
    except Exception as exc:
        SNIFFER_STATUS["state"] = "ERROR"
        SNIFFER_STATUS["detail"] = str(exc)
        raise
