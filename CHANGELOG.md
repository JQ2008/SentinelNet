# Changelog

All notable security, reliability, and feature updates to **SentinelNet** are documented in this file.
## [v2.9.6] - 2026-12-19
### HMAC Audit Integrity & Cross-Platform Locking

- **HMAC-SHA-256 Audit Chains (`src/audit_chain.py`, `src/web.py`):** Added optional keyed HMAC-SHA-256 audit-chain protection, minimum 32-byte key validation, authenticated chain metadata, duplicate-key rejection, and strict verification options.
- **Cross-Platform Concurrency Protection (`src/chain_lock.py`):** Added thread and process locking for Unix and Windows, including lock timeouts.
- **Tamper Detection & Durable Writes (`src/web.py`):** Verify the existing audit chain before appending records, protect concurrent writes, and flush and synchronize audit data to disk.
- **Legacy Compatibility:** Retained support for legacy SHA-256 audit records when permissive verification is configured.
- **Release Verification:** Fresh installation from the release ZIP completed successfully; all 58 tests passed and `pip check` reported no broken requirements.

## [v2.9.1] - 2026-12-18

### Security & Integrity
- Added lock-protected SHA-256 hash chaining (`prev_hash` and `entry_hash`) to `ADMIN_AUDIT_FILE` writes in `src/web.py`, along with `verify_admin_audit_chain()` to detect payload tampering, broken links, or malformed JSON lines while preserving `OSError` surfacing on write failures.
- Added bounded `limit` (`1..1000`) and `offset` (`>= 0`) FastAPI `Query` validation to `/api/alerts` and `/api/report` in `src/web.py`, returning `total_matching`, `offset`, `limit`, and `has_more` metadata to prevent unbounded response payloads.

### Fixed
- Ensured `/api/alerts` returns the paginated `paged_alerts` slice rather than an unpaged alert list when pagination parameters are supplied.

### Tests
- Added `test_admin_audit_chain_verifies_and_detects_tampering` and `test_alerts_and_report_pagination_bounds` in `tests/test_security.py` covering tamper detection, offset-past-end handling, report count preservation, and HTTP `422` validation on out-of-range query parameters.


## [v2.9.0] - 2026-12-18
### Crash Durability, Honeypot Readiness & Unified Health
- **Crash Durability & Readiness Checks (`src/responder.py`, `src/honeypot.py`, `src/cli.py`):** Added startup preflight validation, honeypot readiness checks, and a unified service health model.


## [v2.8.2] - 2026-12-18
### Forensics, Memory Minimization & Admin Audit Trail
- **Evidence & Audit Hardening (`src/detector.py`, `src/web.py`):** Minimized in-memory packet retention, added the evidence health API, and introduced an administrative audit trail.

## [v2.8.1] - 2026-12-18
### Detection, Threat-Intel Aggregation & Honeypot Hardening
- **Detection & Intel Updates (`src/detector.py`, `src/enrichment.py`, `src/honeypot.py`):** Improved threat-intel aggregation and hardened honeypot handling.

## [v2.8.0] - 2026-12-18
### Safety Fixes & Firewall Recovery
- **Correlation & Recovery (`src/correlator.py`, `src/detector.py`, `src/responder.py`):** Enforced strict chain verification, destination-aware port-scan tracking, fail-closed allowlist checks, and orphan-safe firewall recovery.

## [v2.7.0] - 2026-12-18
### Verified-Source Auto-Block & Manifest Checkpoints
- **Core Hardening (`src/correlator.py`, `src/detector.py`, `src/responder.py`):** Added verified-source auto-blocking, manifest prune checkpoints, backend persistence, and DNS label redaction.

## [v2.6.0] - 2026-12-18
### Crash-Safe State Recovery, Payload Minimization & Signed Manifests
- **Corrupted State Preservation & OS Rule Recovery (`src/responder.py`):** Backed up unreadable `firewall_state.json` files (`*.corrupt.<ts>`) instead of overwriting them with empty state, scanned live OS firewall rules for `SentinelNet:<rule_id>` ownership tags to recover orphaned blocks, and verified `ip6tables` availability before generating IPv6 rules.
- **PCAP Payload Minimization & HMAC-Chained Manifests (`src/detector.py`):** Replaced L7 `Raw` payloads in PCAP captures with `[REDACTED_L7_PAYLOAD]` by default to prevent cleartext credential capture, and linked `manifest.jsonl` records via keyed HMAC-SHA256 hash chains (`verify_evidence_manifest()`).
- **Cryptographic Threat-Intel Verification & CSRF-Protected Logout (`src/enrichment.py`, `src/web.py`):** Enforced keyed HMAC-SHA256 signatures (`data/threat_intel.json.sig`) rejecting unsigned feeds by default, required session + CSRF authentication on `POST /api/logout`, and centralized versioning via `src.__version__`.

## [v2.5.1] - 2026-12-18
### Handshake-Verified Intrusion Chains & Explicit Credential Detection
- **Handshake-Verified Intrusion Chains (`src/correlator.py`, `src/cli.py`):** Tagged TCP-handshake-verified detections (`HONEYPOT_HIT`) with `verified_source=True` and required at least one handshake-verified stage before an `INTRUSION_CHAIN` can trigger automatic firewall blocking (`UNVERIFIED_CHAIN` hold for stateless DNS + SYN pairs).
- **Explicit HTTP Credential Detection (`src/honeypot.py`, `src/cli.py`):** Replaced generic `creds=` POST labeling with field-level credential inspection (`inspect_and_sanitize_http_body`), setting `credential_attempt=True` only when actual authentication fields are submitted.

## [v2.5.0] - 2026-12-18
### Second-Pass Audit Hardening: Correlation Guardrails, Concurrency & Dynamic Threat-Intel Expiry
- **Prevented ARP-to-Intrusion-Chain Auto-Block Bypass (`src/correlator.py`, `src/cli.py`):** Excluded `ARP_SPOOF` from multi-stage intrusion correlation and verified non-ARP stages before allowing `INTRUSION_CHAIN` auto-blocking.
- **Reference-Counted Per-IP Locks & Exact Rate-Limit Rollback (`src/responder.py`):** Replaced LRU lock eviction with reference-counted per-IP locks, added exact-timestamp reservation rollback on subprocess failure (`PermissionError` / `OSError`), rolled back OS rules if state-file persistence fails, verified active UFW status, protected CGNAT (`100.64.0.0/10`), and added Windows + IPv6 default gateway discovery.
- **Dynamic Threat-Intel Expiration & Strict Honeypot Policy (`src/enrichment.py`, `src/cli.py`):** Evaluated `expires_at` at lookup time so cached entries expire on schedule, required `.sha256` verification for intel-accelerated scan blocking, and required credential submissions or repeated hits before auto-blocking `HONEYPOT_HIT` events.
- **ARP TTL, Ethernet MAC Cross-Check & Manifest Pruning (`src/detector.py`):** Cross-checked Ethernet vs ARP sender MACs, expired unpinned `OBSERVED` ARP entries after 30 minutes while protecting `TRUSTED` entries, matched TCP SYN bitmasks, and pruned rotated entries from `manifest.jsonl`.
- **Slow-HTTP Total Deadline & Web Session Management (`src/honeypot.py`, `src/web.py`):** Enforced an overall 5.0s deadline across HTTP header/body reads, defaulted Telnet username redaction (`REDACT_USERNAMES = True`), added session TTL expiration, max session caps, `POST /api/logout`, HTTPS-aware `Secure` cookies, and rotated log reading/clearing.

## [v2.4.0] - 2026-12-17
### Security, Reliability & Forensic Hardening
- **Firewall Rule Ownership, IPv6 & Atomic Reservations (`src/responder.py`):** Tagged all rules with `SentinelNet:<rule_id>`, added `ip6tables` support, enforced atomic global capacity reservations (`250` active / `30/min`) under per-IP locks, preserved state in dry-run mode, and added atomic crash-safe state persistence (`logs/firewall_state.json`) with malformed-JSON recovery.
- **Private LAN/Gateway Protection & Confidence Gating (`src/responder.py`, `src/cli.py`):** Protected default gateways and RFC1918 private networks by default (`--allow-private-block` opt-in), required active payload or repeated hits before auto-blocking `HONEYPOT_HIT` events, added rotation-aware alert log tailing (`st_ino` tracking), and removed duplicate `main()` definitions.
- **Session-Authenticated Web SOC & Simulation Separation (`src/web.py`, `src/dashboard.html`):** Replaced token injection in unauthenticated HTML and terminal stdout with a local login flow (`logs/.session_token`, `HttpOnly; SameSite=Strict` cookie + CSRF header), added `Cache-Control: no-store` and rate limiting, separated `simulated` events from production metrics, and labeled ARP table entries accurately (`Observed Baseline` / `Spoof Suspect (Pinned)`).
- **Recursive Credential Redaction & Coordinated Shutdown (`src/honeypot.py`):** Added URL query-parameter, recursive JSON, and multipart redaction, bounded 8 KB HTTP body parsing, and socket-closing `stop_all_honeypots()`.
- **ARP Pinning, SHA-256 PCAP Manifests & Multi-OS CI (`src/detector.py`, `src/enrichment.py`, `src/correlator.py`, `.github/workflows/ci.yml`):** Pinned ARP baselines against spoofing, added SHA-256 chain-of-custody manifests (`manifest.jsonl`) with `0o600` PCAP permissions, added `.sha256` feed verification + schema validation, and expanded CI to Ubuntu + Windows.

## [v2.3.0] - 2026-12-17
### Firewall Reliability, Confidence Gating & Header-Only Auth
- Added persisted firewall state (`logs/firewall_state.json`) with startup reconciliation, unified firewall backend resolution, confidence-based auto-blocking for spoofable UDP/SYN alerts, per-IP locking, header-only API authentication, and negative TTL validation.

## [v2.2.0] - 2026-12-17
### Adaptive Defense, Correlation & Threat Intelligence
- Added configurable firewall expiration TTLs (`--block-ttl 900`), one-click Web SOC Block/Unblock controls, sliding-window `INTRUSION_CHAIN` correlation, and offline CIDR threat-intelligence enrichment.

## [v2.1.0] - 2026-12-17
### Security & Reliability Hardening
- Enforced `X-Sentinel-Token` authentication across all read/export endpoints, removed all `innerHTML` usage in `src/dashboard.html`, excluded `ARP_SPOOF` from auto-blocking, added active block rate caps, and stripped ANSI/control characters from logs.

## [v2.0.0] - 2026-12-17
### Initial Security & Architecture Release
- Event-driven firewall watcher, per-session block deduplication, shared IP allowlisting, default credential redaction (`[REDACTED]`), per-label Shannon entropy DNS tunneling detection, source-filtered `.pcap` evidence captures, and localhost-bound SSH/HTTP/Telnet protocol emulators.
