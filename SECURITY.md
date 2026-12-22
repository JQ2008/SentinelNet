# Security Policy & Threat Model — SentinelNet v2.9.7

## Threat Model & Scope
SentinelNet v2.9.7 is a host-based Intrusion Detection System (IDS), low-interaction protocol emulator suite, forensic packet recorder, and local Web SOC intended for host monitoring and authorized lab testing.
- **Low-Interaction Protocol Emulation:** The SSH (`2222`), HTTP (`8080`), and Telnet (`2323`) listeners are lightweight banner, login-form, and prompt emulators—not full OpenSSH, nginx, or Telnet servers. They never execute shell commands or authenticate against OS accounts.
- **Network Isolation:** Decoy listeners bind to `127.0.0.1` by default. Passing `--expose-lan` (`0.0.0.0`) exposes decoy ports across active interfaces and should only be used on isolated networks you control.

## Built-In Safety & Hardening Controls
- **Ownership-Tagged, Idempotent Firewall Rules:** Every rule created by SentinelNet carries a unique ownership tag (`SentinelNet:<rule_id>` on `ufw`/`iptables`/`ip6tables` and `SentinelNet_Block_<ip>_<rule_id>` on Windows `netsh`). SentinelNet only removes rules it owns, preserves state during dry-run operations, validates privileges before enabling `--active-block`, and supports IPv4 and IPv6.
- **Atomic Reservations, Crash-Safe Persistence & TTL Expiration:** Global rule limits (`MAX_ACTIVE_BLOCKS = 250`, `MAX_BLOCKS_PER_MINUTE = 30`) are reserved atomically inside per-IP locks before running OS commands (`10.0s` timeout). State is persisted via atomic file replacement (`logs/firewall_state.json`, `0o600`) with corrupted-JSON recovery, and expired rules are automatically reaped (`--block-ttl 900`, rejecting negative TTLs).
- **Private Network, Gateway & Confidence Gating:** Loopback, link-local, multicast, reserved, RFC1918 private LAN addresses (unless `--allow-private-block` is passed), default gateways, host interfaces, and validated allowlist IPs (`logs/allowlist.json`) are excluded from automatic blocking. `ARP_SPOOF` alerts never trigger IP blocks (`auto_block: false`), single stateless `DNS_TUNNEL` packets and uncorroborated `PORT_SCAN` alerts are held (`CONFIDENCE_HOLD`), and honeypot hits require active payload capture or repeated hits.
- **Session-Authenticated Local Control Plane:** The FastAPI Web SOC binds strictly to `127.0.0.1`, writes the one-time startup token to `logs/.session_token` (`0o600`) rather than stdout or unauthenticated HTML, requires local login (`POST /api/login`) to issue an `HttpOnly; SameSite=Strict` session cookie + `X-Sentinel-Token` CSRF header, enforces `Cache-Control: no-store` and per-client rate limiting, and renders all DOM nodes via `.textContent` (zero `innerHTML`).
- **Recursive Credential Redaction & Forensic Integrity:** HTTP query strings, form fields, JSON bodies, and multipart fields are recursively redacted (`[REDACTED]`), unrecognized POST bodies are redacted, L7 payloads above `TCP`/`UDP` are stripped from `.pcap` captures (`0o600` inside `0o700` `logs/evidence/`), indexed via hash-chained HMAC-SHA256 records in `logs/evidence/manifest.jsonl` for local tamper detection (note: because `.manifest_key` resides on the same host, use external signing/anchoring for independent chain of custody), threat-intelligence feeds require Ed25519 signature verification (`data/intel_public.pem`), and simulated events (`"simulated": true`) are separated from production alert totals.
- **Admin Audit Log Integrity (`logs/admin_audit.jsonl`):** Supports legacy SHA-256 hash chains and keyed HMAC-SHA256 chains. Keyed entries authenticate the entry payload, chain mode, key ID, and previous hash. Verification rejects keyed-to-unkeyed downgrades. HMAC key material is supplied separately through environment configuration; it is not stored in the audit log.


## Evidence Manifest Key Management

The evidence manifest at `logs/evidence/manifest.jsonl` is authenticated with an HMAC-SHA256 chain. Its 32-byte signing key is normally stored at `logs/.manifest_key`. Existing installations using `logs/evidence/.manifest_key` remain supported when the preferred key is absent.

- Treat the manifest key as a secret. On POSIX systems, it must be a regular file with permissions restricted to `0600`. SentinelNet rejects symlinks, invalid key lengths, and overly permissive POSIX permissions.
- Back up the original key securely and separately from the evidence directory. Restrict backup access to the same trusted administrators who can access the original key.
- When restoring evidence to another host, restore the original key to its expected location before verifying or appending to the existing manifest. Preserve the key exactly; do not generate a new key for an existing manifest.
- If the key is lost, existing manifest records cannot be authenticated. SentinelNet deliberately refuses to create a replacement during verification rather than silently accepting a different signing identity.
- A local HMAC key protects against modification by parties without access to that key, but does not provide independent chain of custody against an attacker who can alter both the evidence and key. Use external signing or independently controlled append-only anchoring when that assurance is required.

## Admin Audit HMAC Configuration

Keyed audit logging is optional by default to preserve compatibility with existing SHA-256 audit logs.

- `AUDIT_HMAC_KEYS` accepts comma-separated `key_id:base64_secret` pairs. Each decoded secret must contain at least 32 bytes. Key IDs must contain 1–64 letters, digits, dots, underscores, or hyphens. The keyring is limited to 32 keys and 16 KiB of configuration.
- `AUDIT_HMAC_ACTIVE_KEY_ID` selects the configured key used to sign new audit entries. It must identify a key present in `AUDIT_HMAC_KEYS`.
- `AUDIT_CHAIN_STRICT_KEYED=1` requires keyed HMAC-SHA256 entries and rejects legacy unkeyed SHA-256 entries. Enable this only after accounting for existing audit history.

Generate secrets using a cryptographically secure random source, for example `openssl rand -base64 32`. Protect the environment or secret store that supplies them; do not commit secrets to source control or place them in logs.

For key rotation, add the new key to `AUDIT_HMAC_KEYS` while retaining every old key needed to verify existing entries. Change `AUDIT_HMAC_ACTIVE_KEY_ID` to the new key ID only after it is configured. Keep old keys available for as long as audit records signed with them must remain verifiable.

HMAC verification detects modifications by parties that cannot access the signing key. It does not provide independent non-repudiation if an attacker can modify both the audit log and the host's key material. Restrict access to keys and audit files, and use an external append-only or independently controlled signing/anchoring service when independent chain of custody is required.
