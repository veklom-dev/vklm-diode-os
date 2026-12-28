# Veklom Diode Gateway (`vklm-diode-os`) — Enterprise Air-Gap Egress Add-On & Sealed Release Kit

## 1. Strategic Positioning (Skies & ActiveCore Enterprise Add-On)

**Veklom Diode Gateway (`vklm-diode-os` v4.0.0)** is repositioned from a standalone utility into the **Enterprise Air-Gap Egress Add-On** for flagship platforms **Skies by Veklom (`:5000`)** and **Veklom ActiveCore (`:9500`)** (and V-Chip Sentinel `:8200`):

- **Locked Ports (Zero VEKLOM Overlap)**: HTTP Control Plane `:3145`, Raw 1,460B TCP Ingress `:9460`, Optional RFC 5426 Syslog UDP `:5514` (`VKLM_SYSLOG_UDP_PORT`), Local Ollama `127.0.0.1:11434`.
- **Decoupled Pitcher-Catcher Architecture**:
  - **Pitcher (High-Trust Enclave)**: Ingests Skies/ActiveCore audit receipts, Syslog (RFC 5426), Webhooks, and read-only OPC-UA/Modbus telemetry; runs CDR sanitization & PCI PAN/CVV masking; encodes with dual-mode **Reed-Solomon ($GF(2^8)$)** or **Rateless Fountain FEC**; paces UDP egress via a leaky-bucket rate limiter; signs cryptographic manifests with Ed25519.
  - **Catcher (Low-Trust External Side)**: Drops oversized (`> 1,004B`) and malformed datagrams prior to buffering, enforces an **8 MB saturating arithmetic memory cap** per batch, blocks path traversal (`isSafeRelPath`), reconstructs dropped frames via FEC, and mandates post-reassembly **SHA-256 + Ed25519** verification.

---

## 2. Commercial License Tiers (Zero Per-Event Telemetry Tax)

Every tier includes **unlimited packet ingestion and unlimited audit logging (`telemetryTaxFree: true`)** so security teams instrument 100% of their environment without surprise bills:

| Commercial Tier | Internal Config Key | Target Environment | Protocol & FEC Capabilities | Compliance & Packaging |
|---|---|---|---|---|
| **Tactical / Edge Add-On** | `pilot_community` | Forward-deployed defense units, remote substations, pilot labs | Syslog (RFC 5426), Webhook CDR, Reed-Solomon ($GF(2^8)$) FEC, up to 3 allowlisted egress targets | Full 8-gate Falsifier, CycloneDX 1.5 SBOM, signed JSON/CSV/NDJSON export, offline `verify-bundle.mjs` |
| **Enterprise Standard** | `enclave_standard` | Commercial CDE enclaves (PCI DSS 4.0.1), corporate IT/OT boundaries, fintech (DORA) | Webhooks, JSON streams, Syslog, OPC-UA/Modbus read-only mirror, RS-FEC, up to 16 egress targets | Full 10-control framework mapping + SQLite WAL anti-rollback persistence + Sealed Release Kit |
| **Hyperscale / Defense CDS** | `sovereign_airgap` | National defense data centers, critical utilities (NERC CIP-005/015), multi-site air-gap | OPC-UA Historian, Rateless Fountain FEC, Multi-Flow Pitcher-Catcher, up to 100 egress targets | Encrypted Keyfile / PKCS#11 HSM hook, `internal: true` air-gap Docker, Skies & ActiveCore Module #5 bundle |

---

## 3. Regulatory Control Mapping (Built Into `/api/v4/compliance/report` & `/api/v4/compliance/sbom`)

- **NIST SP 800-53 Rev. 5 (`AC-4 / SC-7`)**: Unidirectional Pitcher-Catcher boundary + allowlisted egress.
- **NSA Raise the Bar (`NCDSMO-RTB-PFD`)**: Pitcher-Catcher PFD, CDR syntax disarm, 8 MB saturating memory cap, dual-mode FEC, post-reassembly SHA-256 + Ed25519 verification.
- **NERC CIP-005-8 (`R1 ESP`) & NERC CIP-015**: Read-only industrial telemetry mirroring (OPC-UA/Modbus write opcodes blocked) + 1,460B zero-fragmentation framing.
- **IEC 62443-3-3 (`SL-3 / SL-4`)**: Zone & conduit separation + Ed25519 integrity with transparent `hardwareBacked` reporting.
- **PCI DSS v4.0.1 (`Req 3.3, 6.3.2, 10.2`)**: Automated PAN/CVV masking, live **CycloneDX 1.5 SBOM** (`/api/v4/compliance/sbom`), and SHA-256 hash-chained audit logging.
- **EU DORA, NIS2, EU AI Act & OWASP MCP Top 10**: Fail-closed RBAC, RFC 6238 TOTP MFA, 5-attempt lockout, sub-ms ESTOP zeroization, air-gapped AI, and Law 0 CapabilityLease MCP gating.

---

## 4. Turnkey Sealed Release Kit & Live Demonstration Commands

```bash
# 1. Generate CycloneDX 1.5 SBOM (PCI DSS Req 6.3.2)
npm run sbom

# 2. Run the Interactive Live Impairment & FEC Demo (real UDP sockets + deliberate packet drops)
npm run demo:fec

# 3. Assemble the Sealed Release Kit + SHA256SUMS.txt into release-sealed-kit/
npm run kit:seal

# 4. Boot strictly air-gapped container (locked port 3145; raw 1,460B TCP ingress on 9460)
docker compose -f docker-compose.airgap.yml up -d --build

# 5. Export & cryptographically verify a compliance bundle offline
curl -o vklm-compliance-report.json http://127.0.0.1:3145/api/v4/compliance/report
node scripts/verify-bundle.mjs vklm-compliance-report.json
```
