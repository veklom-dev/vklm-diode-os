<div align="center">
<img src="./assets/veklom-logo.svg" alt="VEKLOM" width="240">

# Veklom Diode Gateway (`vklm-diode-os`)

### Unidirectional 1,460-byte air-gap egress add-on, dual-mode FEC transport, VirtualDB Law 0 sandbox, and offline-verifiable compliance evidence suite.

**A VEKLOM Technology Product**

[Website](https://veklom.com/) |
[Documentation](./docs/INDEX.md) |
[Releases](./RELEASES.md) |
[Security](./SECURITY.md) |
[Licensing](./LICENSE)
</div>

---

# 01. Corporate & Product Identity

| Field | Value |
|---|---|
| Legal Entity | Veklom Inc. |
| Jurisdiction | Canada (Ontario) |
| Corporate Statute | Canada Business Corporations Act (CBCA) |
| Product | Veklom Diode Gateway (`vklm-diode-os`) |
| Product ID | `VKLM-DIODE-001` |
| Division | Sovereign Infrastructure & Boundary Security |
| Repository Type | Source & Distribution |
| Product Version | `4.0.0` |
| Documentation Version | `VGS-004 / 1.0.0-draft` |
| Development Status | `IMPLEMENTED` |
| Verification Status | `DEVELOPER_VERIFIED` (Independent audit `PENDING`) |
| Ownership Status | `PENDING_COUNSEL_REVIEW` |
| License | See [LICENSE](./LICENSE) |
| Maintainer | `anthony@veklom.com` |
| Last Reviewed | `2026-12-28` |

Corporate identity verification:
- Legal name: **Veklom Inc.**
- Incorporation number: **CBCA #1846466-9**
- Corporate record reference: [Corporations Canada Federal Search (#18464669)](http://ised-isde.canada.ca/cc/lgcy/fdrlCrpDtls.html?corpId=18464669&locale=en_CA)
- Verification date: `2026-12-28`

*Corporate identity does not establish ownership of every asset contained in this repository.*

### Verification Status & Open Gates

| Surface | Status | Scope |
|---|---|---|
| TypeScript check, tests, build & VGS-004 script | `VERIFIED_LOCAL` | Reproducible via `npm run lint`, `npm test`, `npm run build`, `node scripts/validate-vgs-004.mjs` |
| Hosted CI workflows | `CI_CONFIGURED` | `.github/workflows/vgs-004-gate.yml` and `.github/workflows/vgs-004.yml` |
| Hardware HSM / optical diode verification | `OPEN_HARDWARE_GATE` | Physical optical diode / HSM certification pending external hardware audit |
| Legal IP & commercial license review | `OPEN_LEGAL_GATE` | `approved_for_publication: false` in `veklom.yaml` pending formal counsel review |

---

# 02. Executive Overview

## What is Veklom Diode Gateway?
Veklom Diode Gateway (`vklm-diode-os`) is a unidirectional air-gap egress control plane and software appliance designed to operate as an enterprise add-on for flagship VEKLOM platforms (**Skies by Veklom** and **Veklom ActiveCore**) or as a standalone boundary gateway. It addresses the problem of exporting signed diagnostic telemetry, compliance audit trails, and filtered GraphQL/MCP views out of isolated environments without opening inbound network ports or mutating host disks during speculative agent execution. The system combines exact 1,460-byte TCP MSS framing (RFC 3720 CRC-32C + Ed25519), dual-mode $GF(2^8)$ Forward Error Correction (Reed-Solomon and Rateless Fountain), a hardened Pitcher-Catcher UDP transport, drop-in Syslog/Webhook/OPC-UA connectors, and offline-verifiable compliance bundles. It is currently `IMPLEMENTED` at v4.0.0 with 24 automated unit/integration tests passing locally; independent third-party certification and hardware HSM/optical integration remain pending.

## Why does it exist?
Regulated operational technology (OT), defense, financial, and AI-infrastructure teams need to move audit logs and telemetry out of high-trust enclaves into corporate SIEMs or downstream consumers without introducing bidirectional firewall complexity or exposing host storage to untrusted AI agents.

## Who is it for?
- Security architects designing air-gapped or unidirectional IT/OT and CDE egress boundaries.
- Regulated enterprise operators (energy/utilities, defense, financial institutions) adopting Skies or ActiveCore.
- AI-infrastructure engineers enforcing strict Law 0 single-use CapabilityLeases and MCP tool scoping.
- Enterprise evaluators requiring reproducible, offline-verifiable SHA-256 + Ed25519 compliance artifacts and CycloneDX SBOMs.

## Who is it not for?
- Workloads requiring bidirectional interactive TCP sessions across an air gap.
- Deployments that require FIPS 140-3 Level 3 hardware attestation out of the box without attaching a physical PKCS#11 HSM and physical single-mode optical diode hardware.

---

# 03. Problem, Solution & Differentiation

## The Problem
Dual-homed stateful firewalls and ad-hoc log forwarders maintain complex inbound/outbound state tables, expose management surfaces, and rarely provide cryptographic proof that exported telemetry was untampered or that AI agents caused zero persistent disk mutation prior to approval.

## The VEKLOM Approach
`vklm-diode-os` separates high-trust ingestion (**Pitcher**) from low-trust reception (**Catcher**), enforces Content Disarm & Reconstruction (CDR) with PCI PAN/CVV masking, packs verified state into exact 1,460-byte MSS frames or `1,200 B` $k=8$ micro-laminate FEC shards, stages speculative writes exclusively in volatile RAM (`VirtualDB` CoW overlay, `0 B` disk mutation) gated by single-use Ed25519 `CapabilityLease` tokens, and exports offline-verifiable signed compliance packs.

## Differentiation

| Capability | VEKLOM Approach | Evidence |
|---|---|---|
| Exact 1,460B Wire Framing & Zero-Frag Egress | Big-Endian 1,460B MSS frames with RFC 3720 CRC-32C (`0xE3069283`) + Ed25519 + allowlisted TCP/TLS/UDP | [VKLM-EVD-001](./evidence.json) |
| Dual-Mode $GF(2^8)$ FEC + Hardened Catcher | Sub-batched ($k=8$, `1,200 B`) Reed-Solomon & Rateless Fountain + 8 MB saturating cap + 2,048-batch LRU | [VKLM-EVD-002](./evidence.json) |
| Zero-Disk-Mutation VirtualDB & Law 0 Gate | 3-bucket volatile RAM CoW overlay + SHA-256 Merkle proofs + single-use monotonic CR1 lease burn | [VKLM-EVD-003](./evidence.json) |
| Offline-Verifiable Compliance & CycloneDX SBOM | Canonical RFC 8785 JSON bundle signed with Ed25519 + standalone `verify-bundle.mjs` + 297-component CycloneDX 1.5 SBOM | [VKLM-EVD-004](./evidence.json) |

Differentiation statements must be supported by appropriate evidence. No competitive superiority is implied without documented comparative testing.

---

# 04. Capabilities & Maturity

| ID | Capability | Status | Evidence |
|---|---|---|---|
| `VKLM-CAP-001` | Exact 1,460-byte wire framing, RFC 3720 CRC-32C, Ed25519 signing, and raw TCP ingress (`:9460`) | `VERIFIED` | [VKLM-EVD-001](./evidence.json) |
| `VKLM-CAP-002` | Dual-mode $GF(2^8)$ FEC (Reed-Solomon & Rateless Fountain, $k=8$, `1,200 B` shards) + hardened Pitcher-Catcher UDP transport | `VERIFIED` | [VKLM-EVD-002](./evidence.json) |
| `VKLM-CAP-003` | Volatile-RAM VirtualDB CoW overlay (`0 B` disk mutation), Law 0 CapabilityLease gate, and SQLite WAL CR1 anti-rollback | `VERIFIED` | [VKLM-EVD-003](./evidence.json) |
| `VKLM-CAP-004` | Drop-in connectors (RFC 5426 Syslog UDP, Webhook CDR/PCI masking, read-only OPC-UA/Modbus, Skies/ActiveCore client, optical QR) | `VERIFIED` | [VKLM-EVD-004](./evidence.json) |
| `VKLM-CAP-005` | Offline-verifiable signed compliance bundles (`verify-bundle.mjs`), CycloneDX 1.5 SBOM, and 12-file Sealed Release Kit | `VERIFIED` | [VKLM-EVD-005](./evidence.json) |
| `VKLM-CAP-006` | Hardware PKCS#11 HSM signing & physical single-mode fiber optical diode integration | `PLANNED` | N/A |

## Status Definitions
- **VERIFIED**: Supported by documented reproducible evidence within a specified test scope.
- **IMPLEMENTED**: Functionality exists, but verification may be incomplete.
- **EXPERIMENTAL**: Under active evaluation.
- **PLANNED**: Not yet implemented.
- **RESTRICTED**: Not publicly disclosed or distributed.
- **DEPRECATED**: No longer recommended for use.

A `VERIFIED` designation does not automatically mean independent certification or production readiness.

---

# 05. System Architecture

## Architecture Overview
See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for the complete architecture diagram, Pitcher-Catcher transport flow, and locked VEKLOM port map (`:3145` HTTP, `:9460` raw 1,460B TCP ingress, optional `:5514` Syslog UDP).

## Components

| Component | Responsibility | Interface |
|---|---|---|
| Wire Framer & Crypto (`src/core/packetizer.ts`, `vchip.ts`) | 1,460B Big-Endian framing, CRC-32C, Ed25519 signing, ESTOP zeroization | Internal TypeScript / REST `/api/v4/optical/*` |
| Dual-Mode FEC & Pitcher-Catcher (`fecEngine.ts`, `pitcherCatcher.ts`) | $GF(2^8)$ RS/Fountain coding, CDR/PCI masking, leaky-bucket UDP, 8 MB cap + 2,048-batch LRU | Local/external UDP datagrams (`<= 1,244 B`) |
| VirtualDB & Persistence (`virtualdb.ts`, `persistence.ts`) | Volatile RAM CoW Merkle overlay (`0 B` disk) + SQLite WAL CR1/audit/RBAC durability | REST `/api/v4/virtualdb/*`, GraphQL/MCP |
| Drop-In Connectors (`src/core/connectors.ts`, `server/connectors.ts`, `egressClient.ts`) | RFC 5426 Syslog UDP, Webhook CDR proxy, read-only OPC-UA/Modbus, Splunk/Sentinel/QR bridge | REST `/api/v4/connectors/*`, UDP `:5514` |
| Compliance & SBOM (`compliancePack.ts`, `scripts/verify-bundle.mjs`, `generate-sbom.mjs`) | Signed 10-framework control assertions, CycloneDX 1.5 SBOM, offline verification | REST `/api/v4/compliance/*`, CLI |
| Control Plane UI (`src/App.tsx`, `MultiScaleInspectorDrawer.tsx`) | Bilingual `en` / `fr-CA` operator console, 4-Scale Inspector (`100x`–`100,000x`), Raw Grayscale mode | HTTP `:3145` |

## Trust Boundaries
- **Public interfaces**: Health (`GET /api/v4/health`), commercial package descriptor (`GET /api/v4/commercial/package`), SBOM (`GET /api/v4/compliance/sbom`), and signed compliance export (`GET /api/v4/compliance/report`).
- **Authentication requirements**: Fail-closed Bearer session auth (`VKLM_REQUIRE_AUTH=true`), `scrypt` password KDF, RFC 6238 TOTP MFA, and 5-attempt brute-force lockout.
- **Authorization boundaries**: Role-based access control (`admin`, `operator`, `auditor`) enforced on mutation, egress allowlist, ESTOP, re-key, and MCP call endpoints.
- **Data storage boundaries**: Speculative state remains strictly in volatile RAM (`0 B` disk mutation); control-plane security invariants (CR1 epoch, burned leases, RBAC, audit chain) persist in SQLite WAL (`./.data/vklm-diode-state.sqlite`).
- **External dependencies**: Default air-gapped mode (`VKLM_AI_PROVIDER=offline`) makes zero outbound network calls; optional local Ollama (`127.0.0.1:11434`) or Gemini API; external egress is fail-closed unless explicitly allowlisted by an admin.
- **Restricted execution surfaces**: Industrial write/control opcodes are blocked (`HTTP 403`); unapproved external hosts are blocked (`EGRESS_ALLOWLIST_BLOCKED`).

Public documentation must not expose secrets, sensitive implementation details, or confidential IP.

---

# 06. Product Boundaries & Limitations

## Supported
- Node.js `>= 22.12 LTS` (uses built-in `node:sqlite` WAL with zero native C++ build dependencies).
- Windows x64, Linux x64/arm64, and Docker (`docker-compose.airgap.yml` with `internal: true` network).
- 100% air-gapped deterministic operation (`VKLM_AI_PROVIDER=offline`) or local Ollama (`127.0.0.1:11434/v1`).

## Not Supported
- Bidirectional interactive TCP protocols across a physical one-way optical diode.
- Native PKCS#11 HSM hardware signing without installing a vendor-specific PKCS#11 native binding (currently fails closed with `PKCS11_HSM_UNAVAILABLE`).

## Known Limitations

| ID | Limitation | Impact | Mitigation |
|---|---|---|---|
| `VKLM-LIM-001` | Default key providers (`software-ram` / `encrypted-keyfile`) are software-backed (`hardwareBacked: false`) | Does not satisfy FIPS 140-3 Level 3 hardware root-of-trust on its own | Pair with a PKCS#11 HSM binding and physical optical diode hardware; status is honestly reported in compliance exports |
| `VKLM-LIM-002` | Independent third-party security audit and formal regulatory accreditation are `PENDING` | Developer/automated verification does not equate to external certification | Provide offline-verifiable bundles, CycloneDX SBOM, and reproducible test suite for evaluator inspection |
| `VKLM-LIM-003` | Pure TypeScript $GF(2^8)$ FEC achieves ~447 Mbps on a single core (at $k=8$, `1,200 B`) | 10 Gbps line-rate CDS deployments require native Rust/SIMD FEC offload | Use `k=8` micro-laminates for sub-Gbps enclaves; native Rust FEC acceleration is tracked on the roadmap |

See [docs/KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md) and [limitations.json](./limitations.json).

## Unverified Claims
- Independent third-party penetration testing, formal NCDSMO RTB accreditation, and 10 Gbps hardware line-rate testing have not yet been performed.

No capability should be presented as independently verified without appropriate evidence.

---

# 07. System Requirements

## Supported Environments

| Requirement | Specification |
|---|---|
| Operating System | Windows 10/11 x64, Linux (Ubuntu 22.04/24.04, RHEL 9), macOS |
| CPU | 2+ vCPU (x86_64 or arm64) |
| Memory | 512 MB minimum (2 GB recommended with local Vite build) |
| Storage | 500 MB free disk space (for dependencies and SQLite WAL state) |
| Runtime | Node.js `>= 22.12 LTS` (verified on `v22.23.5`) |
| Network | Zero internet required at runtime (`VKLM_AI_PROVIDER=offline`); locked local ports `:3145` (HTTP), `:9460` (raw TCP), optional `:5514` (Syslog UDP) |

## Dependencies
Core runtime dependencies are pinned in [package.json](./package.json) and inventoried in CycloneDX 1.5 format via `npm run sbom` (`297` resolved packages in `package-lock.json`, `0` known npm audit vulnerabilities as of `2026-12-28`).

---

# 08. Installation & Downloads

## Official Distribution
- Canonical GitHub Repository: `https://github.com/veklom-dev/vklm-diode-os`
- Sealed Release Kit (generated locally): `./release-sealed-kit/` with `SHA256SUMS.txt`

## Installation
```bash
git clone https://github.com/veklom-dev/vklm-diode-os.git
cd vklm-diode-os
npm install
cp .env.example .env
```

## Quick Start
```bash
# Build frontend and start air-gapped control plane on locked port 3145
npm run build
VKLM_AI_PROVIDER=offline VKLM_REQUIRE_AUTH=true npm start
```

## Verification
```bash
npm run lint
npm test
npm run demo:fec
npm run pilot
node scripts/validate-vgs-004.mjs
curl http://127.0.0.1:3145/api/v4/health
```

## Distribution Integrity
Run `npm run kit:seal` to generate `release-sealed-kit/SHA256SUMS.txt` and CycloneDX 1.5 `sbom.cdx.json`. Exported compliance reports can be verified completely offline with:
```bash
node scripts/verify-bundle.mjs vklm-compliance-report.json
```

---

# 09. Reproducibility & Evidence

## Reproduction Procedure
See [docs/REPRODUCIBILITY.md](./docs/REPRODUCIBILITY.md) for the exact step-by-step reproduction guide, expected outputs, and environmental constraints.

## Evidence Register

| Evidence ID | Claim | Artifact | Status |
|---|---|---|---|
| `VKLM-EVD-001` | 1,460B framing, CRC-32C (`0xE3069283`), Ed25519, raw TCP ingress (`:9460`), allowlist fail-closed | [src/core/engine.test.ts](./src/core/engine.test.ts) | `VERIFIED` *(automated test)* |
| `VKLM-EVD-002` | Dual-mode $GF(2^8)$ FEC ($k=8$, `1,200 B`, ~447 Mbps), 5,000-attack Catcher delamination & LRU cap | [scripts/bio-architecture-benchmark.mjs](./scripts/bio-architecture-benchmark.mjs) | `VERIFIED` *(host benchmark)* |
| `VKLM-EVD-003` | VirtualDB `0 B` disk mutation, Law 0 anti-replay across WAL restart, SHA-256 recomputed audit chain | [src/core/engine.test.ts](./src/core/engine.test.ts) | `VERIFIED` *(automated test)* |
| `VKLM-EVD-004` | RFC 5426 Syslog UDP, Webhook CDR/PCI masking, OPC-UA/Modbus read-only `403`, Skies `:5000` pilot + QR | [scripts/pilot-5min.mjs](./scripts/pilot-5min.mjs) | `VERIFIED` *(live local pilot)* |
| `VKLM-EVD-005` | Signed compliance bundle offline Ed25519 + SHA-256 verifier, CycloneDX 1.5 SBOM, 12-file Sealed Kit | [scripts/verify-bundle.mjs](./scripts/verify-bundle.mjs) | `VERIFIED` *(automated + E2E)* |

See [docs/EVIDENCE_REGISTER.md](./docs/EVIDENCE_REGISTER.md) and [evidence.json](./evidence.json).

## Falsification Conditions
Every technical claim in [capabilities.json](./capabilities.json) specifies an explicit observable falsification condition (for example: any single-bit tamper passing CRC-32C/Ed25519, any non-zero `physicalDiskBytesMutated` during VirtualDB staging/rollback, or any unapproved external host bypassing `EGRESS_ALLOWLIST_BLOCKED`).

## Independent Verification
Independent verification status: **`PENDING`** *(all current results are developer-reported and automated local/CI test results; independent third-party reproduction has not yet been completed)*.

---

# 10. Security & Privacy

## Security Model
Defense-in-depth across orthogonal verification layers: strict datagram bounds (`<= 1,244 B`), Castagnoli CRC-32C, path-traversal blocking (`isSafeRelPath`), CDR + PCI PAN/CVV masking, Ed25519 manifest & frame verification, SHA-256 recomputed hash-chained audit logs with complete AES-256-GCM envelopes, fail-closed RBAC + RFC 6238 TOTP MFA + 5-attempt lockout, and sub-microsecond ESTOP key zeroization.

## Threat Model
See [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md).

## Vulnerability Reporting
See [SECURITY.md](./SECURITY.md). Do not publicly disclose exploitable vulnerabilities before following the coordinated disclosure process.

## Data Handling
- **Data categories**: Operational telemetry frames, audit metadata, RBAC user hashes (`scrypt`), and encrypted OAuth2 vault items (`AES-256-GCM`).
- **Storage locations**: Speculative payloads stay in volatile RAM; control-plane state persists locally in `./.data/vklm-diode-state.sqlite`.
- **Encryption & access controls**: AES-256-GCM at rest for vault and audit envelopes; fail-closed Bearer RBAC.
- **Third-party processors**: None in default air-gapped mode (`VKLM_AI_PROVIDER=offline`).

## Regulatory Considerations
Design considerations include PIPEDA, Quebec Law 25, NIST SP 800-53 Rev. 5, NSA Raise the Bar (RTB), NERC CIP-005/015, IEC 62443-3-3, PCI DSS v4.0.1, EU DORA, NIS2, EU AI Act, and OWASP MCP Top 10. References to legislation or regulatory frameworks do not constitute proof of compliance.

---

# 11. Intellectual Property & Ownership

## Corporate IP Position
Veklom Inc. identifies this repository as part of its technology portfolio. This designation does not independently establish legal ownership of every included asset. Ownership must be supported by applicable agreements, assignments, licenses, and documented chain of title.

## IP Classification

| Category | Status |
|---|---|
| Source Code | `PENDING_VERIFICATION` |
| Documentation | `PENDING_VERIFICATION` |
| Trademarks | `NOT_REGISTERED` *(registration not claimed)* |
| Inventions | `NOT_DECLARED` |
| Third-Party Components | `REVIEWED_VIA_SBOM` *(see [NOTICE.md](./NOTICE.md))* |

## Patent Notice
No patent protection, patent application, or patent grant is implied unless explicitly documented.

## Third-Party Rights
Third-party software and materials remain subject to their respective licenses and ownership rights. See [NOTICE.md](./NOTICE.md).

---

# 12. Licensing

Repository License: **All Rights Reserved — Proprietary Evaluation License (Pending Formal Counsel Review)**.
See [LICENSE](./LICENSE). Public availability does not automatically mean open-source licensing.

Commercial licensing inquiries: `https://veklom.com` or `founder@veklom.com`.

---

# 13. Commercial Applications

## Intended Markets
- Critical Infrastructure & Industrial Automation (OT / SCADA / Utilities)
- Regulated Financial Services & Payment Enclaves (CDE / DORA)
- Defense, Aerospace & Air-Gapped AI Infrastructure

## Potential Applications
Enterprise air-gap egress add-on for Skies by Veklom (`:5000`) and Veklom ActiveCore (`:9500`), SIEM/SOC one-way telemetry export, and Law 0 governed MCP data filtering. See [COMMERCIAL_PACKAGING.md](./COMMERCIAL_PACKAGING.md).

## Commercial Availability
Status: **`PILOT`** *(commercial availability must not be inferred from technical implementation status alone)*.

## Enterprise Evaluation
Evaluators can run the turnkey Sealed Release Kit (`npm run kit:seal`), execute the 5-minute air-gap pilot (`npm run pilot`), and inspect offline-verified compliance artifacts without granting network egress.

## Partnership Opportunities
OEM hardware diode, HSM, and regulated enterprise design-partner inquiries: `founder@veklom.com`.

---

# 14. Machine Discovery & Integration

## Canonical Product Identity
- Product ID: `VKLM-DIODE-001`
- Canonical website: `https://veklom.com`
- Machine-readable metadata: [veklom.yaml](./veklom.yaml)
- Capabilities: [capabilities.json](./capabilities.json)
- Limitations: [limitations.json](./limitations.json)
- Evidence: [evidence.json](./evidence.json)

## Machine-to-Machine Discovery
This repository provides publicly readable product metadata for automated discovery, evaluation, and integration planning. Discovery does not grant execution authority, access to private source code or confidential evidence, commercial licensing rights, or permission to bypass authentication.

---

# 15. Search & AI Discovery

## Canonical Description
Veklom Diode Gateway (`vklm-diode-os`) is a Canadian-built unidirectional air-gap egress control plane and software appliance featuring exact 1,460-byte wire framing, dual-mode $GF(2^8)$ Forward Error Correction, volatile-RAM VirtualDB Law 0 isolation, drop-in SIEM/industrial connectors, and offline-verifiable Ed25519 compliance bundles.

## Relevant Technical Categories
- Unidirectional Data Diode & Air-Gap Security Gateways
- Forward Error Correction (Reed-Solomon & Rateless Fountain)
- Governed AI Agent Infrastructure & Model Context Protocol (MCP)

## Authoritative Sources
- Official website: `https://veklom.com`
- Canonical repository: `https://github.com/veklom-dev/vklm-diode-os`
- Machine-readable manifest: [veklom.yaml](./veklom.yaml)

No search ranking or AI recommendation placement is guaranteed.

---

# 16. Governance & Release Controls

Before any release is promoted to production:
- Documentation and VGS-004 manifest validation (`node scripts/validate-vgs-004.mjs`) pass.
- Licensing status and third-party notices are reviewed.
- Security checks (`npm run lint`, `npm test`) pass with zero failures.
- Evidence references resolve to concrete artifacts.
- Sealed Release Kit artifacts and `SHA256SUMS.txt` are verified.
- Known limitations are disclosed and appropriate approvals are recorded.

## Change Management
Material changes are documented in [CHANGELOG.md](./CHANGELOG.md).

---

# 17. Roadmap

## Released
- v4.0.0: SQLite WAL persistence, pluggable KeyProvider, 1,460B raw TCP ingress (`:9460`), allowlisted TCP/TLS/UDP egress, dual-mode $GF(2^8)$ FEC ($k=8$, `1,200 B`), hardened Pitcher-Catcher with 2,048-batch LRU, drop-in Syslog/Webhook/OPC-UA/Skies connectors, CycloneDX 1.5 SBOM, 4-Scale Inspector & Raw Grayscale UI, and VGS-004 repository standard.

## In Progress
- Legal counsel review of incorporation disclosures, copyright ownership, and commercial license terms.
- Independent third-party verification and hardware HSM / optical diode lab testing.

## Planned
- Native Rust/SIMD FEC offload for 10 Gbps line-rate CDS deployments.
- Vendor-specific PKCS#11 HSM native driver bindings for FIPS 140-3 Level 3 attestation.

Roadmap entries are objectives, not guarantees.

---

# 18. Support & Contributions

- **Documentation**: [docs/INDEX.md](./docs/INDEX.md)
- **Issues**: Report bugs via GitHub Issues on `https://github.com/veklom-dev/vklm-diode-os/issues` (security vulnerabilities must follow [SECURITY.md](./SECURITY.md)).
- **Contributions**: See [CONTRIBUTING.md](./CONTRIBUTING.md).
- **Support**: See [SUPPORT.md](./SUPPORT.md).

---

# 19. Federal Incorporation Disclaimer

Veklom Inc. is identified as a Canadian corporation incorporated under the Canada Business Corporations Act. Federal incorporation does not constitute:
- Government of Canada endorsement.
- Regulatory certification.
- Approval of software or security claims.
- Patent protection or trademark registration.
- Automatic transfer of intellectual property.
- A guarantee of commercial or technical performance.

References to Canadian sovereignty, privacy, security, or regulatory frameworks must be supported by the relevant legal and technical evidence. No government affiliation or endorsement is implied unless expressly documented.

---

# 20. Legal Notices

Copyright © 2026 Veklom Inc. *(copyright ownership verification pending formal counsel review)*. All rights reserved except as expressly permitted by applicable licenses. Software and documentation are subject to the applicable license terms, third-party notices, and enforceable agreements. Nothing in this repository constitutes legal advice, regulatory certification, or a guarantee of suitability for a particular purpose.

---

# 21. Corporate Footer

**VEKLOM** — *Where Cloud Meets Its Private Side.*  
Canadian Technology · Governed Execution · Sovereign Infrastructure  
https://veklom.com

**VGS-004** — Corporate Repository, Discovery & Evidence Standard  
Documentation Version: `1.0.0-draft` · Last Reviewed: `2026-12-28`
