# Changelog — Veklom Diode Gateway (`vklm-diode-os`)

## [4.0.0] — 2026-12-28
### Added
- **VGS-004 Corporate Repository Standard**: Standardized `README.md`, machine-readable `veklom.yaml`, `capabilities.json`, `limitations.json`, `evidence.json`, formal JSON Schema (`schemas/veklom.vgs-004.schema.json`), automated validator (`scripts/validate-vgs-004.mjs`), and GitHub Actions gate (`.github/workflows/vgs-004-gate.yml`).
- **Dual-Mode $GF(2^8)$ FEC & Hardened Pitcher-Catcher**: Adaptive `k=8` sub-batched `1,200 B` Reed-Solomon & Rateless Fountain FEC (~447 Mbps single-core TS), CDR/PCI PAN+CVV masking, leaky-bucket UDP pacing, 8 MB saturating memory cap, and 2,048-batch LRU eviction.
- **Drop-In Ecosystem Connectors**: RFC 5426 Syslog UDP listener (`:5514`), Webhook CDR proxy, read-only OPC-UA/Modbus mirror (blocking write opcodes with `HTTP 403`), Splunk HEC / MS Sentinel formatters, optical QR frame generator, and embedded Skies/ActiveCore egress client.
- **4-Scale Multi-Instrument Inspector & Raw Grayscale UI Mode**: `100x`–`100,000x` progressive disclosure drawer with literal `DOMAIN.CONDITION` epistemic tokens.
- **Durable Control Plane & Compliance Pack**: Node 22 built-in SQLite WAL persistence for monotonic CR1 epoch, burned Law 0 leases, RBAC, vault, and recomputed SHA-256 audit chain; CycloneDX 1.5 SBOM (`npm run sbom`); offline verifier (`scripts/verify-bundle.mjs`); and 12-file Sealed Release Kit (`npm run kit:seal`).
- **Locked VEKLOM Ports**: Default HTTP `:3145`, raw 1,460B TCP ingress `:9460`, optional Syslog UDP `:5514` (zero collision with CapabilityOS `3000–3099` / `8000–8099` or other VEKLOM services).
