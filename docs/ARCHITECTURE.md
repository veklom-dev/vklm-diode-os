# System Architecture — Veklom Diode Gateway (`vklm-diode-os`)

## High-Level Unidirectional Topology

```
[Skies :5000 / ActiveCore :9500 / OT PLC / Syslog :5514]
                         │
                         ▼
       ┌───────────────────────────────────────┐
       │   PITCHER (High-Trust Enclave :3145)  │
       │  • CDR Sanitizer + PCI PAN/CVV Mask   │
       │  • 1,460B MSS / 1,200B k=8 GF(2^8)FEC │
       │  • Ed25519 Manifest + Leaky Bucket    │
       └──────────────────┬────────────────────┘
                          │ Unidirectional UDP / Optical QR / Allowlisted Egress
                          ▼ (Zero Return Channel)
       ┌───────────────────────────────────────┐
       │    HARDENED CATCHER (External Side)   │
       │  • <= 1,244B Bound + CRC-32C Check    │
       │  • 8 MB Cap + 2,048-Batch LRU Evict   │
       │  • isSafeRelPath + FEC Reconstruction │
       │  • Mandatory SHA-256 + Ed25519 Verify │
       └──────────────────┬────────────────────┘
                          │
                          ▼
   [Splunk HEC / MS Sentinel / SIEM / Offline Verifier]
```

## Locked Ports (Zero VEKLOM Overlap)
- **HTTP Control Plane & UI:** `3145` (default; runtime warning if set in reserved CapabilityOS ranges `3000–3099` or `8000–8099`)
- **Raw 1,460-Byte TCP Ingress:** `9460` (`VKLM_RAW_INGRESS_PORT`)
- **Optional Syslog RFC 5426 UDP:** `5514` (`VKLM_SYSLOG_UDP_PORT`)
- **Local Ollama (Optional Air-Gapped LLM):** `127.0.0.1:11434`

## Trust Boundaries
1. **Ingress Boundary**: All incoming frames undergo exact size, magic header (`VKLM` / `VKPC`), Castagnoli CRC-32C, and threat-hunting checks before entering RAM.
2. **Volatile RAM vs. Control-Plane Disk**: Speculative `VirtualDB` CoW overlays remain 100% volatile RAM (`0 B` physical disk mutation). Only control-plane security invariants (CR1 monotonic epoch, burned Law 0 leases, RBAC, vault, audit hash chain) persist in SQLite WAL (`./.data/vklm-diode-state.sqlite`).
3. **Authority Boundary (Law 0)**: Committing speculative state requires a fresh, single-use, Ed25519-signed `CapabilityLease` with strictly monotonic epoch `> lastBurnedEpoch`.
4. **Egress Boundary**: External targets are fail-closed (`EGRESS_ALLOWLIST_BLOCKED`) unless explicitly allowlisted by an `admin` role or `VKLM_EGRESS_ALLOWLIST`.
