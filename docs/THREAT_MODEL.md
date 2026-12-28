# Threat Model — Veklom Diode Gateway (`vklm-diode-os`)

## Adversarial Attack Surfaces & Mitigations

| Threat Class | Attack Vector | Enforced Defense Layer | Verification |
|---|---|---|---|
| **UDP Flood / Heap Exhaustion** | Oversized datagrams or random `batchId` spam aimed at external Catcher | Strict `<= 1,244 B` pre-allocation drop, 8 MB saturating arithmetic cap, 2,048-batch LRU + 60s TTL eviction | `engine.test.ts` + `bio-architecture-benchmark.mjs` |
| **Path Traversal** | `../`, absolute paths, NUL bytes, or Windows drive letters in manifest paths | `isSafeRelPath()` fail-closed rejection and batch buffer flush | `engine.test.ts` |
| **Bit-Flip / Parity Poisoning** | Corrupting optical/UDP frames or injecting poisoned FEC parity shards | Castagnoli CRC-32C per frame + mandatory post-reassembly SHA-256 + Ed25519 manifest check | `engine.test.ts` + `falsifier.ts` |
| **Replay / Rollback After Restart** | Replaying a previously valid CapabilityLease or frame after server reboot | Monotonic CR1 epoch & burned leases persisted in SQLite WAL (`MAX` ratchet) | `engine.test.ts` |
| **Industrial Return-Path Control** | Sending Modbus/OPC-UA write/actuate commands across the telemetry mirror | `FORBIDDEN_INDUSTRIAL_WRITE_OPS` fail-closed block (`HTTP 403`) + audit alert | `engine.test.ts` |
| **SSRF / Unauthorized Egress** | Directing egress sockets to unapproved external hosts | Admin-only egress allowlist (`EGRESS_ALLOWLIST_BLOCKED`) + RBAC + 5-attempt login lockout | `engine.test.ts` |
| **PII / Cardholder Data Leakage** | Raw PAN, CVV, or bearer/cookie headers crossing enclave boundary | `disarmAndSanitizePayload()` CDR stripping + PCI DSS Req 3.3/3.4 PAN/CVV masking | `engine.test.ts` |
