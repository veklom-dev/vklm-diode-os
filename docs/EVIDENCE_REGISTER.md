# Evidence Register — Veklom Diode Gateway (`vklm-diode-os`)

**Independent Verification Status:** `PENDING` *(all records below are developer-reported / automated local and CI verification results)*.

| Evidence ID | Claim ID | Scope | Artifact | Command | Date |
|---|---|---|---|---|---|
| `VKLM-EVD-001` | `VKLM-CAP-001` | Automated Unit & Integration Test | [src/core/engine.test.ts](../src/core/engine.test.ts) | `npm test` | `2026-12-28` |
| `VKLM-EVD-002` | `VKLM-CAP-002` | Host Benchmark & 5,000-Attack Stress Simulation | [scripts/bio-architecture-benchmark.mjs](../scripts/bio-architecture-benchmark.mjs) | `npm run bench:bio && npm run demo:fec` | `2026-12-28` |
| `VKLM-EVD-003` | `VKLM-CAP-003` | Automated WAL Restart & Anti-Replay Test | [src/core/engine.test.ts](../src/core/engine.test.ts) | `npm test` | `2026-12-28` |
| `VKLM-EVD-004` | `VKLM-CAP-004` | Live Local Pilot & Connector Unit Tests | [scripts/pilot-5min.mjs](../scripts/pilot-5min.mjs) | `npm run pilot && npm test` | `2026-12-28` |
| `VKLM-EVD-005` | `VKLM-CAP-005` | Offline Ed25519 Bundle Verifier & CycloneDX SBOM | [scripts/verify-bundle.mjs](../scripts/verify-bundle.mjs) | `npm run sbom && npm run kit:seal` | `2026-12-28` |

Machine-readable mirror: [evidence.json](../evidence.json).
