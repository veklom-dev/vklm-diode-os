# Known Limitations — Veklom Diode Gateway (`vklm-diode-os`)

| ID | Limitation | Practical Impact | Mitigation |
|---|---|---|---|
| `VKLM-LIM-001` | Default key providers (`software-ram`, `encrypted-keyfile`) are software-backed (`hardwareBacked: false`) | Does not independently satisfy FIPS 140-3 Level 3 hardware root-of-trust | Attach vendor PKCS#11 HSM binding and physical optical diode hardware; status is transparently reported in all compliance bundles |
| `VKLM-LIM-002` | Independent third-party security audit and formal regulatory accreditation are `PENDING` | Automated local/CI results are developer-verified, not external certifications | Ship reproducible tests, CycloneDX 1.5 SBOM, and offline `verify-bundle.mjs` for independent evaluator review |
| `VKLM-LIM-003` | Pure TypeScript $GF(2^8)$ FEC achieves ~447 Mbps single-core throughput ($k=8$, `1,200 B` shards) | Multi-gigabit (10 Gbps) CDS workloads require native SIMD/Rust offload | Use `k=8` sub-batched profiles for sub-Gbps enclaves; native Rust FEC acceleration is on the roadmap |

Machine-readable mirror: [limitations.json](../limitations.json).
