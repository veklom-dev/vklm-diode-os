# Security Policy — Veklom Diode Gateway (`vklm-diode-os`)

## Coordinated Vulnerability Disclosure
Please **do not** open public GitHub issues for exploitable security vulnerabilities.

Report vulnerabilities privately to:
- **Email:** `security@veklom.com` (cc: `anthony@veklom.com`)
- **Include:** Component/file path, reproduction steps, impact assessment, and any proof-of-concept input.

We aim to acknowledge reports within 48 hours and provide a remediation timeline after triage.

## Security Architecture Highlights
- Fail-closed RBAC (`VKLM_REQUIRE_AUTH=true`), `scrypt` password KDF, RFC 6238 TOTP MFA, and 5-attempt brute-force lockout.
- Sub-microsecond Master ESTOP private-key zeroization.
- Recomputed SHA-256 hash-chained audit log with complete AES-256-GCM encrypted envelopes.
- Strict Catcher receiver hardening: `<= 1,244 B` datagram bounds, `isSafeRelPath` traversal guard, 8 MB saturating batch cap, and 2,048-batch LRU eviction.
- Default 100% air-gapped deterministic mode (`VKLM_AI_PROVIDER=offline`).

See [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) for the full threat model.
