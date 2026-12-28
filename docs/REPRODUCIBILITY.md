# Reproducibility Guide — Veklom Diode Gateway (`vklm-diode-os`)

## Prerequisites
- **Runtime:** Node.js `>= 22.12 LTS` (verified on `v22.23.5`, required for built-in `node:sqlite`)
- **OS:** Windows 10/11 x64, Linux x64/arm64, or macOS

## Exact Reproduction Steps
```bash
# 1. Install dependencies from lockfile
npm install

# 2. TypeScript strict typecheck (expected: 0 errors)
npm run lint

# 3. Run all 24 automated unit & integration tests (expected: 24/24 pass, 0 fail)
npm test

# 4. Production frontend build (expected: dist/ generated cleanly)
npm run build

# 5. Live localhost UDP impairment & dual-mode FEC recovery demo (expected: allPassed: true)
npm run demo:fec

# 6. Empirical 4-experiment FEC & 5,000-attack Catcher stress benchmark
npm run bench:bio

# 7. 5-minute air-gap pilot (bridges live Skies :5000 if running, or falls back to Syslog CEF)
npm run pilot

# 8. Generate CycloneDX 1.5 SBOM & assemble 12-file Sealed Release Kit + SHA256SUMS.txt
npm run kit:seal

# 9. Run automated VGS-004 repository compliance gate (expected: all checks PASS)
node scripts/validate-vgs-004.mjs
```

## Environmental Notes
- `npm run pilot` connects to `http://127.0.0.1:5000/api/ready` if Skies is running locally; otherwise it cleanly tests an offline Syslog CEF frame.
- All compliance bundles exported from `GET /api/v4/compliance/report` can be verified offline via `node scripts/verify-bundle.mjs <file.json>`.
