# Releases — Veklom Diode Gateway (`vklm-diode-os`)

## v4.0.0 (`2026-12-28`)
- **Status:** Pilot / Developer-Verified (`24/24` automated tests passing, `tsc --noEmit` 0 errors, Vite production build clean).
- **Distribution:** Source repository + reproducible `release-sealed-kit/` (`npm run kit:seal` generates `SHA256SUMS.txt` and CycloneDX 1.5 `sbom.cdx.json`).
- **Locked Ports:** `:3145` (HTTP API/UI), `:9460` (raw 1,460B TCP ingress), optional `:5514` (Syslog RFC 5426 UDP).
- **Verification:**
  ```bash
  npm run lint && npm test && npm run build && npm run kit:seal
  node scripts/validate-vgs-004.mjs
  ```
