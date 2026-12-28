# Third-Party Notices & Attributions

**Veklom Diode Gateway (`vklm-diode-os`)** incorporates third-party open-source packages managed via `package.json` and `package-lock.json`.

A complete, machine-readable CycloneDX 1.5 Software Bill of Materials (SBOM) listing every resolved package, version, SPDX license identifier, and SHA-512 integrity hash can be generated at any time via:

```bash
npm run sbom
```

Key direct third-party dependencies include:
- **React / React DOM** (MIT)
- **Express** (MIT)
- **GraphQL-js** (MIT)
- **Vite / Tailwind CSS / Lucide React / Motion** (MIT / ISC)
- **QRCode** (MIT)
- **@google/genai** (Apache-2.0 — optional connected AI provider; zero outbound calls when `VKLM_AI_PROVIDER=offline`)

All third-party materials remain subject to their respective licenses and copyright holders.
