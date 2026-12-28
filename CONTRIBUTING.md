# Contributing to Veklom Diode Gateway (`vklm-diode-os`)

This repository is currently maintained internally by **Veklom Inc.** and is not accepting unsolicited external pull requests while formal contributor IP assignment terms are under legal counsel review.

## Reporting Bugs or Evaluation Feedback
- For non-security bugs, documentation issues, or enterprise evaluation feedback, open a GitHub Issue at `https://github.com/veklom-dev/vklm-diode-os/issues`.
- For security vulnerabilities, follow [SECURITY.md](./SECURITY.md).

## Internal Contributor Requirements
All internal changes must pass:
```bash
npm run lint
npm test
npm run build
node scripts/validate-vgs-004.mjs
```
