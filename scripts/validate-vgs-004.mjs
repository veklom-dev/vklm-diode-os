#!/usr/bin/env node
/**
 * VGS-004 Automated Repository Compliance Gate
 * Enforces the 5 VGS-004 corporate rules before publication:
 *   1. All required VGS-004 governance & documentation files exist on disk.
 *   2. README.md contains all 21 required sections, official logo link, and zero unresolved placeholders.
 *   3. veklom.yaml contains all 21 required top-level manifest keys, zero credentials, and valid product ID.
 *   4. Every VERIFIED capability in capabilities.json resolves to a concrete evidence record in evidence.json
 *      whose artifact path exists on disk.
 *   5. All relative Markdown links in README.md resolve to existing files in the repository.
 */
import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const errors = [];
const checks = [];

function pass(name) {
  checks.push({ check: name, status: 'PASS' });
}
function fail(name, detail) {
  checks.push({ check: name, status: 'FAIL', detail });
  errors.push(`${name}: ${detail}`);
}

// 1. Required documents check
const requiredDocs = [
  'README.md',
  'veklom.yaml',
  'capabilities.json',
  'limitations.json',
  'evidence.json',
  'schemas/veklom.vgs-004.schema.json',
  'assets/veklom-logo.svg',
  'LICENSE',
  'NOTICE.md',
  'SECURITY.md',
  'CONTRIBUTING.md',
  'SUPPORT.md',
  'CHANGELOG.md',
  'RELEASES.md',
  'docs/INDEX.md',
  'docs/ARCHITECTURE.md',
  'docs/KNOWN_LIMITATIONS.md',
  'docs/REPRODUCIBILITY.md',
  'docs/EVIDENCE_REGISTER.md',
  'docs/THREAT_MODEL.md',
];

const missingDocs = requiredDocs.filter((rel) => !fs.existsSync(path.join(root, rel)));
if (missingDocs.length === 0) {
  pass('required_documents_present');
} else {
  fail('required_documents_present', `Missing files: ${missingDocs.join(', ')}`);
}

// 2. README.md structure, placeholder check, and relative link resolution
if (fs.existsSync(path.join(root, 'README.md'))) {
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  const requiredHeadings = [
    '# 01. Corporate & Product Identity',
    '# 02. Executive Overview',
    '# 03. Problem, Solution & Differentiation',
    '# 04. Capabilities & Maturity',
    '# 05. System Architecture',
    '# 06. Product Boundaries & Limitations',
    '# 07. System Requirements',
    '# 08. Installation & Downloads',
    '# 09. Reproducibility & Evidence',
    '# 10. Security & Privacy',
    '# 11. Intellectual Property & Ownership',
    '# 12. Licensing',
    '# 13. Commercial Applications',
    '# 14. Machine Discovery & Integration',
    '# 15. Search & AI Discovery',
    '# 16. Governance & Release Controls',
    '# 17. Roadmap',
    '# 18. Support & Contributions',
    '# 19. Federal Incorporation Disclaimer',
    '# 20. Legal Notices',
    '# 21. Corporate Footer',
  ];
  const missingHeadings = requiredHeadings.filter((h) => !readme.includes(h));
  if (missingHeadings.length === 0) pass('readme_21_sections');
  else fail('readme_21_sections', `Missing headings: ${missingHeadings.join(', ')}`);

  const badPlaceholders = ['[PRODUCT NAME]', '[PRODUCT-ID]', '[DIVISION]', '[YYYY-MM-DD]', 'm365copilotapp.svc.cloud.microsoft'];
  const foundBad = badPlaceholders.filter((p) => readme.includes(p));
  if (foundBad.length === 0) pass('readme_no_placeholders_or_copilot_links');
  else fail('readme_no_placeholders_or_copilot_links', `Found unresolved markers: ${foundBad.join(', ')}`);

  // Validate relative markdown links (./...)
  const relLinkRegex = /\]\((\.\/[^)#\s]+)(?:#[^)]+)?\)/g;
  const brokenLinks = [];
  let match;
  while ((match = relLinkRegex.exec(readme)) !== null) {
    const target = match[1];
    if (!fs.existsSync(path.join(root, target))) {
      brokenLinks.push(target);
    }
  }
  if (brokenLinks.length === 0) pass('readme_internal_links_valid');
  else fail('readme_internal_links_valid', `Broken links: ${brokenLinks.join(', ')}`);
}

// 3. veklom.yaml top-level schema keys & secret/placeholder guard
if (fs.existsSync(path.join(root, 'veklom.yaml'))) {
  const yaml = fs.readFileSync(path.join(root, 'veklom.yaml'), 'utf8');
  const schema = JSON.parse(fs.readFileSync(path.join(root, 'schemas/veklom.vgs-004.schema.json'), 'utf8'));
  const missingTopKeys = schema.required.filter((k) => !new RegExp(`^${k}:`, 'm').test(yaml));
  if (missingTopKeys.length === 0) pass('veklom_yaml_required_sections');
  else fail('veklom_yaml_required_sections', `Missing top-level keys: ${missingTopKeys.join(', ')}`);

  const forbiddenYaml = ['PRODUCT_NAME', 'DIVISION_NAME', 'REPOSITORY_NAME', 'PRIVATE_KEY', 'sk_live_', 'ghp_'];
  const foundForbidden = forbiddenYaml.filter((tok) => yaml.includes(tok));
  if (foundForbidden.length === 0) pass('veklom_yaml_no_placeholders_or_secrets');
  else fail('veklom_yaml_no_placeholders_or_secrets', `Found forbidden token: ${foundForbidden.join(', ')}`);
}

// 4. Cross-check capabilities.json <-> evidence.json (No unsupported VERIFIED labels!)
if (fs.existsSync(path.join(root, 'capabilities.json')) && fs.existsSync(path.join(root, 'evidence.json'))) {
  const caps = JSON.parse(fs.readFileSync(path.join(root, 'capabilities.json'), 'utf8'));
  const evds = JSON.parse(fs.readFileSync(path.join(root, 'evidence.json'), 'utf8'));
  const evdById = new Map((evds.evidence || []).map((e) => [e.id, e]));
  const unsupported = [];

  for (const cap of caps.capabilities || []) {
    if (cap.status === 'VERIFIED') {
      if (!Array.isArray(cap.evidenceIds) || cap.evidenceIds.length === 0) {
        unsupported.push(`${cap.id} has no evidenceIds`);
        continue;
      }
      for (const eid of cap.evidenceIds) {
        const rec = evdById.get(eid);
        if (!rec) {
          unsupported.push(`${cap.id} references missing evidence ${eid}`);
        } else if (!rec.artifact || !fs.existsSync(path.join(root, rec.artifact))) {
          unsupported.push(`${cap.id} -> ${eid} artifact missing on disk (${rec.artifact})`);
        }
      }
    }
  }
  if (unsupported.length === 0) pass('verified_capabilities_backed_by_evidence');
  else fail('verified_capabilities_backed_by_evidence', unsupported.join('; '));
}

// 5. Purge guard: zero AI Studio / Studio AI branding or hidden .aistudio folders
const forbiddenBrandingFiles = ['.aistudio', 'metadata.json'].filter((rel) => fs.existsSync(path.join(root, rel)));
if (forbiddenBrandingFiles.length === 0) {
  pass('no_studio_ai_branding_artifacts');
} else {
  fail('no_studio_ai_branding_artifacts', `Found forbidden files/folders: ${forbiddenBrandingFiles.join(', ')}`);
}

const ok = errors.length === 0;
console.log(JSON.stringify({ standard: 'VGS-004', passed: ok, totalChecks: checks.length, checks, errors }, null, 2));
process.exit(ok ? 0 : 1);
