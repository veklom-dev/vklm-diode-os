#!/usr/bin/env node
/**
 * Turnkey Sealed Release Kit Assembler
 * Builds release-sealed-kit/ with:
 * - Hardened Docker & air-gap Compose configs (locked ports 3145 & 9460)
 * - Pre-built Drop-In Connector templates (Syslog RFC 5426, Webhook Splunk HEC, OPC-UA Historian)
 * - Automated CycloneDX 1.5 SBOM (PCI DSS v4.0.1 Req 6.3.2)
 * - Offline Compliance Bundle Verifier & Commercial Packaging guide
 * - Reproducible SHA256SUMS.txt manifest
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const root = process.cwd();
const kitDir = path.join(root, 'release-sealed-kit');

fs.rmSync(kitDir, { recursive: true, force: true });
fs.mkdirSync(path.join(kitDir, 'connectors'), { recursive: true });
fs.mkdirSync(path.join(kitDir, 'scripts'), { recursive: true });

// 1. Copy hardened deployment & commercial files
const filesToCopy = [
  ['Dockerfile', 'Dockerfile'],
  ['docker-compose.airgap.yml', 'docker-compose.airgap.yml'],
  ['.env.example', '.env.example'],
  ['COMMERCIAL_PACKAGING.md', 'COMMERCIAL_PACKAGING.md'],
  ['scripts/verify-bundle.mjs', 'scripts/verify-bundle.mjs'],
  ['scripts/sealed-demo.mjs', 'scripts/sealed-demo.mjs'],
  ['scripts/pilot-5min.mjs', 'scripts/pilot-5min.mjs'],
  ['scripts/bio-architecture-benchmark.mjs', 'scripts/bio-architecture-benchmark.mjs'],
];

for (const [srcRel, dstRel] of filesToCopy) {
  fs.copyFileSync(path.join(root, srcRel), path.join(kitDir, dstRel));
}

// 2. Generate fresh CycloneDX 1.5 SBOM directly into the kit
execFileSync(process.execPath, [path.join(root, 'scripts', 'generate-sbom.mjs'), path.join(kitDir, 'sbom.cdx.json')], {
  cwd: root,
  stdio: 'pipe',
});

// 3. Emit pre-built Drop-In Connector configuration templates
fs.writeFileSync(
  path.join(kitDir, 'connectors', 'syslog-siem.example.json'),
  JSON.stringify(
    {
      connector: 'syslog_rfc5426',
      transport: 'udp',
      listenHost: '127.0.0.1',
      listenPort: 5514,
      envVar: 'VKLM_SYSLOG_UDP_PORT=5514',
      downstreamSiemTarget: 'udp://10.20.0.50:514',
      notes: 'Add downstream SIEM target via POST /api/v4/egress/targets or VKLM_EGRESS_ALLOWLIST.',
    },
    null,
    2
  ) + '\n'
);

fs.writeFileSync(
  path.join(kitDir, 'connectors', 'webhook-splunk-hec.example.json'),
  JSON.stringify(
    {
      connector: 'webhook_cdr_proxy',
      ingestEndpoint: 'http://127.0.0.1:3145/api/v4/connectors/webhook/ingest',
      cdrSanitization: { stripStatefulHeaders: true, maskPciPanCvv: true },
      sampleBody: {
        source: 'skies-by-veklom',
        maskPciPanCvv: true,
        payload: { event: 'AUDIT_RECEIPT', receiptId: 'RCPT-0001', status: 'VERIFIED_SAFE' },
      },
    },
    null,
    2
  ) + '\n'
);

fs.writeFileSync(
  path.join(kitDir, 'connectors', 'opcua-historian.example.json'),
  JSON.stringify(
    {
      connector: 'industrial_opcua_modbus_mirror',
      ingestEndpoint: 'http://127.0.0.1:3145/api/v4/connectors/industrial/ingest',
      readOnlyEnforced: true,
      blockedOperations: ['write', 'write_single_coil', 'write_single_register', 'opcua_write', 'control_command'],
      sampleBody: {
        protocol: 'opcua',
        sourceAssetId: 'substation-plc-01',
        operation: 'read',
        nodeOrRegister: 'ns=2;s=Turbine.RPM',
        value: 3600.4,
        unit: 'RPM',
        quality: 'GOOD',
      },
    },
    null,
    2
  ) + '\n'
);

// 4. Walk kit files deterministically and write SHA256SUMS.txt
function walkFiles(dir, base = dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, base));
    } else if (entry.name !== 'SHA256SUMS.txt') {
      out.push(path.relative(base, full).replace(/\\/g, '/'));
    }
  }
  return out.sort();
}

const relFiles = walkFiles(kitDir);
const checksumLines = relFiles.map((rel) => {
  const data = fs.readFileSync(path.join(kitDir, rel));
  const hash = crypto.createHash('sha256').update(data).digest('hex');
  return `${hash}  ${rel}`;
});
fs.writeFileSync(path.join(kitDir, 'SHA256SUMS.txt'), checksumLines.join('\n') + '\n', 'utf8');

console.log(
  JSON.stringify(
    {
      kitDir,
      filesSealed: relFiles.length,
      manifest: path.join(kitDir, 'SHA256SUMS.txt'),
    },
    null,
    2
  )
);
