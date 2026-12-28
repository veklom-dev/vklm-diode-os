#!/usr/bin/env node
/**
 * Offline Cryptographic Compliance Bundle Verifier (Zero Server / Zero Network Required)
 * Usage:
 *   node scripts/verify-bundle.mjs path/to/vklm-compliance-report.json
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalizeJson).join(',') + ']';
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',') + '}';
}

const targetPath = process.argv[2];
if (!targetPath) {
  console.error('Usage: node scripts/verify-bundle.mjs <vklm-compliance-report.json>');
  process.exit(2);
}

const raw = JSON.parse(fs.readFileSync(targetPath, 'utf8'));
const { bundleSha256, vchipSignatureHex, ...body } = raw;
const recomputed = crypto.createHash('sha256').update(canonicalizeJson(body)).digest('hex');
const sha256Match = recomputed === bundleSha256;

let signatureVerified = false;
const pubHex = raw?.vchipEnclave?.publicKeyHex;
if (vchipSignatureHex && pubHex) {
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const spkiDer = Buffer.concat([spkiPrefix, Buffer.from(pubHex, 'hex')]);
  const pubKey = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  signatureVerified = crypto.verify(
    null,
    Buffer.from(bundleSha256, 'utf8'),
    pubKey,
    Buffer.from(vchipSignatureHex, 'hex')
  );
}

const auditChainIntact = Boolean(raw?.auditChainVerification?.intact);
const valid = sha256Match && signatureVerified && auditChainIntact;

console.log(
  JSON.stringify(
    {
      file: targetPath,
      valid,
      sha256Match,
      signatureVerified,
      auditChainIntact,
      enclaveId: raw?.vchipEnclave?.enclaveId ?? null,
      monotonicEpoch: raw?.vchipEnclave?.monotonicEpoch ?? null,
      bundleSha256,
    },
    null,
    2
  )
);

process.exit(valid ? 0 : 1);
