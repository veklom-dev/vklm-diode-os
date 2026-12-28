#!/usr/bin/env node
/**
 * Automated CycloneDX 1.5 SBOM Generator (PCI DSS v4.0.1 Req 6.3.2)
 * Reads real package.json + package-lock.json and writes sbom.cdx.json + SHA-256 hash.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const projectRoot = process.cwd();
const outPath = path.resolve(process.argv[2] || path.join(projectRoot, 'sbom.cdx.json'));

const pkg = JSON.parse(fs.readFileSync(path.join(projectRoot, 'package.json'), 'utf8'));
const lockPath = path.join(projectRoot, 'package-lock.json');
const components = [];

if (fs.existsSync(lockPath)) {
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  for (const [pkgKey, meta] of Object.entries(lock.packages || {})) {
    if (!pkgKey || !pkgKey.startsWith('node_modules/')) continue;
    const name = pkgKey.replace(/^.*node_modules\//, '');
    const version = meta.version || 'unknown';
    const purl = `pkg:npm/${name.startsWith('@') ? name.replace('/', '%2F') : name}@${version}`;
    components.push({
      type: 'library',
      name,
      version,
      scope: meta.dev ? 'optional' : 'required',
      purl,
      ...(meta.license ? { licenses: [{ license: { id: meta.license } }] } : {}),
      ...(meta.integrity ? { hashes: [{ alg: 'SHA-512', content: meta.integrity }] } : {}),
    });
  }
}

const sbom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  serialNumber: `urn:uuid:${crypto.randomUUID()}`,
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    component: {
      type: 'application',
      name: pkg.name || 'vklm-diode-os',
      version: pkg.version || '4.0.0',
      description: pkg.description || 'Veklom Diode Gateway',
    },
    properties: [
      { name: 'pci-dss:requirement', value: '6.3.2' },
      { name: 'veklom:totalComponents', value: String(components.length) },
    ],
  },
  components,
};

const serialized = JSON.stringify(sbom, null, 2) + '\n';
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, serialized, 'utf8');
const sha256 = crypto.createHash('sha256').update(serialized).digest('hex');

console.log(JSON.stringify({ outPath, componentsCount: components.length, sha256 }, null, 2));
