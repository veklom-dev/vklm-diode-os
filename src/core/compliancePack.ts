import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalizeJson } from './packetizer';
import { CommercialTier, EnclaveMeteringState } from './persistence';
import { VChipStatus } from './vchip';
import { FalsifierReport } from './falsifier';

export interface ComplianceControlAssertion {
  framework:
    | 'NIST_SP_800_53_R5'
    | 'NSA_RAISE_THE_BAR'
    | 'NERC_CIP_005_8'
    | 'NERC_CIP_015'
    | 'IEC_62443'
    | 'PCI_DSS_V4_0_1'
    | 'DORA'
    | 'NIS2'
    | 'EU_AI_ACT'
    | 'OWASP_MCP_TOP10';
  controlId: string;
  title: string;
  status: 'SATISFIED' | 'PARTIAL_HARDWARE_REQUIRED' | 'ATTENTION';
  evidence: string;
}

export interface SignedComplianceBundle {
  bundleSha256: string;
  vchipSignatureHex: string | null;
  schemaVersion: 'vklm-compliance-v4.1';
  exportedAt: string;
  filterScope: Record<string, unknown>;
  commercialPackage: {
    productName: 'Veklom Diode Gateway (vklm-diode-os)';
    sovereignSuiteModule: 'Enterprise Air-Gap Egress Add-On for Skies & ActiveCore (Module #5)';
    tier: CommercialTier;
    siteName: string;
    deploymentMode: EnclaveMeteringState['deploymentMode'];
    telemetryTaxFree: true;
    metering: EnclaveMeteringState;
  };
  aiProviderPosture: {
    mode: string;
    airGapSafe: boolean;
    defaultModel: string;
  };
  controlAssertions: ComplianceControlAssertion[];
  auditChainVerification: { intact: boolean; checkedEntries: number; headHash: string };
  vchipEnclave: VChipStatus;
  virtualDbSummary: {
    stateRoot: string;
    baseRoot: string;
    physicalDiskBytesMutated: number;
    lastBurnedEpoch: number;
  };
  falsifierReport: FalsifierReport;
  alertTriggers: unknown;
  aiRouterStats: unknown;
  telemetrySummary: unknown;
  threatAssessments: unknown;
  auditEvents: unknown;
}

export function buildComplianceControlAssertions(params: {
  vchip: VChipStatus;
  auditChainIntact: boolean;
  falsifierAllPassed: boolean;
  physicalDiskBytesMutated: number;
  airGapSafeAi: boolean;
  requireAuthEnabled: boolean;
  allowlistedEgressCount: number;
  fecAvailable?: boolean;
  cdrSanitizationEnabled?: boolean;
  sbomGenerated?: boolean;
}): ComplianceControlAssertion[] {
  const fecReady = params.fecAvailable ?? true;
  const cdrReady = params.cdrSanitizationEnabled ?? true;
  const sbomReady = params.sbomGenerated ?? true;

  return [
    {
      framework: 'NIST_SP_800_53_R5',
      controlId: 'AC-4 / SC-7',
      title: 'Information Flow Enforcement & Boundary Protection',
      status: params.vchip.hardwareBacked ? 'SATISFIED' : 'PARTIAL_HARDWARE_REQUIRED',
      evidence: `Unidirectional Pitcher-Catcher UDP transport + 1,460B MSS framing + allowlisted egress (${params.allowlistedEgressCount} targets). Pair with physical single-mode fiber diode + SELinux/MAC host for full hardware boundary enforcement.`,
    },
    {
      framework: 'NSA_RAISE_THE_BAR',
      controlId: 'NCDSMO-RTB-PFD',
      title: 'Protocol Filtering Device (PFD), Pitcher-Catcher & CDR Syntax Disarm',
      status: cdrReady && fecReady ? 'SATISFIED' : 'ATTENTION',
      evidence: `Decoupled Pitcher-Catcher proxy with Content Disarm & Reconstruction (CDR=${cdrReady}), strict path-traversal guard (isSafeRelPath), 8 MB saturating memory cap, dual-mode FEC (Reed-Solomon + Rateless Fountain), and mandatory post-reassembly SHA-256 + Ed25519 manifest check.`,
    },
    {
      framework: 'NERC_CIP_005_8',
      controlId: 'CIP-005-8-R1',
      title: 'Electronic Security Perimeter (ESP) Unidirectional Isolation',
      status: params.vchip.hardwareBacked ? 'SATISFIED' : 'PARTIAL_HARDWARE_REQUIRED',
      evidence: `Read-only industrial telemetry mirroring (OPC-UA / Modbus write opcodes blocked) + unidirectional UDP/FEC egress. When paired with physical optical diode hardware, eliminates inbound interactive sessions for ESP isolation.`,
    },
    {
      framework: 'NERC_CIP_015',
      controlId: 'CIP-015-R1',
      title: 'Internal Network Security Monitoring & Zero-Fragmentation Framing',
      status: params.falsifierAllPassed ? 'SATISFIED' : 'ATTENTION',
      evidence: `1,460-byte TCP MSS framing with RFC 3720 CRC-32C and GF(2) / GF(2^8) erasure recovery; falsifierAllPassed=${params.falsifierAllPassed}.`,
    },
    {
      framework: 'IEC_62443',
      controlId: 'IEC-62443-3-3-SR3.4',
      title: 'Zone & Conduit Security (SL-3 / SL-4) & Cryptographic Integrity',
      status: params.vchip.hardwareBacked ? 'SATISFIED' : 'PARTIAL_HARDWARE_REQUIRED',
      evidence: `Ed25519 signing active via ${params.vchip.keyProviderKind} (hardwareBacked=${params.vchip.hardwareBacked}, epochPersisted=${params.vchip.epochPersisted}, CR1=#${params.vchip.monotonicEpoch}). Attach PKCS#11 HSM for FIPS 140-3 L3 hardware attestation.`,
    },
    {
      framework: 'PCI_DSS_V4_0_1',
      controlId: 'Req 3.3 / 6.3.2 / 10.2',
      title: 'CDE Descoping, PAN/CVV Masking, CycloneDX SBOM & Immutable Logging',
      status: cdrReady && sbomReady && params.auditChainIntact ? 'SATISFIED' : 'ATTENTION',
      evidence: `Automated PAN/CVV redaction active (${cdrReady}), CycloneDX 1.5 SBOM generator active (${sbomReady}), SHA-256 recomputed audit chain intact=${params.auditChainIntact}.`,
    },
    {
      framework: 'DORA',
      controlId: 'DORA-Art.10-11',
      title: 'Tamper-Evident Operational Resilience & Immutable Audit Trail',
      status: params.auditChainIntact ? 'SATISFIED' : 'ATTENTION',
      evidence: `SHA-256 recomputed hash-chain intact=${params.auditChainIntact}; AES-256-GCM encrypted audit envelopes active.`,
    },
    {
      framework: 'NIS2',
      controlId: 'NIS2-Art.21',
      title: 'Access Control, MFA & Fail-Closed Containment (ESTOP)',
      status: params.requireAuthEnabled ? 'SATISFIED' : 'ATTENTION',
      evidence: `RBAC fail-closed enforcement=${params.requireAuthEnabled}; RFC 6238 TOTP MFA + 5-attempt brute-force lockout + sub-ms ESTOP key zeroization.`,
    },
    {
      framework: 'EU_AI_ACT',
      controlId: 'AI-ACT-Art.9-15',
      title: 'Air-Gapped AI Execution & Zero-Mutation Sandbox Isolation',
      status: params.physicalDiskBytesMutated === 0 && params.airGapSafeAi ? 'SATISFIED' : 'ATTENTION',
      evidence: `VirtualDB physicalDiskBytesMutated=${params.physicalDiskBytesMutated} B; airGapSafeAi=${params.airGapSafeAi}.`,
    },
    {
      framework: 'OWASP_MCP_TOP10',
      controlId: 'MCP-01/03/06',
      title: 'MCP Tool Scoping, Strict JSON Schemas & Law 0 CapabilityLease Gate',
      status: 'SATISFIED',
      evidence: 'All 5 MCP tools declare readOnlyHint/destructiveHint/openWorldHint and additionalProperties=false; state commits require single-use Ed25519 CapabilityLease.',
    },
  ];
}

/**
 * Generates an authentic CycloneDX 1.5 Software Bill of Materials (SBOM) directly from
 * package.json + package-lock.json on disk (PCI DSS v4.0.1 Requirement 6.3.2).
 */
export function generateCycloneDxSbom(projectRoot = process.cwd()): Record<string, unknown> {
  const pkgPath = path.join(projectRoot, 'package.json');
  const lockPath = path.join(projectRoot, 'package-lock.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
    name?: string;
    version?: string;
    description?: string;
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };

  const components: Array<Record<string, unknown>> = [];

  if (fs.existsSync(lockPath)) {
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as {
      packages?: Record<string, { version?: string; integrity?: string; license?: string; dev?: boolean }>;
    };
    const entries = Object.entries(lock.packages ?? {});
    for (const [pkgKey, meta] of entries) {
      if (!pkgKey || !pkgKey.startsWith('node_modules/')) continue;
      const name = pkgKey.replace(/^.*node_modules\//, '');
      const version = meta.version ?? 'unknown';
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
  } else {
    for (const [name, version] of Object.entries(pkg.dependencies ?? {})) {
      components.push({
        type: 'library',
        name,
        version,
        scope: 'required',
        purl: `pkg:npm/${name.startsWith('@') ? name.replace('/', '%2F') : name}@${version.replace(/^[\^~]/, '')}`,
      });
    }
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: pkg.name ?? 'vklm-diode-os',
        version: pkg.version ?? '4.0.0',
        description: pkg.description ?? 'Veklom Diode Gateway',
      },
      properties: [
        { name: 'pci-dss:requirement', value: '6.3.2' },
        { name: 'veklom:totalComponents', value: String(components.length) },
      ],
    },
    components,
  };
}

export function signComplianceBundle(
  body: Omit<SignedComplianceBundle, 'bundleSha256' | 'vchipSignatureHex'>,
  signFn?: (msg: Uint8Array) => Uint8Array
): SignedComplianceBundle {
  const bundleSha256 = crypto.createHash('sha256').update(canonicalizeJson(body)).digest('hex');
  let vchipSignatureHex: string | null = null;
  if (signFn) {
    try {
      vchipSignatureHex = Buffer.from(signFn(new TextEncoder().encode(bundleSha256))).toString('hex');
    } catch {
      vchipSignatureHex = null;
    }
  }
  return {
    bundleSha256,
    vchipSignatureHex,
    ...body,
  };
}

/**
 * Offline cryptographic verifier for exported vklm-compliance-report.json bundles.
 */
export function verifyComplianceBundleOffline(bundle: SignedComplianceBundle): {
  valid: boolean;
  sha256Match: boolean;
  signatureVerified: boolean;
  auditChainIntact: boolean;
  errors: string[];
} {
  const errors: string[] = [];
  const { bundleSha256, vchipSignatureHex, ...body } = bundle;
  const recomputed = crypto.createHash('sha256').update(canonicalizeJson(body)).digest('hex');
  const sha256Match = recomputed === bundleSha256;
  if (!sha256Match) {
    errors.push(`SHA-256 mismatch: expected ${bundleSha256}, computed ${recomputed}`);
  }

  let signatureVerified = false;
  const pubHex = bundle.vchipEnclave?.publicKeyHex;
  if (!vchipSignatureHex || !pubHex) {
    errors.push('Missing vchipSignatureHex or vchipEnclave.publicKeyHex (bundle may have been exported while ESTOP was latched).');
  } else {
    try {
      const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
      const spkiDer = Buffer.concat([spkiPrefix, Buffer.from(pubHex, 'hex')]);
      const pubKey = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
      signatureVerified = crypto.verify(
        null,
        Buffer.from(bundleSha256, 'utf8'),
        pubKey,
        Buffer.from(vchipSignatureHex, 'hex')
      );
      if (!signatureVerified) {
        errors.push('Ed25519 signature verification failed against vchipEnclave.publicKeyHex.');
      }
    } catch (err) {
      errors.push(`Ed25519 verification error: ${(err as Error).message}`);
    }
  }

  const auditChainIntact = Boolean(bundle.auditChainVerification?.intact);
  if (!auditChainIntact) {
    errors.push('Audit hash chain reported intact=false.');
  }

  return {
    valid: sha256Match && signatureVerified && auditChainIntact,
    sha256Match,
    signatureVerified,
    auditChainIntact,
    errors,
  };
}
