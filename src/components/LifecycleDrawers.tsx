import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Download,
  FileCode2,
  GitBranch,
  Globe,
  HardDriveDownload,
  Layers,
  Moon,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  TrendingUp,
} from 'lucide-react';
import { BootstrapPayload, FalsifierReport, IndexedOpticalPacket } from '../types/system';
import { LOCALE_LABELS, LocaleCode, tx } from '../utils/i18n';

export interface PacketInspectPayload {
  packet: IndexedOpticalPacket;
  byteOffsets: Array<{
    field: string;
    startOffset: number;
    endOffset: number;
    lengthBytes: number;
    endianness: string;
    hexValue: string;
    decodedValue: string;
  }>;
  qrModel2DataUrl: string;
  qrMicroPointerDataUrl: string;
  merkleProof: {
    key: string;
    leafHash: string;
    rootHash: string;
    steps: Array<{ position: 'left' | 'right'; hash: string }>;
    verified: boolean;
  } | null;
  headHex: string;
  tailSigHex: string;
}

export function PacketInspectorDrawerContent({
  inspect,
  onTransmit,
  onOpenMerkleSubDrawer,
  onOpenFalsifierSubDrawer,
  estopLatched,
  busyAction,
}: {
  inspect: PacketInspectPayload;
  onTransmit: (packetId: string) => Promise<void>;
  onOpenMerkleSubDrawer: () => void;
  onOpenFalsifierSubDrawer: () => void;
  estopLatched: boolean;
  busyAction: string | null;
}) {
  const { packet, byteOffsets, qrModel2DataUrl, qrMicroPointerDataUrl, headHex, tailSigHex } = inspect;
  const verified = packet.parsed.crc32cValid && packet.signatureValid;

  return (
    <div className="space-y-6">
      {/* Top Action Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
        <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
          {packet.id} · {packet.rawByteLength} B · Epoch #{packet.parsed.epoch} · {packet.ingressLatencyUs} µs ingress
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onOpenMerkleSubDrawer}
            className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            Open Merkle Sub-Drawer
          </button>
          <button
            type="button"
            onClick={onOpenFalsifierSubDrawer}
            className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            Nest Falsifier Sub-Drawer
          </button>
          <button
            type="button"
            disabled={!verified || estopLatched || busyAction === `tx:${packet.id}`}
            onClick={() => onTransmit(packet.id)}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-40 rounded-md cursor-pointer"
          >
            <Send className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{busyAction === `tx:${packet.id}` ? 'Transmitting…' : 'Transmit Over BSD TCP'}</span>
          </button>
        </div>
      </div>

      {/* Real Scannable Optical Carriers: Model 2 Byte-Mode vs 15-Byte Micro QR M4 Pointer */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg flex items-center gap-4">
          <img
            src={qrModel2DataUrl}
            alt="Model 2 Byte-Mode QR optical carrier"
            className="w-28 h-28 bg-white p-1.5 rounded border border-slate-200 shrink-0 object-contain"
          />
          <div className="text-xs space-y-1 min-w-0">
            <h3 className="font-semibold text-slate-900 dark:text-slate-100">Model 2 Optical Frame Carrier</h3>
            <p className="text-slate-500 dark:text-slate-400 leading-relaxed">
              Full 1,460 B binary payload maps to Model 2 Byte-Mode QR (V26-L / V29-M) or 4-color JAB Matrix.
            </p>
            <p className="font-mono text-[11px] text-slate-600 dark:text-slate-300 truncate">
              CRC-32C: 0x{packet.parsed.crc32cStored.toString(16).toUpperCase()}
            </p>
          </div>
        </div>

        <div className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg flex items-center gap-4">
          <img
            src={qrMicroPointerDataUrl}
            alt="15-byte Micro QR M4 causal pointer"
            className="w-28 h-28 bg-white p-1.5 rounded border border-slate-200 shrink-0 object-contain"
          />
          <div className="text-xs space-y-1 min-w-0">
            <h3 className="font-semibold text-slate-900 dark:text-slate-100">15-Byte Micro QR M4 Pointer</h3>
            <p className="text-slate-500 dark:text-slate-400 leading-relaxed">
              Honors ISO/IEC 18004 M4 physical 15-byte ceiling: Epoch (4B) + Seq (2B) + Total (2B) + TruncRoot (7B).
            </p>
            <p className="font-mono text-[11px] text-blue-600 dark:text-blue-400 break-all">
              0x{packet.microQrPointerHex}
            </p>
          </div>
        </div>
      </div>

      {/* Exact Big-Endian Byte Offset Table */}
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-2.5 bg-slate-50 dark:bg-[#0B0F17] border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-800 dark:text-slate-200">
          Exact 1,460-Byte Big-Endian Wire Offset Table
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2 px-3 font-medium">Offsets</th>
                <th className="py-2 px-3 font-medium">Field</th>
                <th className="py-2 px-3 font-medium">Order</th>
                <th className="py-2 px-3 font-medium">Hex</th>
                <th className="py-2 px-3 font-medium">Decoded</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono tabular-nums">
              {byteOffsets.map((row) => (
                <tr key={row.field}>
                  <td className="py-2 px-3 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    [{row.startOffset}..{row.endOffset}] ({row.lengthBytes}B)
                  </td>
                  <td className="py-2 px-3 font-sans font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {row.field}
                  </td>
                  <td className="py-2 px-3 font-sans text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {row.endianness}
                  </td>
                  <td className="py-2 px-3 text-slate-600 dark:text-slate-300">{row.hexValue}</td>
                  <td className="py-2 px-3 font-sans text-slate-800 dark:text-slate-200">{row.decodedValue}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Decoded Payload & Hex Proof */}
      <div className="grid grid-cols-1 gap-4 text-xs">
        <div>
          <div className="font-medium text-slate-700 dark:text-slate-300 mb-1.5">Canonical Payload UTF-8</div>
          <pre className="p-3 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200">
            {packet.parsed.payloadText}
          </pre>
        </div>
        <div>
          <div className="font-medium text-slate-700 dark:text-slate-300 mb-1.5">
            Raw Wire Bytes [0..95] + Ed25519 Signature Tail [1396..1459]
          </div>
          <pre className="p-3 font-mono text-[11px] bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto break-all whitespace-pre-wrap text-slate-600 dark:text-slate-400">
            HEAD: {headHex}
            {'\n'}SIG : {tailSigHex}
          </pre>
        </div>
      </div>
    </div>
  );
}

export function MerkleProofDrawerContent({
  proof,
}: {
  proof: {
    key: string;
    leafHash: string;
    rootHash: string;
    steps: Array<{ position: 'left' | 'right'; hash: string }>;
    verified: boolean;
  } | null;
}) {
  if (!proof) {
    return (
      <p className="text-sm text-slate-500 dark:text-slate-400">
        No VirtualDB Merkle inclusion proof exists for this key (it may have been rejected by Threat Hunter or rolled back).
      </p>
    );
  }

  return (
    <div className="space-y-5 text-xs">
      <div className="p-4 rounded-lg border border-emerald-300 dark:border-emerald-900 bg-emerald-50/60 dark:bg-emerald-950/30 flex items-center justify-between">
        <div>
          <div className="font-semibold text-emerald-800 dark:text-emerald-200 text-sm">
            SHA-256 Merkle Inclusion Proof: {proof.verified ? 'MATHEMATICALLY VERIFIED' : 'INVALID'}
          </div>
          <div className="font-mono text-emerald-700 dark:text-emerald-300 mt-0.5">Key: {proof.key}</div>
        </div>
        <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" aria-hidden="true" />
      </div>

      <div className="space-y-3 font-mono">
        <div className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
          <div className="font-sans text-slate-500 dark:text-slate-400 mb-1">Leaf Hash (SHA-256)</div>
          <div className="break-all text-slate-900 dark:text-slate-100">{proof.leafHash}</div>
        </div>

        <div className="space-y-2">
          <div className="font-sans font-medium text-slate-700 dark:text-slate-300">
            Sibling Proof Path ({proof.steps.length} levels)
          </div>
          {proof.steps.map((s, idx) => (
            <div
              key={idx}
              className="p-3 rounded border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3"
            >
              <span className="font-sans text-slate-500 dark:text-slate-400 shrink-0">
                Level {idx + 1} ({s.position})
              </span>
              <span className="truncate text-slate-800 dark:text-slate-200">{s.hash}</span>
            </div>
          ))}
        </div>

        <div className="p-3 rounded border border-blue-200 dark:border-blue-900 bg-blue-50/40 dark:bg-blue-950/20">
          <div className="font-sans text-blue-700 dark:text-blue-300 mb-1">Verified VirtualDB State Root</div>
          <div className="break-all text-slate-900 dark:text-slate-100">{proof.rootHash}</div>
        </div>
      </div>
    </div>
  );
}

export function FalsifierAuditorDrawerContent({
  report,
  onRerunFalsifier,
  onRunAiAudit,
}: {
  report: FalsifierReport;
  onRerunFalsifier: () => Promise<void>;
  onRunAiAudit: (focusPrompt: string) => Promise<{
    modelUsed: string;
    thinkingLevel: string;
    latencyMs: number;
    executiveVerdict: string;
    novelAttackVectors: Array<{
      vectorName: string;
      layer: string;
      severity: string;
      exploitMechanism: string;
      verifiableMitigation: string;
    }>;
    boundaryRestraints: string[];
  }>;
}) {
  const [rerunning, setRerunning] = useState(false);
  const [focusPrompt, setFocusPrompt] = useState(
    'Analyze optical covert channels, Fountain parity symbol poisoning, and GraphQL MCP RAM exhaustion vectors.'
  );
  const [aiAudit, setAiAudit] = useState<Awaited<ReturnType<typeof onRunAiAudit>> | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [auditing, setAuditing] = useState(false);

  return (
    <div className="space-y-6">
      {/* Deterministic 8-Gate Falsifier Proof */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
        <div>
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Deterministic 8-Gate Adversarial Falsifier ({report.passedGates}/{report.totalGates} Passed)
          </div>
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
            SHA-256: {report.reportSha256.slice(0, 28)}… · {report.totalLatencyUs} µs total
          </div>
        </div>
        <button
          type="button"
          disabled={rerunning}
          onClick={async () => {
            setRerunning(true);
            try {
              await onRerunFalsifier();
            } finally {
              setRerunning(false);
            }
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${rerunning ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>{rerunning ? 'Running Gates…' : 'Re-Run Live Falsifier'}</span>
        </button>
      </div>

      <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
        {report.gates.map((g) => (
          <div key={g.gateId} className="p-4 space-y-1.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                {g.gateId} · {g.title}
              </div>
              <span
                className={`font-mono font-semibold ${
                  g.passed ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'
                }`}
              >
                {g.passed ? 'PASS' : 'FAIL'} · {g.latencyUs} µs
              </span>
            </div>
            <p className="text-slate-500 dark:text-slate-400">Attack Vector: {g.attackVector}</p>
            <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-[#0B0F17] p-2 rounded">
              <div>Expected: {g.expectedInvariant}</div>
              <div>Observed: {g.observedResult}</div>
              <div className="text-slate-500">Evidence: 0x{g.evidenceHex}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Gemini 4 High-Thinking Adversarial Exploit Auditor */}
      <div className="p-5 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4 bg-slate-50/50 dark:bg-[#0B0F17]/50">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-blue-600" aria-hidden="true" />
            Deep Adversarial Exploit Auditor (Gemini 4 Hydrogen · XHIGH Thinking)
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Feeds live byte offsets, V-Chip epoch state, and Falsifier proof hashes into maximum-depth reasoning to surface non-obvious 21st-century attack vectors.
          </p>
        </div>

        <textarea
          rows={2}
          aria-label="Adversarial audit focus prompt"
          value={focusPrompt}
          onChange={(e) => setFocusPrompt(e.target.value)}
          className="w-full p-2.5 text-xs bg-white dark:bg-[#0F1521] border border-slate-200 dark:border-slate-700 rounded-md"
        />

        <button
          type="button"
          disabled={auditing}
          onClick={async () => {
            setAuditing(true);
            setAiError(null);
            try {
              const res = await onRunAiAudit(focusPrompt);
              setAiAudit(res);
            } catch (err) {
              setAiError((err as Error).message);
            } finally {
              setAuditing(false);
            }
          }}
          className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-50 rounded-md cursor-pointer"
        >
          <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{auditing ? 'Running XHIGH Red-Team Analysis…' : 'Invoke Gemini XHIGH Exploit Audit'}</span>
        </button>

        {aiError && (
          <p className="text-xs text-red-600 dark:text-red-400" role="alert">
            {aiError}
          </p>
        )}

        {aiAudit && (
          <div className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs">
            <div className="flex justify-between font-mono text-slate-500 dark:text-slate-400">
              <span>{aiAudit.modelUsed} · {aiAudit.thinkingLevel} thinking</span>
              <span>{aiAudit.latencyMs} ms</span>
            </div>
            <p className="text-slate-800 dark:text-slate-200 leading-relaxed font-medium">
              {aiAudit.executiveVerdict}
            </p>
            <div className="space-y-3">
              {aiAudit.novelAttackVectors.map((v, i) => (
                <div key={i} className="p-3.5 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521] space-y-1">
                  <div className="flex justify-between gap-2">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">{v.vectorName}</span>
                    <span className="font-mono text-amber-600 dark:text-amber-400">
                      {v.layer} · {v.severity}
                    </span>
                  </div>
                  <p className="text-slate-600 dark:text-slate-400">Exploit: {v.exploitMechanism}</p>
                  <p className="text-emerald-700 dark:text-emerald-400">Mitigation: {v.verifiableMitigation}</p>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export function LifecycleDistributionDrawerContent({ data }: { data: BootstrapPayload }) {
  const ownershipMatrix = [
    {
      layer: 'Cold V-Chip Enclave',
      owner: 'Hardware Root of Trust (Client Silicon)',
      boundary: 'Volatile RAM Ed25519 private key + Monotonic CR1 eFuse',
      restraint: 'Zero RF/USB/TCP ingress; private key destroyed on ESTOP or power loss',
    },
    {
      layer: '1,460-Byte Optical Carrier',
      owner: 'Unidirectional Photonic Diode',
      boundary: 'Screen -> CMOS sensor (Model 2 V26-L or 15B Micro QR pointer)',
      restraint: '60 FPS camera caps sustained throughput at ~87.9 KB/s (not for bulk video)',
    },
    {
      layer: 'VirtualDB Three-Bucket RAM',
      owner: 'Ephemeral Host Memory Hypervisor',
      boundary: 'Inserts, Updates, Tombstones overlay in DRAM; 0 B disk writes',
      restraint: 'Possessing reassembled bytes grants 0 write authority without Law 0 Lease',
    },
    {
      layer: 'GraphQL MCPApp & API v4',
      owner: 'Local Gateway Runtime (Node.js / Express)',
      boundary: 'Schema-validated RAM queries + 5 JSON-RPC 2.0 MCP tools',
      restraint: 'Bearer auth tokens live strictly in memory; RBAC enforces Admin config gates',
    },
    {
      layer: 'OS BSD TCP Socket Bridge',
      owner: 'Host Kernel Network Stack (127.0.0.1)',
      boundary: 'TCP_NODELAY 1,460 B segment (1,500 B Ethernet MTU - 40 B headers)',
      restraint: 'Loopback SSRF guard active by default; external targets require explicit allowlist',
    },
  ];

  return (
    <div className="space-y-6 text-xs">
      {/* Reproducible Downloads */}
      <div className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
          Reproducible Lifecycle Downloads (API v{data.apiVersion} · CLI v{data.cliVersion})
        </h3>
        <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
          Every artifact below is generated live from this running gateway. Because web browsers cannot code-sign native Windows PE executables in-browser, the Cross-Platform Kit ships an authentic, deterministic Node.js 22 Single Executable Application (SEA) builder for Windows <code className="font-mono">.exe</code>, macOS Universal, Linux, Docker, and GitHub Actions CI/CD.
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <a
            href="/api/v4/downloads/build-kit"
            download="vklm-cross-platform-exe-kit.json"
            className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg hover:border-blue-500 transition-colors flex items-start gap-3"
          >
            <HardDriveDownload className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Windows .exe + macOS/Linux CI/CD Kit
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                sea-config.json, build-win-exe.ps1, build-unix.sh, Dockerfile, release-matrix.yml
              </div>
            </div>
          </a>

          <a
            href="/api/v4/downloads/cli-v3"
            download="vklm-cli-v3.mjs"
            className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg hover:border-blue-500 transition-colors flex items-start gap-3"
          >
            <FileCode2 className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Cross-Platform CLI v3 (vklm-cli-v3.mjs)
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                Executable Node CLI for Windows, macOS &amp; Linux targeting API v4
              </div>
            </div>
          </a>

          <a
            href="/api/v4/openapi.json"
            download="vklm-api-v4-openapi.json"
            className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg hover:border-blue-500 transition-colors flex items-start gap-3"
          >
            <Download className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                API v4 OpenAPI 3.1 Specification
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                Complete REST, SSE, GraphQL, MCP JSON-RPC 2.0 &amp; Bearer Auth schema
              </div>
            </div>
          </a>

          <a
            href="/api/v4/compliance/report?format=json"
            download="vklm-compliance-report.json"
            className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg hover:border-blue-500 transition-colors flex items-start gap-3"
          >
            <ShieldCheck className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Signed Compliance Proof Bundle
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                SHA-256 hash-chained audit events, Falsifier report &amp; V-Chip status
              </div>
            </div>
          </a>
        </div>
      </div>

      {/* Who Owns What & Explicit Restraints Matrix */}
      <div className="space-y-2.5">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
          Architectural Ownership &amp; Verified Restraints (Who Owns What / Where)
        </h3>
        <div className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-3 font-medium">Subsystem</th>
                <th className="py-2.5 px-3 font-medium">Owner &amp; Jurisdiction</th>
                <th className="py-2.5 px-3 font-medium">Hard Physical / Security Restraint</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {ownershipMatrix.map((row) => (
                <tr key={row.layer}>
                  <td className="py-2.5 px-3 font-medium text-slate-900 dark:text-slate-100 align-top whitespace-nowrap">
                    {row.layer}
                  </td>
                  <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 align-top">
                    <div className="font-medium">{row.owner}</div>
                    <div className="text-slate-500 dark:text-slate-400 mt-0.5">{row.boundary}</div>
                  </td>
                  <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 align-top">{row.restraint}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function BusinessPlanDrawerContent() {
  const [proTeams, setProTeams] = useState(40);
  const [oemPartners, setOemPartners] = useState(4);
  const [attestationPacksPerMonth, setAttestationPacksPerMonth] = useState(180);
  const [reinvestPct, setReinvestPct] = useState(45);

  const model = useMemo(() => {
    const proMrr = proTeams * 290;
    const oemMrr = oemPartners * 3800;
    // The intuitive add-on: Cryptographic Proof-of-Air-Gap Compliance Certificates & Continuous Falsifier Feed ($49/cert pack)
    const addonMrr = attestationPacksPerMonth * 49;
    const totalMrr = proMrr + oemMrr + addonMrr;
    const arr = totalMrr * 12;
    const adSenseBudget = Math.round(addonMrr * (reinvestPct / 100));
    const estimatedCac = 145;
    const newClientsPerMonth = Math.floor(adSenseBudget / estimatedCac);
    return { proMrr, oemMrr, addonMrr, totalMrr, arr, adSenseBudget, newClientsPerMonth };
  }, [proTeams, oemPartners, attestationPacksPerMonth, reinvestPct]);

  return (
    <div className="space-y-6 text-xs">
      <div className="space-y-1.5">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
          <TrendingUp className="w-4 h-4 text-blue-600" aria-hidden="true" />
          Exponential Co-Licensing Architecture &amp; Self-Funding Growth Flywheel
        </h3>
        <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
          The core standalone air-gapped gateway remains accessible via a generous Free / Fair-Usage tier so security teams adopt it natively. High-margin <strong>Proof-of-Air-Gap Attestation Certificates</strong> (signed Merkle compliance bundles + continuous adversarial falsification feeds) directly fund programmatic AdSense &amp; technical search acquisition to compound new enterprise seats.
        </p>
      </div>

      {/* Tier Matrix */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
          <div className="text-slate-500 dark:text-slate-400">For solo builders &amp; security labs</div>
          <div className="text-base font-semibold text-slate-900 dark:text-slate-50">Community Free</div>
          <div className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100">$0 / mo</div>
          <ul className="space-y-1 text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800">
            <li>1 local optical diode channel</li>
            <li>Full 1,460 B MSS &amp; VirtualDB RAM</li>
            <li>CLI v3 + 8-gate local Falsifier</li>
            <li>Fair usage: 25,000 frames / mo</li>
          </ul>
        </div>

        <div className="p-4 border border-blue-500 rounded-lg space-y-2">
          <div className="text-blue-600 dark:text-blue-400 font-medium">For scaling SecOps &amp; FinTech teams</div>
          <div className="text-base font-semibold text-slate-900 dark:text-slate-50">Sovereign Pro</div>
          <div className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100">$290 / mo</div>
          <ul className="space-y-1 text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800">
            <li>Unlimited multi-node BSD TCP diodes</li>
            <li>RBAC, TOTP MFA &amp; AES-256-GCM Vault</li>
            <li>Autonomous Threat Hunter + Predictive Scaler</li>
            <li>Gemini XHIGH Red-Team Audits</li>
          </ul>
        </div>

        <div className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
          <div className="text-slate-500 dark:text-slate-400">For HSM &amp; hardware silicon partners</div>
          <div className="text-base font-semibold text-slate-900 dark:text-slate-50">Co-Licensing OEM</div>
          <div className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100">$3,800 / mo + 15% rev-share</div>
          <ul className="space-y-1 text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800">
            <li>White-label OpenTitan / ATECC608B SDK</li>
            <li>Co-signed Windows .exe &amp; air-gap ISO</li>
            <li>Joint distribution &amp; reseller licensing</li>
            <li>Dedicated cryptographic SLA</li>
          </ul>
        </div>
      </div>

      {/* Intuitive Add-On -> AdSense Recycling Calculator */}
      <div className="p-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/70 dark:bg-[#0B0F17]/60 space-y-4">
        <div>
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Revenue Engine: Proof-of-Air-Gap Attestation Add-On ($49/pack) → Programmatic AdSense Recycling
          </h4>
          <p className="text-slate-500 dark:text-slate-400 mt-0.5">
            Adjust unit assumptions to model self-funding growth without external ad burn.
          </p>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div>
            <label htmlFor="bp-pro" className="block text-slate-600 dark:text-slate-400 mb-1">
              Pro Teams ({proTeams})
            </label>
            <input
              id="bp-pro"
              type="range"
              min={5}
              max={300}
              value={proTeams}
              onChange={(e) => setProTeams(Number(e.target.value))}
              className="w-full"
            />
          </div>
          <div>
            <label htmlFor="bp-oem" className="block text-slate-600 dark:text-slate-400 mb-1">
              OEM Co-Licensees ({oemPartners})
            </label>
            <input
              id="bp-oem"
              type="range"
              min={1}
              max={30}
              value={oemPartners}
              onChange={(e) => setOemPartners(Number(e.target.value))}
              className="w-full"
            />
          </div>
          <div>
            <label htmlFor="bp-addon" className="block text-slate-600 dark:text-slate-400 mb-1">
              Attestation Packs/mo ({attestationPacksPerMonth})
            </label>
            <input
              id="bp-addon"
              type="range"
              min={20}
              max={1500}
              step={10}
              value={attestationPacksPerMonth}
              onChange={(e) => setAttestationPacksPerMonth(Number(e.target.value))}
              className="w-full"
            />
          </div>
          <div>
            <label htmlFor="bp-reinvest" className="block text-slate-600 dark:text-slate-400 mb-1">
              AdSense Recycle ({reinvestPct}%)
            </label>
            <input
              id="bp-reinvest"
              type="range"
              min={10}
              max={80}
              step={5}
              value={reinvestPct}
              onChange={(e) => setReinvestPct(Number(e.target.value))}
              className="w-full"
            />
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800 font-mono tabular-nums">
          <div>
            <div className="font-sans text-slate-500 dark:text-slate-400">Total MRR</div>
            <div className="text-lg font-semibold text-slate-900 dark:text-slate-50">
              ${model.totalMrr.toLocaleString()}
            </div>
          </div>
          <div>
            <div className="font-sans text-slate-500 dark:text-slate-400">Projected ARR</div>
            <div className="text-lg font-semibold text-emerald-600 dark:text-emerald-400">
              ${model.arr.toLocaleString()}
            </div>
          </div>
          <div>
            <div className="font-sans text-slate-500 dark:text-slate-400">Add-On AdSense Fuel</div>
            <div className="text-lg font-semibold text-blue-600 dark:text-blue-400">
              ${model.adSenseBudget.toLocaleString()}/mo
            </div>
          </div>
          <div>
            <div className="font-sans text-slate-500 dark:text-slate-400">Recycled New Leads</div>
            <div className="text-lg font-semibold text-slate-900 dark:text-slate-50">
              +{model.newClientsPerMonth}/mo
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function OsPreferencesDrawerContent({
  darkMode,
  onToggleDark,
  locale,
  onChangeLocale,
  highContrast,
  onToggleHighContrast,
  reducedMotion,
  onToggleReducedMotion,
}: {
  darkMode: boolean;
  onToggleDark: () => void;
  locale: LocaleCode;
  onChangeLocale: (l: LocaleCode) => void;
  highContrast: boolean;
  onToggleHighContrast: () => void;
  reducedMotion: boolean;
  onToggleReducedMotion: () => void;
}) {
  return (
    <div className="space-y-6 text-sm">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3 border-b border-slate-200 dark:border-slate-800">
        <div>
          <div className="font-medium text-slate-900 dark:text-slate-100">
            {tx(locale, 'Color Theme', 'Thème de couleur')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              'Dual-theme obsidian dark mode and crisp Swiss light mode.',
              'Mode sombre obsidienne et mode clair suisse à contraste net.'
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onToggleDark}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap shrink-0"
        >
          {darkMode ? <Sun className="w-4 h-4" aria-hidden="true" /> : <Moon className="w-4 h-4" aria-hidden="true" />}
          <span>
            {darkMode
              ? tx(locale, 'Switch to Light Mode', 'Passer au mode clair')
              : tx(locale, 'Switch to Dark Mode', 'Passer au mode sombre')}
          </span>
        </button>
      </div>

      <div className="space-y-3 py-3 border-b border-slate-200 dark:border-slate-800">
        <div>
          <div className="font-medium text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
            <Globe className="w-4 h-4 text-slate-500" aria-hidden="true" />
            {tx(locale, 'Interface Language', 'Langue de l’interface')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {tx(
              locale,
              'Includes 100% Canadian French (fr-CA) localization across every workspace, table, and control.',
              'Inclut une traduction à 100 % en français canadien (fr-CA) dans tous les espaces de travail, tableaux et contrôles.'
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {(Object.keys(LOCALE_LABELS) as LocaleCode[]).map((code) => (
            <button
              key={code}
              type="button"
              onClick={() => onChangeLocale(code)}
              className={`px-2.5 py-1.5 text-xs font-medium rounded-md border cursor-pointer whitespace-nowrap ${
                locale === code
                  ? 'bg-blue-600 text-white border-blue-600'
                  : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              {LOCALE_LABELS[code]}
            </button>
          ))}
        </div>
      </div>

      <div className="flex items-center justify-between gap-3 py-3 border-b border-slate-200 dark:border-slate-800">
        <div>
          <div className="font-medium text-slate-900 dark:text-slate-100">
            {tx(locale, 'High Contrast Mode (Accessibility)', 'Mode contraste élevé (Accessibilité)')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              'Boosts optical surface separation for users with visual impairments.',
              'Augmente la séparation visuelle des surfaces pour une meilleure lisibilité.'
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onToggleHighContrast}
          className={`px-3 py-1.5 text-xs font-medium rounded-md border cursor-pointer whitespace-nowrap shrink-0 ${
            highContrast
              ? 'bg-blue-600 text-white border-blue-600'
              : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
          }`}
        >
          {highContrast ? tx(locale, 'Enabled', 'Activé') : tx(locale, 'Disabled', 'Désactivé')}
        </button>
      </div>

      <div className="flex items-center justify-between gap-3 py-3">
        <div>
          <div className="font-medium text-slate-900 dark:text-slate-100">
            {tx(locale, 'Reduce Motion', 'Réduire les animations')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              'Disables drawer transitions and animations immediately.',
              'Désactive immédiatement les transitions et animations des tiroirs.'
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onToggleReducedMotion}
          className={`px-3 py-1.5 text-xs font-medium rounded-md border cursor-pointer whitespace-nowrap shrink-0 ${
            reducedMotion
              ? 'bg-blue-600 text-white border-blue-600'
              : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
          }`}
        >
          {reducedMotion ? tx(locale, 'Reduced', 'Réduit') : tx(locale, 'Standard', 'Standard')}
        </button>
      </div>
    </div>
  );
}

export function AppDockDrawerContent({
  onLaunch,
  data,
  locale,
}: {
  onLaunch: (target: 'falsifier' | 'lifecycle' | 'business' | 'settings' | 'ai-router') => void;
  data: BootstrapPayload;
  locale: LocaleCode;
}) {
  const apps = [
    {
      id: 'ai-router' as const,
      title: tx(locale, 'AI Intelligence Routing Engine', 'Moteur de routage d’intelligence IA'),
      desc: tx(
        locale,
        'Balance low-latency optical packet indexing with high-thinking Law 0 & Merkle state root verification',
        'Équilibrez l’indexation optique faible latence et la vérification approfondie Loi 0 et racine Merkle'
      ),
      icon: GitBranch,
    },
    {
      id: 'falsifier' as const,
      title: tx(locale, 'Deterministic Falsifier & Gemini XHIGH Auditor', 'Falsificateur déterministe et auditeur Gemini XHIGH'),
      desc: `${data.falsifier.passedGates}/${data.falsifier.totalGates} ${tx(
        locale,
        'adversarial proof gates passing · Deep red-team analysis',
        'portes de preuve adverses réussies · Analyse approfondie'
      )}`,
      icon: ShieldAlert,
    },
    {
      id: 'lifecycle' as const,
      title: tx(locale, 'Ownership Matrix, API v4, CLI v3 & Windows .exe Kit', 'Matrice de responsabilité, API v4, CLI v3 et trousse .exe'),
      desc: tx(
        locale,
        'Who owns what, hard system restraints, and reproducible cross-platform downloads',
        'Qui possède quoi, limites physiques strictes et téléchargements multiplateformes reproductibles'
      ),
      icon: HardDriveDownload,
    },
    {
      id: 'business' as const,
      title: tx(locale, 'Exponential Business Plan & Co-Licensing Flywheel', 'Plan d’affaires exponentiel et colicences'),
      desc: tx(
        locale,
        'Free/Pro/OEM tiers + Proof-of-Air-Gap Attestation AdSense growth calculator',
        'Forfaits Gratuit/Pro/OEM et calculateur de croissance d’attestations'
      ),
      icon: TrendingUp,
    },
    {
      id: 'settings' as const,
      title: tx(locale, 'OS Theme, Localization (fr-CA) & Accessibility', 'Thème OS, langue (fr-CA) et accessibilité'),
      desc: tx(
        locale,
        'Dark/Light mode, English / Français (Canada) / Español / Deutsch / 日本語, High Contrast & Reduced Motion',
        'Mode sombre/clair, Français (Canada) / English / Español / Deutsch / 日本語, contraste élevé'
      ),
      icon: Cpu,
    },
  ];

  return (
    <div className="space-y-4">
      <p className="text-xs text-slate-500 dark:text-slate-400">
        {tx(
          locale,
          'Select any subsystem to open it as a nested OS App Drawer. Sub-drawers stack cleanly with live breadcrumb navigation and Escape-key unwinding.',
          'Sélectionnez un sous-système pour l’ouvrir dans un tiroir OS imbriqué, avec fil d’Ariane et fermeture rapide par la touche Échap.'
        )}
      </p>
      <div className="grid grid-cols-1 gap-3">
        {apps.map((app) => {
          const Icon = app.icon;
          return (
            <button
              key={app.id}
              type="button"
              onClick={() => onLaunch(app.id)}
              className="w-full text-left p-4 border border-slate-200 dark:border-slate-800 rounded-lg hover:border-blue-500 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors flex items-start gap-3.5 cursor-pointer"
            >
              <Icon className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                  <span>{app.title}</span>
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{app.desc}</div>
              </div>
              <Layers className="w-4 h-4 text-slate-400 ml-auto shrink-0 mt-1" aria-hidden="true" />
            </button>
          );
        })}
      </div>
    </div>
  );
}
