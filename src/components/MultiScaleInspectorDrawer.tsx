import React, { useState } from 'react';
import { BootstrapPayload } from '../types/system';
import { LocaleCode, tx } from '../utils/i18n';

type InstrumentScale = '100x' | '1000x' | '10000x' | '100000x';

interface MultiScaleInspectorDrawerProps {
  data: BootstrapPayload;
  locale: LocaleCode;
  rawGrayscale: boolean;
  onToggleRawGrayscale: () => void;
  onRunFecDemo: (fecMode: 'reed_solomon' | 'raptorq_fountain') => Promise<Record<string, unknown>>;
}

/**
 * 4-Scale Multi-Instrument Inspector (Progressive Disclosure + Epistemic Honesty)
 * - 100x (Micro-CT / Topology): Whole-system pipeline, locked ports, enclave posture
 * - 1,000x (SEM / Delamination): Catcher stress bounds, live FEC drop-recovery demo, threat counts
 * - 10,000x (FIB-SEM / Causal Slice): Recomputed SHA-256 audit chain, VirtualDB Merkle roots, 8-gate Falsifier
 * - 100,000x (HRTEM / Atomic Byte Proof): Exact [0..1459] wire layout, RFC 3720 CRC-32C, Ed25519 signature state
 *
 * Raw Grayscale mode strips false-color mapping and exposes literal DOMAIN.CONDITION epistemic tokens
 * (distinguishing PRESENT from independently VERIFIED).
 */
export function MultiScaleInspectorDrawer({
  data,
  locale,
  rawGrayscale,
  onToggleRawGrayscale,
  onRunFecDemo,
}: MultiScaleInspectorDrawerProps) {
  const [scale, setScale] = useState<InstrumentScale>('100x');
  const [demoRunning, setDemoRunning] = useState(false);
  const [demoResult, setDemoResult] = useState<Record<string, unknown> | null>(null);
  const [demoError, setDemoError] = useState<string | null>(null);

  const scales: Array<{ id: InstrumentScale; label: string; instrument: string }> = [
    { id: '100x', label: '100x', instrument: tx(locale, 'Topology', 'Topologie') },
    { id: '1000x', label: '1,000x', instrument: tx(locale, 'Delamination', 'Délamination') },
    { id: '10000x', label: '10,000x', instrument: tx(locale, 'Causal Slice', 'Coupe causale') },
    { id: '100000x', label: '100,000x', instrument: tx(locale, 'Atomic Bytes', 'Octets bruts') },
  ];

  const handleRunDemo = async (mode: 'reed_solomon' | 'raptorq_fountain') => {
    setDemoRunning(true);
    setDemoError(null);
    try {
      const res = await onRunFecDemo(mode);
      setDemoResult(res);
    } catch (err) {
      setDemoError((err as Error).message);
    } finally {
      setDemoRunning(false);
    }
  };

  const latestPkt = data.packets[0] ?? null;
  const epistemicAuditToken = data.security.auditChain.intact ? 'AUTHORITY.VERIFIED' : 'AUTHORITY.FAILED';
  const epistemicEstopToken = data.vchip.estopLatched ? 'EXECUTION.FAILED_ESTOP' : 'EXECUTION.VERIFIED';
  const epistemicDiskToken =
    data.virtualDb.physicalDiskBytesMutated === 0 ? 'VIRTUALDB.VERIFIED_0B_DISK' : 'VIRTUALDB.DEGRADED';

  return (
    <div className="space-y-5 text-xs">
      {/* Raw Grayscale vs Semantic False-Color Control */}
      <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] flex items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="font-semibold text-slate-900 dark:text-slate-100">
            {tx(locale, 'Epistemic Rendering Mode', 'Mode de rendu épistémique')}
          </div>
          <div className="text-slate-500 dark:text-slate-400">
            {rawGrayscale
              ? tx(
                  locale,
                  'Raw Grayscale active: false-color stripped; literal DOMAIN.CONDITION tokens shown.',
                  'Niveaux de gris bruts actifs : fausses couleurs retirées; jetons DOMAIN.CONDITION affichés.'
                )
              : tx(
                  locale,
                  'Semantic false-color mapping active (only encodes measured proof state, never decorative glow).',
                  'Cartographie fausse couleur sémantique active (encode uniquement l’état de preuve mesuré).'
                )}
          </div>
        </div>
        <button
          type="button"
          onClick={onToggleRawGrayscale}
          className="px-3 py-1.5 font-mono font-medium rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1521] hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
        >
          {rawGrayscale
            ? tx(locale, 'Switch to False-Color', 'Mode fausses couleurs')
            : tx(locale, 'Switch to Raw Grayscale', 'Niveaux de gris bruts')}
        </button>
      </div>

      {/* Epistemic Token Strip (PRESENT != VERIFIED) */}
      <div className="flex flex-wrap gap-2 font-mono text-[11px]">
        <span className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1521]">
          {epistemicEstopToken}
        </span>
        <span className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1521]">
          {epistemicAuditToken}
        </span>
        <span className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1521]">
          {epistemicDiskToken}
        </span>
      </div>

      {/* 4-Scale Selector */}
      <div className="grid grid-cols-4 gap-2">
        {scales.map((s) => (
          <button
            key={s.id}
            type="button"
            onClick={() => setScale(s.id)}
            className={`p-2.5 rounded-md border text-left transition-colors cursor-pointer ${
              scale === s.id
                ? 'border-blue-600 bg-blue-50 dark:bg-blue-950/30 text-slate-900 dark:text-slate-50'
                : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521] text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/40'
            }`}
          >
            <div className="font-mono font-semibold">{s.label}</div>
            <div className="text-[11px] truncate">{s.instrument}</div>
          </button>
        ))}
      </div>

      {/* Scale 100x — Topology (Micro-CT) */}
      {scale === '100x' && (
        <div className="space-y-3 p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521]">
          <div className="font-semibold text-slate-900 dark:text-slate-100">
            100x · {tx(locale, 'Whole-System Interlocking Seam Topology', 'Topologie globale des jonctions verrouillées')}
          </div>
          <div className="grid grid-cols-2 gap-3 font-mono tabular-nums">
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">Enclave ID</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">{data.vchip.enclaveId}</div>
            </div>
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">Monotonic CR1</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">#{data.vchip.monotonicEpoch}</div>
            </div>
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">BSD Sink / MSS</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                {data.bsdSink.host}:{data.bsdSink.port} ({data.bsdSink.mssTargetBytes} B)
              </div>
            </div>
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">Host CPU / RSS</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                {data.telemetry.latest.cpuUtilizationPct}% · {data.telemetry.latest.memoryRssMb} MB
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Scale 1,000x — Delamination & FEC Stress (SEM) */}
      {scale === '1000x' && (
        <div className="space-y-3 p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521]">
          <div className="font-semibold text-slate-900 dark:text-slate-100">
            1,000x · {tx(locale, 'Controlled Delamination & Live FEC Drop-Recovery', 'Délamination contrôlée et récupération FEC en direct')}
          </div>
          <p className="text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              'Executes real localhost UDP Pitcher → Impairment Bridge (3 dropped data shards) → Hardened Catcher (1,200 B max shard, 8 MB saturating cap, 2,048-batch LRU).',
              'Exécute un flux UDP réel Pitcher → Pont de perte (3 fragments supprimés) → Catcher durci (1 200 o max, plafond 8 Mo, LRU 2 048 lots).'
            )}
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={demoRunning}
              onClick={() => handleRunDemo('reed_solomon')}
              className="px-3 py-1.5 font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded cursor-pointer"
            >
              {tx(locale, 'Run Reed-Solomon GF(2^8) Drop Test', 'Tester Reed-Solomon GF(2^8)')}
            </button>
            <button
              type="button"
              disabled={demoRunning}
              onClick={() => handleRunDemo('raptorq_fountain')}
              className="px-3 py-1.5 font-medium border border-slate-300 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
            >
              {tx(locale, 'Run Rateless Fountain Drop Test', 'Tester Fontaine sans taux')}
            </button>
          </div>
          {demoError && <div className="p-2.5 rounded bg-red-500/10 text-red-500 font-mono">{demoError}</div>}
          {demoResult && (
            <pre className="p-3 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 font-mono text-[11px] overflow-x-auto max-h-60">
              {JSON.stringify(demoResult, null, 2)}
            </pre>
          )}
        </div>
      )}

      {/* Scale 10,000x — Causal Slice (FIB-SEM) */}
      {scale === '10000x' && (
        <div className="space-y-3 p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521]">
          <div className="font-semibold text-slate-900 dark:text-slate-100">
            10,000x · {tx(locale, 'Bouligand Orthogonal Proof Slice (Audit + Merkle + Falsifier)', 'Coupe causale orthogonale (Audit + Merkle + Falsificateur)')}
          </div>
          <div className="space-y-2 font-mono text-[11px]">
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 break-all">
              <div className="text-slate-500">Audit Chain Head ({data.security.auditChain.checkedEntries} entries · intact={String(data.security.auditChain.intact)})</div>
              <div>{data.security.auditChain.headHash}</div>
            </div>
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 break-all">
              <div className="text-slate-500">VirtualDB State Root (0 B physical disk mutation)</div>
              <div>{data.virtualDb.stateRoot}</div>
            </div>
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800">
              <div className="text-slate-500">Deterministic Falsifier Gates</div>
              <div>
                {data.falsifier.passedGates}/{data.falsifier.totalGates} PASS · {data.falsifier.totalLatencyUs} µs · SHA-256 {data.falsifier.reportSha256.slice(0, 24)}…
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Scale 100,000x — Atomic Bytes (HRTEM / AFM) */}
      {scale === '100000x' && (
        <div className="space-y-3 p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521]">
          <div className="font-semibold text-slate-900 dark:text-slate-100">
            100,000x · {tx(locale, 'Atomic Wire-Byte & Cryptographic Proof', 'Preuve atomique des octets et signatures')}
          </div>
          {latestPkt ? (
            <div className="space-y-2 font-mono text-[11px]">
              <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800">
                <div>Packet: {latestPkt.id} ({latestPkt.rawByteLength} B · MSS aligned={String(latestPkt.parsed.mssAligned)})</div>
                <div>Magic [0..3]: "{latestPkt.parsed.magic}" · Epoch [12..15]: #{latestPkt.parsed.epoch}</div>
                <div>CRC-32C [16..19]: 0x{latestPkt.parsed.crc32cStored.toString(16).padStart(8, '0').toUpperCase()} (valid={String(latestPkt.parsed.crc32cValid)})</div>
                <div>Entropy: {latestPkt.parsed.entropyBitsPerByte} bits/B · Ed25519 [1396..1459]: valid={String(latestPkt.signatureValid)}</div>
              </div>
              <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 break-all">
                <div className="text-slate-500">Payload SHA-256</div>
                <div>{latestPkt.payloadSha256}</div>
              </div>
            </div>
          ) : (
            <div className="p-3 rounded bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 font-mono text-slate-500">
              {tx(
                locale,
                'CLEAN_BOOT.PRESENT — 0 synthetic packets on boot. Emit a real frame or run the 1,000x FEC demo to inspect atomic wire bytes.',
                'CLEAN_BOOT.PRESENT — 0 paquet synthétique au démarrage. Émettez une trame réelle ou lancez le test FEC 1 000x.'
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
