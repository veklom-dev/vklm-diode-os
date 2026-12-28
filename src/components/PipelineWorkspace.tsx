import React, { useMemo, useState } from 'react';
import { ArrowRight, CheckCircle2, Layers, Radio, Search, Send, ShieldAlert } from 'lucide-react';
import { BootstrapPayload, IndexedOpticalPacket } from '../types/system';
import { Dictionary, LocaleCode, tx } from '../utils/i18n';

interface PipelineWorkspaceProps {
  data: BootstrapPayload;
  dict: Dictionary;
  locale: LocaleCode;
  onEmitPacket: (input: { streamId: string; packetType: number; payload: string }) => Promise<void>;
  onTransmitPacket: (packetId: string) => Promise<void>;
  onInspectPacket: (packet: IndexedOpticalPacket) => void;
  onOpenFalsifier: () => void;
  busyAction: string | null;
}

export function PipelineWorkspace({
  data,
  dict,
  locale,
  onEmitPacket,
  onTransmitPacket,
  onInspectPacket,
  onOpenFalsifier,
  busyAction,
}: PipelineWorkspaceProps) {
  const [streamId, setStreamId] = useState('stream_alpha_01');
  const [packetType, setPacketType] = useState(0x10);
  const [payloadText, setPayloadText] = useState(
    JSON.stringify(
      {
        txId: 'TX-4822',
        asset: 'USDC-BASE',
        amountUsd: 12400,
        recipient: '0x94ef...31b0',
        approvalPolicy: 'LAW0_CAPABILITY_REQUIRED',
      },
      null,
      2
    )
  );
  const [search, setSearch] = useState('');
  const [streamFilter, setStreamFilter] = useState('all');
  const [validationError, setValidationError] = useState<string | null>(null);

  const packetTypeOptions = [
    { value: 0x10, label: tx(locale, '0x10 · State Diff', '0x10 · Différentiel d’état') },
    { value: 0x20, label: tx(locale, '0x20 · Spend Authorization', '0x20 · Autorisation de dépense') },
    { value: 0x30, label: tx(locale, '0x30 · Merkle Receipt', '0x30 · Reçu Merkle') },
    { value: 0x40, label: tx(locale, '0x40 · C2 Policy', '0x40 · Politique C2') },
  ];

  const payloadByteCount = useMemo(() => new TextEncoder().encode(payloadText).length, [payloadText]);
  const payloadValid = payloadByteCount > 0 && payloadByteCount <= 1376;

  const filteredPackets = useMemo(() => {
    return data.packets.filter((p) => {
      if (streamFilter !== 'all' && p.streamId !== streamFilter) return false;
      if (!search.trim()) return true;
      const q = search.toLowerCase();
      return (
        p.id.toLowerCase().includes(q) ||
        p.streamId.toLowerCase().includes(q) ||
        p.parsed.packetTypeLabel.toLowerCase().includes(q) ||
        p.parsed.payloadText.toLowerCase().includes(q)
      );
    });
  }, [data.packets, search, streamFilter]);

  const handleEmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!streamId.trim()) {
      setValidationError(tx(locale, 'Stream ID is required.', 'L’identifiant de flux est requis.'));
      return;
    }
    if (!payloadValid) {
      setValidationError(
        tx(
          locale,
          `Payload must be between 1 and 1,376 bytes (current: ${payloadByteCount} B).`,
          `La charge utile doit contenir entre 1 et 1 376 octets (actuel : ${payloadByteCount} o).`
        )
      );
      return;
    }
    setValidationError(null);
    await onEmitPacket({ streamId: streamId.trim(), packetType, payload: payloadText });
  };

  const stages = [
    {
      index: '01',
      title: tx(locale, 'Optical Diode Ingress', 'Entrée diode optique'),
      metric: `${data.packets.length} ${tx(locale, 'frames', 'trames')}`,
      detail: tx(locale, '1,460 B fixed MSS · Unidirectional light', 'MSS fixe 1 460 o · Lumière unidirectionnelle'),
    },
    {
      index: '02',
      title: tx(locale, 'V-Chip Ed25519 Enclave', 'Enclave Ed25519 V-Chip'),
      metric: `${tx(locale, 'Epoch', 'Époque')} #${data.vchip.monotonicEpoch}`,
      detail: data.vchip.estopLatched
        ? tx(locale, 'ESTOP Latched (Keys Zeroized)', 'ESTOP verrouillé (Clés effacées)')
        : tx(locale, 'Monotonic CR1 Active', 'CR1 monotone actif'),
    },
    {
      index: '03',
      title: tx(locale, 'VirtualDB RAM Overlay', 'Surcouche RAM VirtualDB'),
      metric: `${data.virtualDb.physicalDiskBytesMutated} ${tx(locale, 'B disk', 'o disque')}`,
      detail: `${data.virtualDb.insertsCount + data.virtualDb.updatesCount} ${tx(
        locale,
        'staged · Law 0 gated',
        'en attente · Loi 0 active'
      )}`,
    },
    {
      index: '04',
      title: tx(locale, 'GraphQL MCP Filter', 'Filtre GraphQL MCP'),
      metric: `${data.telemetry.latest.allocatedMcpThreads} ${tx(locale, 'threads', 'fils')}`,
      detail: `${data.mcpTools.length} ${tx(locale, 'JSON-RPC tools · RAM filtering', 'outils JSON-RPC · Filtrage RAM')}`,
    },
    {
      index: '05',
      title: tx(locale, 'OS BSD TCP Socket', 'Socket OS BSD TCP'),
      metric: `:${data.bsdSink.port}`,
      detail: `${data.transmissions.length} tx · 0% ${tx(locale, 'fragmentation', 'fragmentation')}`,
    },
  ];

  return (
    <div className="space-y-8">
      {/* Header Summary + Primary Action */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div className="max-w-3xl space-y-2">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              'Ethernet 1,500 B MTU · 40 B IPv4/TCP Header · 1,460 B Exact MSS Wire Frame',
              'MTU Ethernet 1 500 o · En-tête IPv4/TCP 40 o · Trame filaire MSS exacte de 1 460 o'
            )}
          </p>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            {dict.heroTitle}
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            {dict.heroSubtitle}
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onOpenFalsifier}
            className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {dict.runFalsifier} ({data.falsifier.passedGates}/{data.falsifier.totalGates})
          </button>
        </div>
      </div>

      {/* 5-Stage End-to-End Architecture Strip */}
      <section aria-label={tx(locale, 'Five-stage optical diode pipeline', 'Pipeline à cinq étapes de la diode optique')}>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 border border-slate-200 dark:border-slate-800 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 bg-white dark:bg-[#0F1521]">
          {stages.map((st) => (
            <div key={st.index} className="p-4 flex flex-col justify-between gap-2">
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>
                  {st.index}. {st.title}
                </span>
              </div>
              <div className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-50">
                {st.metric}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 truncate">{st.detail}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Main Split: 1,460-Byte Optical Emitter + Live Indexed Frames Table */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-8 items-start">
        {/* Left: Optical Frame Emitter */}
        <section
          aria-label={tx(locale, '1,460-byte optical frame emitter', 'Émetteur de trames optiques de 1 460 octets')}
          className="xl:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-6 space-y-5"
        >
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                {tx(locale, 'Unidirectional Optical Frame Emitter', 'Émetteur de trames optiques unidirectionnel')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                {tx(
                  locale,
                  'Packs payload into strict Big-Endian 1,460-byte wire frame, signs with V-Chip Ed25519, computes Castagnoli CRC-32C, and indexes into VirtualDB RAM.',
                  'Empaquette la charge utile dans une trame Big-Endian de 1 460 octets, la signe avec V-Chip Ed25519, calcule le CRC-32C Castagnoli et l’indexe en RAM VirtualDB.'
                )}
              </p>
            </div>
          </div>

          {data.vchip.estopLatched && (
            <div className="p-3 rounded-md border border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-xs text-red-700 dark:text-red-300 flex items-start gap-2.5">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <p className="font-semibold">
                  {tx(locale, 'Hardware Master ESTOP Latched', 'Arrêt d’urgence matériel ESTOP verrouillé')}
                </p>
                <p className="mt-0.5 opacity-90">{data.vchip.estopReason}</p>
              </div>
            </div>
          )}

          <form onSubmit={handleEmit} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="emit-stream-id"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  {tx(locale, 'Stream ID', 'Identifiant du flux')}
                </label>
                <input
                  id="emit-stream-id"
                  type="text"
                  value={streamId}
                  onChange={(e) => setStreamId(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  placeholder="stream_alpha_01"
                />
              </div>
              <div>
                <label
                  htmlFor="emit-packet-type"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  {tx(locale, 'Packet Class', 'Classe de paquet')}
                </label>
                <select
                  id="emit-packet-type"
                  value={packetType}
                  onChange={(e) => setPacketType(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                >
                  {packetTypeOptions.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <label
                  htmlFor="emit-payload"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap"
                >
                  {tx(locale, 'Canonical Payload', 'Charge utile canonique')}
                </label>
                <span
                  className={`text-xs font-mono tabular-nums whitespace-nowrap ${
                    payloadValid ? 'text-slate-500 dark:text-slate-400' : 'text-red-600 dark:text-red-400 font-semibold'
                  }`}
                >
                  {payloadByteCount} / 1,376 {tx(locale, 'B · 1,460 B frame', 'o · trame 1 460 o')}
                </span>
              </div>
              <textarea
                id="emit-payload"
                rows={6}
                value={payloadText}
                onChange={(e) => setPayloadText(e.target.value)}
                className="w-full px-3 py-2.5 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            {/* Wire Frame Budget Bar */}
            <div className="space-y-1.5">
              <div className="flex justify-between text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                <span>{tx(locale, '20 B Header', 'En-tête 20 o')}</span>
                <span>
                  {Math.min(payloadByteCount, 1376)} {tx(locale, 'B Active', 'o actifs')} +{' '}
                  {Math.max(0, 1376 - payloadByteCount)} {tx(locale, 'B Pad', 'o bourrage')}
                </span>
                <span>64 {tx(locale, 'B', 'o')} Ed25519</span>
              </div>
              <div className="h-2 w-full bg-slate-100 dark:bg-slate-800 rounded-sm overflow-hidden flex">
                <div className="bg-slate-500 h-full" style={{ width: '4%' }} title="20B Header" />
                <div
                  className="bg-blue-600 h-full transition-all duration-150"
                  style={{ width: `${Math.min(88, Math.max(2, (payloadByteCount / 1376) * 88))}%` }}
                  title="Active Payload"
                />
                <div className="flex-1 bg-transparent" />
                <div className="bg-emerald-600 h-full" style={{ width: '8%' }} title="64B Ed25519 Signature" />
              </div>
            </div>

            {validationError && (
              <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                {validationError}
              </p>
            )}

            <button
              type="submit"
              disabled={busyAction === 'emit' || data.vchip.estopLatched}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer"
            >
              <Radio className="w-4 h-4" aria-hidden="true" />
              <span>
                {busyAction === 'emit'
                  ? tx(locale, 'Signing & Indexing Frame…', 'Signature et indexation en cours…')
                  : dict.emitFrame}
              </span>
            </button>
          </form>

          {/* Local BSD TCP Sink Readout */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
            <div className="space-y-0.5">
              <p className="font-medium text-slate-800 dark:text-slate-200">
                {tx(locale, 'Native OS BSD Loopback Sink', 'Récepteur local OS BSD Loopback')}
              </p>
              <p className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {data.bsdSink.host}:{data.bsdSink.port} · TCP_NODELAY · MSS {data.bsdSink.mssTargetBytes} B
              </p>
            </div>
            <div className="text-right font-mono tabular-nums">
              <p className="text-slate-900 dark:text-slate-100 font-semibold">
                {data.bsdSink.totalBytesReceived.toLocaleString()} B
              </p>
              <p className="text-slate-500 dark:text-slate-400">
                {data.bsdSink.totalSegmentsReceived} {tx(locale, 'segments', 'segments')}
              </p>
            </div>
          </div>
        </section>

        {/* Right: Indexed Optical Packets & One-Click BSD TCP Egress */}
        <section
          aria-label={tx(locale, 'Indexed 1,460-byte optical packets', 'Paquets optiques de 1 460 octets indexés')}
          className="xl:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
        >
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                {tx(locale, 'Inverted Optical Packet Index', 'Index inversé des paquets optiques')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {tx(
                  locale,
                  'Select any frame to open the nested Byte-Offset, QR Carrier & Merkle Proof drawer.',
                  'Sélectionnez une trame pour ouvrir le tiroir des décalages d’octets, codes QR et preuve Merkle.'
                )}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
                <input
                  type="search"
                  aria-label={tx(locale, 'Filter indexed packets', 'Filtrer les paquets indexés')}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={tx(locale, 'Search packet or stream…', 'Rechercher paquet ou flux…')}
                  className="pl-8 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 w-44 focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <select
                aria-label={tx(locale, 'Filter by stream', 'Filtrer par flux')}
                value={streamFilter}
                onChange={(e) => setStreamFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
              >
                <option value="all">
                  {tx(locale, 'All Streams', 'Tous les flux')} ({data.streams.length})
                </option>
                {data.streams.map((s) => (
                  <option key={s.streamId} value={s.streamId}>
                    {s.streamId} ({s.receivedPackets}/{s.totalExpectedPackets})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
                  <th className="py-3 px-3">{tx(locale, 'Packet & Stream', 'Paquet et flux')}</th>
                  <th className="py-3 px-2">{tx(locale, 'Epoch · Seq', 'Époque · Séq.')}</th>
                  <th className="py-3 px-2">{tx(locale, 'Integrity', 'Intégrité')}</th>
                  <th className="py-3 px-2 text-right">{tx(locale, 'Entropy', 'Entropie')}</th>
                  <th className="py-3 px-3 text-right">{tx(locale, 'Actions', 'Actions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {filteredPackets.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-slate-500 dark:text-slate-400">
                      {tx(
                        locale,
                        'No indexed optical packets match your filter. Emit a 1,460-byte frame on the left to begin.',
                        'Aucun paquet optique indexé ne correspond à votre filtre. Émettez une trame de 1 460 octets à gauche.'
                      )}
                    </td>
                  </tr>
                ) : (
                  filteredPackets.slice(0, 18).map((pkt) => {
                    const verified =
                      pkt.parsed.crc32cValid &&
                      pkt.signatureValid &&
                      pkt.threatAssessment.classification === 'NOMINAL';
                    return (
                      <tr
                        key={pkt.id}
                        className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                      >
                        <td className="py-3 px-3">
                          <button
                            type="button"
                            onClick={() => onInspectPacket(pkt)}
                            className="text-left group cursor-pointer"
                          >
                            <div className="font-mono font-medium text-slate-900 dark:text-slate-100 group-hover:text-blue-600 dark:group-hover:text-blue-400 flex items-center gap-1.5">
                              <span>{pkt.id}</span>
                              <ArrowRight
                                className="w-3 h-3 opacity-0 group-hover:opacity-100 transition-opacity"
                                aria-hidden="true"
                              />
                            </div>
                            <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                              {pkt.streamId} · {pkt.parsed.packetTypeLabel} · {pkt.rawByteLength} B
                            </div>
                          </button>
                        </td>
                        <td className="py-3 px-2 font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          E#{pkt.parsed.epoch} · {pkt.parsed.sequence}/{pkt.parsed.totalPackets}
                        </td>
                        <td className="py-3 px-2 whitespace-nowrap">
                          {verified ? (
                            <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>{tx(locale, 'CRC/Ed25519 OK', 'CRC/Ed25519 OK')}</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                              <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>{pkt.threatAssessment.classification}</span>
                            </span>
                          )}
                        </td>
                        <td className="py-3 px-2 font-mono tabular-nums text-right text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {pkt.parsed.entropyBitsPerByte.toFixed(2)} b/B
                        </td>
                        <td className="py-3 px-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => onInspectPacket(pkt)}
                              aria-label={`${tx(locale, 'Inspect packet', 'Inspecter le paquet')} ${pkt.id}`}
                              className="px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                            >
                              {tx(locale, 'Inspect', 'Inspecter')}
                            </button>
                            <button
                              type="button"
                              disabled={!verified || data.vchip.estopLatched || busyAction === `tx:${pkt.id}`}
                              onClick={() => onTransmitPacket(pkt.id)}
                              aria-label={`${tx(locale, 'Transmit packet', 'Transmettre le paquet')} ${pkt.id}`}
                              className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-40 rounded transition-colors cursor-pointer"
                            >
                              <Send className="w-3 h-3" aria-hidden="true" />
                              <span>{busyAction === `tx:${pkt.id}` ? tx(locale, 'Sending…', 'Envoi…') : 'BSD TCP'}</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Recent BSD TCP Socket Receipts */}
          {data.transmissions.length > 0 && (
            <div className="p-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0F17]/60">
              <div className="flex items-center justify-between text-xs mb-2">
                <span className="font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-blue-600" aria-hidden="true" />
                  {tx(
                    locale,
                    'Latest Verified BSD TCP Transmissions (0% IP Fragmentation)',
                    'Dernières transmissions BSD TCP vérifiées (0 % de fragmentation IP)'
                  )}
                </span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {data.transmissions.length} {tx(locale, 'total', 'au total')}
                </span>
              </div>
              <div className="space-y-1.5">
                {data.transmissions.slice(0, 3).map((txRec) => (
                  <div
                    key={txRec.txId}
                    className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-300"
                  >
                    <span>
                      {txRec.txId} · {txRec.packetId} → {txRec.targetHost}:{txRec.targetPort}
                    </span>
                    <span className="text-emerald-600 dark:text-emerald-400">
                      {txRec.bytesSent} B · {txRec.fragmentationPct}% frag · {txRec.rttUs} µs RTT
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
