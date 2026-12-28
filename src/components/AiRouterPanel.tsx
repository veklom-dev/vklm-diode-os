import React, { useState } from 'react';
import { ArrowUpRight, CheckCircle2, Cpu, GitBranch, ShieldAlert, ShieldCheck, Sparkles, Zap } from 'lucide-react';
import {
  AiRoutingDecisionRecord,
  AiRoutingPolicy,
  BootstrapPayload,
  CapabilityLease,
} from '../types/system';
import { LocaleCode, tx } from '../utils/i18n';

interface AiRouterPanelProps {
  data: BootstrapPayload;
  locale: LocaleCode;
  activeLease: CapabilityLease | null;
  busyAction: string | null;
  onUpdatePolicy: (patch: Partial<AiRoutingPolicy>) => Promise<void>;
  onExecuteRoute: (input: {
    workload: 'optical_packet_indexing' | 'law0_capability_lease_verify' | 'merkle_state_root_audit';
    packetId?: string;
    lease?: CapabilityLease | null;
  }) => Promise<void>;
}

export function AiRouterPanel({
  data,
  locale,
  activeLease,
  busyAction,
  onUpdatePolicy,
  onExecuteRoute,
}: AiRouterPanelProps) {
  const { aiRouter, packets, virtualDb, vchip } = data;
  const { policy, stats, ledger } = aiRouter;

  const [mode, setMode] = useState<AiRoutingPolicy['mode']>(policy.mode);
  const [fastModel, setFastModel] = useState<AiRoutingPolicy['fastPathModel']>(policy.fastPathModel);
  const [deepThinking, setDeepThinking] = useState<AiRoutingPolicy['deepPathThinkingLevel']>(
    policy.deepPathThinkingLevel
  );
  const [slaBudgetMs, setSlaBudgetMs] = useState<number>(policy.fastPathLatencyBudgetMs);
  const [burstDeferPps, setBurstDeferPps] = useState<number>(policy.burstDeferDeepPassPps);
  const [autoEscalate, setAutoEscalate] = useState<boolean>(policy.autoEscalateAnomaliesToDeep);

  const [selectedPacketId, setSelectedPacketId] = useState<string>(packets[0]?.id ?? '');
  const [deepFocus, setDeepFocus] = useState<'law0_capability_lease_verify' | 'merkle_state_root_audit'>(
    'law0_capability_lease_verify'
  );

  const effectivePacketId = selectedPacketId || packets[0]?.id || '';

  return (
    <div className="space-y-6">
      {/* Lane Balance & SLA Summary Strip */}
      <section
        aria-label={tx(locale, 'AI routing lane balance and SLA summary', 'Équilibre des voies de routage IA et SLA')}
        className="grid grid-cols-2 lg:grid-cols-6 border border-slate-200 dark:border-slate-800 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 bg-white dark:bg-[#0F1521]"
      >
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Fast Path Share', 'Part voie rapide')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-blue-600 dark:text-blue-400 mt-1">
            {stats.fastLaneSharePct}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {stats.fastLaneCount} {tx(locale, 'passes', 'passes')}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Deep Verify Share', 'Part vérif. poussée')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-indigo-600 dark:text-indigo-400 mt-1">
            {stats.deepLaneSharePct}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {stats.deepLaneCount} {tx(locale, 'passes', 'passes')}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Avg Fast Latency', 'Latence moy. rapide')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
            {stats.avgFastLatencyMs} <span className="text-xs font-normal text-slate-500">ms</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            SLA &le; {policy.fastPathLatencyBudgetMs} ms
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Avg Deep Latency', 'Latence moy. poussée')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
            {stats.avgDeepLatencyMs} <span className="text-xs font-normal text-slate-500">ms</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
            {policy.deepPathThinkingLevel}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Auto-Escalations', 'Escalades auto.')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-amber-600 dark:text-amber-400 mt-1">
            {stats.escalationsCount}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {tx(locale, 'Anomaly → Deep', 'Anomalie → Poussée')}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'SLA Compliance', 'Conformité SLA')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
            {stats.slaCompliancePct}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {stats.totalRouted} {tx(locale, 'routed', 'routés')}
          </div>
        </div>
      </section>

      {/* Routing Balance Policy + Dual-Lane Live Triggers */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Policy Configurator */}
        <section
          aria-label={tx(locale, 'AI routing policy configuration', 'Configuration de la politique de routage IA')}
          className="xl:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-blue-600" aria-hidden="true" />
              {tx(locale, 'Intelligence Routing Policy', 'Politique de routage d’intelligence')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              {tx(
                locale,
                'Balances real-time optical packet indexing against high-thinking Law 0 CapabilityLease and Merkle State Root verification passes.',
                'Équilibre l’indexation optique en temps réel et les passes de vérification à réflexion approfondie pour les baux de capacité Loi 0 et la racine d’état Merkle.'
              )}
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <label htmlFor="ai-route-mode" className="block text-slate-600 dark:text-slate-400 mb-1">
                {tx(locale, 'Routing Balance Mode', 'Mode d’équilibre')}
              </label>
              <select
                id="ai-route-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as AiRoutingPolicy['mode'])}
                className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
              >
                <option value="balanced">{tx(locale, 'Balanced (Recommended)', 'Équilibré (Recommandé)')}</option>
                <option value="latency_first">{tx(locale, 'Latency First', 'Priorité faible latence')}</option>
                <option value="verification_strict">
                  {tx(locale, 'Verification Strict', 'Vérification stricte')}
                </option>
              </select>
            </div>

            <div>
              <label htmlFor="ai-fast-model" className="block text-slate-600 dark:text-slate-400 mb-1">
                {tx(locale, 'Fast Path Model', 'Modèle voie rapide')}
              </label>
              <select
                id="ai-fast-model"
                value={fastModel}
                onChange={(e) => setFastModel(e.target.value as AiRoutingPolicy['fastPathModel'])}
                className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
              >
                <option value="gemini-3.1-flash-lite">gemini-3.1-flash-lite · MINIMAL</option>
                <option value="gemini-4-hydrogen">gemini-4-hydrogen · LOW</option>
              </select>
            </div>

            <div>
              <label htmlFor="ai-deep-thinking" className="block text-slate-600 dark:text-slate-400 mb-1">
                {tx(locale, 'Deep Verification Thinking', 'Réflexion vérif. poussée')}
              </label>
              <select
                id="ai-deep-thinking"
                value={deepThinking}
                onChange={(e) => setDeepThinking(e.target.value as AiRoutingPolicy['deepPathThinkingLevel'])}
                className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
              >
                <option value="XHIGH">gemini-4-hydrogen · XHIGH</option>
                <option value="HIGH">gemini-4-hydrogen · HIGH</option>
              </select>
            </div>

            <div>
              <label htmlFor="ai-sla-budget" className="block text-slate-600 dark:text-slate-400 mb-1">
                {tx(locale, 'Fast SLA Budget (ms)', 'Budget SLA rapide (ms)')}
              </label>
              <input
                id="ai-sla-budget"
                type="number"
                min={150}
                max={5000}
                step={50}
                value={slaBudgetMs}
                onChange={(e) => setSlaBudgetMs(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
              />
            </div>

            <div>
              <label htmlFor="ai-burst-defer" className="block text-slate-600 dark:text-slate-400 mb-1">
                {tx(locale, 'Burst Protection (pkt/s)', 'Protection rafale (pqt/s)')}
              </label>
              <input
                id="ai-burst-defer"
                type="number"
                min={2}
                max={200}
                value={burstDeferPps}
                onChange={(e) => setBurstDeferPps(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
              />
            </div>

            <div className="flex items-end">
              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer py-1.5">
                <input
                  type="checkbox"
                  checked={autoEscalate}
                  onChange={(e) => setAutoEscalate(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                <span>{tx(locale, 'Auto-escalate anomalies', 'Escalader les anomalies')}</span>
              </label>
            </div>
          </div>

          <button
            type="button"
            disabled={busyAction === 'ai-policy'}
            onClick={() =>
              onUpdatePolicy({
                mode,
                fastPathModel: fastModel,
                fastPathThinkingLevel: fastModel === 'gemini-3.1-flash-lite' ? 'MINIMAL' : 'LOW',
                deepPathThinkingLevel: deepThinking,
                fastPathLatencyBudgetMs: slaBudgetMs,
                burstDeferDeepPassPps: burstDeferPps,
                autoEscalateAnomaliesToDeep: autoEscalate,
              })
            }
            className="w-full py-2 text-xs font-medium text-slate-800 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            {busyAction === 'ai-policy'
              ? tx(locale, 'Saving Policy…', 'Enregistrement…')
              : tx(locale, 'Apply Routing Balance Policy', 'Appliquer la politique de routage')}
          </button>
        </section>

        {/* Dual-Lane Live Execution Controls */}
        <div className="xl:col-span-7 grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* Lane 1: Low-Latency Optical Packet Indexing */}
          <section
            aria-label={tx(locale, 'Fast path optical packet indexing', 'Indexation optique voie rapide')}
            className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 flex flex-col justify-between space-y-4"
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-1.5">
                  <Zap className="w-4 h-4 text-blue-600" aria-hidden="true" />
                  {tx(locale, 'Fast Path · Optical Indexing', 'Voie rapide · Indexation optique')}
                </h3>
                <span className="font-mono text-[11px] text-blue-600 dark:text-blue-400">
                  {policy.fastPathThinkingLevel}
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                {tx(
                  locale,
                  'Routes nominal 1,460-byte frames to the ultra-low-latency lane for real-time tagging. Anomalous frames automatically escalate to Deep Verification.',
                  'Achemine les trames nominales de 1 460 octets vers la voie ultra-faible latence. Les trames anormales sont automatiquement escaladées vers la vérification poussée.'
                )}
              </p>

              <div>
                <label htmlFor="ai-target-pkt" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                  {tx(locale, 'Target 1,460 B Optical Frame', 'Trame optique cible de 1 460 o')}
                </label>
                <select
                  id="ai-target-pkt"
                  value={effectivePacketId}
                  onChange={(e) => setSelectedPacketId(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                >
                  {packets.slice(0, 15).map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.id} · E#{p.parsed.epoch} · {p.threatAssessment.classification}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <button
              type="button"
              disabled={!effectivePacketId || busyAction === 'ai-route:fast'}
              onClick={() =>
                onExecuteRoute({
                  workload: 'optical_packet_indexing',
                  packetId: effectivePacketId,
                  lease: activeLease,
                })
              }
              className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {busyAction === 'ai-route:fast'
                  ? tx(locale, 'Routing Fast Pass…', 'Exécution voie rapide…')
                  : tx(locale, 'Run Fast Indexing Pass', 'Lancer l’indexation rapide')}
              </span>
            </button>
          </section>

          {/* Lane 2: Deep High-Thinking Verification (Law 0 Lease & State Root) */}
          <section
            aria-label={tx(locale, 'Deep verification Law 0 and Merkle state root', 'Vérification poussée Loi 0 et racine Merkle')}
            className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 flex flex-col justify-between space-y-4"
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-1.5">
                  <Sparkles className="w-4 h-4 text-indigo-600 dark:text-indigo-400" aria-hidden="true" />
                  {tx(locale, 'Deep Path · Law 0 & State Root', 'Voie poussée · Loi 0 et racine')}
                </h3>
                <span className="font-mono text-[11px] text-indigo-600 dark:text-indigo-400">
                  {policy.deepPathThinkingLevel}
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                {tx(
                  locale,
                  'Executes deterministic cryptographic pre-checks followed by high-thinking verification of single-use CapabilityLeases and VirtualDB Merkle state roots.',
                  'Exécute les pré-vérifications cryptographiques déterministes suivies d’une analyse approfondie des baux de capacité à usage unique et de la racine Merkle VirtualDB.'
                )}
              </p>

              <div className="space-y-2">
                <label htmlFor="ai-deep-focus" className="block text-xs text-slate-600 dark:text-slate-400">
                  {tx(locale, 'Verification Workload', 'Charge de vérification')}
                </label>
                <select
                  id="ai-deep-focus"
                  value={deepFocus}
                  onChange={(e) =>
                    setDeepFocus(e.target.value as 'law0_capability_lease_verify' | 'merkle_state_root_audit')
                  }
                  className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                >
                  <option value="law0_capability_lease_verify">
                    {tx(locale, 'Law 0 CapabilityLease Verification', 'Vérification du bail de capacité Loi 0')}
                  </option>
                  <option value="merkle_state_root_audit">
                    {tx(locale, 'Merkle State Root Integrity Audit', 'Audit d’intégrité de la racine d’état Merkle')}
                  </option>
                </select>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                  {deepFocus === 'law0_capability_lease_verify'
                    ? activeLease
                      ? `${tx(locale, 'Attached Lease', 'Bail joint')}: ${activeLease.leaseId} (E#${activeLease.epoch})`
                      : tx(
                          locale,
                          'No lease attached — will verify Law 0 fail-closed guard',
                          'Aucun bail joint — vérifiera le blocage sécuritaire Loi 0'
                        )
                    : `${tx(locale, 'Root', 'Racine')}: ${virtualDb.stateRoot.slice(0, 22)}… · ${
                        vchip.estopLatched ? 'ESTOP' : '0 B disk'
                      }`}
                </div>
              </div>
            </div>

            <button
              type="button"
              disabled={busyAction === 'ai-route:deep'}
              onClick={() =>
                onExecuteRoute({
                  workload: deepFocus,
                  lease: activeLease,
                })
              }
              className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-indigo-600 hover:bg-slate-800 dark:hover:bg-indigo-700 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
            >
              <Cpu className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {busyAction === 'ai-route:deep'
                  ? tx(locale, 'Running High-Thinking Pass…', 'Vérification approfondie…')
                  : tx(locale, 'Run High-Thinking Verification', 'Lancer la vérification approfondie')}
              </span>
            </button>
          </section>
        </div>
      </div>

      {/* Routing Decision Ledger */}
      <section
        aria-label={tx(locale, 'AI routing decision ledger', 'Registre des décisions de routage IA')}
        className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
      >
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">
              {tx(locale, 'Routing Decision Ledger', 'Registre des décisions de routage')}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {tx(
                locale,
                'Every routed pass records selected lane, model/thinking level, deterministic cryptographic pre-check, and live Gemini verification outcome.',
                'Chaque passe acheminée consigne la voie choisie, le modèle/niveau de réflexion, la pré-vérification cryptographique et le verdict Gemini en direct.'
              )}
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
            {ledger.length} {tx(locale, 'decisions', 'décisions')}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                <th className="py-3 px-4 font-medium">{tx(locale, 'Workload & Subject', 'Charge et sujet')}</th>
                <th className="py-3 px-3 font-medium">{tx(locale, 'Selected Lane & Model', 'Voie et modèle')}</th>
                <th className="py-3 px-3 text-right font-medium">{tx(locale, 'Latency', 'Latence')}</th>
                <th className="py-3 px-3 font-medium">
                  {tx(locale, 'Deterministic Pre-Check', 'Pré-vérification déterministe')}
                </th>
                <th className="py-3 px-4 font-medium">{tx(locale, 'Live AI Verdict', 'Verdict IA en direct')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {ledger.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500 dark:text-slate-400">
                    {tx(
                      locale,
                      'No routed AI passes recorded yet. Run a Fast Indexing Pass or High-Thinking Verification above to populate the ledger.',
                      'Aucune passe IA enregistrée pour l’instant. Lancez une indexation rapide ou une vérification approfondie ci-dessus.'
                    )}
                  </td>
                </tr>
              ) : (
                ledger.map((rec: AiRoutingDecisionRecord) => {
                  const isDeep = rec.lane === 'DEEP_HIGH_THINKING';
                  return (
                    <tr key={rec.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40 align-top">
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">{rec.workload}</div>
                        <div className="font-mono text-slate-500 dark:text-slate-400 mt-0.5">{rec.subjectId}</div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <div
                          className={`font-medium flex items-center gap-1 ${
                            isDeep ? 'text-indigo-600 dark:text-indigo-400' : 'text-blue-600 dark:text-blue-400'
                          }`}
                        >
                          {rec.escalatedFromFastPath && <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />}
                          <span>
                            {isDeep
                              ? tx(locale, 'Deep High-Thinking', 'Vérif. approfondie')
                              : tx(locale, 'Fast Low-Latency', 'Voie faible latence')}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {rec.model} · {rec.thinkingLevel}
                        </div>
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <div className="text-slate-900 dark:text-slate-100">{rec.latencyMs} ms</div>
                        <div
                          className={`text-[11px] ${
                            rec.withinSlaBudget
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-amber-600 dark:text-amber-400'
                          }`}
                        >
                          {rec.withinSlaBudget ? 'SLA OK' : 'SLA OVER'}
                        </div>
                      </td>
                      <td className="py-3 px-3 max-w-xs">
                        <div
                          className={`inline-flex items-center gap-1 font-medium mb-0.5 ${
                            rec.deterministicPrecheckPassed
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-amber-600 dark:text-amber-400'
                          }`}
                        >
                          {rec.deterministicPrecheckPassed ? (
                            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          ) : (
                            <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                          )}
                          <span>
                            {rec.deterministicPrecheckPassed
                              ? tx(locale, 'Pre-Check Valid', 'Pré-vérif. valide')
                              : tx(locale, 'Guard / Fail-Closed', 'Garde / Blocage')}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{rec.deterministicSummary}</p>
                      </td>
                      <td className="py-3 px-4 max-w-sm">
                        {rec.liveAiExecuted && rec.liveAiVerdict ? (
                          <div className="space-y-0.5">
                            <div className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>{tx(locale, 'Gemini Verified', 'Vérifié par Gemini')}</span>
                            </div>
                            <p className="text-slate-700 dark:text-slate-300 leading-relaxed">{rec.liveAiVerdict}</p>
                          </div>
                        ) : (
                          <p className="text-amber-700 dark:text-amber-300 font-mono text-[11px]">
                            {rec.liveAiError ?? tx(locale, 'Live AI skipped', 'IA en direct ignorée')}
                          </p>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
