import React, { useState } from 'react';
import {
  Activity,
  Bell,
  Check,
  Cpu,
  Download,
  Flame,
  GitBranch,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Zap,
} from 'lucide-react';
import {
  AiRoutingPolicy,
  AlertAction,
  AlertMetricKey,
  AlertTriggerRule,
  BootstrapPayload,
  CapabilityLease,
  FiredAlertEvent,
  ScalingPolicy,
  TelemetrySample,
  ThreatAssessment,
} from '../types/system';
import { LocaleCode, tx } from '../utils/i18n';
import { AiRouterPanel } from './AiRouterPanel';

interface TelemetryThreatWorkspaceProps {
  data: BootstrapPayload;
  locale: LocaleCode;
  subView: 'monitoring' | 'ai-router';
  onChangeSubView: (view: 'monitoring' | 'ai-router') => void;
  activeLease: CapabilityLease | null;
  onRunBurst: (count: number) => Promise<void>;
  onRerunFalsifier: () => Promise<void>;
  onUpdateScalingPolicy: (patch: Partial<ScalingPolicy>) => Promise<void>;
  onUpdateThreatConfig: (patch: {
    armed?: boolean;
    autoInvokeEstopOnCritical?: boolean;
    entropyAnomalyThreshold?: number;
  }) => Promise<void>;
  onInjectAnomaly: (mode: 'replay' | 'signature_collision' | 'tamper_bit' | 'entropy_spike') => Promise<void>;
  onTriageThreatAi: (assessmentId: string) => Promise<void>;
  onRekeyEnclave: () => Promise<void>;
  onUpdateAlertRule: (
    ruleId: string,
    patch: Partial<Pick<AlertTriggerRule, 'threshold' | 'enabled' | 'action' | 'severity'>>
  ) => Promise<void>;
  onCreateAlertRule: (input: {
    name: string;
    metric: AlertMetricKey;
    threshold: number;
    severity: 'warning' | 'critical';
    action: AlertAction;
  }) => Promise<void>;
  onAcknowledgeAlert: (alertId?: string) => Promise<void>;
  onUpdateAiRouterPolicy: (patch: Partial<AiRoutingPolicy>) => Promise<void>;
  onExecuteAiRoute: (input: {
    workload: 'optical_packet_indexing' | 'law0_capability_lease_verify' | 'merkle_state_root_audit';
    packetId?: string;
    lease?: CapabilityLease | null;
  }) => Promise<void>;
  busyAction: string | null;
}

function MetricSparkline({
  samples,
  extractor,
  maxHint,
  strokeClass,
  unit,
  label,
  subText,
}: {
  samples: TelemetrySample[];
  extractor: (s: TelemetrySample) => number;
  maxHint: number;
  strokeClass: string;
  unit: string;
  label: string;
  subText?: string;
}) {
  const values = samples.map(extractor);
  const current = values[values.length - 1] ?? 0;
  const maxVal = Math.max(maxHint, ...values, 1);
  const w = 320;
  const h = 72;
  const points =
    values.length > 1
      ? values
          .map((v, i) => {
            const x = (i / (values.length - 1)) * w;
            const y = h - 6 - (Math.min(v, maxVal) / maxVal) * (h - 14);
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ')
      : `0,${h - 8} ${w},${h - 8}`;

  return (
    <div className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] space-y-2">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</span>
        <span className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-50">
          {current}
          <span className="text-xs font-normal text-slate-500 dark:text-slate-400 ml-1">{unit}</span>
        </span>
      </div>
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="w-full h-14 overflow-visible"
        role="img"
        aria-label={`${label}: ${current} ${unit}`}
      >
        <line
          x1={0}
          y1={h - 6}
          x2={w}
          y2={h - 6}
          className="stroke-slate-200 dark:stroke-slate-800"
          strokeWidth="1"
        />
        <polyline
          fill="none"
          points={points}
          className={strokeClass}
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {subText && <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">{subText}</div>}
    </div>
  );
}

function AnomalyRejectionBarChart({
  samples,
  locale,
}: {
  samples: TelemetrySample[];
  locale: LocaleCode;
}) {
  const recent = samples.slice(-28);
  const maxSpike = Math.max(
    1,
    ...recent.map((s) => (s.ingressAnomaliesDelta ?? 0) + (s.signatureRejectionsDelta ?? 0))
  );
  const latest = samples[samples.length - 1];

  return (
    <div className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] space-y-2">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
          {tx(locale, 'Anomalies & Sig Rejections', 'Anomalies et rejets de sig.')}
        </span>
        <span className="font-mono text-lg font-semibold tabular-nums text-red-600 dark:text-red-400">
          {(latest?.ingressAnomaliesTotal ?? 0) + (latest?.signatureRejectionsTotal ?? 0)}
          <span className="text-xs font-normal text-slate-500 dark:text-slate-400 ml-1">
            {tx(locale, 'events', 'évén.')}
          </span>
        </span>
      </div>
      <div
        className="h-14 flex items-end gap-1 pt-2 border-b border-slate-200 dark:border-slate-800"
        role="img"
        aria-label={tx(locale, 'Timeline of ingress anomalies and signature rejections', 'Chronologie des anomalies et rejets')}
      >
        {recent.map((s, idx) => {
          const anom = s.ingressAnomaliesDelta ?? 0;
          const rej = s.signatureRejectionsDelta ?? 0;
          const total = anom + rej;
          const hPct = total === 0 ? 6 : Math.max(22, Math.round((total / maxSpike) * 100));
          return (
            <div
              key={`${s.epochMs}-${idx}`}
              className={`flex-1 rounded-t-xs transition-all ${
                rej > 0
                  ? 'bg-red-500'
                  : anom > 0
                  ? 'bg-amber-500'
                  : 'bg-slate-200 dark:bg-slate-800'
              }`}
              style={{ height: `${hPct}%` }}
              title={`${new Date(s.timestamp).toLocaleTimeString()} · ${anom} anomalies, ${rej} sig rejections`}
            />
          );
        })}
      </div>
      <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
        {tx(locale, 'Anomalies', 'Anomalies')}: {latest?.ingressAnomaliesTotal ?? 0} ·{' '}
        {tx(locale, 'Sig Rejects', 'Rejets sig.')}: {latest?.signatureRejectionsTotal ?? 0}
      </div>
    </div>
  );
}

export function TelemetryThreatWorkspace({
  data,
  locale,
  subView,
  onChangeSubView,
  activeLease,
  onRunBurst,
  onRerunFalsifier,
  onUpdateScalingPolicy,
  onUpdateThreatConfig,
  onInjectAnomaly,
  onTriageThreatAi,
  onRekeyEnclave,
  onUpdateAlertRule,
  onCreateAlertRule,
  onAcknowledgeAlert,
  onUpdateAiRouterPolicy,
  onExecuteAiRoute,
  busyAction,
}: TelemetryThreatWorkspaceProps) {
  const { telemetry, threatHunter, vchip, falsifier, alertTriggers, bsdSink } = data;
  const [scaleUpPps, setScaleUpPps] = useState(telemetry.policy.scaleUpThroughputThresholdPps);
  const [latencyBudget, setLatencyBudget] = useState(telemetry.policy.latencyThresholdUs);
  const [maxThreads, setMaxThreads] = useState(telemetry.policy.maxThreads);
  const [entropyLimit, setEntropyLimit] = useState(threatHunter.config.entropyAnomalyThreshold);

  // Compliance Export Controls
  const [exportFormat, setExportFormat] = useState<'json' | 'csv' | 'ndjson'>('json');
  const [exportSeverity, setExportSeverity] = useState<'all' | 'critical' | 'warning' | 'info'>('all');

  // Configurable Alert Trigger Drafts
  const [ruleDrafts, setRuleDrafts] = useState<
    Record<string, { threshold: number; action: AlertAction }>
  >({});
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleMetric, setNewRuleMetric] = useState<AlertMetricKey>('ingress_latency_us');
  const [newRuleThreshold, setNewRuleThreshold] = useState(800);
  const [newRuleSeverity, setNewRuleSeverity] = useState<'warning' | 'critical'>('warning');
  const [newRuleAction, setNewRuleAction] = useState<AlertAction>('ELEVATE_ALERT');

  const latest = telemetry.latest;
  const p99Ms = ((latest.p99LatencyUs ?? latest.ingressLatencyUs) / 1000).toFixed(3);
  const exportHref = `/api/v4/compliance/report?format=${exportFormat}&severity=${exportSeverity}`;
  const exportFilename =
    exportFormat === 'csv'
      ? 'vklm-compliance-audit.csv'
      : exportFormat === 'ndjson'
      ? 'vklm-compliance-siem.ndjson'
      : 'vklm-compliance-report.json';

  const maxGateLatency = Math.max(1, ...falsifier.gates.map((g) => g.latencyUs));

  return (
    <div className="space-y-8">
      {/* Header + Segmented View Toggle + Strict Compliance Export Bar */}
      <div className="flex flex-col gap-5 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4">
          <div className="space-y-1.5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {tx(locale, 'Host', 'Hôte')} {telemetry.platform} · {telemetry.hostCpus}{' '}
              {tx(locale, 'CPUs', 'cœurs CPU')} · Node {telemetry.nodeVersion} ·{' '}
              {tx(locale, 'Live Sub-ms SSE Telemetry', 'Télémétrie SSE sous-milliseconde en direct')}
            </p>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
              {subView === 'monitoring'
                ? tx(
                    locale,
                    'Real-Time Monitoring, Falsification Telemetry & Threat Hunter',
                    'Surveillance en temps réel, télémétrie de falsification et chasseur de menaces'
                  )
                : tx(
                    locale,
                    'AI Intelligence Routing Engine (Fast Indexing & Law 0 Deep Verification)',
                    'Moteur de routage d’intelligence IA (Indexation rapide et vérification Loi 0)'
                  )}
            </h1>
          </div>

          {/* Segmented Sub-View Switcher */}
          <div className="inline-flex items-center p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521] self-start xl:self-auto shrink-0">
            <button
              type="button"
              onClick={() => onChangeSubView('monitoring')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                subView === 'monitoring'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Activity className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tx(locale, 'Monitoring & Falsification', 'Surveillance et falsification')}</span>
            </button>
            <button
              type="button"
              onClick={() => onChangeSubView('ai-router')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                subView === 'ai-router'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tx(locale, 'AI Routing Engine', 'Moteur de routage IA')}</span>
            </button>
          </div>
        </div>

        {/* Strict Compliance Audit Log Export & Live Burst Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busyAction === 'burst' || vchip.estopLatched}
              onClick={() => onRunBurst(12)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-40 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {busyAction === 'burst'
                  ? tx(locale, 'Running 12-Packet Burst…', 'Rafale de 12 paquets…')
                  : tx(locale, 'Run 12-Packet Burst', 'Lancer une rafale (12 paquets)')}
              </span>
            </button>
            {vchip.estopLatched && (
              <button
                type="button"
                onClick={onRekeyEnclave}
                disabled={busyAction === 'rekey'}
                className="px-3.5 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-700 rounded-md transition-colors whitespace-nowrap cursor-pointer"
              >
                {busyAction === 'rekey'
                  ? tx(locale, 'Re-Keying…', 'Régénération…')
                  : tx(locale, 'Execute Re-Key Ceremony', 'Exécuter la cérémonie de régénération')}
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-500 dark:text-slate-400 font-medium whitespace-nowrap">
              {tx(locale, 'Compliance Export:', 'Export conformité :')}
            </span>
            <select
              aria-label={tx(locale, 'Audit export format', 'Format d’exportation d’audit')}
              value={exportFormat}
              onChange={(e) => setExportFormat(e.target.value as 'json' | 'csv' | 'ndjson')}
              className="px-2.5 py-1.5 bg-white dark:bg-[#0F1521] border border-slate-300 dark:border-slate-700 rounded-md"
            >
              <option value="json">{tx(locale, 'Signed JSON (Ed25519 + SHA-256)', 'JSON signé (Ed25519 + SHA-256)')}</option>
              <option value="csv">{tx(locale, 'Strict Audit CSV', 'CSV d’audit strict')}</option>
              <option value="ndjson">{tx(locale, 'SIEM NDJSON (JSON Lines)', 'SIEM NDJSON (Lignes JSON)')}</option>
            </select>
            <select
              aria-label={tx(locale, 'Audit export severity filter', 'Filtre de gravité d’exportation')}
              value={exportSeverity}
              onChange={(e) => setExportSeverity(e.target.value as 'all' | 'critical' | 'warning' | 'info')}
              className="px-2.5 py-1.5 bg-white dark:bg-[#0F1521] border border-slate-300 dark:border-slate-700 rounded-md"
            >
              <option value="all">{tx(locale, 'All Severities', 'Toutes gravités')}</option>
              <option value="critical">{tx(locale, 'Critical Only', 'Critique seulement')}</option>
              <option value="warning">{tx(locale, 'Warning Only', 'Avertissement seulement')}</option>
              <option value="info">{tx(locale, 'Info Only', 'Info seulement')}</option>
            </select>
            <a
              href={exportHref}
              download={exportFilename}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-100 bg-white dark:bg-[#0F1521] border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tx(locale, 'Export Audit Log', 'Exporter le journal')}</span>
            </a>
          </div>
        </div>
      </div>

      {subView === 'ai-router' ? (
        <AiRouterPanel
          data={data}
          locale={locale}
          activeLease={activeLease}
          busyAction={busyAction}
          onUpdatePolicy={onUpdateAiRouterPolicy}
          onExecuteRoute={onExecuteAiRoute}
        />
      ) : (
        <>
          {/* Sub-Millisecond Latency, Crypto Rejections & BSD TCP Socket KPI Strip */}
          <section
            aria-label={tx(locale, 'Sub-millisecond latency and socket metrics', 'Métriques de latence sous-milliseconde et sockets')}
            className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 bg-white dark:bg-[#0F1521]"
          >
            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {tx(locale, 'Sub-ms Ingress Latency (P99)', 'Latence d’entrée sous-ms (P99)')}
              </div>
              <div className="font-mono text-xl font-semibold tabular-nums text-blue-600 dark:text-blue-400 mt-1">
                {p99Ms} ms{' '}
                <span className="text-xs font-normal text-slate-500">({latest.p99LatencyUs ?? latest.ingressLatencyUs} µs)</span>
              </div>
              <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-0.5">
                P50 {latest.p50LatencyUs ?? latest.ingressLatencyUs} µs · P95 {latest.p95LatencyUs ?? latest.ingressLatencyUs} µs
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {tx(locale, 'Cryptographic Sig Rejections', 'Rejets de signature crypto.')}
              </div>
              <div
                className={`font-mono text-xl font-semibold tabular-nums mt-1 ${
                  (latest.signatureRejectionsTotal ?? 0) > 0
                    ? 'text-red-600 dark:text-red-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {latest.signatureRejectionsTotal ?? 0}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {tx(locale, 'Ed25519 & CRC-32C fail-closed', 'Ed25519 et CRC-32C stricts')}
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {tx(locale, 'Packet Ingress Anomalies', 'Anomalies d’entrée de paquets')}
              </div>
              <div
                className={`font-mono text-xl font-semibold tabular-nums mt-1 ${
                  (latest.ingressAnomaliesTotal ?? 0) > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {latest.ingressAnomaliesTotal ?? 0}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {tx(locale, 'Replays, collisions & entropy', 'Rejeux, collisions et entropie')}
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {tx(locale, 'BSD TCP Socket RTT & Frag', 'RTT socket BSD TCP et frag.')}
              </div>
              <div className="font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
                {latest.tcpRttUs ?? 0} µs{' '}
                <span className="text-xs font-normal text-emerald-600 dark:text-emerald-400">
                  · {latest.tcpFragmentationPct ?? 0}% frag
                </span>
              </div>
              <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-0.5">
                {bsdSink.totalSegmentsReceived} {tx(locale, 'segments', 'segments')} · MSS {bsdSink.mssTargetBytes} B
              </div>
            </div>
          </section>

          {/* 4 Live Multi-Metric Sparklines */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <MetricSparkline
              samples={telemetry.history}
              extractor={(s) => s.ingressLatencyUs}
              maxHint={1000}
              strokeClass="stroke-blue-600 dark:stroke-blue-400"
              unit="µs"
              label={tx(locale, 'Ingress Packet Latency', 'Latence d’entrée')}
              subText={`P50 ${latest.p50LatencyUs ?? latest.ingressLatencyUs} µs · P99 ${latest.p99LatencyUs ?? latest.ingressLatencyUs} µs`}
            />
            <AnomalyRejectionBarChart samples={telemetry.history} locale={locale} />
            <MetricSparkline
              samples={telemetry.history}
              extractor={(s) => s.socketBufferSaturationPct}
              maxHint={100}
              strokeClass="stroke-amber-600 dark:stroke-amber-400"
              unit="%"
              label={tx(locale, 'BSD Socket Buffer Saturation', 'Saturation tampon BSD')}
              subText={`TCP RTT ${latest.tcpRttUs ?? 0} µs · 127.0.0.1:${bsdSink.port}`}
            />
            <MetricSparkline
              samples={telemetry.history}
              extractor={(s) => s.cpuUtilizationPct}
              maxHint={100}
              strokeClass="stroke-emerald-600 dark:stroke-emerald-400"
              unit="%"
              label={tx(locale, 'Host CPU Utilization', 'Utilisation CPU hôte')}
              subText={`RSS ${latest.memoryRssMb} MB · ${latest.predictedThroughputPps} pkt/s EWMA`}
            />
          </div>

          {/* Live 8-Gate Falsification Telemetry Matrix */}
          <section
            aria-label={tx(locale, 'Live 8-gate falsification telemetry matrix', 'Matrice de télémétrie de falsification 8 portes')}
            className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
          >
            <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-600" aria-hidden="true" />
                  {tx(locale, 'Live 8-Gate Falsification Telemetry Matrix', 'Matrice de falsification en direct (8 portes)')}
                </h2>
                <p className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                  {falsifier.passedGates}/{falsifier.totalGates}{' '}
                  {tx(locale, 'gates verified', 'portes vérifiées')} · {falsifier.totalLatencyUs} µs{' '}
                  {tx(locale, 'total', 'au total')} · SHA-256 {falsifier.reportSha256.slice(0, 20)}…
                </p>
              </div>
              <button
                type="button"
                disabled={busyAction === 'falsifier'}
                onClick={onRerunFalsifier}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-40 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${busyAction === 'falsifier' ? 'animate-spin' : ''}`} aria-hidden="true" />
                <span>
                  {busyAction === 'falsifier'
                    ? tx(locale, 'Running 8 Gates…', 'Exécution des 8 portes…')
                    : tx(locale, 'Re-Run 8-Gate Falsifier', 'Relancer les 8 portes')}
                </span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    <th className="py-2.5 px-4 font-medium">{tx(locale, 'Gate', 'Porte')}</th>
                    <th className="py-2.5 px-3 font-medium">{tx(locale, 'Adversarial Invariant', 'Invariant adverse')}</th>
                    <th className="py-2.5 px-3 font-medium">{tx(locale, 'Observed Result', 'Résultat observé')}</th>
                    <th className="py-2.5 px-3 font-medium">{tx(locale, 'Sub-ms Timing', 'Temps sous-ms')}</th>
                    <th className="py-2.5 px-4 text-right font-medium">{tx(locale, 'Verdict', 'Verdict')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {falsifier.gates.map((g) => {
                    const pct = Math.max(8, Math.round((g.latencyUs / maxGateLatency) * 100));
                    return (
                      <tr key={g.gateId} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-2.5 px-4 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {g.gateId}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="font-medium text-slate-900 dark:text-slate-100">{g.title}</div>
                          <div className="text-slate-500 dark:text-slate-400">{g.expectedInvariant}</div>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-slate-700 dark:text-slate-300 max-w-sm">
                          {g.observedResult}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <div className="flex items-center gap-2 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                            <span className="w-16 text-right">{g.latencyUs} µs</span>
                            <div className="w-20 h-1.5 bg-slate-100 dark:bg-slate-800 rounded-xs overflow-hidden">
                              <div className="h-full bg-blue-600 dark:bg-blue-400" style={{ width: `${pct}%` }} />
                            </div>
                          </div>
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono font-semibold whitespace-nowrap">
                          <span
                            className={
                              g.passed ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'
                            }
                          >
                            {g.passed ? tx(locale, 'PASS', 'RÉUSSI') : tx(locale, 'FAIL', 'ÉCHEC')}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Configurable Alert Triggers + Live Fired Alerts Feed */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-8">
            {/* Rules Table + Add Custom Rule */}
            <section
              aria-label={tx(locale, 'Configurable alert triggers', 'Déclencheurs d’alertes configurables')}
              className="xl:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
            >
              <div className="p-5 border-b border-slate-200 dark:border-slate-800">
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                  <Bell className="w-4 h-4 text-blue-600" aria-hidden="true" />
                  {tx(locale, 'Configurable Alert Triggers', 'Déclencheurs d’alertes configurables')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {tx(
                    locale,
                    'Adjust live thresholds and automated containment actions (Audit Log, Elevate Alert, or V-Chip Auto-ESTOP).',
                    'Ajustez les seuils en direct et les actions automatisées (Journal d’audit, Alerte élevée ou Arrêt d’urgence V-Chip).'
                  )}
                </p>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <th className="py-2.5 px-4 font-medium">{tx(locale, 'Trigger Rule', 'Règle')}</th>
                      <th className="py-2.5 px-2 font-medium">{tx(locale, 'Threshold', 'Seuil')}</th>
                      <th className="py-2.5 px-2 font-medium">{tx(locale, 'Action', 'Action')}</th>
                      <th className="py-2.5 px-4 text-right font-medium">{tx(locale, 'State', 'État')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {alertTriggers.rules.map((rule) => {
                      const draft = ruleDrafts[rule.id] ?? { threshold: rule.threshold, action: rule.action };
                      const dirty = draft.threshold !== rule.threshold || draft.action !== rule.action;
                      return (
                        <tr key={rule.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                          <td className="py-2.5 px-4">
                            <div className="font-medium text-slate-900 dark:text-slate-100">{rule.name}</div>
                            <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              {rule.metric} · {tx(locale, 'fired', 'décl.')} {rule.firedCount}×
                            </div>
                          </td>
                          <td className="py-2.5 px-2 whitespace-nowrap">
                            <div className="flex items-center gap-1 font-mono">
                              <span className="text-slate-400">{rule.operator === 'gt' ? '>' : '>='}</span>
                              <input
                                type="number"
                                aria-label={`${rule.name} threshold`}
                                min={0}
                                value={draft.threshold}
                                onChange={(e) =>
                                  setRuleDrafts((prev) => ({
                                    ...prev,
                                    [rule.id]: { ...draft, threshold: Number(e.target.value) },
                                  }))
                                }
                                className="w-16 px-1.5 py-1 bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded text-xs"
                              />
                              <span className="text-[11px] text-slate-500">{rule.unit}</span>
                            </div>
                          </td>
                          <td className="py-2.5 px-2 whitespace-nowrap">
                            <select
                              aria-label={`${rule.name} action`}
                              value={draft.action}
                              onChange={(e) =>
                                setRuleDrafts((prev) => ({
                                  ...prev,
                                  [rule.id]: { ...draft, action: e.target.value as AlertAction },
                                }))
                              }
                              className="px-2 py-1 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                            >
                              <option value="LOG_AUDIT">LOG_AUDIT</option>
                              <option value="ELEVATE_ALERT">ELEVATE_ALERT</option>
                              <option value="AUTO_ESTOP">AUTO_ESTOP</option>
                            </select>
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              {dirty && (
                                <button
                                  type="button"
                                  onClick={async () => {
                                    await onUpdateAlertRule(rule.id, {
                                      threshold: draft.threshold,
                                      action: draft.action,
                                    });
                                    setRuleDrafts((prev) => {
                                      const next = { ...prev };
                                      delete next[rule.id];
                                      return next;
                                    });
                                  }}
                                  className="px-2 py-1 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded cursor-pointer"
                                >
                                  {tx(locale, 'Save', 'Enreg.')}
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => onUpdateAlertRule(rule.id, { enabled: !rule.enabled })}
                                className={`px-2 py-1 text-xs font-medium rounded border cursor-pointer ${
                                  rule.enabled
                                    ? 'border-emerald-600 text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/30'
                                    : 'border-slate-300 dark:border-slate-700 text-slate-500'
                                }`}
                              >
                                {rule.enabled ? tx(locale, 'Armed', 'Armé') : tx(locale, 'Muted', 'Muet')}
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Add Custom Alert Rule Form */}
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!newRuleName.trim()) return;
                  await onCreateAlertRule({
                    name: newRuleName.trim(),
                    metric: newRuleMetric,
                    threshold: newRuleThreshold,
                    severity: newRuleSeverity,
                    action: newRuleAction,
                  });
                  setNewRuleName('');
                }}
                className="p-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0F17]/60 flex flex-wrap items-center gap-2 text-xs"
              >
                <input
                  type="text"
                  aria-label={tx(locale, 'Custom alert rule name', 'Nom de la règle d’alerte')}
                  placeholder={tx(locale, 'New trigger rule name…', 'Nom de la nouvelle règle…')}
                  value={newRuleName}
                  onChange={(e) => setNewRuleName(e.target.value)}
                  className="flex-1 min-w-36 px-2.5 py-1.5 bg-white dark:bg-[#0F1521] border border-slate-200 dark:border-slate-700 rounded"
                />
                <select
                  aria-label={tx(locale, 'Trigger metric', 'Métrique du déclencheur')}
                  value={newRuleMetric}
                  onChange={(e) => setNewRuleMetric(e.target.value as AlertMetricKey)}
                  className="px-2 py-1.5 bg-white dark:bg-[#0F1521] border border-slate-200 dark:border-slate-700 rounded"
                >
                  <option value="ingress_latency_us">{tx(locale, 'Ingress Latency (µs)', 'Latence (µs)')}</option>
                  <option value="signature_rejections">{tx(locale, 'Sig Rejections', 'Rejets sig.')}</option>
                  <option value="ingress_anomalies">{tx(locale, 'Ingress Anomalies', 'Anomalies')}</option>
                  <option value="tcp_buffer_saturation_pct">{tx(locale, 'TCP Buffer %', 'Tampon TCP %')}</option>
                  <option value="falsifier_gate_failures">{tx(locale, 'Falsifier Fails', 'Échecs portes')}</option>
                </select>
                <input
                  type="number"
                  aria-label={tx(locale, 'Trigger threshold', 'Seuil du déclencheur')}
                  min={0}
                  value={newRuleThreshold}
                  onChange={(e) => setNewRuleThreshold(Number(e.target.value))}
                  className="w-20 px-2 py-1.5 font-mono bg-white dark:bg-[#0F1521] border border-slate-200 dark:border-slate-700 rounded"
                />
                <select
                  aria-label={tx(locale, 'Trigger severity', 'Gravité')}
                  value={newRuleSeverity}
                  onChange={(e) => setNewRuleSeverity(e.target.value as 'warning' | 'critical')}
                  className="px-2 py-1.5 bg-white dark:bg-[#0F1521] border border-slate-200 dark:border-slate-700 rounded"
                >
                  <option value="warning">{tx(locale, 'Warning', 'Avert.')}</option>
                  <option value="critical">{tx(locale, 'Critical', 'Critique')}</option>
                </select>
                <select
                  aria-label={tx(locale, 'Trigger action', 'Action')}
                  value={newRuleAction}
                  onChange={(e) => setNewRuleAction(e.target.value as AlertAction)}
                  className="px-2 py-1.5 font-mono bg-white dark:bg-[#0F1521] border border-slate-200 dark:border-slate-700 rounded"
                >
                  <option value="LOG_AUDIT">LOG_AUDIT</option>
                  <option value="ELEVATE_ALERT">ELEVATE_ALERT</option>
                  <option value="AUTO_ESTOP">AUTO_ESTOP</option>
                </select>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1 px-3 py-1.5 font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 rounded cursor-pointer whitespace-nowrap"
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{tx(locale, 'Add Rule', 'Ajouter')}</span>
                </button>
              </form>
            </section>

            {/* Live Fired Alerts Feed */}
            <section
              aria-label={tx(locale, 'Active fired alerts', 'Alertes déclenchées actives')}
              className="xl:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] flex flex-col overflow-hidden"
            >
              <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                    {tx(locale, 'Active Alerts Feed', 'Flux des alertes actives')} ({alertTriggers.unacknowledgedCount})
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    {tx(
                      locale,
                      'Every trigger firing is chained into the SHA-256 audit log.',
                      'Chaque déclenchement est chaîné dans le journal d’audit SHA-256.'
                    )}
                  </p>
                </div>
                {alertTriggers.unacknowledgedCount > 0 && (
                  <button
                    type="button"
                    onClick={() => onAcknowledgeAlert()}
                    className="px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    {tx(locale, 'Acknowledge All', 'Tout acquitter')}
                  </button>
                )}
              </div>

              <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-80 overflow-y-auto flex-1">
                {alertTriggers.alerts.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
                    {tx(
                      locale,
                      'All thresholds nominal. Inject an adversarial probe below to verify live alert firing.',
                      'Tous les seuils sont nominaux. Injectez une sonde adverse ci-dessous pour vérifier le déclenchement.'
                    )}
                  </div>
                ) : (
                  alertTriggers.alerts.slice(0, 20).map((evt: FiredAlertEvent) => (
                    <div
                      key={evt.id}
                      className={`p-3.5 text-xs space-y-1 ${evt.acknowledged ? 'opacity-60' : ''}`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span
                          className={`font-semibold ${
                            evt.severity === 'critical'
                              ? 'text-red-600 dark:text-red-400'
                              : 'text-amber-600 dark:text-amber-400'
                          }`}
                        >
                          {evt.ruleName}
                        </span>
                        {!evt.acknowledged ? (
                          <button
                            type="button"
                            onClick={() => onAcknowledgeAlert(evt.id)}
                            className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0 cursor-pointer"
                          >
                            <Check className="w-3 h-3" aria-hidden="true" />
                            <span>{tx(locale, 'Ack', 'Acq.')}</span>
                          </button>
                        ) : (
                          <span className="font-mono text-[11px] text-slate-400">
                            {tx(locale, 'ACK', 'ACQ')}
                          </span>
                        )}
                      </div>
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">{evt.message}</p>
                      <div className="flex items-center justify-between font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        <span>
                          {evt.actionTaken} {evt.estopInvoked ? '· ESTOP TRIPPED' : ''}
                        </span>
                        <span>{new Date(evt.timestamp).toLocaleTimeString()}</span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>

          {/* Per-Node Utilization Grid + Predictive Scaling Trigger */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-8">
            <section
              aria-label={tx(locale, 'Node telemetry metrics', 'Métriques de télémétrie par nœud')}
              className="xl:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
            >
              <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                    <Cpu className="w-4 h-4 text-slate-500" aria-hidden="true" />
                    {tx(locale, 'Diode Cluster Node Utilization', 'Utilisation des nœuds de la diode')}
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    {tx(
                      locale,
                      'Live CPU, kernel ring-buffer saturation, microsecond latency, and allocated thread slots per stage.',
                      'CPU en direct, saturation du tampon noyau, latence en microsecondes et fils alloués par étape.'
                    )}
                  </p>
                </div>
                <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                  RSS {latest.memoryRssMb} MB
                </span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4 font-medium">{tx(locale, 'Node & Role', 'Nœud et rôle')}</th>
                      <th className="py-3 px-3 text-right font-medium">CPU %</th>
                      <th className="py-3 px-3 text-right font-medium">{tx(locale, 'Socket Buf %', 'Tampon %')}</th>
                      <th className="py-3 px-3 text-right font-medium">{tx(locale, 'Latency', 'Latence')}</th>
                      <th className="py-3 px-3 text-right font-medium">{tx(locale, 'Threads', 'Fils')}</th>
                      <th className="py-3 px-4 text-right font-medium">{tx(locale, 'State', 'État')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono tabular-nums">
                    {latest.nodeMetrics.map((node) => (
                      <tr key={node.nodeId} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-3 px-4 font-sans">
                          <div className="font-mono font-medium text-slate-900 dark:text-slate-100">{node.nodeId}</div>
                          <div className="text-slate-500 dark:text-slate-400">{node.role}</div>
                        </td>
                        <td className="py-3 px-3 text-right text-slate-800 dark:text-slate-200">{node.cpuPct}%</td>
                        <td className="py-3 px-3 text-right text-slate-800 dark:text-slate-200">
                          {node.bufferSaturationPct}%
                        </td>
                        <td className="py-3 px-3 text-right text-slate-800 dark:text-slate-200">{node.latencyUs} µs</td>
                        <td className="py-3 px-3 text-right text-slate-900 dark:text-slate-50 font-semibold">
                          {node.threadsAllocated}
                        </td>
                        <td className="py-3 px-4 text-right font-sans">
                          <span
                            className={
                              node.status === 'saturated'
                                ? 'text-red-600 dark:text-red-400 font-medium'
                                : node.status === 'elevated'
                                ? 'text-amber-600 dark:text-amber-400 font-medium'
                                : 'text-emerald-600 dark:text-emerald-400 font-medium'
                            }
                          >
                            {node.status === 'saturated'
                              ? tx(locale, 'Saturated', 'Saturé')
                              : node.status === 'elevated'
                              ? tx(locale, 'Elevated', 'Élevé')
                              : tx(locale, 'Nominal', 'Nominal')}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {/* Predictive Scaling Controller */}
            <section
              aria-label={tx(locale, 'Predictive GraphQL MCP thread scaling', 'Mise à l’échelle prédictive des fils MCP')}
              className="xl:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 space-y-4"
            >
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                    <Sliders className="w-4 h-4 text-slate-500" aria-hidden="true" />
                    {tx(locale, 'Predictive MCP Thread Scaler', 'Mise à l’échelle prédictive MCP')}
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    {tx(
                      locale,
                      'Automatically reallocates GraphQL MCP worker threads when EWMA throughput or latency crosses budget.',
                      'Réalloue automatiquement les fils GraphQL MCP lorsque le débit EWMA ou la latence dépasse le seuil.'
                    )}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onUpdateScalingPolicy({ enabled: !telemetry.policy.enabled })}
                  className={`px-3 py-1 text-xs font-medium rounded-md border transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    telemetry.policy.enabled
                      ? 'border-emerald-600 text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/30'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {telemetry.policy.enabled
                    ? tx(locale, 'Auto-Scale Armed', 'Auto-échelle armée')
                    : tx(locale, 'Paused', 'En pause')}
                </button>
              </div>

              <div className="grid grid-cols-3 gap-3 py-3 border-y border-slate-200 dark:border-slate-800 font-mono tabular-nums">
                <div>
                  <div className="text-xs font-sans text-slate-500 dark:text-slate-400">
                    {tx(locale, 'Allocated MCP', 'MCP alloués')}
                  </div>
                  <div className="text-xl font-semibold text-blue-600 dark:text-blue-400">
                    {latest.allocatedMcpThreads}{' '}
                    <span className="text-xs font-normal text-slate-500">{tx(locale, 'threads', 'fils')}</span>
                  </div>
                </div>
                <div>
                  <div className="text-xs font-sans text-slate-500 dark:text-slate-400">
                    {tx(locale, 'Observed', 'Observé')}
                  </div>
                  <div className="text-xl font-semibold text-slate-900 dark:text-slate-100">
                    {latest.throughputPps}{' '}
                    <span className="text-xs font-normal text-slate-500">pkt/s</span>
                  </div>
                </div>
                <div>
                  <div className="text-xs font-sans text-slate-500 dark:text-slate-400">
                    {tx(locale, 'Predicted', 'Prédit')}
                  </div>
                  <div className="text-xl font-semibold text-slate-900 dark:text-slate-100">
                    {latest.predictedThroughputPps}{' '}
                    <span className="text-xs font-normal text-slate-500">pkt/s</span>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3 text-xs">
                <div>
                  <label htmlFor="scale-up-pps" className="block text-slate-600 dark:text-slate-400 mb-1">
                    {tx(locale, 'Scale-Up (pkt/s)', 'Seuil haut (pqt/s)')}
                  </label>
                  <input
                    id="scale-up-pps"
                    type="number"
                    min={2}
                    max={200}
                    value={scaleUpPps}
                    onChange={(e) => setScaleUpPps(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                  />
                </div>
                <div>
                  <label htmlFor="latency-budget" className="block text-slate-600 dark:text-slate-400 mb-1">
                    {tx(locale, 'Latency Cap (µs)', 'Plafond (µs)')}
                  </label>
                  <input
                    id="latency-budget"
                    type="number"
                    min={100}
                    max={5000}
                    step={50}
                    value={latencyBudget}
                    onChange={(e) => setLatencyBudget(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                  />
                </div>
                <div>
                  <label htmlFor="max-threads" className="block text-slate-600 dark:text-slate-400 mb-1">
                    {tx(locale, 'Max Threads', 'Fils max.')}
                  </label>
                  <input
                    id="max-threads"
                    type="number"
                    min={2}
                    max={64}
                    value={maxThreads}
                    onChange={(e) => setMaxThreads(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                  />
                </div>
              </div>

              <button
                type="button"
                onClick={() =>
                  onUpdateScalingPolicy({
                    scaleUpThroughputThresholdPps: scaleUpPps,
                    latencyThresholdUs: latencyBudget,
                    maxThreads,
                  })
                }
                className="w-full py-2 text-xs font-medium text-slate-800 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                {tx(locale, 'Apply Predictive Scaling Thresholds', 'Appliquer les seuils prédictifs')}
              </button>

              {telemetry.scalingHistory.length > 0 && (
                <div className="pt-2 space-y-1.5 max-h-32 overflow-y-auto">
                  <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
                    {tx(locale, 'Recent Scaling Decisions', 'Décisions de mise à l’échelle récentes')}
                  </div>
                  {telemetry.scalingHistory.slice(0, 4).map((evt) => (
                    <div
                      key={evt.id}
                      className="text-xs font-mono text-slate-600 dark:text-slate-300 flex justify-between gap-2"
                    >
                      <span className="truncate">
                        {evt.previousThreads}→{evt.newThreads} {tx(locale, 'threads', 'fils')} · {evt.triggerReason}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>

          {/* Autonomous Threat-Hunting AI Module */}
          <section
            aria-label={tx(locale, 'Autonomous threat-hunting AI module', 'Module IA autonome de chasse aux menaces')}
            className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
          >
            <div className="p-6 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-blue-600" aria-hidden="true" />
                  {tx(locale, 'Autonomous Threat-Hunting AI Module', 'Module IA autonome de chasse aux menaces')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 max-w-3xl">
                  {tx(
                    locale,
                    'Inspects every 1,460-byte ingress header and Shannon payload entropy in real time for Ed25519 signature collisions and monotonic epoch replays. On critical detection, automatically trips V-Chip ESTOP and logs into the encrypted SHA-256 audit chain.',
                    'Inspecte chaque en-tête entrant de 1 460 octets et l’entropie de Shannon en temps réel pour détecter collisions de signatures Ed25519 et rejeux d’époque. En cas d’alerte critique, déclenche l’ESTOP V-Chip et journalise dans la chaîne SHA-256.'
                  )}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3 shrink-0">
                <button
                  type="button"
                  onClick={() =>
                    onUpdateThreatConfig({
                      autoInvokeEstopOnCritical: !threatHunter.config.autoInvokeEstopOnCritical,
                    })
                  }
                  className={`px-3 py-1.5 text-xs font-medium rounded-md border cursor-pointer transition-colors ${
                    threatHunter.config.autoInvokeEstopOnCritical
                      ? 'border-red-600 text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/30'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Auto-ESTOP:{' '}
                  {threatHunter.config.autoInvokeEstopOnCritical
                    ? tx(locale, 'Armed', 'Armé')
                    : tx(locale, 'Monitor Only', 'Surveillance seule')}
                </button>
              </div>
            </div>

            {/* Adversarial Probe Bar + Entropy Threshold */}
            <div className="p-5 bg-slate-50/70 dark:bg-[#0B0F17]/60 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-medium text-slate-600 dark:text-slate-400 mr-1 whitespace-nowrap">
                  {tx(locale, 'Adversarial Probes:', 'Sondes adverses :')}
                </span>
                {(
                  [
                    { mode: 'replay', label: tx(locale, 'Epoch Replay', 'Rejeu d’époque') },
                    { mode: 'signature_collision', label: tx(locale, 'Sig Collision', 'Collision sig.') },
                    { mode: 'tamper_bit', label: tx(locale, '1-Bit Tamper', 'Altération 1 bit') },
                    { mode: 'entropy_spike', label: tx(locale, 'Entropy Spike', 'Pic d’entropie') },
                  ] as const
                ).map((probe) => (
                  <button
                    key={probe.mode}
                    type="button"
                    disabled={busyAction === `probe:${probe.mode}`}
                    onClick={() => onInjectAnomaly(probe.mode)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-[#0F1521] border border-slate-300 dark:border-slate-700 rounded-md hover:border-red-500 hover:text-red-600 dark:hover:text-red-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Flame className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{probe.label}</span>
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2 text-xs shrink-0">
                <label htmlFor="entropy-limit" className="text-slate-600 dark:text-slate-400">
                  {tx(locale, 'Entropy Cap (bits/B):', 'Plafond entropie (b/o) :')}
                </label>
                <input
                  id="entropy-limit"
                  type="number"
                  step="0.05"
                  min="4.5"
                  max="7.95"
                  value={entropyLimit}
                  onChange={(e) => setEntropyLimit(Number(e.target.value))}
                  className="w-20 px-2 py-1 font-mono bg-white dark:bg-[#0F1521] border border-slate-300 dark:border-slate-700 rounded"
                />
                <button
                  type="button"
                  onClick={() => onUpdateThreatConfig({ entropyAnomalyThreshold: entropyLimit })}
                  className="px-2.5 py-1 font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  {tx(locale, 'Save', 'Enreg.')}
                </button>
              </div>
            </div>

            {/* Live Threat Assessments Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-4 font-medium">{tx(locale, 'Packet · Epoch', 'Paquet · Époque')}</th>
                    <th className="py-3 px-3 font-medium">{tx(locale, 'Classification', 'Classification')}</th>
                    <th className="py-3 px-3 text-right font-medium">{tx(locale, 'Entropy', 'Entropie')}</th>
                    <th className="py-3 px-3 text-right font-medium">{tx(locale, 'Risk', 'Risque')}</th>
                    <th className="py-3 px-3 font-medium">{tx(locale, 'Evidence & AI Triage', 'Preuves et triage IA')}</th>
                    <th className="py-3 px-4 text-right font-medium">{tx(locale, 'Lightweight AI', 'IA légère')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {threatHunter.assessments.slice(0, 12).map((a: ThreatAssessment) => {
                    const nominal = a.classification === 'NOMINAL';
                    return (
                      <tr key={a.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40 align-top">
                        <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap">
                          <div className="text-slate-900 dark:text-slate-100 font-medium">{a.packetId}</div>
                          <div className="text-slate-500 dark:text-slate-400">
                            {a.streamId} · E#{a.epoch}
                          </div>
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1 font-medium ${
                              nominal ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'
                            }`}
                          >
                            {nominal ? (
                              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                            ) : (
                              <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                            )}
                            <span>{a.classification}</span>
                          </span>
                          {a.estopInvoked && (
                            <div className="text-[11px] text-red-600 dark:text-red-400 font-mono mt-0.5">
                              {tx(locale, 'ESTOP AUTO-INVOKED', 'ESTOP AUTO-DÉCLENCHÉ')}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-3 text-right font-mono tabular-nums whitespace-nowrap text-slate-700 dark:text-slate-300">
                          {a.entropyBitsPerByte.toFixed(2)} / {a.entropyThreshold}
                        </td>
                        <td className="py-3 px-3 text-right font-mono tabular-nums font-semibold whitespace-nowrap text-slate-900 dark:text-slate-100">
                          {a.riskScore}/100
                        </td>
                        <td className="py-3 px-3 max-w-md space-y-1">
                          <p className="text-slate-700 dark:text-slate-300 leading-relaxed">{a.evidenceSummary}</p>
                          {a.aiTriageNote && (
                            <p className="text-blue-700 dark:text-blue-300 font-mono text-[11px] pt-1 border-t border-slate-200 dark:border-slate-800">
                              [{a.aiTriageModel}] {a.aiTriageNote}
                            </p>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <button
                            type="button"
                            disabled={busyAction === `triage:${a.id}`}
                            onClick={() => onTriageThreatAi(a.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-800 rounded hover:bg-blue-50 dark:hover:bg-blue-950/40 transition-colors cursor-pointer"
                          >
                            <Sparkles className="w-3 h-3" aria-hidden="true" />
                            <span>
                              {busyAction === `triage:${a.id}`
                                ? tx(locale, 'Triaging…', 'Triage…')
                                : tx(locale, 'AI Triage', 'Triage IA')}
                            </span>
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
