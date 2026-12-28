import crypto from 'node:crypto';
import { SecurityEngine } from './security';
import { VChipEnclave } from './vchip';

export type AlertMetricKey =
  | 'ingress_latency_us'
  | 'signature_rejections'
  | 'ingress_anomalies'
  | 'tcp_buffer_saturation_pct'
  | 'falsifier_gate_failures';

export type AlertAction = 'LOG_AUDIT' | 'ELEVATE_ALERT' | 'AUTO_ESTOP';

export interface AlertTriggerRule {
  id: string;
  name: string;
  metric: AlertMetricKey;
  operator: 'gte' | 'gt';
  threshold: number;
  unit: string;
  severity: 'warning' | 'critical';
  action: AlertAction;
  enabled: boolean;
  firedCount: number;
  lastFiredAt: string | null;
}

export interface FiredAlertEvent {
  id: string;
  ruleId: string;
  ruleName: string;
  metric: AlertMetricKey;
  observedValue: number;
  threshold: number;
  unit: string;
  severity: 'warning' | 'critical';
  actionTaken: AlertAction;
  estopInvoked: boolean;
  acknowledged: boolean;
  message: string;
  timestamp: string;
}

export interface AlertEvaluationContext {
  ingressLatencyUs?: number;
  signatureRejectionsCount?: number;
  ingressAnomaliesCount?: number;
  tcpBufferSaturationPct?: number;
  falsifierFailedGates?: number;
  sourceLabel: string;
}

/**
 * Configurable Real-Time Alert Trigger Engine
 * Evaluates live sub-millisecond ingress latency, cryptographic signature rejections,
 * packet ingress anomalies, BSD TCP socket saturation, and falsifier gate failures.
 */
export class AlertTriggerEngine {
  private readonly rules: AlertTriggerRule[] = [
    {
      id: 'rule_subms_latency',
      name: 'Sub-Millisecond Ingress Latency SLA',
      metric: 'ingress_latency_us',
      operator: 'gt',
      threshold: 950,
      unit: 'µs',
      severity: 'warning',
      action: 'ELEVATE_ALERT',
      enabled: true,
      firedCount: 0,
      lastFiredAt: null,
    },
    {
      id: 'rule_sig_rejection',
      name: 'Cryptographic Signature Rejection Guard',
      metric: 'signature_rejections',
      operator: 'gte',
      threshold: 1,
      unit: 'rejections',
      severity: 'critical',
      action: 'AUTO_ESTOP',
      enabled: true,
      firedCount: 0,
      lastFiredAt: null,
    },
    {
      id: 'rule_ingress_anomaly',
      name: 'Packet Ingress Anomaly Detector',
      metric: 'ingress_anomalies',
      operator: 'gte',
      threshold: 1,
      unit: 'anomalies',
      severity: 'critical',
      action: 'ELEVATE_ALERT',
      enabled: true,
      firedCount: 0,
      lastFiredAt: null,
    },
    {
      id: 'rule_tcp_saturation',
      name: 'BSD TCP Ring-Buffer Saturation Cap',
      metric: 'tcp_buffer_saturation_pct',
      operator: 'gte',
      threshold: 65,
      unit: '%',
      severity: 'warning',
      action: 'ELEVATE_ALERT',
      enabled: true,
      firedCount: 0,
      lastFiredAt: null,
    },
    {
      id: 'rule_falsifier_fail',
      name: 'Deterministic Falsifier Invariant Breach',
      metric: 'falsifier_gate_failures',
      operator: 'gte',
      threshold: 1,
      unit: 'failed gates',
      severity: 'critical',
      action: 'AUTO_ESTOP',
      enabled: true,
      firedCount: 0,
      lastFiredAt: null,
    },
  ];

  private readonly alerts: FiredAlertEvent[] = [];
  private readonly maxAlerts = 120;

  public listRules(): AlertTriggerRule[] {
    return this.rules.map((r) => ({ ...r }));
  }

  public listAlerts(): FiredAlertEvent[] {
    return this.alerts.map((a) => ({ ...a }));
  }

  public updateRule(
    ruleId: string,
    patch: Partial<Pick<AlertTriggerRule, 'threshold' | 'enabled' | 'action' | 'severity' | 'name'>>
  ): AlertTriggerRule {
    const target = this.rules.find((r) => r.id === ruleId);
    if (!target) {
      throw new Error(`Alert rule "${ruleId}" not found.`);
    }
    if (patch.name !== undefined && patch.name.trim()) {
      target.name = patch.name.trim();
    }
    if (patch.threshold !== undefined && Number.isFinite(patch.threshold)) {
      target.threshold = Math.max(0, Number(patch.threshold));
    }
    if (patch.enabled !== undefined) {
      target.enabled = Boolean(patch.enabled);
    }
    if (patch.action && (patch.action === 'LOG_AUDIT' || patch.action === 'ELEVATE_ALERT' || patch.action === 'AUTO_ESTOP')) {
      target.action = patch.action;
    }
    if (patch.severity && (patch.severity === 'warning' || patch.severity === 'critical')) {
      target.severity = patch.severity;
    }
    return { ...target };
  }

  public createRule(input: {
    name: string;
    metric: AlertMetricKey;
    threshold: number;
    severity: 'warning' | 'critical';
    action: AlertAction;
  }): AlertTriggerRule {
    const cleanName = input.name.trim();
    if (!cleanName) throw new Error('Alert rule name is required.');
    if (!Number.isFinite(input.threshold) || input.threshold < 0) {
      throw new Error('Alert threshold must be a non-negative number.');
    }
    const unitMap: Record<AlertMetricKey, string> = {
      ingress_latency_us: 'µs',
      signature_rejections: 'rejections',
      ingress_anomalies: 'anomalies',
      tcp_buffer_saturation_pct: '%',
      falsifier_gate_failures: 'failed gates',
    };
    const rule: AlertTriggerRule = {
      id: `rule_${crypto.randomBytes(4).toString('hex')}`,
      name: cleanName,
      metric: input.metric,
      operator: input.metric === 'ingress_latency_us' ? 'gt' : 'gte',
      threshold: Number(input.threshold),
      unit: unitMap[input.metric],
      severity: input.severity,
      action: input.action,
      enabled: true,
      firedCount: 0,
      lastFiredAt: null,
    };
    this.rules.push(rule);
    return { ...rule };
  }

  public acknowledgeAlert(alertId: string): FiredAlertEvent {
    const alert = this.alerts.find((a) => a.id === alertId);
    if (!alert) throw new Error(`Alert "${alertId}" not found.`);
    alert.acknowledged = true;
    return { ...alert };
  }

  public acknowledgeAll(): number {
    let count = 0;
    for (const a of this.alerts) {
      if (!a.acknowledged) {
        a.acknowledged = true;
        count += 1;
      }
    }
    return count;
  }

  /**
   * Evaluates all enabled rules matching provided metrics and triggers configured actions.
   */
  public evaluate(
    ctx: AlertEvaluationContext,
    vchip: VChipEnclave,
    security: SecurityEngine
  ): FiredAlertEvent[] {
    const newlyFired: FiredAlertEvent[] = [];

    for (const rule of this.rules) {
      if (!rule.enabled) continue;

      let observed: number | undefined;
      switch (rule.metric) {
        case 'ingress_latency_us':
          observed = ctx.ingressLatencyUs;
          break;
        case 'signature_rejections':
          observed = ctx.signatureRejectionsCount;
          break;
        case 'ingress_anomalies':
          observed = ctx.ingressAnomaliesCount;
          break;
        case 'tcp_buffer_saturation_pct':
          observed = ctx.tcpBufferSaturationPct;
          break;
        case 'falsifier_gate_failures':
          observed = ctx.falsifierFailedGates;
          break;
      }

      if (observed === undefined) continue;

      const breached = rule.operator === 'gt' ? observed > rule.threshold : observed >= rule.threshold;
      if (!breached) continue;

      const nowIso = new Date().toISOString();
      rule.firedCount += 1;
      rule.lastFiredAt = nowIso;

      let estopInvoked = false;
      const message = `${rule.name} triggered on ${ctx.sourceLabel}: observed ${observed} ${rule.unit} (threshold ${rule.operator === 'gt' ? '>' : '>='} ${rule.threshold} ${rule.unit}).`;

      if (rule.action === 'AUTO_ESTOP') {
        if (!vchip.isEstopLatched()) {
          vchip.triggerEstop(`Alert Trigger [${rule.id}]: ${message}`);
        }
        estopInvoked = true;
      }

      const evt: FiredAlertEvent = {
        id: `alrt_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`,
        ruleId: rule.id,
        ruleName: rule.name,
        metric: rule.metric,
        observedValue: observed,
        threshold: rule.threshold,
        unit: rule.unit,
        severity: rule.severity,
        actionTaken: rule.action,
        estopInvoked,
        acknowledged: false,
        message,
        timestamp: nowIso,
      };

      this.alerts.unshift(evt);
      if (this.alerts.length > this.maxAlerts) {
        this.alerts.pop();
      }
      newlyFired.push(evt);

      security.appendAudit({
        actor: 'alert-trigger-engine',
        role: 'system',
        category: 'threat_hunt',
        severity: rule.severity,
        action: `ALERT_TRIGGER_${rule.metric.toUpperCase()}`,
        outcome: estopInvoked ? 'ESTOP_TRIGGERED' : 'ALERT',
        details: {
          alertId: evt.id,
          ruleId: rule.id,
          ruleName: rule.name,
          observedValue: observed,
          threshold: rule.threshold,
          unit: rule.unit,
          actionTaken: rule.action,
          sourceLabel: ctx.sourceLabel,
        },
      });
    }

    return newlyFired;
  }

  public getSnapshot() {
    return {
      rules: this.listRules(),
      alerts: this.listAlerts(),
      unacknowledgedCount: this.alerts.filter((a) => !a.acknowledged).length,
      criticalUnacknowledgedCount: this.alerts.filter((a) => !a.acknowledged && a.severity === 'critical').length,
    };
  }
}
