import crypto from 'node:crypto';

export type AiWorkloadType =
  | 'optical_packet_indexing'
  | 'threat_triage'
  | 'graphql_intent_compile'
  | 'law0_capability_lease_verify'
  | 'merkle_state_root_audit'
  | 'adversarial_falsifier_audit';

export type AiRoutingLane = 'FAST_LOW_LATENCY' | 'DEEP_HIGH_THINKING';

export interface AiRoutingPolicy {
  mode: 'balanced' | 'latency_first' | 'verification_strict';
  fastPathModel: 'gemini-3.1-flash-lite' | 'gemini-4-hydrogen';
  fastPathThinkingLevel: 'MINIMAL' | 'LOW';
  deepPathModel: 'gemini-4-hydrogen';
  deepPathThinkingLevel: 'HIGH' | 'XHIGH';
  fastPathLatencyBudgetMs: number;
  burstDeferDeepPassPps: number;
  autoEscalateAnomaliesToDeep: boolean;
  alwaysDeepVerifyLaw0Leases: boolean;
  alwaysDeepVerifyStateRoot: boolean;
}

export interface AiRoutePlan {
  lane: AiRoutingLane;
  model: 'gemini-3.1-flash-lite' | 'gemini-4-hydrogen';
  thinkingLevel: 'MINIMAL' | 'LOW' | 'HIGH' | 'XHIGH';
  priority: 'realtime' | 'high_assurance';
  escalatedFromFastPath: boolean;
  rationale: string;
  estimatedBudgetMs: number;
}

export interface AiRoutingDecisionRecord {
  id: string;
  timestamp: string;
  workload: AiWorkloadType;
  subjectId: string;
  lane: AiRoutingLane;
  model: string;
  thinkingLevel: string;
  escalatedFromFastPath: boolean;
  rationale: string;
  deterministicPrecheckPassed: boolean;
  deterministicSummary: string;
  liveAiExecuted: boolean;
  liveAiVerdict: string | null;
  liveAiError: string | null;
  latencyMs: number;
  withinSlaBudget: boolean;
}

export interface AiRoutingStats {
  totalRouted: number;
  fastLaneCount: number;
  deepLaneCount: number;
  fastLaneSharePct: number;
  deepLaneSharePct: number;
  escalationsCount: number;
  avgFastLatencyMs: number;
  avgDeepLatencyMs: number;
  slaCompliancePct: number;
}

/**
 * Advanced AI Intelligence Routing Engine
 * Balances low-latency real-time optical packet indexing & triage against
 * high-thinking cryptographic verification passes for Law 0 CapabilityLeases
 * and VirtualDB SHA-256 Sparse Merkle State Root integrity checks.
 */
export class AiIntelligenceRouter {
  private policy: AiRoutingPolicy = {
    mode: 'balanced',
    fastPathModel: 'gemini-3.1-flash-lite',
    fastPathThinkingLevel: 'MINIMAL',
    deepPathModel: 'gemini-4-hydrogen',
    deepPathThinkingLevel: 'XHIGH',
    fastPathLatencyBudgetMs: 900,
    burstDeferDeepPassPps: 15,
    autoEscalateAnomaliesToDeep: true,
    alwaysDeepVerifyLaw0Leases: true,
    alwaysDeepVerifyStateRoot: true,
  };

  private readonly ledger: AiRoutingDecisionRecord[] = [];
  private readonly maxLedgerEntries = 80;

  public getPolicy(): AiRoutingPolicy {
    return { ...this.policy };
  }

  public updatePolicy(patch: Partial<AiRoutingPolicy>): AiRoutingPolicy {
    const nextMode =
      patch.mode === 'balanced' || patch.mode === 'latency_first' || patch.mode === 'verification_strict'
        ? patch.mode
        : this.policy.mode;

    let fastModel = patch.fastPathModel ?? this.policy.fastPathModel;
    let fastThinking = patch.fastPathThinkingLevel ?? this.policy.fastPathThinkingLevel;
    let deepThinking = patch.deepPathThinkingLevel ?? this.policy.deepPathThinkingLevel;

    // Enforce valid model/thinking pairings per Gemini 4 SDK constraints:
    // gemini-3.1-flash-lite supports MINIMAL; gemini-4-hydrogen supports LOW/HIGH/XHIGH (not MINIMAL).
    if (fastModel === 'gemini-3.1-flash-lite') {
      fastThinking = 'MINIMAL';
    } else if (fastModel === 'gemini-4-hydrogen' && fastThinking === 'MINIMAL') {
      fastThinking = 'LOW';
    }

    if (nextMode === 'latency_first' && patch.fastPathModel === undefined) {
      fastModel = 'gemini-3.1-flash-lite';
      fastThinking = 'MINIMAL';
    } else if (nextMode === 'verification_strict' && patch.deepPathThinkingLevel === undefined) {
      deepThinking = 'XHIGH';
    }

    this.policy = {
      ...this.policy,
      ...patch,
      mode: nextMode,
      fastPathModel: fastModel,
      fastPathThinkingLevel: fastThinking,
      deepPathModel: 'gemini-4-hydrogen',
      deepPathThinkingLevel: deepThinking === 'HIGH' ? 'HIGH' : 'XHIGH',
      fastPathLatencyBudgetMs: Math.max(
        150,
        Math.min(5000, Number(patch.fastPathLatencyBudgetMs ?? this.policy.fastPathLatencyBudgetMs))
      ),
      burstDeferDeepPassPps: Math.max(
        2,
        Math.min(200, Number(patch.burstDeferDeepPassPps ?? this.policy.burstDeferDeepPassPps))
      ),
    };

    return this.getPolicy();
  }

  /**
   * Computes the deterministic route plan for any gateway intelligence workload.
   */
  public selectRoute(params: {
    workload: AiWorkloadType;
    anomalyDetected?: boolean;
    observedThroughputPps?: number;
    hasUnburnedLease?: boolean;
  }): AiRoutePlan {
    const { workload, anomalyDetected = false, observedThroughputPps = 0 } = params;

    // 1. High-Assurance Law 0 Lease, Merkle State Root & Falsifier workloads ALWAYS take Deep High-Thinking Path
    if (
      workload === 'law0_capability_lease_verify' ||
      workload === 'merkle_state_root_audit' ||
      workload === 'adversarial_falsifier_audit'
    ) {
      const enforceXhigh =
        this.policy.mode === 'verification_strict' ||
        (workload === 'law0_capability_lease_verify' && this.policy.alwaysDeepVerifyLaw0Leases) ||
        (workload === 'merkle_state_root_audit' && this.policy.alwaysDeepVerifyStateRoot) ||
        workload === 'adversarial_falsifier_audit';

      const thinkingLevel = enforceXhigh ? this.policy.deepPathThinkingLevel : 'HIGH';
      const rationale =
        workload === 'law0_capability_lease_verify'
          ? `Law 0 single-use CapabilityLease verification requires multi-step cryptographic proof audit (${this.policy.deepPathModel} · ${thinkingLevel}).`
          : workload === 'merkle_state_root_audit'
          ? `VirtualDB Sparse Merkle State Root integrity check routed to Deep Verification lane (${this.policy.deepPathModel} · ${thinkingLevel}).`
          : `Adversarial 8-gate falsification routed to maximum-depth reasoning (${this.policy.deepPathModel} · ${thinkingLevel}).`;

      return {
        lane: 'DEEP_HIGH_THINKING',
        model: this.policy.deepPathModel,
        thinkingLevel,
        priority: 'high_assurance',
        escalatedFromFastPath: false,
        rationale,
        estimatedBudgetMs: 4500,
      };
    }

    // 2. Auto-Escalation: Anomalous packet during real-time indexing escalates to High-Thinking verification
    if (
      anomalyDetected &&
      this.policy.autoEscalateAnomaliesToDeep &&
      this.policy.mode !== 'latency_first'
    ) {
      return {
        lane: 'DEEP_HIGH_THINKING',
        model: this.policy.deepPathModel,
        thinkingLevel: this.policy.deepPathThinkingLevel,
        priority: 'high_assurance',
        escalatedFromFastPath: true,
        rationale: `Real-time optical indexing detected anomaly — automatically escalated from Fast Path to ${this.policy.deepPathModel} (${this.policy.deepPathThinkingLevel}) for cryptographic root-cause verification.`,
        estimatedBudgetMs: 4500,
      };
    }

    // 3. Verification-Strict override for GraphQL compiler under low load
    if (
      workload === 'graphql_intent_compile' &&
      this.policy.mode === 'verification_strict' &&
      observedThroughputPps < this.policy.burstDeferDeepPassPps
    ) {
      return {
        lane: 'DEEP_HIGH_THINKING',
        model: this.policy.deepPathModel,
        thinkingLevel: 'HIGH',
        priority: 'high_assurance',
        escalatedFromFastPath: false,
        rationale: `Verification-Strict policy active under nominal throughput (${observedThroughputPps} pkt/s); validating GraphQL field filtering with HIGH reasoning.`,
        estimatedBudgetMs: 2500,
      };
    }

    // 4. Fast Path for Real-Time Optical Packet Indexing, Threat Triage & GraphQL Compilation
    const useFlashLite =
      workload === 'optical_packet_indexing' ||
      workload === 'threat_triage' ||
      observedThroughputPps >= this.policy.burstDeferDeepPassPps ||
      this.policy.fastPathModel === 'gemini-3.1-flash-lite';

    const selectedModel =
      workload === 'graphql_intent_compile' ? 'gemini-4-hydrogen' : useFlashLite ? 'gemini-3.1-flash-lite' : 'gemini-4-hydrogen';
    const selectedThinking: 'MINIMAL' | 'LOW' = selectedModel === 'gemini-3.1-flash-lite' ? 'MINIMAL' : 'LOW';

    const burstNote =
      observedThroughputPps >= this.policy.burstDeferDeepPassPps
        ? ` Burst protection active (${observedThroughputPps} pkt/s >= ${this.policy.burstDeferDeepPassPps} pkt/s).`
        : '';

    return {
      lane: 'FAST_LOW_LATENCY',
      model: selectedModel,
      thinkingLevel: selectedThinking,
      priority: 'realtime',
      escalatedFromFastPath: false,
      rationale: `Real-time ${workload.replace(/_/g, ' ')} routed to Low-Latency Fast Path (${selectedModel} · ${selectedThinking}) within ${this.policy.fastPathLatencyBudgetMs} ms SLA.${burstNote}`,
      estimatedBudgetMs: this.policy.fastPathLatencyBudgetMs,
    };
  }

  public recordDecision(input: Omit<AiRoutingDecisionRecord, 'id' | 'timestamp' | 'withinSlaBudget'> & { budgetMs: number }): AiRoutingDecisionRecord {
    const rec: AiRoutingDecisionRecord = {
      id: `rte_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`,
      timestamp: new Date().toISOString(),
      workload: input.workload,
      subjectId: input.subjectId,
      lane: input.lane,
      model: input.model,
      thinkingLevel: input.thinkingLevel,
      escalatedFromFastPath: input.escalatedFromFastPath,
      rationale: input.rationale,
      deterministicPrecheckPassed: input.deterministicPrecheckPassed,
      deterministicSummary: input.deterministicSummary,
      liveAiExecuted: input.liveAiExecuted,
      liveAiVerdict: input.liveAiVerdict,
      liveAiError: input.liveAiError,
      latencyMs: Number(input.latencyMs.toFixed(2)),
      withinSlaBudget: input.latencyMs <= input.budgetMs,
    };

    this.ledger.unshift(rec);
    if (this.ledger.length > this.maxLedgerEntries) {
      this.ledger.pop();
    }
    return rec;
  }

  public getStats(): AiRoutingStats {
    const total = this.ledger.length;
    if (total === 0) {
      return {
        totalRouted: 0,
        fastLaneCount: 0,
        deepLaneCount: 0,
        fastLaneSharePct: 0,
        deepLaneSharePct: 0,
        escalationsCount: 0,
        avgFastLatencyMs: 0,
        avgDeepLatencyMs: 0,
        slaCompliancePct: 100,
      };
    }

    const fast = this.ledger.filter((r) => r.lane === 'FAST_LOW_LATENCY');
    const deep = this.ledger.filter((r) => r.lane === 'DEEP_HIGH_THINKING');
    const escalationsCount = this.ledger.filter((r) => r.escalatedFromFastPath).length;
    const withinSla = this.ledger.filter((r) => r.withinSlaBudget).length;

    const avg = (arr: AiRoutingDecisionRecord[]) =>
      arr.length === 0 ? 0 : Number((arr.reduce((s, r) => s + r.latencyMs, 0) / arr.length).toFixed(1));

    return {
      totalRouted: total,
      fastLaneCount: fast.length,
      deepLaneCount: deep.length,
      fastLaneSharePct: Number(((fast.length / total) * 100).toFixed(1)),
      deepLaneSharePct: Number(((deep.length / total) * 100).toFixed(1)),
      escalationsCount,
      avgFastLatencyMs: avg(fast),
      avgDeepLatencyMs: avg(deep),
      slaCompliancePct: Number(((withinSla / total) * 100).toFixed(1)),
    };
  }

  public getSnapshot() {
    return {
      policy: this.getPolicy(),
      stats: this.getStats(),
      ledger: this.ledger.slice(0, 30),
    };
  }
}
