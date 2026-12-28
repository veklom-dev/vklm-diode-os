export type WorkspaceTab = 'pipeline' | 'telemetry' | 'virtualdb' | 'graphql' | 'security';

export interface VChipStatus {
  enclaveId: string;
  pufFingerprint: string;
  publicKeyHex: string;
  monotonicEpoch: number;
  estopLatched: boolean;
  estopReason: string | null;
  estopTriggeredAt: string | null;
  estopZeroizeLatencyUs: number | null;
  totalSignaturesIssued: number;
  totalLeasesMinted: number;
  keyZeroized: boolean;
}

export interface CapabilityLease {
  leaseId: string;
  epoch: number;
  scope: string;
  targetKey: string;
  issuedAt: string;
  expiresAt: string;
  enclavePublicKeyHex: string;
  signatureHex: string;
}

export interface VirtualDbRecord {
  key: string;
  value: Record<string, unknown>;
  epoch: number;
  streamId: string;
  updatedAt: string;
  bucket: 'base' | 'insert' | 'update' | 'tombstone';
}

export interface VirtualDbSnapshot {
  stateRoot: string;
  baseRoot: string;
  physicalDiskBytesMutated: number;
  baseCount: number;
  insertsCount: number;
  updatesCount: number;
  tombstonesCount: number;
  lastBurnedEpoch: number;
  burnedLeaseIds: string[];
  records: VirtualDbRecord[];
  deltaSummary: {
    inserts: VirtualDbRecord[];
    updates: VirtualDbRecord[];
    tombstones: string[];
  };
}

export interface ThreatAssessment {
  id: string;
  timestamp: string;
  packetId: string;
  streamId: string;
  sequence: number;
  epoch: number;
  entropyBitsPerByte: number;
  entropyThreshold: number;
  signatureCollisionDetected: boolean;
  replayDetected: boolean;
  signatureValid: boolean;
  crc32cValid: boolean;
  classification: string;
  riskScore: number;
  estopInvoked: boolean;
  evidenceSummary: string;
  aiTriageModel: string;
  aiTriageNote: string | null;
}

export interface BsdTransmissionRecord {
  txId: string;
  packetId: string;
  targetHost: string;
  targetPort: number;
  bytesSent: number;
  bytesReceivedBySink: number;
  mssAligned: boolean;
  fragmentationPct: number;
  tcpNoDelay: boolean;
  rttUs: number;
  transmittedAt: string;
  status: string;
}

export interface IndexedOpticalPacket {
  id: string;
  streamId: string;
  receivedAt: string;
  rawBase64: string;
  rawByteLength: number;
  parsed: {
    magic: string;
    magicValid: boolean;
    version: number;
    packetType: number;
    packetTypeLabel: string;
    sequence: number;
    totalPackets: number;
    payloadLength: number;
    epoch: number;
    crc32cStored: number;
    crc32cComputed: number;
    crc32cValid: boolean;
    payloadText: string;
    canonicalJson: Record<string, unknown> | null;
    signatureHex: string;
    entropyBitsPerByte: number;
    byteLength: number;
    mssAligned: boolean;
  };
  signatureValid: boolean;
  payloadSha256: string;
  microQrPointerHex: string;
  ingressLatencyUs: number;
  threatAssessment: ThreatAssessment;
  transmissions: BsdTransmissionRecord[];
}

export interface BdsStreamSummary {
  streamId: string;
  totalExpectedPackets: number;
  receivedPackets: number;
  missingSequences: number[];
  isComplete: boolean;
  reassembledByteSize: number;
  tcpMssEfficiencyPct: number;
  highestEpoch: number;
  allSignaturesValid: boolean;
  packetIds: string[];
}

export interface NodeTelemetry {
  nodeId: string;
  role: string;
  cpuPct: number;
  bufferSaturationPct: number;
  latencyUs: number;
  threadsAllocated: number;
  status: 'nominal' | 'elevated' | 'saturated';
}

export interface TelemetrySample {
  timestamp: string;
  epochMs: number;
  ingressLatencyUs: number;
  p50LatencyUs: number;
  p95LatencyUs: number;
  p99LatencyUs: number;
  tcpRttUs: number;
  tcpFragmentationPct: number;
  ingressAnomaliesTotal: number;
  signatureRejectionsTotal: number;
  ingressAnomaliesDelta: number;
  signatureRejectionsDelta: number;
  socketBufferSaturationPct: number;
  cpuUtilizationPct: number;
  memoryRssMb: number;
  throughputPps: number;
  predictedThroughputPps: number;
  allocatedMcpThreads: number;
  activeMcpTasks: number;
  nodeMetrics: NodeTelemetry[];
}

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

export interface ScalingPolicy {
  enabled: boolean;
  scaleUpThroughputThresholdPps: number;
  scaleDownThroughputThresholdPps: number;
  latencyThresholdUs: number;
  minThreads: number;
  maxThreads: number;
  lookaheadFactor: number;
}

export interface ScalingEvent {
  id: string;
  timestamp: string;
  direction: 'scale_up' | 'scale_down';
  previousThreads: number;
  newThreads: number;
  triggerReason: string;
  observedPps: number;
  predictedPps: number;
  ingressLatencyUs: number;
}

export interface FalsifierGateResult {
  gateId: string;
  title: string;
  attackVector: string;
  expectedInvariant: string;
  observedResult: string;
  passed: boolean;
  latencyUs: number;
  evidenceHex: string;
}

export interface FalsifierReport {
  reportId: string;
  executedAt: string;
  totalGates: number;
  passedGates: number;
  failedGates: number;
  allPassed: boolean;
  totalLatencyUs: number;
  enclavePublicKeyHex: string;
  reportSha256: string;
  gates: FalsifierGateResult[];
}

export interface SecurityUser {
  id: string;
  username: string;
  role: 'admin' | 'operator' | 'auditor';
  mfaEnabled: boolean;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface EncryptedVaultItem {
  id: string;
  label: string;
  provider: string;
  scopes: string[];
  clientId: string;
  ivHex: string;
  authTagHex: string;
  ciphertextHex: string;
  algorithm: string;
  createdBy: string;
  createdAt: string;
}

export interface AuditLogEntry {
  seq: number;
  id: string;
  timestamp: string;
  actor: string;
  role: string;
  category: string;
  severity: 'info' | 'warning' | 'critical';
  action: string;
  outcome: string;
  details: Record<string, unknown>;
  encryptedEnvelopeHex: string;
  prevHash: string;
  entryHash: string;
}

export interface AuditLoggingConfig {
  encryptEventBodies: boolean;
  retentionMaxEntries: number;
  alertOnReplayAttempt: boolean;
  alertOnSignatureCollision: boolean;
  entropyAnomalyThreshold: number;
}

export interface BootstrapPayload {
  apiVersion: string;
  cliVersion: string;
  vchip: VChipStatus;
  virtualDb: VirtualDbSnapshot;
  packets: IndexedOpticalPacket[];
  streams: BdsStreamSummary[];
  transmissions: BsdTransmissionRecord[];
  bsdSink: {
    active: boolean;
    host: string;
    port: number;
    totalBytesReceived: number;
    totalSegmentsReceived: number;
    mssTargetBytes: number;
    mtuBytes: number;
  };
  telemetry: {
    hostCpus: number;
    platform: string;
    nodeVersion: string;
    latest: TelemetrySample;
    history: TelemetrySample[];
    policy: ScalingPolicy;
    scalingHistory: ScalingEvent[];
  };
  alertTriggers: {
    rules: AlertTriggerRule[];
    alerts: FiredAlertEvent[];
    unacknowledgedCount: number;
    criticalUnacknowledgedCount: number;
  };
  aiRouter: {
    policy: AiRoutingPolicy;
    stats: AiRoutingStats;
    ledger: AiRoutingDecisionRecord[];
  };
  threatHunter: {
    config: {
      armed: boolean;
      autoInvokeEstopOnCritical: boolean;
      entropyAnomalyThreshold: number;
      maxAllowedEpochDrift: number;
    };
    assessments: ThreatAssessment[];
  };
  falsifier: FalsifierReport;
  graphqlSdl: string;
  mcpTools: Array<{
    name: string;
    description: string;
    law0Required: boolean;
    inputSchema: Record<string, unknown>;
  }>;
  security: {
    adminClaimed: boolean;
    authenticatedUser: SecurityUser | null;
    users: SecurityUser[];
    vaultItems: EncryptedVaultItem[];
    loggingConfig: AuditLoggingConfig;
    auditChain: { intact: boolean; checkedEntries: number; headHash: string };
    auditLog: AuditLogEntry[];
  };
}
