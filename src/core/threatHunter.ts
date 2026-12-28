import { ParsedOpticalPacket, extractSignableRegion } from './packetizer';
import { SecurityEngine } from './security';
import { VChipEnclave } from './vchip';

export type ThreatClassification =
  | 'NOMINAL'
  | 'SIGNATURE_COLLISION'
  | 'REPLAY_ATTEMPT'
  | 'SIGNATURE_FORGERY'
  | 'CRC32C_CORRUPTION'
  | 'ENTROPY_ANOMALY'
  | 'MAGIC_HEADER_SPOOF';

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
  classification: ThreatClassification;
  riskScore: number; // 0-100 deterministic composite score
  estopInvoked: boolean;
  evidenceSummary: string;
  aiTriageModel: string;
  aiTriageNote: string | null;
}

export interface ThreatHunterConfig {
  armed: boolean;
  autoInvokeEstopOnCritical: boolean;
  entropyAnomalyThreshold: number;
  maxAllowedEpochDrift: number;
}

/**
 * Autonomous Threat-Hunting Engine
 * - Deterministic real-time header & payload Shannon entropy inspection on every 1,460-byte packet.
 * - Tracks every observed Ed25519 signature across distinct packet contents to detect signature collisions.
 * - Tracks highest observed monotonic epoch (CR1) per stream to detect replay attempts.
 * - When armed and a critical anomaly fires, automatically invokes V-Chip ESTOP and records
 *   an AES-256-GCM encrypted & SHA-256 hash-chained incident entry in the Security Audit Dashboard.
 */
export class AutonomousThreatHunter {
  private readonly seenSignatures = new Map<string, { packetId: string; payloadHash: string; epoch: number }>();
  private readonly highestEpochByStream = new Map<string, number>();
  private highestGlobalEpoch = 0;
  private readonly assessments: ThreatAssessment[] = [];
  private config: ThreatHunterConfig = {
    armed: true,
    autoInvokeEstopOnCritical: true,
    entropyAnomalyThreshold: 7.45,
    maxAllowedEpochDrift: 0,
  };

  public getConfig(): ThreatHunterConfig {
    return { ...this.config };
  }

  public updateConfig(patch: Partial<ThreatHunterConfig>): ThreatHunterConfig {
    this.config = {
      ...this.config,
      ...patch,
      entropyAnomalyThreshold: Math.max(
        4.5,
        Math.min(7.99, patch.entropyAnomalyThreshold ?? this.config.entropyAnomalyThreshold)
      ),
    };
    return this.getConfig();
  }

  public getAssessments(): ThreatAssessment[] {
    return this.assessments;
  }

  /**
   * Analyzes an incoming 1,460-byte frame in real time.
   * Returns a full ThreatAssessment and triggers V-Chip ESTOP if critical anomaly + armed.
   */
  public analyzePacket(params: {
    packetId: string;
    streamId: string;
    rawPacket: Uint8Array;
    parsed: ParsedOpticalPacket;
    payloadHashHex: string;
    vchip: VChipEnclave;
    security: SecurityEngine;
    aiTriageNote?: string | null;
    aiTriageModel?: string;
  }): ThreatAssessment {
    const { packetId, streamId, rawPacket, parsed, payloadHashHex, vchip, security } = params;

    const signable = extractSignableRegion(rawPacket);
    const signatureValid = vchip.verifyBytes(signable, parsed.signatureBytes);

    // 1. Check for Ed25519 Signature Collision (same signature reused on a DIFFERENT payload)
    const priorSig = this.seenSignatures.get(parsed.signatureHex);
    const signatureCollisionDetected = Boolean(priorSig && priorSig.payloadHash !== payloadHashHex);

    // 2. Check for Monotonic Epoch Replay Attempt (exact replayed signature OR stale CR1 epoch)
    const exactSignatureReplay = Boolean(priorSig && priorSig.payloadHash === payloadHashHex);
    const priorMaxEpoch = this.highestEpochByStream.get(streamId) ?? 0;
    const streamEpochRegression = priorMaxEpoch > 0 && parsed.epoch <= priorMaxEpoch;
    const globalEpochRegression = this.highestGlobalEpoch > 0 && parsed.epoch <= this.highestGlobalEpoch;
    const replayDetected = exactSignatureReplay || streamEpochRegression || globalEpochRegression;

    // 3. Check Shannon Payload Entropy Anomaly (high-entropy encrypted covert channel / packed shellcode)
    const entropyExceeded = parsed.entropyBitsPerByte > this.config.entropyAnomalyThreshold;

    let classification: ThreatClassification = 'NOMINAL';
    let riskScore = 4;
    let evidenceSummary = `Frame verified: Magic VKLM, CRC-32C match, Ed25519 valid, Epoch #${parsed.epoch} monotonic, Entropy ${parsed.entropyBitsPerByte.toFixed(2)} bits/B.`;

    if (!parsed.magicValid) {
      classification = 'MAGIC_HEADER_SPOOF';
      riskScore = 95;
      evidenceSummary = `Invalid magic header "${parsed.magic}" at bytes [0..3]. Expected 0x564B4C4D ("VKLM").`;
    } else if (signatureCollisionDetected) {
      classification = 'SIGNATURE_COLLISION';
      riskScore = 100;
      evidenceSummary = `CRITICAL: Ed25519 signature collision detected! Signature ${parsed.signatureHex.slice(0, 16)}… previously signed distinct payload on packet ${priorSig?.packetId} (epoch #${priorSig?.epoch}).`;
    } else if (replayDetected) {
      classification = 'REPLAY_ATTEMPT';
      riskScore = 96;
      evidenceSummary = exactSignatureReplay
        ? `CRITICAL: Exact signed optical frame replay detected on stream "${streamId}". Signature ${parsed.signatureHex.slice(0, 16)}… and Epoch #${parsed.epoch} were already consumed by packet ${priorSig?.packetId}.`
        : `CRITICAL: Monotonic CR1 epoch regression detected on stream "${streamId}". Received Epoch #${parsed.epoch} <= highest seen Epoch #${Math.max(priorMaxEpoch, this.highestGlobalEpoch)}.`;
    } else if (!signatureValid) {
      classification = 'SIGNATURE_FORGERY';
      riskScore = 98;
      evidenceSummary = `CRITICAL: Ed25519 hardware signature verification failed at bytes [1396..1459]. Frame did not originate from active V-Chip enclave.`;
    } else if (!parsed.crc32cValid) {
      classification = 'CRC32C_CORRUPTION';
      riskScore = 88;
      evidenceSummary = `Castagnoli CRC-32C checksum mismatch: header=0x${parsed.crc32cStored.toString(16)}, computed=0x${parsed.crc32cComputed.toString(16)}.`;
    } else if (entropyExceeded) {
      classification = 'ENTROPY_ANOMALY';
      riskScore = 82;
      evidenceSummary = `Payload Shannon entropy ${parsed.entropyBitsPerByte.toFixed(3)} bits/B exceeded configured threshold (${this.config.entropyAnomalyThreshold} bits/B), indicating covert high-entropy payload or obfuscation.`;
    }

    // Record valid signature & monotonic epoch only for nominal packets
    if (classification === 'NOMINAL') {
      this.seenSignatures.set(parsed.signatureHex, {
        packetId,
        payloadHash: payloadHashHex,
        epoch: parsed.epoch,
      });
      this.highestEpochByStream.set(streamId, Math.max(priorMaxEpoch, parsed.epoch));
      this.highestGlobalEpoch = Math.max(this.highestGlobalEpoch, parsed.epoch);
    }

    const isCritical =
      classification === 'SIGNATURE_COLLISION' ||
      classification === 'REPLAY_ATTEMPT' ||
      classification === 'SIGNATURE_FORGERY' ||
      classification === 'ENTROPY_ANOMALY';

    let estopInvoked = false;
    if (this.config.armed && this.config.autoInvokeEstopOnCritical && isCritical) {
      if (!vchip.isEstopLatched()) {
        vchip.triggerEstop(`Autonomous Threat-Hunter [${classification}]: ${evidenceSummary}`);
      }
      estopInvoked = true;
    }

    if (classification !== 'NOMINAL') {
      security.appendAudit({
        actor: 'autonomous-threat-hunter',
        role: 'system',
        category: 'threat_hunt',
        severity: isCritical ? 'critical' : 'warning',
        action: `THREAT_${classification}`,
        outcome: estopInvoked ? 'ESTOP_TRIGGERED' : 'ALERT',
        details: {
          packetId,
          streamId,
          sequence: parsed.sequence,
          epoch: parsed.epoch,
          entropyBitsPerByte: parsed.entropyBitsPerByte,
          riskScore,
          estopInvoked,
          evidenceSummary,
        },
      });
    }

    const assessment: ThreatAssessment = {
      id: `thr_${Date.now().toString(36)}_${this.assessments.length + 1}`,
      timestamp: new Date().toISOString(),
      packetId,
      streamId,
      sequence: parsed.sequence,
      epoch: parsed.epoch,
      entropyBitsPerByte: parsed.entropyBitsPerByte,
      entropyThreshold: this.config.entropyAnomalyThreshold,
      signatureCollisionDetected,
      replayDetected,
      signatureValid,
      crc32cValid: parsed.crc32cValid,
      classification,
      riskScore,
      estopInvoked,
      evidenceSummary,
      aiTriageModel: params.aiTriageModel ?? 'local-deterministic-entropy-v1',
      aiTriageNote: params.aiTriageNote ?? null,
    };

    this.assessments.unshift(assessment);
    if (this.assessments.length > 100) {
      this.assessments.pop();
    }
    return assessment;
  }

  public attachAiTriageNote(assessmentId: string, model: string, note: string): void {
    const target = this.assessments.find((a) => a.id === assessmentId);
    if (target) {
      target.aiTriageModel = model;
      target.aiTriageNote = note;
    }
  }
}
