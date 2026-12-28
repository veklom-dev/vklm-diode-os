import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import { FalsifierReport } from '../src/core/falsifier';
import { ThreatAssessment } from '../src/core/threatHunter';
import { GRAPHQL_SDL } from '../src/core/graphqlMcp';

export type ActiveAiProviderMode = 'airgap-deterministic' | 'local-openai-v1' | 'gemini-cloud';

export interface AiProviderStatus {
  mode: ActiveAiProviderMode;
  airGapSafe: boolean;
  endpoint: string | null;
  defaultModel: string;
}

export function getAiProviderStatus(): AiProviderStatus {
  const forced = (process.env.VKLM_AI_PROVIDER ?? '').trim().toLowerCase();
  const localBase = process.env.VKLM_OPENAI_BASE_URL?.trim();
  const localModel = process.env.VKLM_OPENAI_MODEL?.trim() || 'llama3.2';
  const geminiKey = process.env.GEMINI_API_KEY?.trim();

  if (forced === 'offline' || forced === 'airgap') {
    return {
      mode: 'airgap-deterministic',
      airGapSafe: true,
      endpoint: null,
      defaultModel: 'vklm-deterministic-airgap-v1',
    };
  }
  if (forced === 'ollama' || forced === 'local' || localBase) {
    return {
      mode: 'local-openai-v1',
      airGapSafe: true,
      endpoint: localBase || 'http://127.0.0.1:11434/v1',
      defaultModel: localModel,
    };
  }
  if (geminiKey && geminiKey !== 'MY_GEMINI_API_KEY') {
    return {
      mode: 'gemini-cloud',
      airGapSafe: false,
      endpoint: 'https://generativelanguage.googleapis.com',
      defaultModel: 'gemini-4-hydrogen',
    };
  }
  return {
    mode: 'airgap-deterministic',
    airGapSafe: true,
    endpoint: null,
    defaultModel: 'vklm-deterministic-airgap-v1',
  };
}

function createGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('GEMINI_API_KEY is not configured in the server environment.');
  }
  return new GoogleGenAI({ apiKey });
}

async function callLocalOpenAiJson<T>(systemPrompt: string, userPrompt: string): Promise<{ model: string; data: T }> {
  const status = getAiProviderStatus();
  const baseUrl = (status.endpoint || 'http://127.0.0.1:11434/v1').replace(/\/+$/, '');
  const apiKey = process.env.VKLM_OPENAI_API_KEY?.trim() || 'ollama-local';
  const res = await fetch(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model: status.defaultModel,
      temperature: 0.1,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Local OpenAI/Ollama endpoint returned HTTP ${res.status}: ${errText.slice(0, 240)}`);
  }
  const payload = (await res.json()) as {
    model?: string;
    choices?: Array<{ message?: { content?: string } }>;
  };
  const content = payload.choices?.[0]?.message?.content?.trim() ?? '{}';
  return {
    model: payload.model ?? status.defaultModel,
    data: JSON.parse(content) as T,
  };
}

export interface AdversarialAuditOutput {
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
}

export async function runGeminiAdversarialAudit(params: {
  falsifierReport: FalsifierReport;
  vchipEpoch: number;
  estopLatched: boolean;
  packetCount: number;
  focusPrompt?: string;
}): Promise<AdversarialAuditOutput> {
  const t0 = Date.now();
  const status = getAiProviderStatus();

  if (status.mode === 'airgap-deterministic') {
    const passed = params.falsifierReport.passedGates;
    const total = params.falsifierReport.totalGates;
    return {
      modelUsed: 'vklm-deterministic-airgap-v1',
      thinkingLevel: 'DETERMINISTIC',
      latencyMs: Date.now() - t0,
      executiveVerdict: params.estopLatched
        ? `ESTOP_LATCHED (Epoch #${params.vchipEpoch}): Enclave keys zeroized; ${passed}/${total} falsifier gates verified offline.`
        : `AIRGAP_VERIFIED: ${passed}/${total} deterministic falsifier gates passed (SHA-256 ${params.falsifierReport.reportSha256.slice(0, 16)}…) across ${params.packetCount} indexed frames.`,
      novelAttackVectors: [
        {
          vectorName: 'Optical Inter-Frame Timing Covert Channel',
          layer: 'Optical Ingress',
          severity: 'HIGH',
          exploitMechanism: 'Compromised transmitter modulates inter-frame emission intervals to exfiltrate bits outside payload inspection.',
          verifiableMitigation: 'Enforce fixed-cadence constant-rate optical frame pacing with deterministic jitter floor.',
        },
        {
          vectorName: 'GraphQL Deep Alias / Fan-Out Memory Pressure',
          layer: 'GraphQL / MCPApp',
          severity: 'MEDIUM',
          exploitMechanism: 'Untrusted MCP client submits aliased queries to amplify RAM allocation inside VirtualDB projection.',
          verifiableMitigation: 'Enforce query depth/alias cap and concurrency semaphore bound to allocatedMcpThreads.',
        },
        {
          vectorName: 'Fountain Parity Symbol Poisoning',
          layer: '1,460B Wire Framing',
          severity: 'HIGH',
          exploitMechanism: 'Corrupted XOR parity frame injected before receiver reassembly degrades drop recovery.',
          verifiableMitigation: 'Require valid Ed25519 signature + Castagnoli CRC-32C verification on recovered frames prior to staging.',
        },
        {
          vectorName: 'Software-RAM Key Restart Rollback',
          layer: 'V-Chip Control Plane',
          severity: 'CRITICAL',
          exploitMechanism: 'Process restart without persistent CR1 counter resets monotonic epoch to 0, enabling lease replay.',
          verifiableMitigation: 'Persist CR1 epoch and burned leases in SQLite WAL (or hardware HSM/TPM counter) with MAX-monotonic upsert.',
        },
      ],
      boundaryRestraints: [
        'Running in 100% air-gapped deterministic mode (zero outbound network calls).',
        'Software-RAM key provider does not replace a FIPS 140-3 Level 3 HSM or physical silicon PUF.',
      ],
    };
  }

  const prompt = `You are a Principal Cryptographic Systems Auditor performing an adversarial red-team falsification on an Air-Gapped 1460-Byte Optical Diode + VirtualDB RAM Overlay + GraphQL MCPApp + OS BSD Socket Gateway.

Live Verified Telemetry & Proof State:
- Falsifier Gates Passed: ${params.falsifierReport.passedGates}/${params.falsifierReport.totalGates} (Report SHA-256: ${params.falsifierReport.reportSha256})
- Active V-Chip Monotonic Epoch CR1: ${params.vchipEpoch}
- V-Chip Hardware ESTOP Latched: ${params.estopLatched}
- Indexed 1460B Optical Frames: ${params.packetCount}
${params.focusPrompt ? `- Specific Audit Focus: ${params.focusPrompt}` : ''}

Return strict JSON with keys: executiveVerdict, novelAttackVectors (array of {vectorName, layer, severity, exploitMechanism, verifiableMitigation}), boundaryRestraints (string[]).`;

  if (status.mode === 'local-openai-v1') {
    const { model, data } = await callLocalOpenAiJson<{
      executiveVerdict: string;
      novelAttackVectors: AdversarialAuditOutput['novelAttackVectors'];
      boundaryRestraints: string[];
    }>('Respond only with valid JSON matching the requested schema.', prompt);
    return {
      modelUsed: model,
      thinkingLevel: 'LOCAL_V1',
      latencyMs: Date.now() - t0,
      executiveVerdict: data.executiveVerdict ?? 'Local air-gapped audit completed.',
      novelAttackVectors: data.novelAttackVectors ?? [],
      boundaryRestraints: data.boundaryRestraints ?? [],
    };
  }

  const ai = createGeminiClient();
  const response = await ai.models.generateContent({
    model: 'gemini-4-hydrogen',
    contents: prompt,
    config: {
      thinkingConfig: { thinkingLevel: ThinkingLevel.XHIGH },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          executiveVerdict: { type: Type.STRING },
          novelAttackVectors: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                vectorName: { type: Type.STRING },
                layer: { type: Type.STRING },
                severity: { type: Type.STRING },
                exploitMechanism: { type: Type.STRING },
                verifiableMitigation: { type: Type.STRING },
              },
              required: ['vectorName', 'layer', 'severity', 'exploitMechanism', 'verifiableMitigation'],
            },
          },
          boundaryRestraints: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
          },
        },
        required: ['executiveVerdict', 'novelAttackVectors', 'boundaryRestraints'],
      },
    },
  });

  const parsed = JSON.parse((response.text ?? '{}').trim()) as {
    executiveVerdict: string;
    novelAttackVectors: AdversarialAuditOutput['novelAttackVectors'];
    boundaryRestraints: string[];
  };

  return {
    modelUsed: 'gemini-4-hydrogen',
    thinkingLevel: 'XHIGH',
    latencyMs: Date.now() - t0,
    executiveVerdict: parsed.executiveVerdict ?? 'Audit completed.',
    novelAttackVectors: parsed.novelAttackVectors ?? [],
    boundaryRestraints: parsed.boundaryRestraints ?? [],
  };
}

export async function compileNaturalLanguageToGraphQl(intent: string): Promise<{
  graphqlQuery: string;
  explanation: string;
  modelUsed: string;
  thinkingLevel: string;
  latencyMs: number;
}> {
  const t0 = Date.now();
  const status = getAiProviderStatus();

  if (status.mode === 'airgap-deterministic') {
    const q = intent.toLowerCase();
    let graphqlQuery = '{ vchip { enclaveId monotonicEpoch estopLatched } virtualDb { stateRoot physicalDiskBytesMutated } }';
    let explanation = 'Compiled offline via deterministic SDL template for enclave & VirtualDB root inspection.';
    if (q.includes('stream')) {
      graphqlQuery = '{ streams { streamId receivedPackets totalExpectedPackets isComplete allSignaturesValid } }';
      explanation = 'Compiled offline to minimal BdsStream completeness fields.';
    } else if (q.includes('packet') || q.includes('frame') || q.includes('entropy') || q.includes('threat')) {
      graphqlQuery = '{ packets { id streamId sequence epoch crc32cValid signatureValid entropyBitsPerByte threatClassification } }';
      explanation = 'Compiled offline to minimal OpticalPacket integrity and threat fields.';
    }
    return {
      graphqlQuery,
      explanation,
      modelUsed: 'vklm-deterministic-airgap-v1',
      thinkingLevel: 'DETERMINISTIC',
      latencyMs: Date.now() - t0,
    };
  }

  const prompt = `Compile the following operator intent into a minimal, strictly valid GraphQL query against this exact schema. Return JSON { "graphqlQuery": "...", "explanation": "..." }.

Schema:
${GRAPHQL_SDL}

Operator intent: "${intent}"`;

  if (status.mode === 'local-openai-v1') {
    const { model, data } = await callLocalOpenAiJson<{ graphqlQuery: string; explanation: string }>(
      'Respond only with valid JSON containing graphqlQuery and explanation.',
      prompt
    );
    return {
      graphqlQuery: data.graphqlQuery,
      explanation: data.explanation,
      modelUsed: model,
      thinkingLevel: 'LOCAL_V1',
      latencyMs: Date.now() - t0,
    };
  }

  const ai = createGeminiClient();
  const response = await ai.models.generateContent({
    model: 'gemini-4-hydrogen',
    contents: prompt,
    config: {
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          graphqlQuery: { type: Type.STRING },
          explanation: { type: Type.STRING },
        },
        required: ['graphqlQuery', 'explanation'],
      },
    },
  });

  const parsed = JSON.parse((response.text ?? '{}').trim()) as { graphqlQuery: string; explanation: string };
  return {
    graphqlQuery: parsed.graphqlQuery,
    explanation: parsed.explanation,
    modelUsed: 'gemini-4-hydrogen',
    thinkingLevel: 'LOW',
    latencyMs: Date.now() - t0,
  };
}

export async function triageThreatWithLightweightModel(assessment: ThreatAssessment): Promise<{
  modelUsed: string;
  latencyMs: number;
  triageSummary: string;
  recommendedAction: string;
  estopJustified: boolean;
}> {
  const t0 = Date.now();
  const status = getAiProviderStatus();

  if (status.mode === 'airgap-deterministic') {
    const severe =
      assessment.classification === 'SIGNATURE_COLLISION' ||
      assessment.classification === 'REPLAY_ATTEMPT' ||
      assessment.classification === 'SIGNATURE_FORGERY';
    return {
      modelUsed: 'vklm-deterministic-airgap-v1',
      latencyMs: Date.now() - t0,
      triageSummary: `[${assessment.classification}] Risk ${assessment.riskScore}/100 on ${assessment.packetId} (CRC=${assessment.crc32cValid}, Ed25519=${assessment.signatureValid}, Entropy=${assessment.entropyBitsPerByte} b/B).`,
      recommendedAction: severe
        ? 'Maintain ESTOP latch, export signed SIEM compliance bundle, and execute admin Re-Key Ceremony after root-cause isolation.'
        : 'Quarantine frame from VirtualDB staging and inspect upstream emitter cadence.',
      estopJustified: severe || assessment.estopInvoked,
    };
  }

  const prompt = `Analyze this 1,460-byte optical diode packet anomaly and return JSON { "triageSummary": "...", "recommendedAction": "...", "estopJustified": true|false }:
- Packet ID: ${assessment.packetId}
- Stream: ${assessment.streamId} (Seq #${assessment.sequence}, Epoch #${assessment.epoch})
- Classification: ${assessment.classification} (Risk ${assessment.riskScore}/100)
- Entropy: ${assessment.entropyBitsPerByte} b/B (Threshold ${assessment.entropyThreshold})
- CRC-32C Valid: ${assessment.crc32cValid}, Ed25519 Valid: ${assessment.signatureValid}
- Evidence: ${assessment.evidenceSummary}`;

  if (status.mode === 'local-openai-v1') {
    const { model, data } = await callLocalOpenAiJson<{
      triageSummary: string;
      recommendedAction: string;
      estopJustified: boolean;
    }>('Respond only with valid JSON.', prompt);
    return {
      modelUsed: model,
      latencyMs: Date.now() - t0,
      triageSummary: data.triageSummary,
      recommendedAction: data.recommendedAction,
      estopJustified: Boolean(data.estopJustified),
    };
  }

  const ai = createGeminiClient();
  const response = await ai.models.generateContent({
    model: 'gemini-3.1-flash-lite',
    contents: prompt,
    config: {
      thinkingConfig: { thinkingLevel: ThinkingLevel.MINIMAL },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          triageSummary: { type: Type.STRING },
          recommendedAction: { type: Type.STRING },
          estopJustified: { type: Type.BOOLEAN },
        },
        required: ['triageSummary', 'recommendedAction', 'estopJustified'],
      },
    },
  });

  const parsed = JSON.parse((response.text ?? '{}').trim()) as {
    triageSummary: string;
    recommendedAction: string;
    estopJustified: boolean;
  };
  return {
    modelUsed: 'gemini-3.1-flash-lite',
    latencyMs: Date.now() - t0,
    triageSummary: parsed.triageSummary,
    recommendedAction: parsed.recommendedAction,
    estopJustified: Boolean(parsed.estopJustified),
  };
}

export async function runFastOpticalIndexingPass(params: {
  model: 'gemini-3.1-flash-lite' | 'gemini-4-hydrogen';
  thinkingLevel: 'MINIMAL' | 'LOW';
  packetId: string;
  streamId: string;
  epoch: number;
  sequence: number;
  totalPackets: number;
  packetTypeLabel: string;
  entropyBitsPerByte: number;
  crc32cValid: boolean;
  signatureValid: boolean;
  payloadText: string;
}): Promise<{
  modelUsed: string;
  thinkingLevel: string;
  latencyMs: number;
  indexTags: string[];
  summary: string;
  escalateToDeepVerification: boolean;
  escalationReason: string;
}> {
  const t0 = Date.now();
  const status = getAiProviderStatus();

  if (status.mode === 'airgap-deterministic') {
    const escalate = !params.crc32cValid || !params.signatureValid || params.entropyBitsPerByte > 7.45;
    return {
      modelUsed: 'vklm-deterministic-airgap-v1',
      thinkingLevel: 'DETERMINISTIC',
      latencyMs: Date.now() - t0,
      indexTags: [params.packetTypeLabel.toLowerCase().replace(/\s+/g, '_'), `epoch_${params.epoch}`, params.streamId],
      summary: `Offline indexed ${params.packetId} (${params.packetTypeLabel}, seq ${params.sequence}/${params.totalPackets}, entropy ${params.entropyBitsPerByte} b/B).`,
      escalateToDeepVerification: escalate,
      escalationReason: escalate ? 'Cryptographic or entropy threshold breach detected deterministically.' : 'None',
    };
  }

  const prompt = `Index this 1,460-byte optical diode frame and return JSON { "indexTags": string[], "summary": string, "escalateToDeepVerification": boolean, "escalationReason": string }.
- Packet ID: ${params.packetId}, Stream: ${params.streamId} (${params.sequence}/${params.totalPackets}, Epoch #${params.epoch})
- Class: ${params.packetTypeLabel}, Entropy: ${params.entropyBitsPerByte} b/B, CRC: ${params.crc32cValid}, Ed25519: ${params.signatureValid}
- Payload: ${params.payloadText.slice(0, 600)}`;

  if (status.mode === 'local-openai-v1') {
    const { model, data } = await callLocalOpenAiJson<{
      indexTags: string[];
      summary: string;
      escalateToDeepVerification: boolean;
      escalationReason: string;
    }>('Respond only with valid JSON.', prompt);
    return {
      modelUsed: model,
      thinkingLevel: 'LOCAL_V1',
      latencyMs: Date.now() - t0,
      indexTags: data.indexTags ?? [],
      summary: data.summary ?? 'Packet indexed.',
      escalateToDeepVerification: Boolean(data.escalateToDeepVerification),
      escalationReason: data.escalationReason ?? 'None',
    };
  }

  const ai = createGeminiClient();
  const levelEnum = params.model === 'gemini-3.1-flash-lite' ? ThinkingLevel.MINIMAL : ThinkingLevel.LOW;
  const response = await ai.models.generateContent({
    model: params.model,
    contents: prompt,
    config: {
      thinkingConfig: { thinkingLevel: levelEnum },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          indexTags: { type: Type.ARRAY, items: { type: Type.STRING } },
          summary: { type: Type.STRING },
          escalateToDeepVerification: { type: Type.BOOLEAN },
          escalationReason: { type: Type.STRING },
        },
        required: ['indexTags', 'summary', 'escalateToDeepVerification', 'escalationReason'],
      },
    },
  });

  const parsed = JSON.parse((response.text ?? '{}').trim()) as {
    indexTags: string[];
    summary: string;
    escalateToDeepVerification: boolean;
    escalationReason: string;
  };
  return {
    modelUsed: params.model,
    thinkingLevel: params.model === 'gemini-3.1-flash-lite' ? 'MINIMAL' : 'LOW',
    latencyMs: Date.now() - t0,
    indexTags: parsed.indexTags ?? [],
    summary: parsed.summary ?? 'Packet indexed.',
    escalateToDeepVerification: Boolean(parsed.escalateToDeepVerification),
    escalationReason: parsed.escalationReason ?? 'None',
  };
}

export async function runDeepLaw0AndStateRootVerification(params: {
  thinkingLevel: 'HIGH' | 'XHIGH';
  focus: 'law0_capability_lease_verify' | 'merkle_state_root_audit';
  vchipEpoch: number;
  estopLatched: boolean;
  enclavePublicKeyHex: string;
  stateRoot: string;
  baseRoot: string;
  physicalDiskBytesMutated: number;
  lastBurnedEpoch: number;
  stagedInserts: number;
  stagedUpdates: number;
  stagedTombstones: number;
  leaseSnapshot: Record<string, unknown> | null;
  deterministicPrecheckSummary: string;
}): Promise<{
  modelUsed: string;
  thinkingLevel: string;
  latencyMs: number;
  verdict: 'VERIFIED_SAFE' | 'DENY_HOLD' | 'ESCALATE_ESTOP';
  assuranceSummary: string;
  invariantChecks: Array<{ invariant: string; status: string; rationale: string }>;
}> {
  const t0 = Date.now();
  const status = getAiProviderStatus();

  if (status.mode === 'airgap-deterministic') {
    const diskClean = params.physicalDiskBytesMutated === 0;
    const hasLease = Boolean(params.leaseSnapshot);
    const verdict: 'VERIFIED_SAFE' | 'DENY_HOLD' | 'ESCALATE_ESTOP' = params.estopLatched
      ? 'ESCALATE_ESTOP'
      : params.focus === 'law0_capability_lease_verify' && !hasLease
      ? 'DENY_HOLD'
      : diskClean
      ? 'VERIFIED_SAFE'
      : 'ESCALATE_ESTOP';

    return {
      modelUsed: 'vklm-deterministic-airgap-v1',
      thinkingLevel: 'DETERMINISTIC',
      latencyMs: Date.now() - t0,
      verdict,
      assuranceSummary: `Air-gapped deterministic check: ${params.deterministicPrecheckSummary}`,
      invariantChecks: [
        {
          invariant: 'Zero Disk Mutation (VirtualDB CoW)',
          status: diskClean ? 'PASS' : 'FAIL',
          rationale: `Observed physicalDiskBytesMutated = ${params.physicalDiskBytesMutated} B.`,
        },
        {
          invariant: 'V-Chip ESTOP Gate',
          status: params.estopLatched ? 'LATCHED' : 'CLEAR',
          rationale: `CR1 monotonic epoch #${params.vchipEpoch}, last burned lease epoch #${params.lastBurnedEpoch}.`,
        },
        {
          invariant: 'Law 0 CapabilityLease Requirement',
          status: params.focus === 'law0_capability_lease_verify' ? (hasLease ? 'PRESENT' : 'FAIL_CLOSED') : 'N/A',
          rationale: hasLease ? 'CapabilityLease candidate attached.' : 'No CapabilityLease presented; commit remains blocked.',
        },
      ],
    };
  }

  const prompt = `Perform a strict Law 0 CapabilityLease and VirtualDB Sparse Merkle State Root verification pass and return JSON { "verdict": "VERIFIED_SAFE"|"DENY_HOLD"|"ESCALATE_ESTOP", "assuranceSummary": string, "invariantChecks": [{ "invariant": string, "status": string, "rationale": string }] }.
- Focus: ${params.focus}
- V-Chip Epoch: #${params.vchipEpoch}, ESTOP: ${params.estopLatched}
- StateRoot: ${params.stateRoot}, BaseRoot: ${params.baseRoot}, DiskMutated: ${params.physicalDiskBytesMutated} B
- LastBurnedEpoch: #${params.lastBurnedEpoch}, Staged: +${params.stagedInserts} ~${params.stagedUpdates} -${params.stagedTombstones}
- Lease: ${params.leaseSnapshot ? JSON.stringify(params.leaseSnapshot) : 'NONE'}
- Precheck: ${params.deterministicPrecheckSummary}`;

  if (status.mode === 'local-openai-v1') {
    const { model, data } = await callLocalOpenAiJson<{
      verdict: string;
      assuranceSummary: string;
      invariantChecks: Array<{ invariant: string; status: string; rationale: string }>;
    }>('Respond only with valid JSON.', prompt);
    const normalizedVerdict =
      data.verdict === 'VERIFIED_SAFE' || data.verdict === 'ESCALATE_ESTOP' ? data.verdict : 'DENY_HOLD';
    return {
      modelUsed: model,
      thinkingLevel: 'LOCAL_V1',
      latencyMs: Date.now() - t0,
      verdict: normalizedVerdict,
      assuranceSummary: data.assuranceSummary ?? 'Local verification completed.',
      invariantChecks: data.invariantChecks ?? [],
    };
  }

  const ai = createGeminiClient();
  const levelEnum = params.thinkingLevel === 'HIGH' ? ThinkingLevel.HIGH : ThinkingLevel.XHIGH;
  const response = await ai.models.generateContent({
    model: 'gemini-4-hydrogen',
    contents: prompt,
    config: {
      thinkingConfig: { thinkingLevel: levelEnum },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          verdict: { type: Type.STRING },
          assuranceSummary: { type: Type.STRING },
          invariantChecks: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                invariant: { type: Type.STRING },
                status: { type: Type.STRING },
                rationale: { type: Type.STRING },
              },
              required: ['invariant', 'status', 'rationale'],
            },
          },
        },
        required: ['verdict', 'assuranceSummary', 'invariantChecks'],
      },
    },
  });

  const parsed = JSON.parse((response.text ?? '{}').trim()) as {
    verdict: string;
    assuranceSummary: string;
    invariantChecks: Array<{ invariant: string; status: string; rationale: string }>;
  };
  const normalizedVerdict =
    parsed.verdict === 'VERIFIED_SAFE' || parsed.verdict === 'ESCALATE_ESTOP' ? parsed.verdict : 'DENY_HOLD';

  return {
    modelUsed: 'gemini-4-hydrogen',
    thinkingLevel: params.thinkingLevel,
    latencyMs: Date.now() - t0,
    verdict: normalizedVerdict,
    assuranceSummary: parsed.assuranceSummary ?? 'Verification completed.',
    invariantChecks: parsed.invariantChecks ?? [],
  };
}
