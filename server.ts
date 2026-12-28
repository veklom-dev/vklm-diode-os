import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import path from 'node:path';
import QRCode from 'qrcode';
import { createServer as createViteServer } from 'vite';
import { AiIntelligenceRouter, AiWorkloadType } from './src/core/aiRouter';
import { AlertAction, AlertMetricKey, AlertTriggerEngine } from './src/core/alertTriggers';
import { BdsSocketAndIndexEngine } from './src/core/bdsSocket';
import {
  buildComplianceControlAssertions,
  generateCycloneDxSbom,
  signComplianceBundle,
} from './src/core/compliancePack';
import { DiodeConnectorsEngine } from './src/core/connectors';
import { runDeterministicFalsifier } from './src/core/falsifier';
import { GRAPHQL_SDL, MCP_TOOLS, dispatchMcpToolCall, executeLiveGraphQl } from './src/core/graphqlMcp';
import { createKeyProviderFromEnv } from './src/core/keyProvider';
import { runLiveImpairmentFecDemo } from './src/core/liveDemo';
import {
  PACKET_SIZE,
  PacketType,
  build1460BytePacket,
  canonicalizeJson,
  computeFrameCrc32c,
  inspectByteOffsets,
} from './src/core/packetizer';
import { CommercialTier, DiodeStateStore } from './src/core/persistence';
import { SecurityEngine, UserRole } from './src/core/security';
import { TelemetryAndScalingEngine } from './src/core/telemetry';
import { AutonomousThreatHunter } from './src/core/threatHunter';
import { CapabilityLease, VChipEnclave } from './src/core/vchip';
import { VirtualDbEngine } from './src/core/virtualdb';
import {
  compileNaturalLanguageToGraphQl,
  getAiProviderStatus,
  runDeepLaw0AndStateRootVerification,
  runFastOpticalIndexingPass,
  runGeminiAdversarialAudit,
  triageThreatWithLightweightModel,
} from './server/gemini';
import { buildCliV3Script, buildCrossPlatformPackagingKit, buildOpenApiV4Spec } from './server/artifacts';

const PORT = Number(process.env.PORT ?? 3145);
if ((PORT >= 3000 && PORT <= 3099) || (PORT >= 8000 && PORT <= 8099)) {
  console.warn(
    `[VKLM Diode OS] WARNING: PORT=${PORT} falls inside the reserved CapabilityOS RC1 range (3000-3099 / 8000-8099). Recommended locked port: 3145.`
  );
}
const ENCLAVE_ID = process.env.VKLM_ENCLAVE_ID?.trim() || 'VCHIP-OT-01';
const REQUIRE_AUTH = process.env.VKLM_REQUIRE_AUTH === 'true';
const SEED_DEMO = process.env.VKLM_SEED_DEMO === 'true' || process.argv.includes('--seed-demo');

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // ── 1. Initialize Durable WAL Store & Live Core Engines ────────────────────
  const stateDbPath = process.env.VKLM_STATE_DB?.trim() || './.data/vklm-diode-state.sqlite';
  const stateStore = new DiodeStateStore(stateDbPath);
  const keyProvider = createKeyProviderFromEnv(ENCLAVE_ID);

  const security = new SecurityEngine(process.env.VKLM_VAULT_KEY, stateStore);
  const vchip = new VChipEnclave(ENCLAVE_ID, { keyProvider, store: stateStore });
  const virtualDb = new VirtualDbEngine(
    [
      {
        key: 'system/diode_topology',
        value: {
          enclaveId: ENCLAVE_ID,
          mtuBytes: 1500,
          mssBytes: PACKET_SIZE,
          returnChannel: 'NONE_UNIDIRECTIONAL',
          keyProvider: keyProvider.kind,
          hardwareBacked: keyProvider.hardwareBacked,
        },
        streamId: 'system_config',
      },
      {
        key: 'system/law0_policy',
        value: { requireSingleUseLease: true, replayAction: 'DENY_REPLAYED_OPERATION', diskMutationBytes: 0 },
        streamId: 'system_config',
      },
    ],
    stateStore
  );

  const commercialTier = (
    process.env.VKLM_COMMERCIAL_TIER === 'sovereign_airgap' || process.env.VKLM_COMMERCIAL_TIER === 'enclave_standard'
      ? process.env.VKLM_COMMERCIAL_TIER
      : 'pilot_community'
  ) as CommercialTier;
  const metering = stateStore.loadOrInitMetering({
    enclaveId: ENCLAVE_ID,
    siteName: process.env.VKLM_SITE_NAME?.trim() || 'Primary Enclave',
    tier: commercialTier,
    deploymentMode:
      process.env.VKLM_DEPLOYMENT_MODE === 'on_prem' || process.env.VKLM_DEPLOYMENT_MODE === 'customer_vpc'
        ? process.env.VKLM_DEPLOYMENT_MODE
        : 'airgap',
  });

  const threatHunter = new AutonomousThreatHunter();
  const alertTriggers = new AlertTriggerEngine();
  const aiRouter = new AiIntelligenceRouter();
  const telemetry = new TelemetryAndScalingEngine((scalingEvent) => {
    security.appendAudit({
      actor: 'predictive-scaler',
      role: 'system',
      category: 'scaling',
      severity: scalingEvent.direction === 'scale_up' ? 'warning' : 'info',
      action: scalingEvent.direction === 'scale_up' ? 'MCP_THREADS_SCALED_UP' : 'MCP_THREADS_SCALED_DOWN',
      outcome: 'SUCCESS',
      details: { ...scalingEvent },
    });
  });

  const bds = new BdsSocketAndIndexEngine(stateStore);
  await bds.startLocalBsdSink();
  const connectors = new DiodeConnectorsEngine();

  // Optional RFC 5426 Syslog UDP Connector listener (e.g. VKLM_SYSLOG_UDP_PORT=5514)
  const syslogUdpPort = Number(process.env.VKLM_SYSLOG_UDP_PORT ?? 0);
  if (syslogUdpPort > 0) {
    await connectors.startSyslogUdpListener({
      port: syslogUdpPort,
      host: process.env.VKLM_SYSLOG_UDP_HOST?.trim() || '127.0.0.1',
      deps: { bds, vchip, virtualDb, threatHunter, telemetry, security, alertTriggers },
    });
  }

  // Optional real raw-frame TCP ingress listener (for optical receiver / serial bridge / external producers)
  const rawIngressPort = Number(process.env.VKLM_RAW_INGRESS_PORT ?? 0);
  if (rawIngressPort > 0) {
    await bds.startRawFrameIngressListener({
      port: rawIngressPort,
      host: process.env.VKLM_RAW_INGRESS_HOST?.trim() || '127.0.0.1',
      onFrame: (rawPacket, streamId) => {
        bds.ingestRaw1460Packet({
          streamId,
          rawPacket,
          vchip,
          virtualDb,
          threatHunter,
          telemetry,
          security,
          alertTriggers,
          actor: 'raw-socket-ingress',
        });
        metering.packetsIngestedTotal += 1;
        metering.updatedAt = new Date().toISOString();
        stateStore.saveMetering(metering);
      },
    });
  }

  // Zero synthetic boot packets by default; opt-in via VKLM_SEED_DEMO=true or --seed-demo
  if (SEED_DEMO && !vchip.isEstopLatched()) {
    const seedPayloads = [
      {
        streamId: 'demo_stream_01',
        seq: 1,
        total: 2,
        type: PacketType.STATE_DIFF,
        body: { demo: true, event: 'DIODE_DEMO_FRAME_1', policyCheck: 'WITHIN_CAP' },
      },
      {
        streamId: 'demo_stream_01',
        seq: 2,
        total: 2,
        type: PacketType.MERKLE_RECEIPT,
        body: { demo: true, event: 'DIODE_DEMO_FRAME_2', opticalCarrier: 'Model2-ByteMode-V26L' },
      },
    ];
    for (const seed of seedPayloads) {
      const epoch = vchip.advanceEpoch();
      const payloadBytes = new TextEncoder().encode(canonicalizeJson(seed.body));
      const raw = build1460BytePacket(
        { type: seed.type, sequence: seed.seq, totalPackets: seed.total, epoch },
        payloadBytes,
        (signable) => vchip.signBytes(signable)
      );
      bds.ingestRaw1460Packet({
        streamId: seed.streamId,
        rawPacket: raw,
        vchip,
        virtualDb,
        threatHunter,
        telemetry,
        security,
        alertTriggers,
        actor: 'opt-in-demo-seed',
      });
    }
  }

  let latestFalsifierReport = runDeterministicFalsifier();

  // Fail-closed RBAC helper for mutation routes
  const getSession = (req: express.Request) => security.verifyBearerToken(req.headers.authorization);
  const enforceRbac = (req: express.Request, res: express.Response, allowedRoles: UserRole[]): ReturnType<typeof getSession> | null | 'DENIED' => {
    const session = getSession(req);
    const authEnforced = REQUIRE_AUTH || security.isAdminClaimed();
    if (!authEnforced) return session;
    if (!session) {
      res.status(401).json({ error: 'AUTH_REQUIRED: Bearer session token is required.' });
      return 'DENIED';
    }
    if (!allowedRoles.includes(session.user.role)) {
      security.appendAudit({
        actor: session.user.username,
        role: session.user.role,
        category: 'rbac',
        severity: 'warning',
        action: `RBAC_DENIED_${req.method}_${req.path}`,
        outcome: 'DENIED',
        details: { requiredRoles: allowedRoles },
      });
      res.status(403).json({ error: `RBAC_DENIED: Requires one of [${allowedRoles.join(', ')}].` });
      return 'DENIED';
    }
    return session;
  };

  // Periodic real OS telemetry sampling & SSE broadcast
  const sseClients = new Set<express.Response>();
  const telemetryInterval = setInterval(() => {
    const sample = telemetry.collectSample();
    const payload = `data: ${JSON.stringify({
      sample,
      vchip: vchip.getStatus(),
      sink: bds.getSinkInfo(),
      scalingHistory: telemetry.getSnapshot().scalingHistory.slice(0, 8),
      threatCount: threatHunter.getAssessments().filter((a) => a.classification !== 'NOMINAL').length,
      alertTriggers: alertTriggers.getSnapshot(),
    })}\n\n`;
    for (const res of sseClients) {
      res.write(payload);
    }
  }, 1500);
  telemetryInterval.unref();

  // ── 2. Healthcheck, Commercial Package & Bootstrap ────────────────────────
  app.get('/api/v4/health', (_req, res) => {
    const chain = security.verifyAuditChain();
    res.json({
      status: chain.intact ? 'ok' : 'degraded',
      service: 'vklm-diode-os',
      version: '4.0.0',
      enclaveId: ENCLAVE_ID,
      estopLatched: vchip.isEstopLatched(),
      auditChainIntact: chain.intact,
      walPersisted: stateStore.persistent,
      aiProvider: getAiProviderStatus(),
      bsdSink: bds.getSinkInfo(),
      connectors: connectors.getStatus(),
    });
  });

  app.get('/api/v4/connectors/status', (_req, res) => {
    res.json({ connectors: connectors.getStatus() });
  });

  app.post('/api/v4/connectors/webhook/ingest', (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    try {
      const source = String(req.body?.source ?? 'external_webhook');
      const payload =
        req.body?.payload && typeof req.body.payload === 'object' && !Array.isArray(req.body.payload)
          ? (req.body.payload as Record<string, unknown>)
          : { raw: req.body?.payload ?? req.body ?? {} };
      const maskPciPanCvv = req.body?.maskPciPanCvv !== false;
      const result = connectors.ingestWebhookEvent({
        source,
        payload,
        maskPciPanCvv,
        actor: session?.user.username ?? 'webhook-cdr-proxy',
        deps: { bds, vchip, virtualDb, threatHunter, telemetry, security, alertTriggers },
      });
      metering.packetsIngestedTotal += 1;
      metering.updatedAt = new Date().toISOString();
      stateStore.saveMetering(metering);
      res.json({
        packet: result.packet,
        redactionsApplied: result.redactionsApplied,
        connectors: connectors.getStatus(),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/connectors/industrial/ingest', (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    try {
      const protocol = req.body?.protocol === 'modbus' ? 'modbus' : 'opcua';
      const sourceAssetId = String(req.body?.sourceAssetId ?? '').trim();
      const nodeOrRegister = String(req.body?.nodeOrRegister ?? '').trim();
      if (!sourceAssetId || !nodeOrRegister) {
        return res.status(400).json({ error: 'sourceAssetId and nodeOrRegister are required.' });
      }
      const packet = connectors.ingestIndustrialTelemetry({
        sample: {
          protocol,
          sourceAssetId,
          operation: String(req.body?.operation ?? 'read'),
          nodeOrRegister,
          value: req.body?.value ?? 0,
          unit: req.body?.unit ? String(req.body.unit) : undefined,
          quality:
            req.body?.quality === 'UNCERTAIN' || req.body?.quality === 'BAD' ? req.body.quality : 'GOOD',
          timestamp: req.body?.timestamp ? String(req.body.timestamp) : undefined,
        },
        actor: session?.user.username ?? 'industrial-mirror',
        deps: { bds, vchip, virtualDb, threatHunter, telemetry, security, alertTriggers },
      });
      metering.packetsIngestedTotal += 1;
      metering.updatedAt = new Date().toISOString();
      stateStore.saveMetering(metering);
      res.json({ packet, connectors: connectors.getStatus() });
    } catch (err) {
      const msg = (err as Error).message;
      res.status(msg.startsWith('UNIDIRECTIONAL_READ_ONLY_VIOLATION') ? 403 : 400).json({ error: msg });
    }
  });

  app.post('/api/v4/diode/demo/run', async (req, res) => {
    try {
      const fecMode = req.body?.fecMode === 'raptorq_fountain' ? 'raptorq_fountain' : 'reed_solomon';
      const dropDataShards = Math.max(0, Math.min(4, Number(req.body?.dropDataShards ?? 2)));
      const result = await runLiveImpairmentFecDemo({ fecMode, dropDataShards });
      res.json(result);
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/v4/compliance/sbom', (_req, res) => {
    try {
      const sbom = generateCycloneDxSbom(process.cwd());
      res.setHeader('Content-Type', 'application/vnd.cyclonedx+json; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="vklm-diode-os-sbom.cdx.json"');
      res.send(JSON.stringify(sbom, null, 2));
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/v4/commercial/package', (_req, res) => {
    res.json({
      productName: 'Veklom Diode Gateway (vklm-diode-os)',
      version: '4.0.0',
      sovereignSuiteIntegration: {
        moduleId: 'veklom-diode-gateway',
        moduleNumber: 5,
        compatibleWith: ['veklom-activecore-complete', 'veklom-rc1-capability-os'],
        role: 'Unidirectional 1,460B Optical/BSD Egress & Governed MCP Gateway',
      },
      metering,
      aiProvider: getAiProviderStatus(),
      egressAllowlist: bds.listEgressTargets(),
      connectors: connectors.getStatus(),
      fecCapabilities: ['reed_solomon_gf256', 'raptorq_rateless_fountain'],
    });
  });

  app.get('/api/v4/egress/targets', (_req, res) => {
    res.json({ targets: bds.listEgressTargets() });
  });

  app.post('/api/v4/egress/targets', (req, res) => {
    const session = enforceRbac(req, res, ['admin']);
    if (session === 'DENIED') return;
    try {
      const current = bds.listEgressTargets();
      if (current.length >= metering.maxEgressTargets) {
        return res.status(402).json({
          error: `TIER_CAPACITY_REACHED: Tier "${metering.tier}" allows up to ${metering.maxEgressTargets} allowlisted egress targets (telemetry ingestion remains unlimited and tax-free).`,
        });
      }
      const target = bds.addEgressTarget({
        label: String(req.body?.label ?? ''),
        protocol: (req.body?.protocol ?? 'tcp') as 'tcp' | 'tls' | 'udp' | 'webhook',
        host: String(req.body?.host ?? ''),
        port: Number(req.body?.port ?? 9460),
        url: req.body?.url ? String(req.body.url) : null,
        createdBy: session?.user.username ?? 'admin',
      });
      security.appendAudit({
        actor: session?.user.username ?? 'admin',
        role: session?.user.role ?? 'admin',
        category: 'bsd_tcp',
        severity: 'warning',
        action: 'EGRESS_ALLOWLIST_ADDED',
        outcome: 'SUCCESS',
        details: { ...target },
      });
      res.json({ target, targets: bds.listEgressTargets() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.delete('/api/v4/egress/targets/:id', (req, res) => {
    const session = enforceRbac(req, res, ['admin']);
    if (session === 'DENIED') return;
    const removed = bds.removeEgressTarget(req.params.id);
    if (!removed) return res.status(404).json({ error: 'Egress target not found.' });
    security.appendAudit({
      actor: session?.user.username ?? 'admin',
      role: session?.user.role ?? 'admin',
      category: 'bsd_tcp',
      severity: 'warning',
      action: 'EGRESS_ALLOWLIST_REMOVED',
      outcome: 'SUCCESS',
      details: { targetId: req.params.id },
    });
    res.json({ removed: true, targets: bds.listEgressTargets() });
  });

  app.post('/api/v4/telemetry/peer-heartbeat', (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    try {
      telemetry.registerPeerHeartbeat({
        nodeId: String(req.body?.nodeId ?? '').trim() || 'peer-unknown',
        role: req.body?.role ?? 'optical-ingress',
        cpuPct: Number(req.body?.cpuPct ?? 0),
        bufferSaturationPct: Number(req.body?.bufferSaturationPct ?? 0),
        latencyUs: Number(req.body?.latencyUs ?? 0),
        threadsAllocated: Number(req.body?.threadsAllocated ?? 1),
        status: req.body?.status ?? 'nominal',
      });
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/v4/bootstrap', (req, res) => {
    const session = getSession(req);
    res.json({
      apiVersion: '4.0.0',
      cliVersion: '3.0.0',
      vchip: vchip.getStatus(),
      virtualDb: virtualDb.getSnapshot(),
      packets: bds.listPackets(),
      streams: bds.listStreams(),
      transmissions: bds.listTransmissions(),
      bsdSink: bds.getSinkInfo(),
      telemetry: telemetry.getSnapshot(),
      alertTriggers: alertTriggers.getSnapshot(),
      aiRouter: aiRouter.getSnapshot(),
      threatHunter: {
        config: threatHunter.getConfig(),
        assessments: threatHunter.getAssessments(),
      },
      falsifier: latestFalsifierReport,
      graphqlSdl: GRAPHQL_SDL,
      mcpTools: MCP_TOOLS,
      security: {
        adminClaimed: security.isAdminClaimed(),
        authenticatedUser: session?.user ?? null,
        users: security.listUsers(),
        vaultItems: security.listVaultItems(),
        loggingConfig: security.getLoggingConfig(),
        auditChain: security.verifyAuditChain(),
        auditLog: security.getAuditLog().slice(0, 60),
      },
    });
  });

  app.get('/api/v4/telemetry/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const snap = telemetry.getSnapshot();
    res.write(
      `data: ${JSON.stringify({
        sample: snap.latest,
        vchip: vchip.getStatus(),
        sink: bds.getSinkInfo(),
        scalingHistory: snap.scalingHistory.slice(0, 8),
        threatCount: threatHunter.getAssessments().filter((a) => a.classification !== 'NOMINAL').length,
        alertTriggers: alertTriggers.getSnapshot(),
      })}\n\n`
    );

    sseClients.add(res);
    req.on('close', () => {
      sseClients.delete(res);
    });
  });

  app.post('/api/v4/telemetry/policy', (req, res) => {
    try {
      const updated = telemetry.updatePolicy(req.body ?? {});
      const session = getSession(req);
      security.appendAudit({
        actor: session?.user.username ?? 'operator-console',
        role: session?.user.role ?? 'operator',
        category: 'scaling',
        severity: 'info',
        action: 'SCALING_POLICY_UPDATED',
        outcome: 'SUCCESS',
        details: { ...updated },
      });
      res.json({ policy: updated, telemetry: telemetry.getSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/telemetry/burst', async (req, res) => {
    try {
      const count = Math.max(1, Math.min(24, Number(req.body?.count ?? 12)));
      const streamId = String(req.body?.streamId ?? `stream_burst_${Date.now().toString(36).slice(-4)}`);
      if (vchip.isEstopLatched()) {
        return res.status(423).json({ error: 'V-Chip ESTOP is latched. Re-key enclave before running optical burst.' });
      }
      const emittedIds: string[] = [];
      for (let i = 1; i <= count; i++) {
        const epoch = vchip.advanceEpoch();
        const payload = new TextEncoder().encode(
          canonicalizeJson({
            burstIndex: i,
            burstTotal: count,
            streamId,
            ts: Date.now(),
            nonce: crypto.randomBytes(4).toString('hex'),
          })
        );
        const raw = build1460BytePacket(
          { type: PacketType.STATE_DIFF, sequence: i, totalPackets: count, epoch },
          payload,
          (r) => vchip.signBytes(r)
        );
        const pkt = bds.ingestRaw1460Packet({
          streamId,
          rawPacket: raw,
          vchip,
          virtualDb,
          threatHunter,
          telemetry,
          security,
          alertTriggers,
          actor: 'burst-load-generator',
        });
        emittedIds.push(pkt.id);
      }
      // Transmit the last frame of the burst over BSD TCP to prove live socket throughput
      const lastTx = await bds.transmitPacketOverBsdTcp({
        packetId: emittedIds[emittedIds.length - 1],
        vchip,
        telemetry,
        security,
        actor: 'burst-load-generator',
      });
      res.json({
        emittedCount: emittedIds.length,
        streamId,
        lastTransmission: lastTx,
        telemetry: telemetry.getSnapshot(),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // ── 3. Optical 1,460-Byte Frame Emission, Anomaly Injection & Inspection ──
  app.post('/api/v4/optical/emit', async (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    try {
      const streamId = String(req.body?.streamId ?? 'stream_alpha_01').trim() || 'stream_alpha_01';
      const packetType = Number(req.body?.packetType ?? PacketType.STATE_DIFF);
      const sequence = Math.max(1, Number(req.body?.sequence ?? bds.listPackets().length + 1));
      const totalPackets = Math.max(sequence, Number(req.body?.totalPackets ?? sequence));
      const rawPayloadInput = req.body?.payload ?? { event: 'OPTICAL_FRAME', timestamp: new Date().toISOString() };
      const payloadStr =
        typeof rawPayloadInput === 'string' ? rawPayloadInput : canonicalizeJson(rawPayloadInput);
      const payloadBytes = new TextEncoder().encode(payloadStr);

      const epoch = vchip.advanceEpoch();
      const rawPacket = build1460BytePacket(
        { type: packetType, sequence, totalPackets, epoch },
        payloadBytes,
        (signable) => vchip.signBytes(signable)
      );

      const indexed = bds.ingestRaw1460Packet({
        streamId,
        rawPacket,
        vchip,
        virtualDb,
        threatHunter,
        telemetry,
        security,
        alertTriggers,
        actor: session?.user.username ?? 'optical-emitter',
      });
      metering.packetsIngestedTotal += 1;
      metering.updatedAt = new Date().toISOString();
      stateStore.saveMetering(metering);

      const qrDataUrl = await QRCode.toDataURL(
        `VKLM1:${indexed.id}:${indexed.microQrPointerHex}:${indexed.parsed.crc32cStored.toString(16)}`,
        { errorCorrectionLevel: 'L', margin: 1, width: 220 }
      );

      res.json({
        packet: indexed,
        qrDataUrl,
        byteOffsets: inspectByteOffsets(rawPacket),
        vchip: vchip.getStatus(),
        virtualDb: virtualDb.getSnapshot(),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/optical/inject-anomaly', async (req, res) => {
    try {
      const mode = String(req.body?.mode ?? 'replay') as
        | 'replay'
        | 'signature_collision'
        | 'tamper_bit'
        | 'entropy_spike';
      let streamId = String(req.body?.streamId ?? 'stream_alpha_01');
      const existing = bds.listPackets();
      const donor = existing.find((p) => p.threatAssessment.classification === 'NOMINAL') ?? existing[0];
      let rawPacket: Uint8Array;

      if (mode === 'signature_collision' && donor) {
        // Take a genuine signed packet, mutate payload & recompute CRC-32C while keeping prior Ed25519 signature intact
        streamId = donor.streamId;
        const donorRaw = bds.getRawPacket(donor.id)!;
        rawPacket = new Uint8Array(donorRaw);
        const mutatedPayload = new TextEncoder().encode(
          canonicalizeJson({ injected: 'COLLISION_PROBE', ts: Date.now() })
        );
        rawPacket.fill(0, 20, 1396);
        rawPacket.set(mutatedPayload, 20);
        const view = new DataView(rawPacket.buffer, rawPacket.byteOffset, rawPacket.byteLength);
        view.setUint16(10, mutatedPayload.length, false);
        const recomputedCrc = computeFrameCrc32c(rawPacket);
        view.setUint32(16, recomputedCrc, false);
      } else if (mode === 'replay' && donor) {
        // Replay an already-ingested valid frame with stale monotonic epoch CR1 on its original stream
        streamId = donor.streamId;
        const donorRaw = bds.getRawPacket(donor.id)!;
        rawPacket = new Uint8Array(donorRaw);
      } else if (mode === 'entropy_spike') {
        // High-entropy 1,280-byte cryptographic random payload (~7.8+ bits/byte) signed validly
        if (vchip.isEstopLatched()) {
          return res.status(423).json({ error: 'V-Chip ESTOP is already latched. Re-key enclave first.' });
        }
        const highEntropyBytes = new Uint8Array(crypto.randomBytes(1280));
        const epoch = vchip.advanceEpoch();
        rawPacket = build1460BytePacket(
          { type: PacketType.C2_POLICY, sequence: 99, totalPackets: 99, epoch },
          highEntropyBytes,
          (r) => vchip.signBytes(r)
        );
      } else {
        // 1-bit tamper on a fresh signed frame
        if (vchip.isEstopLatched()) {
          return res.status(423).json({ error: 'V-Chip ESTOP is already latched. Re-key enclave first.' });
        }
        const epoch = vchip.advanceEpoch();
        const payload = new TextEncoder().encode(canonicalizeJson({ probe: 'TAMPER_TEST', ts: Date.now() }));
        rawPacket = build1460BytePacket(
          { type: PacketType.SPEND_AUTH, sequence: 77, totalPackets: 77, epoch },
          payload,
          (r) => vchip.signBytes(r)
        );
        rawPacket[28] ^= 0x01; // Flip single bit in payload
      }

      const indexed = bds.ingestRaw1460Packet({
        streamId,
        rawPacket,
        vchip,
        virtualDb,
        threatHunter,
        telemetry,
        security,
        alertTriggers,
        actor: 'adversarial-probe',
      });

      res.json({
        mode,
        packet: indexed,
        threatAssessment: indexed.threatAssessment,
        vchip: vchip.getStatus(),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/v4/optical/packet/:id/inspect', async (req, res) => {
    const packet = bds.getPacket(req.params.id);
    const raw = bds.getRawPacket(req.params.id);
    if (!packet || !raw) {
      return res.status(404).json({ error: 'Packet not found' });
    }
    const byteOffsets = inspectByteOffsets(raw);
    const qrModel2DataUrl = await QRCode.toDataURL(
      `VKLM1|${packet.id}|E${packet.parsed.epoch}|S${packet.parsed.sequence}/${packet.parsed.totalPackets}|CRC:${packet.parsed.crc32cStored.toString(16)}|SIG:${packet.parsed.signatureHex.slice(0, 32)}`,
      { errorCorrectionLevel: 'L', margin: 1, width: 220 }
    );
    const qrMicroPointerDataUrl = await QRCode.toDataURL(packet.microQrPointerHex.toUpperCase(), {
      errorCorrectionLevel: 'M',
      margin: 1,
      width: 220,
    });

    const recordKey = `${packet.streamId}/seq_${String(packet.parsed.sequence).padStart(4, '0')}`;
    const merkleProof = virtualDb.generateMerkleProof(recordKey);

    // Format first 128 bytes + last 64 bytes as classic hex/ASCII dump
    const headHex = Buffer.from(raw.subarray(0, 96)).toString('hex');
    const tailSigHex = Buffer.from(raw.subarray(1396, PACKET_SIZE)).toString('hex');

    res.json({
      packet,
      byteOffsets,
      qrModel2DataUrl,
      qrMicroPointerDataUrl,
      merkleProof,
      headHex,
      tailSigHex,
    });
  });

  // ── 4. Real OS BSD Socket Bridge (TCP / TLS / One-Way UDP) ─────────────────
  app.post('/api/v4/bsd/transmit', async (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    try {
      const packetId = String(req.body?.packetId ?? '');
      if (!packetId) return res.status(400).json({ error: 'packetId is required' });
      const protocol = req.body?.protocol === 'tls' || req.body?.protocol === 'udp' ? req.body.protocol : 'tcp';
      const record = await bds.transmitPacketOverBsdTcp({
        packetId,
        protocol,
        targetHost: req.body?.targetHost ? String(req.body.targetHost) : undefined,
        targetPort: req.body?.targetPort ? Number(req.body.targetPort) : undefined,
        vchip,
        telemetry,
        security,
        actor: session?.user.username ?? 'bsd-bridge-operator',
      });
      metering.egressTransmissionsTotal += 1;
      metering.updatedAt = new Date().toISOString();
      stateStore.saveMetering(metering);
      res.json({ transmission: record, bsdSink: bds.getSinkInfo() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // ── 5. VirtualDB CoW Overlay & Law 0 Reference Monitor ─────────────────────
  app.post('/api/v4/virtualdb/stage', (req, res) => {
    try {
      const key = String(req.body?.key ?? '').trim();
      const op = String(req.body?.op ?? 'upsert');
      if (!key) return res.status(400).json({ error: 'Record key is required' });
      if (op === 'delete') {
        virtualDb.stageDelete(key);
      } else {
        const value = (req.body?.value && typeof req.body.value === 'object')
          ? (req.body.value as Record<string, unknown>)
          : { value: String(req.body?.value ?? '') };
        virtualDb.stageUpsert(key, value, vchip.getCurrentEpoch(), 'manual_stage');
      }
      security.appendAudit({
        actor: getSession(req)?.user.username ?? 'virtualdb-sandbox',
        role: getSession(req)?.user.role ?? 'operator',
        category: 'virtualdb',
        severity: 'info',
        action: op === 'delete' ? 'VDB_STAGE_TOMBSTONE' : 'VDB_STAGE_UPSERT',
        outcome: 'SUCCESS',
        details: { key, physicalDiskBytesMutated: 0 },
      });
      res.json({ virtualDb: virtualDb.getSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/virtualdb/rollback', (req, res) => {
    const result = virtualDb.rollback();
    security.appendAudit({
      actor: getSession(req)?.user.username ?? 'virtualdb-sandbox',
      role: getSession(req)?.user.role ?? 'operator',
      category: 'virtualdb',
      severity: 'info',
      action: 'VDB_O1_ROLLBACK',
      outcome: 'SUCCESS',
      details: { ...result },
    });
    res.json({ rollback: result, virtualDb: virtualDb.getSnapshot() });
  });

  app.post('/api/v4/virtualdb/commit', (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    const lease = (req.body?.lease ?? null) as CapabilityLease | null;
    const result = virtualDb.commitWithLease(lease, vchip);
    security.appendAudit({
      actor: getSession(req)?.user.username ?? 'law0-monitor',
      role: getSession(req)?.user.role ?? 'operator',
      category: 'virtualdb',
      severity: result.allowed ? 'info' : 'warning',
      action: result.allowed ? 'LAW0_COMMIT_VERIFIED' : `LAW0_${result.code}`,
      outcome: result.allowed ? 'SUCCESS' : 'DENIED',
      details: {
        code: result.code,
        burnedEpoch: result.burnedEpoch,
        latencyUs: result.latencyUs,
        physicalDiskBytesMutated: result.physicalDiskBytesMutated,
      },
    });
    res.status(result.allowed ? 200 : 403).json({
      commit: result,
      virtualDb: virtualDb.getSnapshot(),
    });
  });

  app.get('/api/v4/virtualdb/proof', (req, res) => {
    const key = String(req.query.key ?? '');
    if (!key) return res.status(400).json({ error: 'key query param is required' });
    const proof = virtualDb.generateMerkleProof(key);
    if (!proof) return res.status(404).json({ error: `Key "${key}" not found in projected VirtualDB state.` });
    res.json({ proof });
  });

  // ── 6. V-Chip Enclave Controls ─────────────────────────────────────────────
  app.post('/api/v4/vchip/lease', (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    try {
      const scope = String(req.body?.scope ?? 'vdb:commit');
      const targetKey = String(req.body?.targetKey ?? '*');
      const lease = vchip.mintCapabilityLease(scope, targetKey);
      security.appendAudit({
        actor: getSession(req)?.user.username ?? 'vchip-operator',
        role: getSession(req)?.user.role ?? 'operator',
        category: 'virtualdb',
        severity: 'info',
        action: 'VCHIP_CAPABILITY_LEASE_MINTED',
        outcome: 'SUCCESS',
        details: { leaseId: lease.leaseId, epoch: lease.epoch, scope },
      });
      res.json({ lease, vchip: vchip.getStatus() });
    } catch (err) {
      res.status(423).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/vchip/estop', (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    const reason = String(req.body?.reason ?? 'Operator tripped Physical Master ESTOP circuit breaker');
    const status = vchip.triggerEstop(reason);
    security.appendAudit({
      actor: getSession(req)?.user.username ?? 'estop-hardware-line',
      role: getSession(req)?.user.role ?? 'operator',
      category: 'threat_hunt',
      severity: 'critical',
      action: 'HARDWARE_MASTER_ESTOP',
      outcome: 'ESTOP_TRIGGERED',
      details: { reason, zeroizeLatencyUs: status.estopZeroizeLatencyUs },
    });
    res.json({ vchip: status });
  });

  app.post('/api/v4/vchip/rekey', (req, res) => {
    const session = getSession(req);
    if (security.isAdminClaimed() && (!session || session.user.role !== 'admin')) {
      return res.status(403).json({
        error: 'RBAC_DENIED: Admin authentication is required to perform a V-Chip Hardware Re-Key Ceremony.',
      });
    }
    const status = vchip.rekeyEnclave();
    security.appendAudit({
      actor: session?.user.username ?? 'hardware-ceremony',
      role: session?.user.role ?? 'admin',
      category: 'auth',
      severity: 'warning',
      action: 'VCHIP_HARDWARE_REKEY',
      outcome: 'SUCCESS',
      details: { newPufFingerprint: status.pufFingerprint, monotonicEpoch: status.monotonicEpoch },
    });
    res.json({ vchip: status });
  });

  // ── 7. Real GraphQL & MCP JSON-RPC 2.0 Engine ──────────────────────────────
  app.post('/api/v4/graphql', async (req, res) => {
    try {
      const query = String(req.body?.query ?? '');
      if (!query.trim()) return res.status(400).json({ error: 'GraphQL query string is required' });
      const report = await executeLiveGraphQl({
        query,
        variables: req.body?.variables,
        bds,
        virtualDb,
        vchip,
        telemetry,
      });
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/v4/mcp/manifest', (_req, res) => {
    res.json({
      protocol: 'Model Context Protocol (JSON-RPC 2.0)',
      serverName: 'vklm-diode-mcpapp',
      version: '4.0.0',
      transport: {
        mtuBytes: 1500,
        mssBytes: PACKET_SIZE,
        fragmentationPct: 0,
        allocatedThreads: telemetry.getAllocatedMcpThreads(),
      },
      tools: MCP_TOOLS,
    });
  });

  app.get('/api/v4/mcp/tools', (_req, res) => {
    res.json({ tools: MCP_TOOLS });
  });

  app.post('/api/v4/mcp/call', async (req, res) => {
    const session = enforceRbac(req, res, ['admin', 'operator']);
    if (session === 'DENIED') return;
    const rpcId = req.body?.id ?? 1;
    const toolName = String(req.body?.params?.name ?? req.body?.tool ?? '');
    const args = (req.body?.params?.arguments ?? req.body?.arguments ?? {}) as Record<string, unknown>;

    try {
      const result = await dispatchMcpToolCall({
        toolName,
        args,
        bds,
        virtualDb,
        vchip,
        threatHunter,
        telemetry,
        security,
      });
      res.json({
        jsonrpc: '2.0',
        id: rpcId,
        result,
      });
    } catch (err) {
      res.status(400).json({
        jsonrpc: '2.0',
        id: rpcId,
        error: { code: -32000, message: (err as Error).message },
      });
    }
  });

  // ── 8. Falsifier, Alert Triggers & Autonomous Threat Hunter Controls ───────
  app.post('/api/v4/falsifier/run', (req, res) => {
    latestFalsifierReport = runDeterministicFalsifier();
    alertTriggers.evaluate(
      {
        falsifierFailedGates: latestFalsifierReport.failedGates,
        sourceLabel: latestFalsifierReport.reportId,
      },
      vchip,
      security
    );
    security.appendAudit({
      actor: getSession(req)?.user.username ?? 'falsifier-engine',
      role: getSession(req)?.user.role ?? 'system',
      category: 'optical',
      severity: latestFalsifierReport.allPassed ? 'info' : 'critical',
      action: 'FALSIFIER_SUITE_EXECUTED',
      outcome: latestFalsifierReport.allPassed ? 'SUCCESS' : 'ALERT',
      details: {
        reportId: latestFalsifierReport.reportId,
        passedGates: latestFalsifierReport.passedGates,
        totalGates: latestFalsifierReport.totalGates,
        reportSha256: latestFalsifierReport.reportSha256,
      },
    });
    res.json({ falsifier: latestFalsifierReport, alertTriggers: alertTriggers.getSnapshot() });
  });

  app.post('/api/v4/alerts/rules', (req, res) => {
    try {
      const rule = alertTriggers.createRule({
        name: String(req.body?.name ?? ''),
        metric: String(req.body?.metric ?? 'ingress_latency_us') as AlertMetricKey,
        threshold: Number(req.body?.threshold ?? 1),
        severity: req.body?.severity === 'warning' ? 'warning' : 'critical',
        action: (req.body?.action ?? 'ELEVATE_ALERT') as AlertAction,
      });
      security.appendAudit({
        actor: getSession(req)?.user.username ?? 'telemetry-operator',
        role: getSession(req)?.user.role ?? 'operator',
        category: 'threat_hunt',
        severity: 'info',
        action: 'ALERT_TRIGGER_RULE_CREATED',
        outcome: 'SUCCESS',
        details: { ...rule },
      });
      res.json({ rule, alertTriggers: alertTriggers.getSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.patch('/api/v4/alerts/rules/:id', (req, res) => {
    try {
      const rule = alertTriggers.updateRule(req.params.id, req.body ?? {});
      security.appendAudit({
        actor: getSession(req)?.user.username ?? 'telemetry-operator',
        role: getSession(req)?.user.role ?? 'operator',
        category: 'threat_hunt',
        severity: 'info',
        action: 'ALERT_TRIGGER_RULE_UPDATED',
        outcome: 'SUCCESS',
        details: { ...rule },
      });
      res.json({ rule, alertTriggers: alertTriggers.getSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/alerts/acknowledge', (req, res) => {
    try {
      const alertId = req.body?.alertId ? String(req.body.alertId) : null;
      if (alertId) {
        alertTriggers.acknowledgeAlert(alertId);
      } else {
        alertTriggers.acknowledgeAll();
      }
      res.json({ alertTriggers: alertTriggers.getSnapshot() });
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/threat-hunter/config', (req, res) => {
    const updated = threatHunter.updateConfig(req.body ?? {});
    security.appendAudit({
      actor: getSession(req)?.user.username ?? 'security-operator',
      role: getSession(req)?.user.role ?? 'operator',
      category: 'threat_hunt',
      severity: 'info',
      action: 'THREAT_HUNTER_CONFIG_UPDATED',
      outcome: 'SUCCESS',
      details: { ...updated },
    });
    res.json({ config: updated });
  });

  // ── 9. Server-Side Gemini 4 Intelligence Routes ────────────────────────────
  app.post('/api/v4/ai/falsify-audit', async (req, res) => {
    try {
      const report = await runGeminiAdversarialAudit({
        falsifierReport: latestFalsifierReport,
        vchipEpoch: vchip.getCurrentEpoch(),
        estopLatched: vchip.isEstopLatched(),
        packetCount: bds.listPackets().length,
        focusPrompt: req.body?.focusPrompt ? String(req.body.focusPrompt) : undefined,
      });
      res.json(report);
    } catch (err) {
      res.status(502).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/ai/compile-graphql', async (req, res) => {
    try {
      const intent = String(req.body?.intent ?? '').trim();
      if (!intent) return res.status(400).json({ error: 'Intent string is required' });
      const compiled = await compileNaturalLanguageToGraphQl(intent);
      const execution = await executeLiveGraphQl({
        query: compiled.graphqlQuery,
        bds,
        virtualDb,
        vchip,
        telemetry,
      });
      res.json({ compiled, execution });
    } catch (err) {
      res.status(502).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/ai/triage-threat', async (req, res) => {
    try {
      const assessmentId = String(req.body?.assessmentId ?? '');
      const target =
        threatHunter.getAssessments().find((a) => a.id === assessmentId) ??
        threatHunter.getAssessments()[0];
      if (!target) return res.status(404).json({ error: 'No threat assessments available to triage.' });
      const triage = await triageThreatWithLightweightModel(target);
      threatHunter.attachAiTriageNote(
        target.id,
        triage.modelUsed,
        `${triage.triageSummary} Action: ${triage.recommendedAction}`
      );
      res.json({ assessmentId: target.id, triage });
    } catch (err) {
      res.status(502).json({ error: (err as Error).message });
    }
  });

  // ── 9b. Advanced AI Intelligence Routing Engine ────────────────────────────
  app.post('/api/v4/ai/router/policy', (req, res) => {
    try {
      const policy = aiRouter.updatePolicy(req.body ?? {});
      security.appendAudit({
        actor: getSession(req)?.user.username ?? 'ai-router-console',
        role: getSession(req)?.user.role ?? 'operator',
        category: 'scaling',
        severity: 'info',
        action: 'AI_ROUTING_POLICY_UPDATED',
        outcome: 'SUCCESS',
        details: { ...policy },
      });
      res.json({ policy, aiRouter: aiRouter.getSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/ai/router/execute', async (req, res) => {
    const workload = String(req.body?.workload ?? 'optical_packet_indexing') as AiWorkloadType;
    const packetId = req.body?.packetId ? String(req.body.packetId) : undefined;
    const lease = (req.body?.lease ?? null) as CapabilityLease | null;

    const latestSample = telemetry.getSnapshot().latest;
    const vdbSnap = virtualDb.getSnapshot();
    const vchipSnap = vchip.getStatus();

    const t0 = performance.now();

    if (workload === 'optical_packet_indexing') {
      const targetPacket =
        (packetId ? bds.getPacket(packetId) : null) ?? bds.listPackets()[0] ?? null;
      if (!targetPacket) {
        return res.status(404).json({ error: 'No indexed 1,460-byte optical packets available.' });
      }
      const isAnomalous =
        !targetPacket.parsed.crc32cValid ||
        !targetPacket.signatureValid ||
        targetPacket.threatAssessment.classification !== 'NOMINAL';

      const route = aiRouter.selectRoute({
        workload,
        anomalyDetected: isAnomalous,
        observedThroughputPps: latestSample.throughputPps,
      });

      const detSummary = `CRC-32C ${targetPacket.parsed.crc32cValid ? 'OK' : 'FAIL'} · Ed25519 ${
        targetPacket.signatureValid ? 'OK' : 'FAIL'
      } · Entropy ${targetPacket.parsed.entropyBitsPerByte.toFixed(2)} b/B · Class ${
        targetPacket.threatAssessment.classification
      }`;

      let aiResult: unknown = null;
      let aiError: string | null = null;
      let liveAiVerdict: string | null = null;

      try {
        if (route.lane === 'DEEP_HIGH_THINKING') {
          const deep = await runDeepLaw0AndStateRootVerification({
            thinkingLevel: route.thinkingLevel === 'HIGH' ? 'HIGH' : 'XHIGH',
            focus: 'merkle_state_root_audit',
            vchipEpoch: vchipSnap.monotonicEpoch,
            estopLatched: vchipSnap.estopLatched,
            enclavePublicKeyHex: vchipSnap.publicKeyHex,
            stateRoot: vdbSnap.stateRoot,
            baseRoot: vdbSnap.baseRoot,
            physicalDiskBytesMutated: vdbSnap.physicalDiskBytesMutated,
            lastBurnedEpoch: vdbSnap.lastBurnedEpoch,
            stagedInserts: vdbSnap.insertsCount,
            stagedUpdates: vdbSnap.updatesCount,
            stagedTombstones: vdbSnap.tombstonesCount,
            leaseSnapshot: lease ? { ...lease } : null,
            deterministicPrecheckSummary: `Escalated anomalous packet ${targetPacket.id}: ${detSummary}`,
          });
          aiResult = deep;
          liveAiVerdict = `[${deep.verdict}] ${deep.assuranceSummary}`;
        } else {
          const fast = await runFastOpticalIndexingPass({
            model: route.model,
            thinkingLevel: route.thinkingLevel === 'LOW' ? 'LOW' : 'MINIMAL',
            packetId: targetPacket.id,
            streamId: targetPacket.streamId,
            epoch: targetPacket.parsed.epoch,
            sequence: targetPacket.parsed.sequence,
            totalPackets: targetPacket.parsed.totalPackets,
            packetTypeLabel: targetPacket.parsed.packetTypeLabel,
            entropyBitsPerByte: targetPacket.parsed.entropyBitsPerByte,
            crc32cValid: targetPacket.parsed.crc32cValid,
            signatureValid: targetPacket.signatureValid,
            payloadText: targetPacket.parsed.payloadText,
          });
          aiResult = fast;
          liveAiVerdict = `${fast.summary} [Tags: ${fast.indexTags.join(', ')}]`;
        }
      } catch (err) {
        aiError = (err as Error).message;
      }

      const elapsedMs = performance.now() - t0;
      const decision = aiRouter.recordDecision({
        workload,
        subjectId: targetPacket.id,
        lane: route.lane,
        model: route.model,
        thinkingLevel: route.thinkingLevel,
        escalatedFromFastPath: route.escalatedFromFastPath,
        rationale: route.rationale,
        deterministicPrecheckPassed: !isAnomalous,
        deterministicSummary: detSummary,
        liveAiExecuted: aiError === null,
        liveAiVerdict,
        liveAiError: aiError,
        latencyMs: elapsedMs,
        budgetMs: route.estimatedBudgetMs,
      });

      security.appendAudit({
        actor: getSession(req)?.user.username ?? 'ai-router',
        role: getSession(req)?.user.role ?? 'system',
        category: 'optical',
        severity: route.escalatedFromFastPath ? 'warning' : 'info',
        action: `AI_ROUTE_${route.lane}`,
        outcome: aiError ? 'ALERT' : 'SUCCESS',
        details: {
          decisionId: decision.id,
          workload,
          subjectId: targetPacket.id,
          model: route.model,
          thinkingLevel: route.thinkingLevel,
          escalatedFromFastPath: route.escalatedFromFastPath,
          latencyMs: decision.latencyMs,
        },
      });

      return res.json({ route, decision, aiResult, aiError, aiRouter: aiRouter.getSnapshot() });
    }

    // High-thinking verification pass: Law 0 CapabilityLease OR Merkle State Root Integrity Audit
    const focus: 'law0_capability_lease_verify' | 'merkle_state_root_audit' =
      workload === 'merkle_state_root_audit' ? 'merkle_state_root_audit' : 'law0_capability_lease_verify';

    const route = aiRouter.selectRoute({
      workload: focus,
      observedThroughputPps: latestSample.throughputPps,
      hasUnburnedLease: Boolean(lease),
    });

    let detPassed = false;
    let detSummary = '';
    if (focus === 'law0_capability_lease_verify') {
      if (!lease) {
        detPassed = false;
        detSummary = `Law 0 fail-closed verified: no CapabilityLease attached (last burned epoch #${vdbSnap.lastBurnedEpoch}, ESTOP ${
          vchipSnap.estopLatched ? 'LATCHED' : 'CLEAR'
        }).`;
      } else {
        const sigValid = vchip.verifyCapabilityLease(lease);
        const epochFresh = lease.epoch > vdbSnap.lastBurnedEpoch && !vdbSnap.burnedLeaseIds.includes(lease.leaseId);
        detPassed = sigValid && epochFresh && !vchipSnap.estopLatched;
        detSummary = `Lease ${lease.leaseId} · Ed25519 ${sigValid ? 'VALID' : 'INVALID'} · Monotonic Epoch #${
          lease.epoch
        } > #${vdbSnap.lastBurnedEpoch} (${epochFresh ? 'FRESH' : 'REPLAY_DENY'}) · ESTOP ${
          vchipSnap.estopLatched ? 'LATCHED' : 'CLEAR'
        }.`;
      }
    } else {
      const firstKey = vdbSnap.records[0]?.key ?? '';
      const proof = firstKey ? virtualDb.generateMerkleProof(firstKey) : null;
      detPassed = Boolean(proof?.verified) && vdbSnap.physicalDiskBytesMutated === 0;
      detSummary = `StateRoot ${vdbSnap.stateRoot.slice(0, 16)}… · BaseRoot ${vdbSnap.baseRoot.slice(
        0,
        16
      )}… · Disk Mutation ${vdbSnap.physicalDiskBytesMutated} B · Sample Proof (${firstKey}): ${
        proof?.verified ? 'VERIFIED' : 'MISSING'
      }.`;
    }

    let aiResult: unknown = null;
    let aiError: string | null = null;
    let liveAiVerdict: string | null = null;

    try {
      const deep = await runDeepLaw0AndStateRootVerification({
        thinkingLevel: route.thinkingLevel === 'HIGH' ? 'HIGH' : 'XHIGH',
        focus,
        vchipEpoch: vchipSnap.monotonicEpoch,
        estopLatched: vchipSnap.estopLatched,
        enclavePublicKeyHex: vchipSnap.publicKeyHex,
        stateRoot: vdbSnap.stateRoot,
        baseRoot: vdbSnap.baseRoot,
        physicalDiskBytesMutated: vdbSnap.physicalDiskBytesMutated,
        lastBurnedEpoch: vdbSnap.lastBurnedEpoch,
        stagedInserts: vdbSnap.insertsCount,
        stagedUpdates: vdbSnap.updatesCount,
        stagedTombstones: vdbSnap.tombstonesCount,
        leaseSnapshot: lease ? { ...lease } : null,
        deterministicPrecheckSummary: detSummary,
      });
      aiResult = deep;
      liveAiVerdict = `[${deep.verdict}] ${deep.assuranceSummary}`;
    } catch (err) {
      aiError = (err as Error).message;
    }

    const elapsedMs = performance.now() - t0;
    const decision = aiRouter.recordDecision({
      workload: focus,
      subjectId: focus === 'law0_capability_lease_verify' ? lease?.leaseId ?? 'NO_LEASE_FAIL_CLOSED' : vdbSnap.stateRoot.slice(0, 16),
      lane: route.lane,
      model: route.model,
      thinkingLevel: route.thinkingLevel,
      escalatedFromFastPath: route.escalatedFromFastPath,
      rationale: route.rationale,
      deterministicPrecheckPassed: detPassed,
      deterministicSummary: detSummary,
      liveAiExecuted: aiError === null,
      liveAiVerdict,
      liveAiError: aiError,
      latencyMs: elapsedMs,
      budgetMs: route.estimatedBudgetMs,
    });

    security.appendAudit({
      actor: getSession(req)?.user.username ?? 'ai-router',
      role: getSession(req)?.user.role ?? 'system',
      category: 'virtualdb',
      severity: detPassed ? 'info' : 'warning',
      action: `AI_ROUTE_${focus.toUpperCase()}`,
      outcome: aiError ? 'ALERT' : 'SUCCESS',
      details: {
        decisionId: decision.id,
        lane: route.lane,
        model: route.model,
        thinkingLevel: route.thinkingLevel,
        deterministicPrecheckPassed: detPassed,
        latencyMs: decision.latencyMs,
      },
    });

    res.json({ route, decision, aiResult, aiError, aiRouter: aiRouter.getSnapshot() });
  });

  // ── 10. Security, Auth, RBAC, TOTP MFA, AES-256-GCM Vault & Audit Log ─────
  app.post('/api/v4/auth/claim-admin', (req, res) => {
    try {
      const { username, password } = req.body ?? {};
      const session = security.claimInitialAdmin(String(username ?? ''), String(password ?? ''));
      res.json({ session });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/auth/login', (req, res) => {
    try {
      const { username, password, totpCode } = req.body ?? {};
      const session = security.login(
        String(username ?? ''),
        String(password ?? ''),
        totpCode ? String(totpCode) : undefined
      );
      res.json({ session });
    } catch (err) {
      res.status(401).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/auth/logout', (req, res) => {
    const auth = req.headers.authorization;
    if (auth?.startsWith('Bearer ')) {
      security.logout(auth.slice(7).trim());
    }
    res.json({ ok: true });
  });

  app.post('/api/v4/auth/users', (req, res) => {
    const session = getSession(req);
    if (!session) return res.status(401).json({ error: 'Authentication required' });
    try {
      const { username, password, role } = req.body ?? {};
      const validRole: UserRole =
        role === 'admin' || role === 'operator' || role === 'auditor' ? role : 'operator';
      const user = security.createUser(session.user, String(username ?? ''), String(password ?? ''), validRole);
      res.json({ user, users: security.listUsers() });
    } catch (err) {
      res.status(403).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/auth/mfa/begin', async (req, res) => {
    const session = getSession(req);
    if (!session) return res.status(401).json({ error: 'Sign in first to enroll TOTP MFA.' });
    try {
      const enroll = security.beginMfaEnrollment(session.user.username);
      const qrDataUrl = await QRCode.toDataURL(enroll.otpauthUri, { margin: 1, width: 220 });
      res.json({ ...enroll, qrDataUrl });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/v4/auth/mfa/confirm', (req, res) => {
    const session = getSession(req);
    if (!session) return res.status(401).json({ error: 'Sign in required' });
    try {
      const verified = security.confirmMfaEnrollment(session.user.username, String(req.body?.code ?? ''));
      if (!verified) return res.status(400).json({ error: 'Invalid 6-digit TOTP code' });
      res.json({ mfaEnabled: true });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/v4/vault', (req, res) => {
    res.json({ items: security.listVaultItems() });
  });

  app.post('/api/v4/vault', (req, res) => {
    const session = getSession(req);
    if (!session) {
      return res.status(401).json({ error: 'Admin or Operator sign-in required to encrypt OAuth2 credentials.' });
    }
    try {
      const { label, provider, clientId, clientSecret, scopes } = req.body ?? {};
      if (!label || !provider || !clientId || !clientSecret) {
        return res.status(400).json({ error: 'label, provider, clientId, and clientSecret are required' });
      }
      const item = security.storeOAuthCredential(session.user, {
        label: String(label),
        provider: String(provider),
        clientId: String(clientId),
        clientSecret: String(clientSecret),
        scopes: Array.isArray(scopes) ? scopes.map(String) : String(scopes ?? 'read:diode').split(',').map((s) => s.trim()).filter(Boolean),
      });
      res.json({ item, items: security.listVaultItems() });
    } catch (err) {
      res.status(403).json({ error: (err as Error).message });
    }
  });

  app.get('/api/v4/audit', (req, res) => {
    const entries = security.getAuditLog({
      category: req.query.category ? String(req.query.category) : undefined,
      severity: req.query.severity ? String(req.query.severity) : undefined,
      search: req.query.search ? String(req.query.search) : undefined,
    });
    res.json({
      chain: security.verifyAuditChain(),
      loggingConfig: security.getLoggingConfig(),
      entries,
    });
  });

  app.post('/api/v4/audit/config', (req, res) => {
    const session = getSession(req);
    if (!session) return res.status(401).json({ error: 'Admin authentication required to update logging settings.' });
    try {
      const config = security.updateLoggingConfig(session.user, req.body ?? {});
      res.json({ loggingConfig: config });
    } catch (err) {
      res.status(403).json({ error: (err as Error).message });
    }
  });

  // ── 11. Reproducible Compliance & Lifecycle Downloads ──────────────────────
  app.get('/api/v4/compliance/report', (req, res) => {
    const format = String(req.query.format ?? 'json').toLowerCase();
    const filter = {
      category: req.query.category && req.query.category !== 'all' ? String(req.query.category) : undefined,
      severity: req.query.severity && req.query.severity !== 'all' ? String(req.query.severity) : undefined,
    };

    if (format === 'csv') {
      const csv = security.exportAuditCsv(filter);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="vklm-compliance-audit.csv"');
      return res.send(csv);
    }

    if (format === 'ndjson') {
      const ndjson = security.exportAuditNdjson(filter);
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="vklm-compliance-siem.ndjson"');
      return res.send(ndjson);
    }

    const aiProvider = getAiProviderStatus();
    const auditChainVerification = security.verifyAuditChain();
    const vchipStatus = vchip.getStatus();
    const vdbSnap = virtualDb.getSnapshot();
    const controlAssertions = buildComplianceControlAssertions({
      vchip: vchipStatus,
      auditChainIntact: auditChainVerification.intact,
      falsifierAllPassed: latestFalsifierReport.allPassed,
      physicalDiskBytesMutated: vdbSnap.physicalDiskBytesMutated,
      airGapSafeAi: aiProvider.airGapSafe,
      requireAuthEnabled: REQUIRE_AUTH || security.isAdminClaimed(),
      allowlistedEgressCount: bds.listEgressTargets().length,
    });

    const signedBundle = signComplianceBundle(
      {
        schemaVersion: 'vklm-compliance-v4.1',
        exportedAt: new Date().toISOString(),
        filterScope: filter,
        commercialPackage: {
          productName: 'Veklom Diode Gateway (vklm-diode-os)',
          sovereignSuiteModule: 'Enterprise Air-Gap Egress Add-On for Skies & ActiveCore (Module #5)',
          tier: metering.tier,
          siteName: metering.siteName,
          deploymentMode: metering.deploymentMode,
          telemetryTaxFree: true,
          metering,
        },
        aiProviderPosture: {
          mode: aiProvider.mode,
          airGapSafe: aiProvider.airGapSafe,
          defaultModel: aiProvider.defaultModel,
        },
        controlAssertions,
        auditChainVerification,
        vchipEnclave: vchipStatus,
        virtualDbSummary: {
          stateRoot: vdbSnap.stateRoot,
          baseRoot: vdbSnap.baseRoot,
          physicalDiskBytesMutated: vdbSnap.physicalDiskBytesMutated,
          lastBurnedEpoch: vdbSnap.lastBurnedEpoch,
        },
        falsifierReport: latestFalsifierReport,
        alertTriggers: alertTriggers.getSnapshot(),
        aiRouterStats: aiRouter.getStats(),
        telemetrySummary: {
          hostCpus: telemetry.getSnapshot().hostCpus,
          platform: telemetry.getSnapshot().platform,
          latest: telemetry.getSnapshot().latest,
          scalingHistory: telemetry.getSnapshot().scalingHistory,
        },
        threatAssessments: threatHunter.getAssessments(),
        auditEvents: security.getAuditLog(filter),
      },
      vchip.isEstopLatched() ? undefined : (msg) => vchip.signBytes(msg)
    );

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="vklm-compliance-report.json"');
    res.send(JSON.stringify(signedBundle, null, 2));
  });

  app.get('/api/v4/openapi.json', (req, res) => {
    const proto = req.headers['x-forwarded-proto'] || req.protocol;
    const host = req.headers['x-forwarded-host'] || req.get('host');
    const spec = buildOpenApiV4Spec(`${proto}://${host}`);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="vklm-api-v4-openapi.json"');
    res.send(JSON.stringify(spec, null, 2));
  });

  app.get('/api/v4/downloads/cli-v3', (req, res) => {
    const proto = req.headers['x-forwarded-proto'] || req.protocol;
    const host = req.headers['x-forwarded-host'] || req.get('host');
    const script = buildCliV3Script(`${proto}://${host}`);
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="vklm-cli-v3.mjs"');
    res.send(script);
  });

  app.get('/api/v4/downloads/build-kit', (_req, res) => {
    const kit = buildCrossPlatformPackagingKit();
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="vklm-cross-platform-exe-kit.json"');
    res.send(JSON.stringify(kit, null, 2));
  });

  // ── 12. Vite Dev Middleware / Production Static Assets ─────────────────────
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[VKLM Diode OS] API v4 + Vite listening on http://0.0.0.0:${PORT}`);
    console.log(`[VKLM Diode OS] Local BSD TCP Sink active on 127.0.0.1:${bds.getSinkInfo().port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start VKLM Diode OS server:', err);
  process.exit(1);
});
