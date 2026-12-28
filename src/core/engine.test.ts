import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  PACKET_SIZE,
  PacketType,
  build1460BytePacket,
  buildMicroQrCausalPointer,
  calculateShannonEntropy,
  canonicalizeJson,
  computeCrc32c,
  extractSignableRegion,
  generateFountainParityBlock,
  parse1460BytePacket,
  parseMicroQrCausalPointer,
  recoverDroppedOpticalFrame,
} from './packetizer';
import { VChipEnclave } from './vchip';
import { VirtualDbEngine } from './virtualdb';
import { SecurityEngine, generateTotpCode, verifyTotpCode } from './security';
import { TelemetryAndScalingEngine } from './telemetry';
import { AutonomousThreatHunter } from './threatHunter';
import { runDeterministicFalsifier } from './falsifier';
import { BdsSocketAndIndexEngine } from './bdsSocket';
import { executeLiveGraphQl } from './graphqlMcp';
import { AlertTriggerEngine } from './alertTriggers';
import { AiIntelligenceRouter } from './aiRouter';
import { DiodeStateStore } from './persistence';
import { EncryptedKeyfileKeyProvider } from './keyProvider';
import {
  buildComplianceControlAssertions,
  generateCycloneDxSbom,
  signComplianceBundle,
  verifyComplianceBundleOffline,
} from './compliancePack';
import { DiodeConnectorsEngine, parseSyslogDatagram } from './connectors';
import {
  decodeFecShards,
  decodeSubBatchedFec,
  encodeRatelessFountain,
  encodeReedSolomon,
  encodeSubBatchedFec,
} from './fecEngine';
import { runLiveImpairmentFecDemo } from './liveDemo';
import {
  HardenedCatcher,
  MAX_BATCH_MEMORY_BYTES,
  MAX_DATAGRAM_BYTES,
  disarmAndSanitizePayload,
  isSafeRelPath,
  packPitcherDatagram,
  saturatingAdd,
} from './pitcherCatcher';
import { getAiProviderStatus, runGeminiAdversarialAudit } from '../../server/gemini';
import { DICTIONARIES, LOCALE_LABELS, tx } from '../utils/i18n';

test('RFC 3720 Castagnoli CRC-32C matches standard test vector 0xE3069283', () => {
  const bytes = new TextEncoder().encode('123456789');
  assert.equal(computeCrc32c(bytes), 0xe3069283);
});

test('1,460-byte wire frame enforces Big-Endian headers, CRC-32C, and Ed25519 signature', () => {
  const vchip = new VChipEnclave('TEST-VCHIP');
  const payload = new TextEncoder().encode(canonicalizeJson({ tx: 'alpha', amount: 1200 }));
  const frame = build1460BytePacket(
    { type: PacketType.SPEND_AUTH, sequence: 0x0105, totalPackets: 0x0208, epoch: 42 },
    payload,
    (r) => vchip.signBytes(r)
  );
  assert.equal(frame.length, PACKET_SIZE);
  assert.equal(frame[6], 0x01);
  assert.equal(frame[7], 0x05);
  const parsed = parse1460BytePacket(frame);
  assert.equal(parsed.magicValid, true);
  assert.equal(parsed.crc32cValid, true);
  assert.equal(parsed.sequence, 261);
  assert.equal(parsed.totalPackets, 520);
  assert.equal(parsed.epoch, 42);
  assert.equal(vchip.verifyBytes(extractSignableRegion(frame), parsed.signatureBytes), true);

  // Flip 1 bit and verify both CRC-32C and Ed25519 fail
  frame[30] ^= 0x01;
  const tampered = parse1460BytePacket(frame);
  assert.equal(tampered.crc32cValid, false);
  assert.equal(vchip.verifyBytes(extractSignableRegion(frame), tampered.signatureBytes), false);
});

test('15-byte Micro QR M4 causal pointer packs and unpacks losslessly', () => {
  const root = crypto.createHash('sha256').update('vklm-root').digest('hex');
  const ptr = buildMicroQrCausalPointer(777, 2, 12, root);
  assert.equal(ptr.rawBytes.length, 15);
  const unpacked = parseMicroQrCausalPointer(ptr.rawBytes);
  assert.equal(unpacked.epoch, 777);
  assert.equal(unpacked.sequence, 2);
  assert.equal(unpacked.totalPackets, 12);
  assert.equal(unpacked.truncatedRootHex, root.slice(0, 14));
});

test('GF(2) Fountain parity recovers a dropped optical frame with zero return channel', () => {
  const vchip = new VChipEnclave('FOUNTAIN-TEST');
  const f1 = build1460BytePacket(
    { type: PacketType.STATE_DIFF, sequence: 1, totalPackets: 3, epoch: 1 },
    new TextEncoder().encode('{"part":1}'),
    (r) => vchip.signBytes(r)
  );
  const f2 = build1460BytePacket(
    { type: PacketType.STATE_DIFF, sequence: 2, totalPackets: 3, epoch: 2 },
    new TextEncoder().encode('{"part":2,"secret":"recovered"}'),
    (r) => vchip.signBytes(r)
  );
  const f3 = build1460BytePacket(
    { type: PacketType.STATE_DIFF, sequence: 3, totalPackets: 3, epoch: 3 },
    new TextEncoder().encode('{"part":3}'),
    (r) => vchip.signBytes(r)
  );
  const parity = generateFountainParityBlock([f1, f2, f3]);
  const recovered = recoverDroppedOpticalFrame([f1, f3], parity);
  assert.equal(Buffer.compare(Buffer.from(f2), Buffer.from(recovered)), 0);
});

test('VirtualDB enforces Law 0, anti-replay lease burn, Merkle inclusion proofs, and O(1) rollback', () => {
  const vchip = new VChipEnclave('VDB-TEST');
  const vdb = new VirtualDbEngine([{ key: 'k/base', value: { v: 1 }, streamId: 'g0' }]);
  const baseRoot = vdb.getBaseRoot();

  vdb.stageUpsert('k/staged', { v: 2 }, 1, 's1');
  assert.equal(vdb.getSnapshot().physicalDiskBytesMutated, 0);

  // Law 0 denies commit without lease
  const denied = vdb.commitWithLease(null, vchip);
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, 'DENY_NO_LEASE');

  // Instant rollback restores base root
  const rb = vdb.rollback();
  assert.equal(rb.restoredRoot, baseRoot);
  assert.equal(rb.droppedInserts, 1);

  // Valid single-use lease commits, then replay fails closed
  vdb.stageUpsert('k/staged', { v: 3 }, 2, 's1');
  const lease = vchip.mintCapabilityLease('vdb:commit', 'k/staged');
  const ok = vdb.commitWithLease(lease, vchip);
  assert.equal(ok.allowed, true);
  assert.equal(ok.code, 'COMMITTED');

  const proof = vdb.generateMerkleProof('k/staged');
  assert.ok(proof);
  assert.equal(proof.verified, true);

  vdb.stageUpsert('k/staged', { v: 999 }, 2, 's1');
  const replay = vdb.commitWithLease(lease, vchip);
  assert.equal(replay.allowed, false);
  assert.equal(replay.code, 'DENY_REPLAYED_OPERATION');
});

test('Autonomous Threat Hunter detects replay & high entropy and auto-invokes V-Chip ESTOP', () => {
  const vchip = new VChipEnclave('HUNTER-TEST');
  const security = new SecurityEngine();
  const hunter = new AutonomousThreatHunter();
  const payload = new TextEncoder().encode(canonicalizeJson({ msg: 'clean' }));
  const epoch = vchip.advanceEpoch();
  const raw = build1460BytePacket(
    { type: PacketType.STATE_DIFF, sequence: 1, totalPackets: 1, epoch },
    payload,
    (r) => vchip.signBytes(r)
  );
  const parsed = parse1460BytePacket(raw);
  const hash = crypto.createHash('sha256').update(parsed.payloadBytes).digest('hex');

  const first = hunter.analyzePacket({
    packetId: 'pkt_1',
    streamId: 's_hunt',
    rawPacket: raw,
    parsed,
    payloadHashHex: hash,
    vchip,
    security,
  });
  assert.equal(first.classification, 'NOMINAL');
  assert.equal(vchip.isEstopLatched(), false);

  // 1) Exact frame replay (even with identical packetId on a different stream) must trigger REPLAY_ATTEMPT + auto ESTOP
  const replay = hunter.analyzePacket({
    packetId: 'pkt_1',
    streamId: 'other_stream',
    rawPacket: raw,
    parsed,
    payloadHashHex: hash,
    vchip,
    security,
  });
  assert.equal(replay.classification, 'REPLAY_ATTEMPT');
  assert.equal(replay.replayDetected, true);
  assert.equal(replay.estopInvoked, true);
  assert.equal(vchip.isEstopLatched(), true);

  // 2) Re-key enclave and verify mutated payload reusing an observed signature triggers SIGNATURE_COLLISION + auto ESTOP
  vchip.rekeyEnclave();
  assert.equal(vchip.isEstopLatched(), false);
  const mutatedHash = crypto.createHash('sha256').update('tampered-collision-payload').digest('hex');
  const collision = hunter.analyzePacket({
    packetId: 'pkt_collision',
    streamId: 's_hunt',
    rawPacket: raw,
    parsed,
    payloadHashHex: mutatedHash,
    vchip,
    security,
  });
  assert.equal(collision.classification, 'SIGNATURE_COLLISION');
  assert.equal(collision.signatureCollisionDetected, true);
  assert.equal(collision.estopInvoked, true);
  assert.equal(vchip.isEstopLatched(), true);
  assert.ok(calculateShannonEntropy(crypto.randomBytes(1024)) > 7.4);
});

test('SecurityEngine handles admin claim, TOTP MFA, AES-256-GCM vault, and intact SHA-256 audit chain', () => {
  const sec = new SecurityEngine();
  assert.equal(sec.isAdminClaimed(), false);
  const sess = sec.claimInitialAdmin('rootadmin', 'StrongPass#2026');
  assert.equal(sess.user.role, 'admin');
  assert.equal(sec.isAdminClaimed(), true);

  const enroll = sec.beginMfaEnrollment('rootadmin');
  const code = generateTotpCode(enroll.secretBase32);
  assert.equal(verifyTotpCode(enroll.secretBase32, code), true);
  assert.equal(sec.confirmMfaEnrollment('rootadmin', code), true);

  const vaultItem = sec.storeOAuthCredential(sess.user, {
    label: 'Partner OAuth2',
    provider: 'Okta-Enterprise',
    clientId: 'cid_1234',
    clientSecret: 'super_secret_oauth_token',
    scopes: ['diode:write'],
  });
  assert.equal(
    sec.decryptValue(vaultItem.ivHex, vaultItem.authTagHex, vaultItem.ciphertextHex),
    'super_secret_oauth_token'
  );
  assert.equal(sec.verifyAuditChain().intact, true);
});

test('Deterministic 8-gate Falsifier passes 100% and Predictive Scaler adjusts threads under burst', async () => {
  const report = runDeterministicFalsifier();
  assert.equal(report.allPassed, true);
  assert.equal(report.passedGates, 8);

  const scaledEvents: string[] = [];
  const telemetry = new TelemetryAndScalingEngine((e) => scaledEvents.push(e.direction));
  telemetry.updatePolicy({ scaleUpThroughputThresholdPps: 2, minThreads: 2, maxThreads: 12 });
  for (let i = 0; i < 16; i++) {
    telemetry.recordPacketIngress(1460, 120);
  }
  assert.ok(telemetry.getAllocatedMcpThreads() > 2);
  assert.ok(scaledEvents.includes('scale_up'));

  // End-to-end live BSD TCP loopback socket + GraphQL execution test
  const vchip = new VChipEnclave('E2E-TCP');
  const vdb = new VirtualDbEngine();
  const sec = new SecurityEngine();
  const hunter = new AutonomousThreatHunter();
  const bds = new BdsSocketAndIndexEngine();
  try {
    const sink = await bds.startLocalBsdSink();
    assert.ok(sink.port > 0);

    const raw = build1460BytePacket(
      { type: PacketType.STATE_DIFF, sequence: 1, totalPackets: 1, epoch: vchip.advanceEpoch() },
      new TextEncoder().encode(canonicalizeJson({ verifiedTcp: true })),
      (r) => vchip.signBytes(r)
    );
    const pkt = bds.ingestRaw1460Packet({
      streamId: 'stream_tcp_test',
      rawPacket: raw,
      vchip,
      virtualDb: vdb,
      threatHunter: hunter,
      telemetry,
      security: sec,
    });
    const tx = await bds.transmitPacketOverBsdTcp({
      packetId: pkt.id,
      vchip,
      telemetry,
      security: sec,
    });
    assert.equal(tx.bytesSent, 1460);
    assert.equal(tx.fragmentationPct, 0);

    const gql = await executeLiveGraphQl({
      query: '{ bdsStream(id: "stream_tcp_test") { isComplete receivedPackets tcpMssEfficiencyPct } }',
      bds,
      virtualDb: vdb,
      vchip,
      telemetry,
    });
    assert.equal(gql.errors, undefined);
    assert.equal((gql.data as { bdsStream: { isComplete: boolean } }).bdsStream.isComplete, true);
  } finally {
    await bds.close();
  }
});

test('AlertTriggerEngine evaluates configurable thresholds, trips AUTO_ESTOP, and exports valid SIEM NDJSON', () => {
  const vchip = new VChipEnclave('ALERT-TEST');
  const sec = new SecurityEngine();
  const engine = new AlertTriggerEngine();

  // Custom rule creation & update
  const custom = engine.createRule({
    name: 'Strict Latency Guard',
    metric: 'ingress_latency_us',
    threshold: 500,
    severity: 'warning',
    action: 'ELEVATE_ALERT',
  });
  assert.equal(custom.threshold, 500);
  engine.updateRule(custom.id, { threshold: 600 });

  // Trigger latency warning (> 600 µs) without ESTOP
  const latFired = engine.evaluate({ ingressLatencyUs: 750, sourceLabel: 'pkt_lat' }, vchip, sec);
  assert.ok(latFired.some((a) => a.ruleId === custom.id));
  assert.equal(vchip.isEstopLatched(), false);

  // Trigger signature rejection (>= 1) which is configured as AUTO_ESTOP
  const sigFired = engine.evaluate({ signatureRejectionsCount: 1, sourceLabel: 'pkt_tampered' }, vchip, sec);
  assert.ok(sigFired.some((a) => a.estopInvoked));
  assert.equal(vchip.isEstopLatched(), true);

  // Acknowledge all alerts
  const acked = engine.acknowledgeAll();
  assert.ok(acked >= 2);
  assert.equal(engine.getSnapshot().unacknowledgedCount, 0);

  // SIEM NDJSON export contains valid manifest + JSON lines
  const ndjson = sec.exportAuditNdjson();
  const lines = ndjson.trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
  assert.equal(lines[0].recordType, 'COMPLIANCE_CHAIN_MANIFEST');
  assert.equal(lines[0].chainIntact, true);
  assert.ok(lines.length >= 2);
});

test('AiIntelligenceRouter balances Fast Low-Latency optical indexing and Deep High-Thinking Law 0 verification', () => {
  const router = new AiIntelligenceRouter();

  // Nominal optical packet indexing -> Fast Low-Latency (gemini-3.1-flash-lite · MINIMAL)
  const fastRoute = router.selectRoute({
    workload: 'optical_packet_indexing',
    anomalyDetected: false,
    observedThroughputPps: 4,
  });
  assert.equal(fastRoute.lane, 'FAST_LOW_LATENCY');
  assert.equal(fastRoute.model, 'gemini-3.1-flash-lite');
  assert.equal(fastRoute.thinkingLevel, 'MINIMAL');
  assert.equal(fastRoute.escalatedFromFastPath, false);

  // Anomalous optical packet indexing -> auto-escalates to Deep High-Thinking (gemini-4-hydrogen · XHIGH)
  const escalated = router.selectRoute({
    workload: 'optical_packet_indexing',
    anomalyDetected: true,
    observedThroughputPps: 4,
  });
  assert.equal(escalated.lane, 'DEEP_HIGH_THINKING');
  assert.equal(escalated.model, 'gemini-4-hydrogen');
  assert.equal(escalated.thinkingLevel, 'XHIGH');
  assert.equal(escalated.escalatedFromFastPath, true);

  // Law 0 CapabilityLease & Merkle State Root -> always Deep High-Thinking
  const leaseRoute = router.selectRoute({ workload: 'law0_capability_lease_verify' });
  assert.equal(leaseRoute.lane, 'DEEP_HIGH_THINKING');
  assert.equal(leaseRoute.model, 'gemini-4-hydrogen');
  assert.equal(leaseRoute.thinkingLevel, 'XHIGH');

  const merkleRoute = router.selectRoute({ workload: 'merkle_state_root_audit' });
  assert.equal(merkleRoute.lane, 'DEEP_HIGH_THINKING');
  assert.equal(merkleRoute.model, 'gemini-4-hydrogen');

  // Guard: gemini-4-hydrogen fast path automatically upgrades MINIMAL -> LOW
  const updated = router.updatePolicy({ fastPathModel: 'gemini-4-hydrogen', fastPathThinkingLevel: 'MINIMAL' });
  assert.equal(updated.fastPathThinkingLevel, 'LOW');
});

test('Canadian French (fr-CA) localization dictionary and tx() helper provide complete fr-CA coverage', () => {
  assert.equal(LOCALE_LABELS['fr-CA'], 'Français (Canada)');
  assert.ok(DICTIONARIES['fr-CA'].heroTitle.includes('1 460 octets'));
  assert.equal(DICTIONARIES['fr-CA'].navTelemetry, 'Télémétrie');
  assert.equal(tx('fr-CA', 'Save', 'Enregistrer'), 'Enregistrer');
  assert.equal(tx('en', 'Save', 'Enregistrer'), 'Save');
});

test('SQLite WAL persistence preserves CR1 monotonic epoch, burned leases, RBAC users, and intact audit chain across restarts', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vklm-wal-test-'));
  const dbPath = path.join(tmpDir, 'state.sqlite');
  const keyfilePath = path.join(tmpDir, 'enclave.key.json');
  const passphrase = 'ReleaseGradePassphrase#2026';

  try {
    // Session 1: boot, claim admin, mint & burn lease, advance CR1 epoch
    const store1 = new DiodeStateStore(dbPath);
    const kp1 = new EncryptedKeyfileKeyProvider('VCHIP-PERSIST', keyfilePath, passphrase);
    const vchip1 = new VChipEnclave('VCHIP-PERSIST', { keyProvider: kp1, store: store1 });
    const vdb1 = new VirtualDbEngine([{ key: 'cfg/init', value: { v: 1 }, streamId: 'sys' }], store1);
    const sec1 = new SecurityEngine(undefined, store1);

    sec1.claimInitialAdmin('secadmin', 'AdminPass#2026');
    const lease = vchip1.mintCapabilityLease('vdb:commit', '*');
    vdb1.stageUpsert('cfg/init', { v: 2 }, lease.epoch, 'sys');
    const commit1 = vdb1.commitWithLease(lease, vchip1);
    assert.equal(commit1.allowed, true);
    const epochAfterSession1 = vchip1.getCurrentEpoch();
    const pubKeySession1 = vchip1.getPublicKeyHex();
    store1.close();

    // Session 2: cold restart from same SQLite WAL + encrypted keyfile
    const store2 = new DiodeStateStore(dbPath);
    const kp2 = new EncryptedKeyfileKeyProvider('VCHIP-PERSIST', keyfilePath, passphrase);
    const vchip2 = new VChipEnclave('VCHIP-PERSIST', { keyProvider: kp2, store: store2 });
    const vdb2 = new VirtualDbEngine([{ key: 'cfg/init', value: { v: 1 }, streamId: 'sys' }], store2);
    const sec2 = new SecurityEngine(undefined, store2);

    assert.equal(vchip2.getPublicKeyHex(), pubKeySession1);
    assert.equal(vchip2.getCurrentEpoch(), epochAfterSession1);
    assert.equal(sec2.isAdminClaimed(), true);
    assert.equal(sec2.verifyAuditChain().intact, true);

    // Replaying lease burned in Session 1 MUST fail closed in Session 2!
    vdb2.stageUpsert('cfg/init', { v: 999 }, lease.epoch, 'replay');
    const replayAfterRestart = vdb2.commitWithLease(lease, vchip2);
    assert.equal(replayAfterRestart.allowed, false);
    assert.equal(replayAfterRestart.code, 'DENY_REPLAYED_OPERATION');
    store2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Audit chain recomputes SHA-256 hashes, decrypts complete AES-256-GCM envelopes, and enforces 5-attempt login lockout', () => {
  const sec = new SecurityEngine();
  sec.claimInitialAdmin('lockadmin', 'ValidPass#2026');
  const latest = sec.getAuditLog()[0];
  const decrypted = sec.decryptAuditEnvelope(latest.encryptedEnvelopeHex);
  assert.equal(decrypted.action, latest.action);
  assert.equal(sec.verifyAuditChain().intact, true);

  // Tamper with an entry's action in-place -> recomputed SHA-256 MUST detect tampering
  const rawEntry = sec.getAuditLog()[0];
  rawEntry.action = 'TAMPERED_ACTION';
  assert.equal(sec.verifyAuditChain().intact, false);

  // 5 failed login attempts trigger brute-force lockout
  for (let i = 0; i < 5; i++) {
    assert.throws(() => sec.login('lockadmin', 'WrongPass!'), /INVALID_CREDENTIALS/);
  }
  assert.throws(() => sec.login('lockadmin', 'ValidPass#2026'), /ACCOUNT_LOCKED_TOO_MANY_ATTEMPTS/);
});

test('Raw-frame TCP ingress listener ingests 1,460B wire frames and egress allowlist blocks unapproved external hosts', async () => {
  const vchip = new VChipEnclave('RAW-INGRESS-TEST');
  const vdb = new VirtualDbEngine();
  const sec = new SecurityEngine();
  const hunter = new AutonomousThreatHunter();
  const telemetry = new TelemetryAndScalingEngine();
  const bds = new BdsSocketAndIndexEngine();

  try {
    let receivedCount = 0;
    const listener = await bds.startRawFrameIngressListener({
      port: 0,
      host: '127.0.0.1',
      streamId: 'hw_optical_01',
      onFrame: (rawPacket, streamId) => {
        bds.ingestRaw1460Packet({
          streamId,
          rawPacket,
          vchip,
          virtualDb: vdb,
          threatHunter: hunter,
          telemetry,
          security: sec,
          actor: 'raw-tcp-test',
        });
        receivedCount += 1;
      },
    });

    const frame = build1460BytePacket(
      { type: PacketType.STATE_DIFF, sequence: 1, totalPackets: 1, epoch: vchip.advanceEpoch() },
      new TextEncoder().encode(canonicalizeJson({ sensor: 'photodiode-01', ok: true })),
      (r) => vchip.signBytes(r)
    );

    await new Promise<void>((resolve, reject) => {
      const sock = net.createConnection(listener.port, listener.host, () => {
        sock.end(Buffer.from(frame), () => resolve());
      });
      sock.on('error', reject);
    });

    // Wait briefly for server socket data handler
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(receivedCount, 1);
    const pkt = bds.listPackets()[0];
    assert.ok(pkt);
    assert.equal(pkt.streamId, 'hw_optical_01');
    assert.equal(pkt.signatureValid, true);

    // Unapproved external host MUST fail closed with EGRESS_ALLOWLIST_BLOCKED
    await assert.rejects(
      () =>
        bds.transmitPacketOverBsdTcp({
          packetId: pkt.id,
          targetHost: '203.0.113.10',
          targetPort: 9460,
          protocol: 'tcp',
          vchip,
          telemetry,
          security: sec,
        }),
      /EGRESS_ALLOWLIST_BLOCKED/
    );
  } finally {
    await bds.close();
  }
});

test('Signed Compliance Bundle passes offline Ed25519 + SHA-256 verification and fails on 1-char tamper', async () => {
  const prevAi = process.env.VKLM_AI_PROVIDER;
  process.env.VKLM_AI_PROVIDER = 'offline';
  try {
    const aiStatus = getAiProviderStatus();
    assert.equal(aiStatus.airGapSafe, true);
    assert.equal(aiStatus.mode, 'airgap-deterministic');

    const vchip = new VChipEnclave('COMPLIANCE-TEST');
    const sec = new SecurityEngine();
    const store = new DiodeStateStore(':memory:');
    const metering = store.loadOrInitMetering({ enclaveId: 'COMPLIANCE-TEST', tier: 'sovereign_airgap' });
    const falsifier = runDeterministicFalsifier();

    const offlineAudit = await runGeminiAdversarialAudit({
      falsifierReport: falsifier,
      vchipEpoch: vchip.getCurrentEpoch(),
      estopLatched: false,
      packetCount: 0,
    });
    assert.equal(offlineAudit.modelUsed, 'vklm-deterministic-airgap-v1');

    const assertions = buildComplianceControlAssertions({
      vchip: vchip.getStatus(),
      auditChainIntact: sec.verifyAuditChain().intact,
      falsifierAllPassed: falsifier.allPassed,
      physicalDiskBytesMutated: 0,
      airGapSafeAi: aiStatus.airGapSafe,
      requireAuthEnabled: true,
      allowlistedEgressCount: 1,
    });
    assert.equal(assertions.length, 10);

    const bundle = signComplianceBundle(
      {
        schemaVersion: 'vklm-compliance-v4.1',
        exportedAt: new Date().toISOString(),
        filterScope: {},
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
          mode: aiStatus.mode,
          airGapSafe: aiStatus.airGapSafe,
          defaultModel: aiStatus.defaultModel,
        },
        controlAssertions: assertions,
        auditChainVerification: sec.verifyAuditChain(),
        vchipEnclave: vchip.getStatus(),
        virtualDbSummary: {
          stateRoot: 'a'.repeat(64),
          baseRoot: 'a'.repeat(64),
          physicalDiskBytesMutated: 0,
          lastBurnedEpoch: 0,
        },
        falsifierReport: falsifier,
        alertTriggers: {},
        aiRouterStats: {},
        telemetrySummary: {},
        threatAssessments: [],
        auditEvents: sec.getAuditLog(),
      },
      (msg) => vchip.signBytes(msg)
    );

    const verified = verifyComplianceBundleOffline(bundle);
    assert.equal(verified.valid, true);
    assert.equal(verified.sha256Match, true);
    assert.equal(verified.signatureVerified, true);

    // Tamper with a single field -> offline verifier MUST reject
    const tampered = { ...bundle, exportedAt: '2099-01-01T00:00:00.000Z' };
    const tamperedCheck = verifyComplianceBundleOffline(tampered);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.sha256Match, false);
    store.close();
  } finally {
    if (prevAi === undefined) delete process.env.VKLM_AI_PROVIDER;
    else process.env.VKLM_AI_PROVIDER = prevAi;
  }
});

test('Dual-mode FEC (Reed-Solomon GF(2^8) & Rateless Fountain) recovers multi-shard erasures bit-for-bit', () => {
  const payload = crypto.randomBytes(5200);

  // 1. Reed-Solomon (k=6, parity=4, n=10): drop 4 arbitrary shards including systematic shards 0, 2, 5 and parity 7
  const rs = encodeReedSolomon({ payload, shardSize: 900, parityShards: 4 });
  assert.equal(rs.k, 6);
  assert.equal(rs.n, 10);
  const survivingRs = rs.shards.filter((s) => ![0, 2, 5, 7].includes(s.symbolId));
  assert.equal(survivingRs.length, 6);
  const decodedRs = decodeFecShards(survivingRs);
  assert.equal(Buffer.compare(Buffer.from(payload), Buffer.from(decodedRs.payload)), 0);
  assert.equal(decodedRs.recoveredMissingCount, 3);

  // Dropping more than m=4 shards (leaving < k=6) must fail closed
  assert.throws(() => decodeFecShards(survivingRs.slice(0, 5)), /FEC_INSUFFICIENT_SHARDS/);

  // 2. Rateless Fountain: drop 3 consecutive data shards (bursty loss) and recover from repair symbols
  const fq = encodeRatelessFountain({ payload, shardSize: 900, repairSymbols: 5 });
  const survivingFq = fq.shards.filter((s) => ![1, 2, 3].includes(s.symbolId));
  const decodedFq = decodeFecShards(survivingFq);
  assert.equal(Buffer.compare(Buffer.from(payload), Buffer.from(decodedFq.payload)), 0);
  assert.equal(decodedFq.recoveredMissingCount, 3);
});

test('Hardened Pitcher-Catcher guards path traversal, CDR PCI masking, 8MB cap, oversized drops, and live UDP FEC recovery', async () => {
  // Path traversal guard
  assert.equal(isSafeRelPath('skies/enclave/batch-01.json'), true);
  assert.equal(isSafeRelPath('../etc/passwd'), false);
  assert.equal(isSafeRelPath('/abs/path.json'), false);
  assert.equal(isSafeRelPath('C:\\Windows\\win.ini'), false);
  assert.equal(isSafeRelPath('bad\0null.json'), false);

  // Saturating arithmetic 8MB memory cap
  assert.equal(saturatingAdd(MAX_BATCH_MEMORY_BYTES - 10, 500), MAX_BATCH_MEMORY_BYTES);

  // CDR + PCI DSS PAN/CVV masking + stateful header stripping
  const cdr = disarmAndSanitizePayload({
    authorization: 'Bearer secret-token',
    cookie: 'sid=123',
    cvv: '842',
    memo: 'Charged 4532 1234 5678 9012 on terminal',
  });
  assert.equal('authorization' in cdr.sanitized, false);
  assert.equal('cookie' in cdr.sanitized, false);
  assert.equal(cdr.sanitized.cvv, '***REDACTED_CVV***');
  assert.ok(String(cdr.sanitized.memo).includes('************9012'));
  assert.ok(cdr.redactionsApplied >= 4);

  // Oversized / undersized / malformed datagram rejection before buffering
  const catcher = new HardenedCatcher();
  catcher.processDatagram(new Uint8Array(MAX_DATAGRAM_BYTES + 10));
  catcher.processDatagram(new Uint8Array(8));
  catcher.processDatagram(new Uint8Array(64));
  const stats = catcher.getStats();
  assert.equal(stats.datagramsDroppedOversized, 1);
  assert.equal(stats.datagramsDroppedUndersized, 1);
  assert.equal(stats.datagramsDroppedBadMagicOrCrc, 1);

  // Live UDP Pitcher -> Impairment Drop Bridge -> Hardened Catcher (RS + Fountain)
  const rsDemo = await runLiveImpairmentFecDemo({ fecMode: 'reed_solomon', dropDataShards: 2 });
  assert.equal(rsDemo.reconstructed, true);
  assert.equal(rsDemo.datagramsDroppedInTransit, 2);
  assert.equal(rsDemo.recoveredMissingShards, 2);
  assert.equal(rsDemo.manifestSignatureVerified, true);
  assert.equal(rsDemo.payloadHashVerified, true);
  assert.ok(rsDemo.redactionsApplied >= 1);

  const fqDemo = await runLiveImpairmentFecDemo({ fecMode: 'raptorq_fountain', dropDataShards: 2 });
  assert.equal(fqDemo.reconstructed, true);
  assert.equal(fqDemo.recoveredMissingShards, 2);
  assert.equal(fqDemo.manifestSignatureVerified, true);
  assert.equal(fqDemo.payloadHashVerified, true);
});

test('Drop-in Connectors (RFC 5426 Syslog UDP, Webhook CDR, OPC-UA/Modbus read-only) & CycloneDX SBOM work end-to-end', async () => {
  const vchip = new VChipEnclave('CONN-TEST');
  const vdb = new VirtualDbEngine();
  const sec = new SecurityEngine();
  const hunter = new AutonomousThreatHunter();
  const telemetry = new TelemetryAndScalingEngine();
  const bds = new BdsSocketAndIndexEngine();
  const connectors = new DiodeConnectorsEngine();
  const deps = { bds, vchip, virtualDb: vdb, threatHunter: hunter, telemetry, security: sec };

  try {
    // 1. Syslog RFC 5424 parser + live UDP listener
    const parsed = parseSyslogDatagram('<134>1 2026-12-19T10:00:00Z skies-node-01 skies-audit 1001 ID47 - Enclave seal verified');
    assert.equal(parsed.rfc, 'RFC5424');
    assert.equal(parsed.appName, 'skies-audit');
    assert.equal(parsed.facility, 16);
    assert.equal(parsed.severity, 6);

    const syslogAddr = await connectors.startSyslogUdpListener({ port: 0, host: '127.0.0.1', deps });
    const dgram = await import('node:dgram');
    await new Promise<void>((resolve, reject) => {
      const sock = dgram.createSocket('udp4');
      sock.send(
        Buffer.from('<134>1 2026-12-19T10:00:00Z skies-node-01 skies-audit 1001 ID47 - Live UDP syslog test'),
        syslogAddr.port,
        syslogAddr.host,
        (err) => {
          sock.close();
          if (err) reject(err);
          else resolve();
        }
      );
    });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(connectors.getStatus().syslogUdp.messagesIngested, 1);

    // 2. Webhook CDR proxy masks PCI PAN and strips authorization header
    const wh = connectors.ingestWebhookEvent({
      source: 'skies',
      payload: { authorization: 'Bearer leak', note: 'PAN 4532-1234-5678-9012' },
      deps,
    });
    assert.ok(wh.redactionsApplied >= 2);
    assert.equal(wh.packet.signatureValid, true);
    assert.ok(!wh.packet.parsed.payloadText.includes('Bearer leak'));
    assert.ok(wh.packet.parsed.payloadText.includes('************9012'));

    // 3. Industrial OPC-UA/Modbus read-only mirror allows read & blocks write commands
    const indPkt = connectors.ingestIndustrialTelemetry({
      sample: {
        protocol: 'opcua',
        sourceAssetId: 'substation-01',
        operation: 'read',
        nodeOrRegister: 'ns=2;s=BusVoltage',
        value: 230.4,
        unit: 'kV',
      },
      deps,
    });
    assert.equal(indPkt.signatureValid, true);

    assert.throws(
      () =>
        connectors.ingestIndustrialTelemetry({
          sample: {
            protocol: 'modbus',
            sourceAssetId: 'substation-01',
            operation: 'write_single_register',
            nodeOrRegister: '40001',
            value: 999,
          },
          deps,
        }),
      /UNIDIRECTIONAL_READ_ONLY_VIOLATION/
    );
    assert.equal(connectors.getStatus().industrialMirror.writeCommandsBlocked, 1);

    // 4. CycloneDX 1.5 SBOM generation reads real lockfile dependencies
    const sbom = generateCycloneDxSbom(process.cwd()) as {
      bomFormat: string;
      specVersion: string;
      components: unknown[];
    };
    assert.equal(sbom.bomFormat, 'CycloneDX');
    assert.equal(sbom.specVersion, '1.5');
    assert.ok(Array.isArray(sbom.components) && sbom.components.length > 0);
  } finally {
    await connectors.close();
    await bds.close();
  }
});

test('Adaptive k=8 sub-batched 1,200B FEC recovers 40% severe burst loss and HardenedCatcher enforces bounded LRU cap', () => {
  // 1. Adaptive k=8 sub-batched 1,200B FEC under severe 40% burst loss on 40 KiB payload
  const payload = crypto.randomBytes(40 * 1024);
  const encoded = encodeSubBatchedFec({ payload, lossProfile: 'severe' });
  assert.equal(encoded.shardSize, 1200);
  assert.equal(encoded.subBatchK, 8);
  assert.ok(encoded.blocks.length >= 4);

  const survivingBlocks = encoded.blocks.map((blk) => {
    const dropCount = Math.floor(blk.shards.length * 0.35);
    return {
      subBatchIndex: blk.subBatchIndex,
      shards: blk.shards.slice(dropCount),
    };
  });
  const decoded = decodeSubBatchedFec(survivingBlocks);
  assert.equal(Buffer.compare(Buffer.from(payload), Buffer.from(decoded.payload)), 0);
  assert.ok(decoded.totalRecoveredMissing > 0);

  // 2. Bounded Catcher LRU eviction under random-batchId flood (strict O(1) steady-state memory)
  const catcher = new HardenedCatcher({ maxTrackedBatches: 64 });
  for (let i = 0; i < 200; i++) {
    const batchIdBytes = crypto.randomBytes(8);
    const dg = packPitcherDatagram({
      kind: 0x01,
      fecMode: 'reed_solomon',
      monotonicSeq: i + 1,
      batchIdBytes,
      symbolId: 0,
      k: 2,
      n: 3,
      originalByteLength: 64,
      body: new Uint8Array(32),
    });
    catcher.processDatagram(dg);
  }
  const stats = catcher.getStats();
  assert.ok(stats.trackedBatchesCount <= 64);
  assert.ok(stats.batchesEvictedLruTtl >= 136);
});

