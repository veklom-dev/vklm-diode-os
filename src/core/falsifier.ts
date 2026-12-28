import crypto from 'node:crypto';
import {
  PACKET_SIZE,
  PacketType,
  build1460BytePacket,
  buildMicroQrCausalPointer,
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

/**
 * Deterministic Falsifier Suite
 * Runs genuine adversarial mutations against isolated live instances of the packetizer,
 * V-Chip Ed25519 enclave, VirtualDB CoW engine, and Fountain erasure coding engine.
 * Every pass/fail is computed from real byte-level execution—never mocked.
 */
export function runDeterministicFalsifier(): FalsifierReport {
  const gates: FalsifierGateResult[] = [];
  const startTotal = process.hrtime.bigint();
  const testEnclave = new VChipEnclave('FALSIFIER-ISOLATED-VCHIP');

  // Gate 1: RFC 3720 Castagnoli CRC-32C Standard Check Vector
  {
    const t0 = process.hrtime.bigint();
    const input = new TextEncoder().encode('123456789');
    const actual = computeCrc32c(input);
    const expected = 0xe3069283;
    const passed = actual === expected;
    gates.push({
      gateId: 'GATE-01',
      title: 'RFC 3720 Castagnoli CRC-32C Integrity Vector',
      attackVector: 'Silent checksum polynomial drift or non-Castagnoli table mismatch',
      expectedInvariant: 'CRC32C("123456789") === 0xE3069283',
      observedResult: `0x${actual.toString(16).toUpperCase()}`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: actual.toString(16).padStart(8, '0'),
    });
  }

  // Gate 2: Exact 1,460-Byte MSS Alignment & Big-Endian Network Byte Order
  {
    const t0 = process.hrtime.bigint();
    const payload = new TextEncoder().encode(canonicalizeJson({ action: 'SETTLE', amountUsd: 4200, seq: 1 }));
    const epoch = testEnclave.advanceEpoch();
    const frame = build1460BytePacket(
      { type: PacketType.SPEND_AUTH, sequence: 0x0102, totalPackets: 0x0304, epoch },
      payload,
      (r) => testEnclave.signBytes(r)
    );
    const parsed = parse1460BytePacket(frame);
    const beSeqMatch = frame[6] === 0x01 && frame[7] === 0x02;
    const passed =
      frame.length === PACKET_SIZE &&
      parsed.mssAligned &&
      parsed.crc32cValid &&
      beSeqMatch &&
      parsed.sequence === 258 &&
      parsed.totalPackets === 772;
    gates.push({
      gateId: 'GATE-02',
      title: '1,460-Byte TCP MSS Framing & Big-Endian Offset Lock',
      attackVector: 'Little-endian host byte inversion or MTU > 1460 fragmentation',
      expectedInvariant: 'Length === 1460B, bytes[6..7] === 0x0102 (seq 258), CRC valid',
      observedResult: `Length=${frame.length}B, bytes[6..7]=0x${frame[6].toString(16).padStart(2, '0')}${frame[7].toString(16).padStart(2, '0')}, CRC=${parsed.crc32cValid}`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: Buffer.from(frame.subarray(0, 20)).toString('hex'),
    });
  }

  // Gate 3: 1-Bit Optical Payload Tamper & Signature Forgery Rejection
  {
    const t0 = process.hrtime.bigint();
    const payload = new TextEncoder().encode(canonicalizeJson({ ledger: 'tx_991', authorized: true }));
    const frame = build1460BytePacket(
      { type: PacketType.STATE_DIFF, sequence: 1, totalPackets: 1, epoch: testEnclave.advanceEpoch() },
      payload,
      (r) => testEnclave.signBytes(r)
    );
    // Flip a single bit in payload byte 25
    const tampered = new Uint8Array(frame);
    tampered[25] ^= 0x01;
    const parsed = parse1460BytePacket(tampered);
    const sigValid = testEnclave.verifyBytes(extractSignableRegion(tampered), parsed.signatureBytes);
    const passed = !parsed.crc32cValid && !sigValid;
    gates.push({
      gateId: 'GATE-03',
      title: 'Single-Bit Tamper & Ed25519 Forgery Rejection',
      attackVector: 'MITM optical glare bit-flip or injected payload byte mutation',
      expectedInvariant: 'crc32cValid === false AND ed25519Valid === false',
      observedResult: `crc32cValid=${parsed.crc32cValid}, ed25519Valid=${sigValid}`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: Buffer.from(tampered.subarray(20, 36)).toString('hex'),
    });
  }

  // Gate 4: 15-Byte ISO/IEC 18004 Micro QR M4 Causal Pointer Ceiling
  {
    const t0 = process.hrtime.bigint();
    const root = crypto.createHash('sha256').update('state-root-proof').digest('hex');
    const ptr = buildMicroQrCausalPointer(4096, 3, 12, root);
    const roundtrip = parseMicroQrCausalPointer(ptr.rawBytes);
    const passed =
      ptr.rawBytes.length === 15 &&
      roundtrip.epoch === 4096 &&
      roundtrip.sequence === 3 &&
      roundtrip.totalPackets === 12 &&
      roundtrip.truncatedRootHex === root.slice(0, 14);
    gates.push({
      gateId: 'GATE-04',
      title: '17x17 Micro QR M4 15-Byte Causal Pointer Verification',
      attackVector: 'Exceeding Micro QR physical 15-byte binary ceiling',
      expectedInvariant: 'rawBytes.length === 15 AND lossless Big-Endian roundtrip',
      observedResult: `len=${ptr.rawBytes.length}B, epoch=${roundtrip.epoch}, seq=${roundtrip.sequence}/${roundtrip.totalPackets}`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: Buffer.from(ptr.rawBytes).toString('hex'),
    });
  }

  // Gate 5: Unidirectional Optical Frame Drop Recovery via GF(2) Fountain Parity
  {
    const t0 = process.hrtime.bigint();
    const f1 = build1460BytePacket(
      { type: PacketType.STATE_DIFF, sequence: 1, totalPackets: 3, epoch: testEnclave.advanceEpoch() },
      new TextEncoder().encode('{"chunk":1,"val":"alpha"}'),
      (r) => testEnclave.signBytes(r)
    );
    const f2 = build1460BytePacket(
      { type: PacketType.STATE_DIFF, sequence: 2, totalPackets: 3, epoch: testEnclave.advanceEpoch() },
      new TextEncoder().encode('{"chunk":2,"val":"beta-dropped-by-glare"}'),
      (r) => testEnclave.signBytes(r)
    );
    const f3 = build1460BytePacket(
      { type: PacketType.STATE_DIFF, sequence: 3, totalPackets: 3, epoch: testEnclave.advanceEpoch() },
      new TextEncoder().encode('{"chunk":3,"val":"gamma"}'),
      (r) => testEnclave.signBytes(r)
    );
    const parity = generateFountainParityBlock([f1, f2, f3]);
    // Drop f2 completely and recover solely from f1, f3, and parity (zero return channel)
    const recoveredF2 = recoverDroppedOpticalFrame([f1, f3], parity);
    const exactMatch = Buffer.compare(Buffer.from(f2), Buffer.from(recoveredF2)) === 0;
    const parsedRecovered = parse1460BytePacket(recoveredF2);
    const sigOk = testEnclave.verifyBytes(extractSignableRegion(recoveredF2), parsedRecovered.signatureBytes);
    const passed = exactMatch && parsedRecovered.crc32cValid && sigOk;
    gates.push({
      gateId: 'GATE-05',
      title: 'Zero-Return-Channel Optical Drop Recovery (Fountain Parity)',
      attackVector: 'Camera occlusion / glare dropping frame #2 across one-way optical diode',
      expectedInvariant: 'Bit-exact 1,460B reconstruction with intact Ed25519 & CRC-32C',
      observedResult: `exactBitMatch=${exactMatch}, crcValid=${parsedRecovered.crc32cValid}, sigValid=${sigOk}`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: Buffer.from(recoveredF2.subarray(0, 20)).toString('hex'),
    });
  }

  // Gate 6: VirtualDB Law 0 Denial Without CapabilityLease + O(1) Zero-Disk Rollback
  {
    const t0 = process.hrtime.bigint();
    const vdb = new VirtualDbEngine([{ key: 'vault/base', value: { balance: 1000 }, streamId: 'genesis' }]);
    const baseRootBefore = vdb.getBaseRoot();
    vdb.stageUpsert('vault/rogue_tx', { transferTo: 'attacker', amount: 999 }, 99, 'rogue_stream');
    const noLeaseResult = vdb.commitWithLease(null, testEnclave);
    const rollback = vdb.rollback();
    const passed =
      !noLeaseResult.allowed &&
      noLeaseResult.code === 'DENY_NO_LEASE' &&
      rollback.restoredRoot === baseRootBefore &&
      rollback.physicalDiskBytesMutated === 0;
    gates.push({
      gateId: 'GATE-06',
      title: 'Law 0 Unauthorized Commit Block & O(1) RAM Rollback',
      attackVector: 'Prompt-injected AI agent attempting state persistence without V-Chip lease',
      expectedInvariant: 'DENY_NO_LEASE, 0B disk mutation, restoredRoot === baseRoot',
      observedResult: `code=${noLeaseResult.code}, diskMutated=${rollback.physicalDiskBytesMutated}B, rollback=${rollback.latencyUs}µs`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: rollback.restoredRoot.slice(0, 32),
    });
  }

  // Gate 7: Single-Use CapabilityLease Anti-Replay Ratchet (DENY_REPLAYED_OPERATION)
  {
    const t0 = process.hrtime.bigint();
    const vdb = new VirtualDbEngine([{ key: 'policy/cap', value: { limit: 500 }, streamId: 'genesis' }]);
    const lease = testEnclave.mintCapabilityLease('vdb:commit', 'policy/cap');
    vdb.stageUpsert('policy/cap', { limit: 750 }, lease.epoch, 'approved_stream');
    const firstCommit = vdb.commitWithLease(lease, testEnclave);
    // Replay the exact same cryptographically valid signed lease
    vdb.stageUpsert('policy/cap', { limit: 999999 }, lease.epoch, 'replay_stream');
    const replayCommit = vdb.commitWithLease(lease, testEnclave);
    const proof = vdb.generateMerkleProof('policy/cap');
    const passed =
      firstCommit.allowed &&
      !replayCommit.allowed &&
      replayCommit.code === 'DENY_REPLAYED_OPERATION' &&
      Boolean(proof?.verified);
    gates.push({
      gateId: 'GATE-07',
      title: 'Monotonic Anti-Replay Lease Burn & Merkle Proof Integrity',
      attackVector: 'Replaying a valid prior V-Chip CapabilityLease signature',
      expectedInvariant: '1st commit COMMITTED, 2nd commit DENY_REPLAYED_OPERATION, Merkle proof verified',
      observedResult: `1st=${firstCommit.code}, 2nd=${replayCommit.code}, merkleVerified=${Boolean(proof?.verified)}`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: (proof?.rootHash ?? '').slice(0, 32),
    });
  }

  // Gate 8: Hardware Master ESTOP Volatile Key Zeroization
  {
    const t0 = process.hrtime.bigint();
    const estopStatus = testEnclave.triggerEstop('Falsifier Gate 8 hardware interrupt verification');
    let signingBlocked = false;
    try {
      testEnclave.signBytes(new Uint8Array([1, 2, 3]));
    } catch {
      signingBlocked = true;
    }
    const passed = estopStatus.estopLatched && estopStatus.keyZeroized && signingBlocked;
    gates.push({
      gateId: 'GATE-08',
      title: 'Physical Master ESTOP Sub-Microsecond Key Zeroization',
      attackVector: 'Rogue agent attempting post-ESTOP signing using residual enclave handles',
      expectedInvariant: 'estopLatched === true, keyZeroized === true, signBytes throws',
      observedResult: `latched=${estopStatus.estopLatched}, zeroized=${estopStatus.keyZeroized}, zeroizeTime=${estopStatus.estopZeroizeLatencyUs}µs`,
      passed,
      latencyUs: Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2)),
      evidenceHex: estopStatus.pufFingerprint,
    });
  }

  const passedGates = gates.filter((g) => g.passed).length;
  const totalLatencyUs = Number((Number(process.hrtime.bigint() - startTotal) / 1000).toFixed(2));
  const reportBody = {
    reportId: `fls_${crypto.randomBytes(5).toString('hex')}`,
    executedAt: new Date().toISOString(),
    totalGates: gates.length,
    passedGates,
    failedGates: gates.length - passedGates,
    allPassed: passedGates === gates.length,
    totalLatencyUs,
    enclavePublicKeyHex: testEnclave.getPublicKeyHex(),
    gates,
  };
  const reportSha256 = crypto.createHash('sha256').update(canonicalizeJson(reportBody)).digest('hex');

  return {
    ...reportBody,
    reportSha256,
  };
}
