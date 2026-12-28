import crypto from 'node:crypto';
import dgram from 'node:dgram';
import {
  FecMode,
  FecShard,
  decodeFecShards,
  encodeRatelessFountain,
  encodeReedSolomon,
} from './fecEngine';
import { canonicalizeJson, computeCrc32c } from './packetizer';
import { VChipEnclave } from './vchip';

export const PITCHER_MAGIC = Buffer.from('VKPC', 'ascii'); // 4 bytes
export const PITCHER_HEADER_SIZE = 44; // Fixed 44-byte big-endian header
export const MAX_FEC_SHARD_BYTES = 1200; // Empirically optimal shard bound (1,244B wire < 1,460B MSS, 0% frag)
export const MIN_FEC_SHARD_BYTES = 16;
export const MAX_DATAGRAM_BYTES = PITCHER_HEADER_SIZE + MAX_FEC_SHARD_BYTES; // 1,244 bytes
export const MAX_BATCH_MEMORY_BYTES = 8 * 1024 * 1024; // 8 MB saturating arithmetic cap per batch
export const MAX_TRACKED_BATCHES = 2048; // Bounded Catcher LRU cap (O(1) steady-state RAM under UDP floods)
export const BATCH_TTL_MS = 60_000; // 60s TTL sweep for stale/completed batch tombstones

export type DiodeFrameKind = 0x01 | 0x02; // 0x01 = FEC_SHARD, 0x02 = SIGNED_MANIFEST

export interface PitcherManifest {
  batchIdHex: string; // 16 hex chars (64-bit flow/batch ID)
  connector: 'syslog' | 'webhook' | 'industrial' | 'skies_receipt' | 'activecore_telemetry' | 'demo';
  relativePath: string;
  fecMode: FecMode;
  k: number;
  n: number;
  originalByteLength: number;
  payloadSha256: string;
  emittedAt: string;
  enclavePublicKeyHex: string;
  signatureHex: string;
}

export interface CatcherReassembledEvent {
  batchIdHex: string;
  connector: PitcherManifest['connector'];
  relativePath: string;
  fecMode: FecMode;
  k: number;
  n: number;
  receivedShards: number;
  recoveredMissingShards: number;
  payloadByteLength: number;
  payloadSha256: string;
  manifestSignatureVerified: boolean;
  payloadHashVerified: boolean;
  payloadUtf8: string;
  parsedJson: Record<string, unknown> | null;
  reassembledAt: string;
}

export interface CatcherHardeningStats {
  datagramsReceived: number;
  datagramsDroppedOversized: number;
  datagramsDroppedUndersized: number;
  datagramsDroppedBadMagicOrCrc: number;
  datagramsDroppedMemoryCap: number;
  batchesRejectedPathTraversal: number;
  batchesRejectedBadManifestSig: number;
  batchesRejectedHashMismatch: number;
  batchesCompleted: number;
  totalShardsRecoveredViaFec: number;
  activeInFlightBatches: number;
  trackedBatchesCount: number;
  batchesEvictedLruTtl: number;
}

/**
 * Saturating unsigned 32-bit addition to prevent integer wrapping on buffer size calculations.
 */
export function saturatingAdd(a: number, b: number, cap = MAX_BATCH_MEMORY_BYTES): number {
  if (!Number.isFinite(a) || !Number.isFinite(b) || a < 0 || b < 0) return cap;
  const sum = a + b;
  return sum > cap ? cap : sum;
}

/**
 * Strict Path Traversal Guard (is_safe_rel_path):
 * Rejects absolute paths, `..` traversal, NUL bytes, Windows drive letters (C:),
 * UNC paths, backslashes, and control characters.
 */
export function isSafeRelPath(candidate: string): boolean {
  if (typeof candidate !== 'string' || candidate.length === 0 || candidate.length > 256) {
    return false;
  }
  if (candidate.includes('\0') || candidate.includes('\\')) return false;
  if (/[\x00-\x1f\x7f]/.test(candidate)) return false;
  if (candidate.startsWith('/') || candidate.startsWith('~')) return false;
  if (/^[a-zA-Z]:/.test(candidate)) return false; // Windows drive letter
  const segments = candidate.split('/');
  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..') return false;
  }
  return true;
}

/**
 * Content Disarm & Reconstruction (CDR) + PCI DSS v4.0.1 Req 3.3/3.4 PAN/CVV Redaction.
 * Sanitizes outgoing payloads before they cross the unidirectional boundary.
 */
export function disarmAndSanitizePayload(
  input: Record<string, unknown>,
  options?: { maskPciPanCvv?: boolean; stripStatefulHeaders?: boolean }
): { sanitized: Record<string, unknown>; redactionsApplied: number } {
  const maskPci = options?.maskPciPanCvv ?? true;
  const stripHeaders = options?.stripStatefulHeaders ?? true;
  let redactionsApplied = 0;

  const STATEFUL_HEADER_KEYS = new Set([
    'cookie',
    'set-cookie',
    'authorization',
    'proxy-authorization',
    'connection',
    'keep-alive',
    'upgrade',
    'x-forwarded-for',
    'x-session-token',
  ]);
  const CVV_KEYS = new Set(['cvv', 'cvc', 'cvv2', 'securitycode', 'cardsecuritycode', 'pin']);

  const sanitizeValue = (key: string, val: unknown): unknown => {
    const lowerKey = key.toLowerCase();
    if (maskPci && CVV_KEYS.has(lowerKey)) {
      redactionsApplied += 1;
      return '***REDACTED_CVV***';
    }
    if (typeof val === 'string') {
      let cleaned = val.replace(/\0/g, '');
      if (maskPci) {
        // Mask 13-19 digit PAN patterns (with optional spaces/dashes), keeping last 4 digits per PCI DSS Req 3.3
        cleaned = cleaned.replace(/\b(?:\d[ -]*?){13,19}\b/g, (match) => {
          const digits = match.replace(/\D/g, '');
          if (digits.length < 13 || digits.length > 19) return match;
          redactionsApplied += 1;
          return `${'*'.repeat(digits.length - 4)}${digits.slice(-4)}`;
        });
      }
      return cleaned;
    }
    if (Array.isArray(val)) {
      return val.map((item) => sanitizeValue(key, item));
    }
    if (val && typeof val === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        if (stripHeaders && STATEFUL_HEADER_KEYS.has(k.toLowerCase())) {
          redactionsApplied += 1;
          continue;
        }
        out[k] = sanitizeValue(k, v);
      }
      return out;
    }
    return val;
  };

  return {
    sanitized: sanitizeValue('', input) as Record<string, unknown>,
    redactionsApplied,
  };
}

/**
 * Leaky-Bucket Pacing Limiter for Pitcher UDP Egress.
 * Prevents bursting faster than the Catcher's kernel SO_RCVBUF can drain.
 */
export class LeakyBucketRateLimiter {
  private readonly maxBytesPerSec: number;
  private tokensBytes: number;
  private lastRefillMs: number;
  public totalBytesPaced = 0;
  public totalDelayMs = 0;

  constructor(maxBytesPerSec = 10_000_000) {
    this.maxBytesPerSec = Math.max(10_000, maxBytesPerSec);
    this.tokensBytes = this.maxBytesPerSec;
    this.lastRefillMs = Date.now();
  }

  public async consume(bytes: number): Promise<void> {
    const now = Date.now();
    const elapsedSec = Math.max(0, (now - this.lastRefillMs) / 1000);
    this.tokensBytes = Math.min(this.maxBytesPerSec, this.tokensBytes + elapsedSec * this.maxBytesPerSec);
    this.lastRefillMs = now;

    if (this.tokensBytes < bytes) {
      const deficit = bytes - this.tokensBytes;
      const waitMs = Math.ceil((deficit / this.maxBytesPerSec) * 1000);
      this.totalDelayMs += waitMs;
      await new Promise((r) => setTimeout(r, waitMs));
      this.tokensBytes = 0;
      this.lastRefillMs = Date.now();
    } else {
      this.tokensBytes -= bytes;
    }
    this.totalBytesPaced += bytes;
  }
}

/**
 * Packs a single Pitcher datagram (44-byte Big-Endian header + body <= 960 bytes).
 * Header Layout [0..43]:
 *   [0..3]   Magic "VKPC"
 *   [4]      Version (0x01)
 *   [5]      FrameKind (0x01 = FEC_SHARD, 0x02 = SIGNED_MANIFEST)
 *   [6]      FecMode (0x01 = reed_solomon, 0x02 = raptorq_fountain)
 *   [7]      Reserved (0x00)
 *   [8..11]  32-bit Monotonic Sequence Number (uint32 BE)
 *   [12..19] 64-bit Batch / Flow ID (8 bytes)
 *   [20..21] symbolId (uint16 BE)
 *   [22..23] k (uint16 BE)
 *   [24..25] n (uint16 BE)
 *   [26..27] bodyLength (uint16 BE)
 *   [28..31] originalByteLength (uint32 BE)
 *   [32..35] Castagnoli CRC-32C over entire datagram with [32..35] zeroed (uint32 BE)
 *   [36..43] Reserved padding (8 bytes)
 */
export function packPitcherDatagram(params: {
  kind: DiodeFrameKind;
  fecMode: FecMode;
  monotonicSeq: number;
  batchIdBytes: Uint8Array; // 8 bytes
  symbolId: number;
  k: number;
  n: number;
  originalByteLength: number;
  body: Uint8Array;
}): Buffer {
  if (params.batchIdBytes.length !== 8) {
    throw new Error('batchIdBytes must be exact 8 bytes (64-bit flow/batch ID).');
  }
  if (params.body.length > MAX_FEC_SHARD_BYTES) {
    throw new Error(`Datagram body ${params.body.length}B exceeds strict ${MAX_FEC_SHARD_BYTES}B bound.`);
  }

  const buf = Buffer.alloc(PITCHER_HEADER_SIZE + params.body.length);
  PITCHER_MAGIC.copy(buf, 0);
  buf[4] = 0x01;
  buf[5] = params.kind;
  buf[6] = params.fecMode === 'reed_solomon' ? 0x01 : 0x02;
  buf[7] = 0x00;
  buf.writeUInt32BE(params.monotonicSeq >>> 0, 8);
  Buffer.from(params.batchIdBytes).copy(buf, 12);
  buf.writeUInt16BE(params.symbolId & 0xffff, 20);
  buf.writeUInt16BE(params.k & 0xffff, 22);
  buf.writeUInt16BE(params.n & 0xffff, 24);
  buf.writeUInt16BE(params.body.length & 0xffff, 26);
  buf.writeUInt32BE(params.originalByteLength >>> 0, 28);
  Buffer.from(params.body).copy(buf, PITCHER_HEADER_SIZE);

  const crc = computeCrc32c(buf);
  buf.writeUInt32BE(crc >>> 0, 32);
  return buf;
}

export function unpackPitcherDatagram(datagram: Uint8Array): {
  kind: DiodeFrameKind;
  fecMode: FecMode;
  monotonicSeq: number;
  batchIdHex: string;
  symbolId: number;
  k: number;
  n: number;
  bodyLength: number;
  originalByteLength: number;
  crcValid: boolean;
  body: Uint8Array;
} | null {
  if (datagram.length < PITCHER_HEADER_SIZE || datagram.length > MAX_DATAGRAM_BYTES) {
    return null;
  }
  const buf = Buffer.from(datagram);
  if (buf[0] !== 0x56 || buf[1] !== 0x4b || buf[2] !== 0x50 || buf[3] !== 0x43) {
    return null;
  }
  const storedCrc = buf.readUInt32BE(32);
  const copy = Buffer.from(buf);
  copy.writeUInt32BE(0, 32);
  const computedCrc = computeCrc32c(copy);
  const crcValid = storedCrc === computedCrc;

  const kind = buf[5] as DiodeFrameKind;
  const fecMode: FecMode = buf[6] === 0x02 ? 'raptorq_fountain' : 'reed_solomon';
  const monotonicSeq = buf.readUInt32BE(8);
  const batchIdHex = buf.subarray(12, 20).toString('hex');
  const symbolId = buf.readUInt16BE(20);
  const k = buf.readUInt16BE(22);
  const n = buf.readUInt16BE(24);
  const bodyLength = buf.readUInt16BE(26);
  const originalByteLength = buf.readUInt32BE(28);

  if (PITCHER_HEADER_SIZE + bodyLength !== buf.length) {
    return null;
  }

  return {
    kind,
    fecMode,
    monotonicSeq,
    batchIdHex,
    symbolId,
    k,
    n,
    bodyLength,
    originalByteLength,
    crcValid,
    body: new Uint8Array(buf.subarray(PITCHER_HEADER_SIZE, PITCHER_HEADER_SIZE + bodyLength)),
  };
}

/**
 * Unidirectional Pitcher (High-Trust Enclave Side)
 * - Sanitizes payloads (CDR + PCI masking), validates relative path safety, encodes with RS or RaptorQ Fountain FEC,
 *   signs a cryptographic manifest with the V-Chip enclave key, and streams datagrams over fire-and-forget UDP
 *   through a leaky-bucket rate limiter.
 */
export class UnidirectionalPitcher {
  private monotonicSeq = 0;
  private readonly rateLimiter: LeakyBucketRateLimiter;

  constructor(maxBytesPerSec = 25_000_000) {
    this.rateLimiter = new LeakyBucketRateLimiter(maxBytesPerSec);
  }

  public getRateLimiterStats() {
    return {
      totalBytesPaced: this.rateLimiter.totalBytesPaced,
      totalDelayMs: this.rateLimiter.totalDelayMs,
    };
  }

  public async transmitBatch(params: {
    targetHost: string;
    targetPort: number;
    connector: PitcherManifest['connector'];
    relativePath: string;
    payload: Record<string, unknown>;
    fecMode: FecMode;
    shardSize?: number;
    parityShards?: number;
    vchip: VChipEnclave;
    maskPciPanCvv?: boolean;
  }): Promise<{
    batchIdHex: string;
    fecMode: FecMode;
    k: number;
    n: number;
    datagramsSent: number;
    payloadSha256: string;
    redactionsApplied: number;
  }> {
    if (params.vchip.isEstopLatched()) {
      throw new Error('ESTOP_LATCHED: Pitcher unidirectional egress blocked while ESTOP is active.');
    }
    if (!isSafeRelPath(params.relativePath)) {
      throw new Error(`PATH_TRAVERSAL_BLOCKED: Unsafe relativePath "${params.relativePath}".`);
    }

    const { sanitized, redactionsApplied } = disarmAndSanitizePayload(params.payload, {
      maskPciPanCvv: params.maskPciPanCvv ?? true,
      stripStatefulHeaders: true,
    });
    const canonicalStr = canonicalizeJson(sanitized);
    const payloadBytes = new TextEncoder().encode(canonicalStr);
    if (payloadBytes.length > MAX_BATCH_MEMORY_BYTES) {
      throw new Error(`BATCH_MEMORY_CAP_EXCEEDED: Payload ${payloadBytes.length}B exceeds 8 MB cap.`);
    }

    const batchIdBytes = crypto.randomBytes(8);
    const batchIdHex = batchIdBytes.toString('hex');
    const payloadSha256 = crypto.createHash('sha256').update(payloadBytes).digest('hex');

    const shardSize = Math.min(MAX_FEC_SHARD_BYTES, Math.max(MIN_FEC_SHARD_BYTES, params.shardSize ?? 1200));
    const encoded =
      params.fecMode === 'reed_solomon'
        ? encodeReedSolomon({ payload: payloadBytes, shardSize, parityShards: params.parityShards })
        : encodeRatelessFountain({ payload: payloadBytes, shardSize, repairSymbols: params.parityShards });

    const manifestBody = {
      batchIdHex,
      connector: params.connector,
      relativePath: params.relativePath,
      fecMode: params.fecMode,
      k: encoded.k,
      n: encoded.n,
      originalByteLength: payloadBytes.length,
      payloadSha256,
      emittedAt: new Date().toISOString(),
      enclavePublicKeyHex: params.vchip.getPublicKeyHex(),
    };
    const manifestSigHex = Buffer.from(
      params.vchip.signBytes(new TextEncoder().encode(canonicalizeJson(manifestBody)))
    ).toString('hex');

    const manifest: PitcherManifest = { ...manifestBody, signatureHex: manifestSigHex };
    const manifestBytes = new TextEncoder().encode(canonicalizeJson(manifest));

    const datagrams: Buffer[] = [];
    // Send manifest twice (beginning and end) for unidirectional loss resilience
    const buildManifestDgram = () =>
      packPitcherDatagram({
        kind: 0x02,
        fecMode: params.fecMode,
        monotonicSeq: ++this.monotonicSeq,
        batchIdBytes,
        symbolId: 0,
        k: encoded.k,
        n: encoded.n,
        originalByteLength: payloadBytes.length,
        body: manifestBytes,
      });

    datagrams.push(buildManifestDgram());
    for (const shard of encoded.shards) {
      datagrams.push(
        packPitcherDatagram({
          kind: 0x01,
          fecMode: params.fecMode,
          monotonicSeq: ++this.monotonicSeq,
          batchIdBytes,
          symbolId: shard.symbolId,
          k: shard.k,
          n: shard.n,
          originalByteLength: shard.originalByteLength,
          body: shard.data,
        })
      );
    }
    datagrams.push(buildManifestDgram());

    const sock = dgram.createSocket('udp4');
    try {
      for (const dg of datagrams) {
        await this.rateLimiter.consume(dg.length);
        await new Promise<void>((resolve, reject) => {
          sock.send(dg, params.targetPort, params.targetHost, (err) => {
            if (err) reject(err);
            else resolve();
          });
        });
      }
    } finally {
      sock.close();
    }

    return {
      batchIdHex,
      fecMode: params.fecMode,
      k: encoded.k,
      n: encoded.n,
      datagramsSent: datagrams.length,
      payloadSha256,
      redactionsApplied,
    };
  }
}

interface InFlightBatch {
  batchIdHex: string;
  manifest: PitcherManifest | null;
  shards: Map<number, FecShard>;
  allocatedBytes: number;
  completed: boolean;
  failed: boolean;
  createdAtMs: number;
}

/**
 * Hardened Unidirectional Catcher (Low-Trust External Side)
 * - Drops oversized (> MAX_DATAGRAM_BYTES) or undersized (< PITCHER_HEADER_SIZE) UDP datagrams before buffering.
 * - Enforces 8 MB saturating arithmetic memory cap per in-flight batch.
 * - Validates relative paths via isSafeRelPath().
 * - Verifies Ed25519 signature on Pitcher manifest and SHA-256 hash of FEC-reconstructed payload.
 */
export class HardenedCatcher {
  private server: dgram.Socket | null = null;
  private boundPort = 0;
  private boundHost = '127.0.0.1';
  private readonly batches = new Map<string, InFlightBatch>();
  private readonly completedEvents: CatcherReassembledEvent[] = [];
  private readonly onReassembled?: (evt: CatcherReassembledEvent) => void;
  private readonly trustedPublicKeyHex?: string;

  private stats: CatcherHardeningStats = {
    datagramsReceived: 0,
    datagramsDroppedOversized: 0,
    datagramsDroppedUndersized: 0,
    datagramsDroppedBadMagicOrCrc: 0,
    datagramsDroppedMemoryCap: 0,
    batchesRejectedPathTraversal: 0,
    batchesRejectedBadManifestSig: 0,
    batchesRejectedHashMismatch: 0,
    batchesCompleted: 0,
    totalShardsRecoveredViaFec: 0,
    activeInFlightBatches: 0,
    trackedBatchesCount: 0,
    batchesEvictedLruTtl: 0,
  };
  private readonly maxTrackedBatches: number;
  private readonly batchTtlMs: number;

  constructor(options?: {
    trustedPublicKeyHex?: string;
    onReassembled?: (evt: CatcherReassembledEvent) => void;
    maxTrackedBatches?: number;
    batchTtlMs?: number;
  }) {
    this.trustedPublicKeyHex = options?.trustedPublicKeyHex;
    this.onReassembled = options?.onReassembled;
    this.maxTrackedBatches = Math.max(32, options?.maxTrackedBatches ?? MAX_TRACKED_BATCHES);
    this.batchTtlMs = Math.max(1000, options?.batchTtlMs ?? BATCH_TTL_MS);
  }

  public async start(port = 0, host = '127.0.0.1'): Promise<{ host: string; port: number }> {
    if (this.server && this.boundPort > 0) {
      return { host: this.boundHost, port: this.boundPort };
    }
    return new Promise((resolve, reject) => {
      const sock = dgram.createSocket('udp4');
      sock.on('message', (msg) => {
        this.processDatagram(msg);
      });
      sock.on('error', reject);
      sock.bind(port, host, () => {
        const addr = sock.address();
        this.server = sock;
        this.boundHost = addr.address;
        this.boundPort = addr.port;
        resolve({ host: this.boundHost, port: this.boundPort });
      });
    });
  }

  public async close(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolve) => {
      this.server!.close(() => resolve());
    });
    this.server = null;
    this.boundPort = 0;
  }

  public getStats(): CatcherHardeningStats {
    return {
      ...this.stats,
      activeInFlightBatches: Array.from(this.batches.values()).filter((b) => !b.completed && !b.failed).length,
      trackedBatchesCount: this.batches.size,
    };
  }

  private evictStaleAndOverflowBatches(nowMs: number): void {
    // 1. TTL sweep for expired tombstones / stalled batches
    if (this.batches.size >= this.maxTrackedBatches) {
      for (const [id, b] of this.batches.entries()) {
        if (nowMs - b.createdAtMs > this.batchTtlMs) {
          b.shards.clear();
          this.batches.delete(id);
          this.stats.batchesEvictedLruTtl += 1;
        }
      }
    }
    // 2. Strict LRU cap (Map preserves insertion order; evict oldest until strictly under cap)
    while (this.batches.size >= this.maxTrackedBatches) {
      const oldestKey = this.batches.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.batches.get(oldestKey);
      oldest?.shards.clear();
      this.batches.delete(oldestKey);
      this.stats.batchesEvictedLruTtl += 1;
    }
  }

  public listCompletedEvents(): CatcherReassembledEvent[] {
    return this.completedEvents.slice();
  }

  public processDatagram(raw: Uint8Array): CatcherReassembledEvent | null {
    this.stats.datagramsReceived += 1;

    // 1. Strict frame size bounds prior to allocation
    if (raw.length > MAX_DATAGRAM_BYTES) {
      this.stats.datagramsDroppedOversized += 1;
      return null;
    }
    if (raw.length < PITCHER_HEADER_SIZE) {
      this.stats.datagramsDroppedUndersized += 1;
      return null;
    }

    const parsed = unpackPitcherDatagram(raw);
    if (!parsed || !parsed.crcValid) {
      this.stats.datagramsDroppedBadMagicOrCrc += 1;
      return null;
    }

    let batch = this.batches.get(parsed.batchIdHex);
    if (!batch) {
      this.evictStaleAndOverflowBatches(Date.now());
      batch = {
        batchIdHex: parsed.batchIdHex,
        manifest: null,
        shards: new Map(),
        allocatedBytes: 0,
        completed: false,
        failed: false,
        createdAtMs: Date.now(),
      };
      this.batches.set(parsed.batchIdHex, batch);
    }

    if (batch.completed || batch.failed) {
      return null;
    }

    // 2. 8 MB Saturating Arithmetic Memory Cap
    const nextAlloc = saturatingAdd(batch.allocatedBytes, parsed.body.length, MAX_BATCH_MEMORY_BYTES + 1);
    if (nextAlloc > MAX_BATCH_MEMORY_BYTES) {
      this.stats.datagramsDroppedMemoryCap += 1;
      batch.failed = true;
      batch.shards.clear(); // Fault-isolated buffer flush
      return null;
    }
    batch.allocatedBytes = nextAlloc;

    try {
      if (parsed.kind === 0x02) {
        const manifest = JSON.parse(new TextDecoder('utf-8').decode(parsed.body)) as PitcherManifest;
        // 3. Path traversal validation
        if (!isSafeRelPath(manifest.relativePath)) {
          this.stats.batchesRejectedPathTraversal += 1;
          batch.failed = true;
          batch.shards.clear();
          return null;
        }
        // 4. Verify Ed25519 manifest signature
        if (!this.verifyManifestSignature(manifest)) {
          this.stats.batchesRejectedBadManifestSig += 1;
          batch.failed = true;
          batch.shards.clear();
          return null;
        }
        batch.manifest = manifest;
      } else if (parsed.kind === 0x01) {
        if (!batch.shards.has(parsed.symbolId)) {
          batch.shards.set(parsed.symbolId, {
            mode: parsed.fecMode,
            symbolId: parsed.symbolId,
            k: parsed.k,
            n: parsed.n,
            shardSize: parsed.bodyLength,
            originalByteLength: parsed.originalByteLength,
            data: parsed.body,
          });
        }
      }

      // 5. Attempt FEC reconstruction once manifest + >= k shards are present
      if (batch.manifest && batch.shards.size >= batch.manifest.k) {
        const decoded = decodeFecShards(Array.from(batch.shards.values()));
        const recomputedHash = crypto.createHash('sha256').update(decoded.payload).digest('hex');

        if (recomputedHash !== batch.manifest.payloadSha256) {
          this.stats.batchesRejectedHashMismatch += 1;
          batch.failed = true;
          batch.shards.clear();
          return null;
        }

        const payloadUtf8 = new TextDecoder('utf-8').decode(decoded.payload);
        let parsedJson: Record<string, unknown> | null = null;
        try {
          parsedJson = JSON.parse(payloadUtf8) as Record<string, unknown>;
        } catch {
          parsedJson = null;
        }

        const evt: CatcherReassembledEvent = {
          batchIdHex: batch.batchIdHex,
          connector: batch.manifest.connector,
          relativePath: batch.manifest.relativePath,
          fecMode: decoded.mode,
          k: decoded.k,
          n: batch.manifest.n,
          receivedShards: decoded.receivedCount,
          recoveredMissingShards: decoded.recoveredMissingCount,
          payloadByteLength: decoded.payload.length,
          payloadSha256: recomputedHash,
          manifestSignatureVerified: true,
          payloadHashVerified: true,
          payloadUtf8,
          parsedJson,
          reassembledAt: new Date().toISOString(),
        };

        batch.completed = true;
        batch.shards.clear(); // Release RAM immediately after reassembly
        this.stats.batchesCompleted += 1;
        this.stats.totalShardsRecoveredViaFec += decoded.recoveredMissingCount;
        this.completedEvents.unshift(evt);
        if (this.completedEvents.length > 100) this.completedEvents.pop();
        this.onReassembled?.(evt);
        return evt;
      }
    } catch {
      // Fault isolation: flush contaminated batch without crashing Catcher
      batch.failed = true;
      batch.shards.clear();
    }

    return null;
  }

  private verifyManifestSignature(manifest: PitcherManifest): boolean {
    if (this.trustedPublicKeyHex && manifest.enclavePublicKeyHex !== this.trustedPublicKeyHex) {
      return false;
    }
    try {
      const { signatureHex, ...body } = manifest;
      const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
      const spkiDer = Buffer.concat([spkiPrefix, Buffer.from(manifest.enclavePublicKeyHex, 'hex')]);
      const pubKey = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
      return crypto.verify(
        null,
        Buffer.from(canonicalizeJson(body), 'utf8'),
        pubKey,
        Buffer.from(signatureHex, 'hex')
      );
    } catch {
      return false;
    }
  }
}
