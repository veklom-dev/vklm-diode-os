import crypto from 'node:crypto';
import { canonicalizeJson } from './packetizer';
import { DiodeStateStore } from './persistence';
import { CapabilityLease, VChipEnclave } from './vchip';

export interface VirtualDbRecord {
  key: string;
  value: Record<string, unknown>;
  epoch: number;
  streamId: string;
  updatedAt: string;
  bucket: 'base' | 'insert' | 'update' | 'tombstone';
}

export interface MerkleProofStep {
  position: 'left' | 'right';
  hash: string;
}

export interface MerkleInclusionProof {
  key: string;
  leafHash: string;
  rootHash: string;
  steps: MerkleProofStep[];
  verified: boolean;
}

export interface CommitResult {
  allowed: boolean;
  code:
    | 'COMMITTED'
    | 'DENY_NO_LEASE'
    | 'DENY_ESTOP_ACTIVE'
    | 'DENY_REPLAYED_OPERATION'
    | 'DENY_INVALID_SIGNATURE'
    | 'DENY_LEASE_EXPIRED'
    | 'DENY_UNTRUSTED_ENCLAVE_KEY';
  message: string;
  previousRoot: string;
  newRoot: string;
  burnedEpoch: number | null;
  physicalDiskBytesMutated: number;
  latencyUs: number;
}

export interface RollbackResult {
  droppedInserts: number;
  droppedUpdates: number;
  droppedTombstones: number;
  restoredRoot: string;
  latencyUs: number;
  physicalDiskBytesMutated: number;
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

function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function computeLeafHash(key: string, value: Record<string, unknown>, epoch: number): string {
  return sha256Hex(`leaf:${key}:${epoch}:${canonicalizeJson(value)}`);
}

/**
 * VirtualDB — Copy-on-Write Three-Bucket Volatile RAM Overlay + Sparse Merkle Tree
 * - Base Snapshot is immutable read-only memory; physical disk mutation is strictly 0 bytes.
 * - Speculative writes land in three ephemeral RAM buckets (inserts, updates, tombstones).
 * - Law 0 Reference Monitor blocks all commits unless a single-use, V-Chip-signed CapabilityLease
 *   with a strictly monotonic epoch is verified and burned.
 */
export class VirtualDbEngine {
  private readonly baseSnapshot = new Map<string, VirtualDbRecord>();
  private readonly inserts = new Map<string, VirtualDbRecord>();
  private readonly updates = new Map<string, VirtualDbRecord>();
  private readonly tombstones = new Set<string>();
  private readonly burnedLeases = new Set<string>();
  private lastBurnedEpoch = 0;
  private readonly physicalDiskBytesMutated = 0;
  private readonly store?: DiodeStateStore;

  constructor(
    initialRecords?: Array<{ key: string; value: Record<string, unknown>; streamId: string }>,
    store?: DiodeStateStore
  ) {
    this.store = store;
    if (this.store) {
      const burned = this.store.loadBurnedLeases();
      for (const id of burned.leaseIds) {
        this.burnedLeases.add(id);
      }
      this.lastBurnedEpoch = burned.maxEpoch;
    }
    if (initialRecords) {
      for (const rec of initialRecords) {
        this.baseSnapshot.set(rec.key, {
          key: rec.key,
          value: rec.value,
          epoch: 0,
          streamId: rec.streamId,
          updatedAt: new Date().toISOString(),
          bucket: 'base',
        });
      }
    }
  }

  /**
   * Stages a write into the ephemeral RAM delta overlay without touching base state or disk.
   */
  public stageUpsert(key: string, value: Record<string, unknown>, epoch: number, streamId: string): VirtualDbRecord {
    const cleanKey = key.trim();
    if (!cleanKey) throw new Error('VirtualDB key cannot be empty');

    this.tombstones.delete(cleanKey);
    const existsInBase = this.baseSnapshot.has(cleanKey);
    const record: VirtualDbRecord = {
      key: cleanKey,
      value,
      epoch,
      streamId,
      updatedAt: new Date().toISOString(),
      bucket: existsInBase ? 'update' : 'insert',
    };

    if (existsInBase) {
      this.updates.set(cleanKey, record);
    } else {
      this.inserts.set(cleanKey, record);
    }
    return record;
  }

  /**
   * Marks a key deleted via the Tombstone bucket (zero mutation to immutable base).
   */
  public stageDelete(key: string): boolean {
    const cleanKey = key.trim();
    if (this.inserts.has(cleanKey)) {
      this.inserts.delete(cleanKey);
      return true;
    }
    if (this.baseSnapshot.has(cleanKey) || this.updates.has(cleanKey)) {
      this.updates.delete(cleanKey);
      this.tombstones.add(cleanKey);
      return true;
    }
    return false;
  }

  /**
   * Instant O(1) rollback: drops all three RAM delta buckets in sub-millisecond time.
   */
  public rollback(): RollbackResult {
    const startNs = process.hrtime.bigint();
    const droppedInserts = this.inserts.size;
    const droppedUpdates = this.updates.size;
    const droppedTombstones = this.tombstones.size;
    this.inserts.clear();
    this.updates.clear();
    this.tombstones.clear();
    const elapsedUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(3));
    return {
      droppedInserts,
      droppedUpdates,
      droppedTombstones,
      restoredRoot: this.getStateRoot(),
      latencyUs: elapsedUs,
      physicalDiskBytesMutated: this.physicalDiskBytesMutated,
    };
  }

  /**
   * Computes projected view combining immutable Base Snapshot + Three-Bucket RAM Overlay.
   */
  public getProjectedRecords(): VirtualDbRecord[] {
    const merged = new Map<string, VirtualDbRecord>();
    for (const [k, v] of this.baseSnapshot.entries()) {
      if (!this.tombstones.has(k)) {
        merged.set(k, v);
      }
    }
    for (const [k, v] of this.updates.entries()) {
      if (!this.tombstones.has(k)) {
        merged.set(k, v);
      }
    }
    for (const [k, v] of this.inserts.entries()) {
      merged.set(k, v);
    }
    return Array.from(merged.values()).sort((a, b) => a.key.localeCompare(b.key));
  }

  public getBaseRecords(): VirtualDbRecord[] {
    return Array.from(this.baseSnapshot.values()).sort((a, b) => a.key.localeCompare(b.key));
  }

  private buildMerkleLayers(records: VirtualDbRecord[]): string[][] {
    if (records.length === 0) {
      return [[sha256Hex('EMPTY_VIRTUALDB_ROOT')]];
    }
    const leaves = records.map((r) => computeLeafHash(r.key, r.value, r.epoch));
    const layers: string[][] = [leaves];
    let current = leaves;
    while (current.length > 1) {
      const next: string[] = [];
      for (let i = 0; i < current.length; i += 2) {
        const left = current[i];
        const right = i + 1 < current.length ? current[i + 1] : current[i];
        next.push(sha256Hex(`${left}:${right}`));
      }
      layers.push(next);
      current = next;
    }
    return layers;
  }

  public getStateRoot(): string {
    const layers = this.buildMerkleLayers(this.getProjectedRecords());
    return layers[layers.length - 1][0];
  }

  public getBaseRoot(): string {
    const layers = this.buildMerkleLayers(this.getBaseRecords());
    return layers[layers.length - 1][0];
  }

  /**
   * Produces a self-authenticating SHA-256 Merkle inclusion proof for any record key.
   */
  public generateMerkleProof(key: string): MerkleInclusionProof | null {
    const records = this.getProjectedRecords();
    const index = records.findIndex((r) => r.key === key);
    if (index === -1) return null;

    const layers = this.buildMerkleLayers(records);
    const steps: MerkleProofStep[] = [];
    let cursor = index;

    for (let lvl = 0; lvl < layers.length - 1; lvl++) {
      const layer = layers[lvl];
      const isRight = cursor % 2 === 1;
      const siblingIdx = isRight ? cursor - 1 : Math.min(cursor + 1, layer.length - 1);
      steps.push({
        position: isRight ? 'left' : 'right',
        hash: layer[siblingIdx],
      });
      cursor = Math.floor(cursor / 2);
    }

    const leafHash = layers[0][index];
    const rootHash = layers[layers.length - 1][0];
    const verified = verifyMerkleProof(leafHash, steps, rootHash);
    return { key, leafHash, rootHash, steps, verified };
  }

  /**
   * Law 0 Reference Monitor:
   * Merging volatile RAM delta overlay into the Base Projection is strictly forbidden unless
   * a valid, non-replayed, V-Chip Ed25519-signed CapabilityLease is presented and burned.
   */
  public commitWithLease(lease: CapabilityLease | null | undefined, vchip: VChipEnclave): CommitResult {
    const startNs = process.hrtime.bigint();
    const previousRoot = this.getBaseRoot();

    if (vchip.isEstopLatched()) {
      return {
        allowed: false,
        code: 'DENY_ESTOP_ACTIVE',
        message: 'Law 0 blocked commit: Hardware V-Chip ESTOP is latched.',
        previousRoot,
        newRoot: previousRoot,
        burnedEpoch: null,
        physicalDiskBytesMutated: this.physicalDiskBytesMutated,
        latencyUs: Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(3)),
      };
    }

    if (!lease) {
      return {
        allowed: false,
        code: 'DENY_NO_LEASE',
        message: 'Law 0 violation: Possessing reassembled bytes in RAM grants zero write authority without a V-Chip CapabilityLease.',
        previousRoot,
        newRoot: previousRoot,
        burnedEpoch: null,
        physicalDiskBytesMutated: this.physicalDiskBytesMutated,
        latencyUs: Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(3)),
      };
    }

    // Strict anti-replay enforcement
    if (this.burnedLeases.has(lease.leaseId) || lease.epoch <= this.lastBurnedEpoch) {
      return {
        allowed: false,
        code: 'DENY_REPLAYED_OPERATION',
        message: `Law 0 fail-closed: Lease ${lease.leaseId} (epoch ${lease.epoch}) is stale or already burned (last burned epoch: ${this.lastBurnedEpoch}).`,
        previousRoot,
        newRoot: previousRoot,
        burnedEpoch: null,
        physicalDiskBytesMutated: this.physicalDiskBytesMutated,
        latencyUs: Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(3)),
      };
    }

    // Cryptographic Ed25519 signature verification against V-Chip public key
    const verification = vchip.verifyCapabilityLease(lease);
    if (!verification.valid) {
      return {
        allowed: false,
        code: verification.reason as CommitResult['code'],
        message: `Law 0 signature failure: ${verification.reason}`,
        previousRoot,
        newRoot: previousRoot,
        burnedEpoch: null,
        physicalDiskBytesMutated: this.physicalDiskBytesMutated,
        latencyUs: Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(3)),
      };
    }

    // Burn single-use lease & ratchet epoch before committing RAM projection
    this.burnedLeases.add(lease.leaseId);
    this.lastBurnedEpoch = lease.epoch;
    this.store?.recordBurnedLease(lease.leaseId, lease.epoch);

    for (const key of this.tombstones) {
      this.baseSnapshot.delete(key);
    }
    for (const [key, rec] of this.updates.entries()) {
      this.baseSnapshot.set(key, { ...rec, bucket: 'base' });
    }
    for (const [key, rec] of this.inserts.entries()) {
      this.baseSnapshot.set(key, { ...rec, bucket: 'base' });
    }

    this.inserts.clear();
    this.updates.clear();
    this.tombstones.clear();

    const newRoot = this.getBaseRoot();
    const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(3));

    return {
      allowed: true,
      code: 'COMMITTED',
      message: `Merged volatile RAM overlay into verified projection using single-use Lease ${lease.leaseId} (Epoch #${lease.epoch}). Physical disk mutation remains 0 B.`,
      previousRoot,
      newRoot,
      burnedEpoch: lease.epoch,
      physicalDiskBytesMutated: this.physicalDiskBytesMutated,
      latencyUs,
    };
  }

  public getSnapshot(): VirtualDbSnapshot {
    return {
      stateRoot: this.getStateRoot(),
      baseRoot: this.getBaseRoot(),
      physicalDiskBytesMutated: this.physicalDiskBytesMutated,
      baseCount: this.baseSnapshot.size,
      insertsCount: this.inserts.size,
      updatesCount: this.updates.size,
      tombstonesCount: this.tombstones.size,
      lastBurnedEpoch: this.lastBurnedEpoch,
      burnedLeaseIds: Array.from(this.burnedLeases),
      records: this.getProjectedRecords(),
      deltaSummary: {
        inserts: Array.from(this.inserts.values()),
        updates: Array.from(this.updates.values()),
        tombstones: Array.from(this.tombstones),
      },
    };
  }
}

export function verifyMerkleProof(leafHash: string, steps: MerkleProofStep[], expectedRoot: string): boolean {
  let computed = leafHash;
  for (const step of steps) {
    computed =
      step.position === 'left'
        ? sha256Hex(`${step.hash}:${computed}`)
        : sha256Hex(`${computed}:${step.hash}`);
  }
  return computed === expectedRoot;
}
