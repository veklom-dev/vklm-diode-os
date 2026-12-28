import crypto from 'node:crypto';
import { KeyProvider, SoftwareRamKeyProvider } from './keyProvider';
import { canonicalizeJson } from './packetizer';
import { DiodeStateStore } from './persistence';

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
  keyProviderKind: string;
  hardwareBacked: boolean;
  epochPersisted: boolean;
}

/**
 * V-Chip Cryptographic Enclave
 * - Uses pluggable KeyProvider (SoftwareRam, AES-256-GCM EncryptedKeyfile, or fail-closed PKCS#11 HSM).
 * - Persists strictly monotonic epoch counter (CR1) & ESTOP latch state into SQLite WAL when a store is attached
 *   so anti-rollback holds across process restarts.
 * - Hardware Master ESTOP zeroes the private key handle in sub-microsecond time.
 */
export class VChipEnclave {
  private readonly enclaveId: string;
  private readonly keyProvider: KeyProvider;
  private readonly store?: DiodeStateStore;
  private monotonicEpoch = 0;
  private estopLatched = false;
  private estopReason: string | null = null;
  private estopTriggeredAt: string | null = null;
  private estopZeroizeLatencyUs: number | null = null;
  private totalSignaturesIssued = 0;
  private totalLeasesMinted = 0;

  constructor(enclaveId = 'VCHIP-OT-01', options?: { keyProvider?: KeyProvider; store?: DiodeStateStore }) {
    this.enclaveId = enclaveId;
    this.keyProvider = options?.keyProvider ?? new SoftwareRamKeyProvider(enclaveId);
    this.store = options?.store;

    if (this.store) {
      const saved = this.store.loadEnclaveState(enclaveId);
      if (saved) {
        this.monotonicEpoch = saved.monotonicEpoch;
        this.totalSignaturesIssued = saved.totalSignaturesIssued;
        this.totalLeasesMinted = saved.totalLeasesMinted;
        if (saved.estopLatched) {
          this.estopLatched = true;
          this.estopReason = saved.estopReason ?? 'Persisted ESTOP latch from prior session';
          this.estopTriggeredAt = saved.estopTriggeredAt;
          this.keyProvider.zeroize();
        }
      }
      this.persistState();
    }
  }

  private persistState(): void {
    if (!this.store) return;
    this.store.saveEnclaveState({
      enclaveId: this.enclaveId,
      monotonicEpoch: this.monotonicEpoch,
      pufFingerprint: this.keyProvider.getFingerprint(),
      publicKeyHex: this.keyProvider.getPublicKeyHex(),
      estopLatched: this.estopLatched,
      estopReason: this.estopReason,
      estopTriggeredAt: this.estopTriggeredAt,
      totalSignaturesIssued: this.totalSignaturesIssued,
      totalLeasesMinted: this.totalLeasesMinted,
      keyProviderKind: this.keyProvider.kind,
    });
  }

  public getStatus(): VChipStatus {
    return {
      enclaveId: this.enclaveId,
      pufFingerprint: this.keyProvider.getFingerprint(),
      publicKeyHex: this.keyProvider.getPublicKeyHex(),
      monotonicEpoch: this.monotonicEpoch,
      estopLatched: this.estopLatched,
      estopReason: this.estopReason,
      estopTriggeredAt: this.estopTriggeredAt,
      estopZeroizeLatencyUs: this.estopZeroizeLatencyUs,
      totalSignaturesIssued: this.totalSignaturesIssued,
      totalLeasesMinted: this.totalLeasesMinted,
      keyZeroized: this.keyProvider.isZeroized(),
      keyProviderKind: this.keyProvider.kind,
      hardwareBacked: this.keyProvider.hardwareBacked,
      epochPersisted: Boolean(this.store?.persistent),
    };
  }

  public getPublicKeyHex(): string {
    return this.keyProvider.getPublicKeyHex();
  }

  public getCurrentEpoch(): number {
    return this.monotonicEpoch;
  }

  public isEstopLatched(): boolean {
    return this.estopLatched;
  }

  /**
   * Advances the monotonic counter CR1 by +1 (anti-rollback ratchet, persisted to WAL when configured).
   */
  public advanceEpoch(): number {
    if (this.estopLatched || this.keyProvider.isZeroized()) {
      throw new Error('VCHIP_ESTOP_LATCHED: Volatile keys zeroized; hardware re-key ceremony required.');
    }
    this.monotonicEpoch += 1;
    this.persistState();
    return this.monotonicEpoch;
  }

  /**
   * Signs an arbitrary byte buffer using the active KeyProvider's Ed25519 private key.
   */
  public signBytes(message: Uint8Array): Uint8Array {
    if (this.estopLatched || this.keyProvider.isZeroized()) {
      throw new Error('VCHIP_ESTOP_LATCHED: Signing blocked because ESTOP zeroized the enclave.');
    }
    const sig = this.keyProvider.sign(message);
    this.totalSignaturesIssued += 1;
    this.persistState();
    return sig;
  }

  /**
   * Verifies an Ed25519 signature against the enclave's public key (works even after ESTOP).
   */
  public verifyBytes(message: Uint8Array, signature: Uint8Array): boolean {
    return this.keyProvider.verify(message, signature);
  }

  /**
   * Mints a single-use, Ed25519-signed CapabilityLease required by Law 0 for state commits.
   */
  public mintCapabilityLease(scope: string, targetKey: string, ttlMs = 120_000): CapabilityLease {
    if (this.estopLatched || this.keyProvider.isZeroized()) {
      throw new Error('VCHIP_ESTOP_LATCHED: Cannot mint CapabilityLease while ESTOP is active.');
    }
    const epoch = this.advanceEpoch();
    const now = Date.now();
    const leaseBody = {
      leaseId: `lease_${crypto.randomBytes(6).toString('hex')}`,
      epoch,
      scope,
      targetKey,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttlMs).toISOString(),
      enclavePublicKeyHex: this.keyProvider.getPublicKeyHex(),
    };
    const canonical = Buffer.from(canonicalizeJson(leaseBody), 'utf8');
    const signatureHex = Buffer.from(this.signBytes(canonical)).toString('hex');
    this.totalLeasesMinted += 1;
    this.persistState();
    return {
      ...leaseBody,
      signatureHex,
    };
  }

  /**
   * Cryptographically verifies a CapabilityLease signature and expiration.
   */
  public verifyCapabilityLease(lease: CapabilityLease): { valid: boolean; reason: string } {
    if (lease.enclavePublicKeyHex !== this.keyProvider.getPublicKeyHex()) {
      return { valid: false, reason: 'DENY_UNTRUSTED_ENCLAVE_KEY' };
    }
    if (Date.now() > Date.parse(lease.expiresAt)) {
      return { valid: false, reason: 'DENY_LEASE_EXPIRED' };
    }
    const leaseBody = {
      leaseId: lease.leaseId,
      epoch: lease.epoch,
      scope: lease.scope,
      targetKey: lease.targetKey,
      issuedAt: lease.issuedAt,
      expiresAt: lease.expiresAt,
      enclavePublicKeyHex: lease.enclavePublicKeyHex,
    };
    const canonical = Buffer.from(canonicalizeJson(leaseBody), 'utf8');
    const sigBuf = Buffer.from(lease.signatureHex, 'hex');
    const ok = this.verifyBytes(canonical, sigBuf);
    return ok ? { valid: true, reason: 'VERIFIED' } : { valid: false, reason: 'DENY_INVALID_SIGNATURE' };
  }

  /**
   * Master ESTOP: Immediately zeroes private key handle and latches gate (persisted to WAL).
   */
  public triggerEstop(reason: string): VChipStatus {
    const startNs = process.hrtime.bigint();
    this.keyProvider.zeroize();
    this.estopLatched = true;
    this.estopReason = reason;
    this.estopTriggeredAt = new Date().toISOString();
    const elapsedNs = Number(process.hrtime.bigint() - startNs);
    this.estopZeroizeLatencyUs = Number((elapsedNs / 1000).toFixed(3));
    this.persistState();
    return this.getStatus();
  }

  /**
   * Explicit Re-Key Ceremony: Rotates Ed25519 keypair while strictly preserving & advancing monotonic epoch CR1.
   */
  public rekeyEnclave(): VChipStatus {
    this.monotonicEpoch += 1; // Advance epoch across re-key boundary so pre-ESTOP leases stay invalid
    this.keyProvider.rotate(`${this.enclaveId}:${this.monotonicEpoch}`);
    this.estopLatched = false;
    this.estopReason = null;
    this.estopTriggeredAt = null;
    this.persistState();
    return this.getStatus();
  }
}
