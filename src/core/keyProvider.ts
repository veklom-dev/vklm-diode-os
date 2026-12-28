import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export type KeyProviderKind = 'software-ram' | 'encrypted-keyfile' | 'pkcs11-hsm';

export interface KeyProvider {
  readonly kind: KeyProviderKind;
  readonly hardwareBacked: boolean;
  readonly label: string;
  getFingerprint(): string;
  getPublicKeyHex(): string;
  sign(message: Uint8Array): Uint8Array;
  verify(message: Uint8Array, signature: Uint8Array): boolean;
  zeroize(): void;
  isZeroized(): boolean;
  rotate(contextTag: string): void;
}

function extractRawEd25519PubHex(publicKey: crypto.KeyObject): string {
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  return spkiDer.subarray(spkiDer.length - 32).toString('hex');
}

/**
 * Volatile RAM Ed25519 KeyProvider (zero disk key storage).
 * Honestly reports hardwareBacked = false so compliance exports never overclaim silicon PUF/HSM.
 */
export class SoftwareRamKeyProvider implements KeyProvider {
  public readonly kind: KeyProviderKind = 'software-ram';
  public readonly hardwareBacked = false;
  public readonly label = 'OpenSSL Ed25519 Volatile RAM';

  private salt: Buffer;
  private fingerprint: string;
  private privateKey: crypto.KeyObject | null;
  private publicKey: crypto.KeyObject;
  private publicKeyHex: string;

  constructor(enclaveId: string) {
    this.salt = crypto.randomBytes(32);
    this.fingerprint = crypto.createHash('sha256').update(this.salt).update(enclaveId).digest('hex').slice(0, 24);
    const pair = crypto.generateKeyPairSync('ed25519');
    this.privateKey = pair.privateKey;
    this.publicKey = pair.publicKey;
    this.publicKeyHex = extractRawEd25519PubHex(pair.publicKey);
  }

  public getFingerprint(): string {
    return this.fingerprint;
  }

  public getPublicKeyHex(): string {
    return this.publicKeyHex;
  }

  public sign(message: Uint8Array): Uint8Array {
    if (!this.privateKey) {
      throw new Error('KEY_ZEROIZED: Volatile Ed25519 private key has been zeroized.');
    }
    return new Uint8Array(crypto.sign(null, Buffer.from(message), this.privateKey));
  }

  public verify(message: Uint8Array, signature: Uint8Array): boolean {
    if (signature.length !== 64) return false;
    try {
      return crypto.verify(null, Buffer.from(message), this.publicKey, Buffer.from(signature));
    } catch {
      return false;
    }
  }

  public zeroize(): void {
    this.salt.fill(0);
    this.privateKey = null;
  }

  public isZeroized(): boolean {
    return this.privateKey === null;
  }

  public rotate(contextTag: string): void {
    this.salt = crypto.randomBytes(32);
    this.fingerprint = crypto.createHash('sha256').update(this.salt).update(contextTag).digest('hex').slice(0, 24);
    const pair = crypto.generateKeyPairSync('ed25519');
    this.privateKey = pair.privateKey;
    this.publicKey = pair.publicKey;
    this.publicKeyHex = extractRawEd25519PubHex(pair.publicKey);
  }
}

interface EncryptedKeyfileEnvelope {
  version: 1;
  algorithm: 'ed25519';
  cipher: 'aes-256-gcm';
  kdf: 'scrypt';
  saltHex: string;
  ivHex: string;
  authTagHex: string;
  ciphertextHex: string;
  publicKeyHex: string;
  fingerprint: string;
  createdAt: string;
}

/**
 * Persistent AES-256-GCM Encrypted Ed25519 Keyfile Provider.
 * Survives process restarts with stable enclave identity while keeping private keys encrypted at rest.
 */
export class EncryptedKeyfileKeyProvider implements KeyProvider {
  public readonly kind: KeyProviderKind = 'encrypted-keyfile';
  public readonly hardwareBacked = false;
  public readonly label: string;

  private readonly filePath: string;
  private readonly passphrase: string;
  private fingerprint = '';
  private privateKey: crypto.KeyObject | null = null;
  private publicKey!: crypto.KeyObject;
  private publicKeyHex = '';

  constructor(enclaveId: string, filePath: string, passphrase: string) {
    if (!passphrase || passphrase.length < 12) {
      throw new Error('EncryptedKeyfileKeyProvider requires a passphrase of at least 12 characters (VKLM_KEYFILE_PASSPHRASE).');
    }
    this.filePath = path.resolve(filePath);
    this.passphrase = passphrase;
    this.label = `Encrypted Keyfile (${path.basename(this.filePath)})`;

    if (fs.existsSync(this.filePath)) {
      this.loadFromDisk();
    } else {
      this.generateAndPersist(enclaveId);
    }
  }

  private deriveKey(salt: Buffer): Buffer {
    return crypto.scryptSync(this.passphrase, salt, 32);
  }

  private generateAndPersist(contextTag: string): void {
    const pair = crypto.generateKeyPairSync('ed25519');
    const pkcs8Der = pair.privateKey.export({ type: 'pkcs8', format: 'der' });
    const pubHex = extractRawEd25519PubHex(pair.publicKey);
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const aesKey = this.deriveKey(salt);
    const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
    const ciphertext = Buffer.concat([cipher.update(pkcs8Der), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const fingerprint = crypto
      .createHash('sha256')
      .update(pubHex)
      .update(contextTag)
      .digest('hex')
      .slice(0, 24);

    const envelope: EncryptedKeyfileEnvelope = {
      version: 1,
      algorithm: 'ed25519',
      cipher: 'aes-256-gcm',
      kdf: 'scrypt',
      saltHex: salt.toString('hex'),
      ivHex: iv.toString('hex'),
      authTagHex: authTag.toString('hex'),
      ciphertextHex: ciphertext.toString('hex'),
      publicKeyHex: pubHex,
      fingerprint,
      createdAt: new Date().toISOString(),
    };

    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(envelope, null, 2), { mode: 0o600 });

    this.privateKey = pair.privateKey;
    this.publicKey = pair.publicKey;
    this.publicKeyHex = pubHex;
    this.fingerprint = fingerprint;
  }

  private loadFromDisk(): void {
    const raw = JSON.parse(fs.readFileSync(this.filePath, 'utf8')) as EncryptedKeyfileEnvelope;
    const salt = Buffer.from(raw.saltHex, 'hex');
    const iv = Buffer.from(raw.ivHex, 'hex');
    const authTag = Buffer.from(raw.authTagHex, 'hex');
    const ciphertext = Buffer.from(raw.ciphertextHex, 'hex');
    const aesKey = this.deriveKey(salt);

    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv);
    decipher.setAuthTag(authTag);
    const pkcs8Der = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

    this.privateKey = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
    this.publicKey = crypto.createPublicKey(this.privateKey);
    this.publicKeyHex = extractRawEd25519PubHex(this.publicKey);
    this.fingerprint = raw.fingerprint;
  }

  public getFingerprint(): string {
    return this.fingerprint;
  }

  public getPublicKeyHex(): string {
    return this.publicKeyHex;
  }

  public sign(message: Uint8Array): Uint8Array {
    if (!this.privateKey) {
      throw new Error('KEY_ZEROIZED: Keyfile private handle zeroized by ESTOP. Re-key ceremony required.');
    }
    return new Uint8Array(crypto.sign(null, Buffer.from(message), this.privateKey));
  }

  public verify(message: Uint8Array, signature: Uint8Array): boolean {
    if (signature.length !== 64) return false;
    try {
      return crypto.verify(null, Buffer.from(message), this.publicKey, Buffer.from(signature));
    } catch {
      return false;
    }
  }

  public zeroize(): void {
    this.privateKey = null;
  }

  public isZeroized(): boolean {
    return this.privateKey === null;
  }

  public rotate(contextTag: string): void {
    this.generateAndPersist(contextTag);
  }
}

/**
 * Fail-Closed PKCS#11 HSM Provider Guard.
 * Refuses to fabricate hardware attestation if a native PKCS#11 module/HSM is not attached.
 */
export function createKeyProviderFromEnv(enclaveId: string): KeyProvider {
  const mode = (process.env.VKLM_KEY_PROVIDER ?? 'software-ram').trim().toLowerCase();

  if (mode === 'pkcs11-hsm') {
    const modulePath = process.env.VKLM_PKCS11_MODULE?.trim();
    if (!modulePath || !fs.existsSync(modulePath)) {
      throw new Error(
        `PKCS11_HSM_UNAVAILABLE: VKLM_KEY_PROVIDER=pkcs11-hsm requires an installed PKCS#11 shared library at VKLM_PKCS11_MODULE (got: "${modulePath ?? ''}"). Refusing to simulate HSM hardware.`
      );
    }
    throw new Error(
      `PKCS11_DRIVER_BINDING_REQUIRED: Found PKCS#11 library at ${modulePath}. Install native graphene-pk11 / pkcs11js binding for your HSM vendor to activate hardware signing.`
    );
  }

  if (mode === 'encrypted-keyfile') {
    const keyfilePath = process.env.VKLM_KEYFILE_PATH?.trim() || './.data/vchip-enclave.key.json';
    const passphrase = process.env.VKLM_KEYFILE_PASSPHRASE?.trim() || '';
    return new EncryptedKeyfileKeyProvider(enclaveId, keyfilePath, passphrase);
  }

  return new SoftwareRamKeyProvider(enclaveId);
}
