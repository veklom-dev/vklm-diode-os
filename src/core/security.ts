import crypto from 'node:crypto';
import { canonicalizeJson } from './packetizer';
import { DiodeStateStore } from './persistence';

export type UserRole = 'admin' | 'operator' | 'auditor';

export interface SecurityUser {
  id: string;
  username: string;
  role: UserRole;
  mfaEnabled: boolean;
  createdAt: string;
  lastLoginAt: string | null;
}

interface InternalUserRecord extends SecurityUser {
  passwordHash: string;
  passwordSalt: string;
  totpSecretBase32: string | null;
}

export interface SessionInfo {
  token: string;
  user: SecurityUser;
  expiresAt: string;
  mfaVerified: boolean;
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
  algorithm: 'aes-256-gcm';
  createdBy: string;
  createdAt: string;
}

export interface AuditLogEntry {
  seq: number;
  id: string;
  timestamp: string;
  actor: string;
  role: UserRole | 'system';
  category: 'auth' | 'optical' | 'virtualdb' | 'bsd_tcp' | 'threat_hunt' | 'scaling' | 'rbac' | 'vault';
  severity: 'info' | 'warning' | 'critical';
  action: string;
  outcome: 'SUCCESS' | 'DENIED' | 'ESTOP_TRIGGERED' | 'ALERT';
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

// Base32 RFC 4648 alphabet for TOTP secrets
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(str: string): Buffer {
  const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/**
 * Computes RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second window).
 */
export function generateTotpCode(secretBase32: string, timestampMs = Date.now(), stepSeconds = 30): string {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter >>> 0, 4);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  return String(binary % 1_000_000).padStart(6, '0');
}

export function verifyTotpCode(secretBase32: string, code: string, timestampMs = Date.now()): boolean {
  const clean = code.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  // Allow +/- 1 time window (30s drift)
  for (const drift of [-30_000, 0, 30_000]) {
    const expected = generateTotpCode(secretBase32, timestampMs + drift);
    if (crypto.timingSafeEqual(Buffer.from(clean), Buffer.from(expected))) {
      return true;
    }
  }
  return false;
}

export function hashPassword(password: string, saltHex?: string): { hashHex: string; saltHex: string } {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 32);
  return { hashHex: derived.toString('hex'), saltHex: salt };
}

export function verifyPassword(password: string, hashHex: string, saltHex: string): boolean {
  const derived = crypto.scryptSync(password, saltHex, 32);
  const expected = Buffer.from(hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

/**
 * Enterprise Security Engine:
 * - First-run Admin Claim (zero hardcoded admin secrets; optional VKLM_ADMIN_PASSCODE env override)
 * - Real scrypt password verification & in-memory Bearer sessions
 * - Real RFC 6238 TOTP MFA enrollment & verification
 * - Real AES-256-GCM encrypted OAuth2/Credential Vault
 * - Real SHA-256 Hash-Chained + AES-256-GCM Encrypted Audit Log
 */
export class SecurityEngine {
  private readonly vaultKey: Buffer;
  private readonly store?: DiodeStateStore;
  private readonly users = new Map<string, InternalUserRecord>();
  private readonly sessions = new Map<string, SessionInfo>();
  private readonly vaultItems = new Map<string, EncryptedVaultItem>();
  private readonly auditLog: AuditLogEntry[] = [];
  private readonly failedLoginAttempts = new Map<string, { count: number; lockedUntilMs: number }>();
  private adminClaimed = false;
  private loggingConfig: AuditLoggingConfig = {
    encryptEventBodies: true,
    retentionMaxEntries: 1000,
    alertOnReplayAttempt: true,
    alertOnSignatureCollision: true,
    entropyAnomalyThreshold: 7.45,
  };

  constructor(vaultKeyHex?: string, store?: DiodeStateStore) {
    this.store = store;
    if (vaultKeyHex && /^[0-9a-fA-F]{64}$/.test(vaultKeyHex)) {
      this.vaultKey = Buffer.from(vaultKeyHex, 'hex');
    } else {
      this.vaultKey = crypto.randomBytes(32);
    }

    if (this.store) {
      for (const u of this.store.loadUsers()) {
        this.users.set(u.username, u);
        if (u.role === 'admin') this.adminClaimed = true;
      }
      for (const v of this.store.loadVaultItems()) {
        this.vaultItems.set(v.id, v);
      }
      for (const a of this.store.loadAuditLog()) {
        this.auditLog.push(a);
      }
    }

    // Optional env admin seed if not already claimed from WAL persistence
    const envPasscode = process.env.VKLM_ADMIN_PASSCODE?.trim();
    if (!this.adminClaimed && envPasscode && envPasscode.length >= 8) {
      const { hashHex, saltHex } = hashPassword(envPasscode);
      const envAdmin: InternalUserRecord = {
        id: 'usr_admin_env',
        username: 'admin',
        role: 'admin',
        mfaEnabled: false,
        createdAt: new Date().toISOString(),
        lastLoginAt: null,
        passwordHash: hashHex,
        passwordSalt: saltHex,
        totpSecretBase32: null,
      };
      this.users.set('admin', envAdmin);
      this.store?.upsertUser(envAdmin);
      this.adminClaimed = true;
    }

    this.appendAudit({
      actor: 'kernel-boot',
      role: 'system',
      category: 'auth',
      severity: 'info',
      action: 'SECURITY_ENGINE_INITIALIZED',
      outcome: 'SUCCESS',
      details: {
        vaultCipher: 'AES-256-GCM',
        passwordKdf: 'scrypt-N16384',
        mfaStandard: 'RFC-6238-TOTP',
        walPersisted: Boolean(this.store?.persistent),
        adminConfiguredViaEnv: Boolean(envPasscode && envPasscode.length >= 8),
      },
    });
  }

  public isAdminClaimed(): boolean {
    return this.adminClaimed;
  }

  public getLoggingConfig(): AuditLoggingConfig {
    return { ...this.loggingConfig };
  }

  public updateLoggingConfig(actor: SecurityUser, patch: Partial<AuditLoggingConfig>): AuditLoggingConfig {
    if (actor.role !== 'admin') {
      this.appendAudit({
        actor: actor.username,
        role: actor.role,
        category: 'rbac',
        severity: 'warning',
        action: 'UPDATE_LOGGING_CONFIG',
        outcome: 'DENIED',
        details: { reason: 'Requires admin role' },
      });
      throw new Error('RBAC_DENIED: Only admin role can modify audit logging configuration.');
    }
    this.loggingConfig = {
      ...this.loggingConfig,
      ...patch,
      retentionMaxEntries: Math.max(50, Math.min(10_000, patch.retentionMaxEntries ?? this.loggingConfig.retentionMaxEntries)),
      entropyAnomalyThreshold: Math.max(4.0, Math.min(7.99, patch.entropyAnomalyThreshold ?? this.loggingConfig.entropyAnomalyThreshold)),
    };
    this.appendAudit({
      actor: actor.username,
      role: actor.role,
      category: 'rbac',
      severity: 'info',
      action: 'UPDATE_LOGGING_CONFIG',
      outcome: 'SUCCESS',
      details: { ...this.loggingConfig },
    });
    return this.getLoggingConfig();
  }

  /**
   * First-run atomic Admin claim (locks permanently once claimed or if VKLM_ADMIN_PASSCODE is set).
   */
  public claimInitialAdmin(username: string, password: string): SessionInfo {
    if (this.adminClaimed) {
      throw new Error('ADMIN_ALREADY_CLAIMED: Initial administrator has already been provisioned.');
    }
    const cleanUser = username.trim().toLowerCase();
    if (cleanUser.length < 3 || password.length < 8) {
      throw new Error('Username must be at least 3 chars and password at least 8 chars.');
    }
    const { hashHex, saltHex } = hashPassword(password);
    const record: InternalUserRecord = {
      id: `usr_${crypto.randomBytes(6).toString('hex')}`,
      username: cleanUser,
      role: 'admin',
      mfaEnabled: false,
      createdAt: new Date().toISOString(),
      lastLoginAt: new Date().toISOString(),
      passwordHash: hashHex,
      passwordSalt: saltHex,
      totpSecretBase32: null,
    };
    this.users.set(cleanUser, record);
    this.store?.upsertUser(record);
    this.adminClaimed = true;

    const session = this.createSession(record, true);
    this.appendAudit({
      actor: cleanUser,
      role: 'admin',
      category: 'auth',
      severity: 'info',
      action: 'FIRST_RUN_ADMIN_CLAIMED',
      outcome: 'SUCCESS',
      details: { userId: record.id },
    });
    return session;
  }

  /**
   * Provision additional RBAC users (operator or auditor) by an authenticated admin.
   */
  public createUser(actor: SecurityUser, username: string, password: string, role: UserRole): SecurityUser {
    if (actor.role !== 'admin') {
      throw new Error('RBAC_DENIED: Only admin can create users.');
    }
    const clean = username.trim().toLowerCase();
    if (this.users.has(clean)) {
      throw new Error(`User "${clean}" already exists.`);
    }
    if (clean.length < 3 || password.length < 8) {
      throw new Error('Username >= 3 chars and password >= 8 chars required.');
    }
    const { hashHex, saltHex } = hashPassword(password);
    const rec: InternalUserRecord = {
      id: `usr_${crypto.randomBytes(6).toString('hex')}`,
      username: clean,
      role,
      mfaEnabled: false,
      createdAt: new Date().toISOString(),
      lastLoginAt: null,
      passwordHash: hashHex,
      passwordSalt: saltHex,
      totpSecretBase32: null,
    };
    this.users.set(clean, rec);
    this.store?.upsertUser(rec);
    this.appendAudit({
      actor: actor.username,
      role: actor.role,
      category: 'rbac',
      severity: 'info',
      action: 'USER_PROVISIONED',
      outcome: 'SUCCESS',
      details: { targetUsername: clean, assignedRole: role },
    });
    return this.toPublicUser(rec);
  }

  public login(username: string, password: string, totpCode?: string): SessionInfo {
    const clean = username.trim().toLowerCase();
    const lockState = this.failedLoginAttempts.get(clean);
    if (lockState && Date.now() < lockState.lockedUntilMs) {
      this.appendAudit({
        actor: clean || 'unknown',
        role: 'system',
        category: 'auth',
        severity: 'critical',
        action: 'LOGIN_LOCKED_OUT',
        outcome: 'DENIED',
        details: { reason: 'Brute-force lockout active', failedAttempts: lockState.count },
      });
      throw new Error('ACCOUNT_LOCKED_TOO_MANY_ATTEMPTS');
    }

    const rec = this.users.get(clean);
    if (!rec || !verifyPassword(password, rec.passwordHash, rec.passwordSalt)) {
      const nextCount = (lockState?.count ?? 0) + 1;
      const lockedUntilMs = nextCount >= 5 ? Date.now() + 5 * 60 * 1000 : 0;
      this.failedLoginAttempts.set(clean, { count: nextCount, lockedUntilMs });
      this.appendAudit({
        actor: clean || 'unknown',
        role: 'system',
        category: 'auth',
        severity: nextCount >= 5 ? 'critical' : 'warning',
        action: 'LOGIN_ATTEMPT',
        outcome: 'DENIED',
        details: { reason: 'Invalid credentials', failedAttempts: nextCount },
      });
      throw new Error('INVALID_CREDENTIALS');
    }
    this.failedLoginAttempts.delete(clean);

    if (rec.mfaEnabled && rec.totpSecretBase32) {
      if (!totpCode || !verifyTotpCode(rec.totpSecretBase32, totpCode)) {
        this.appendAudit({
          actor: clean,
          role: rec.role,
          category: 'auth',
          severity: 'warning',
          action: 'MFA_CHALLENGE',
          outcome: 'DENIED',
          details: { reason: 'Missing or invalid TOTP code' },
        });
        throw new Error('MFA_CODE_REQUIRED_OR_INVALID');
      }
    }

    rec.lastLoginAt = new Date().toISOString();
    this.store?.upsertUser(rec);
    const session = this.createSession(rec, true);
    this.appendAudit({
      actor: clean,
      role: rec.role,
      category: 'auth',
      severity: 'info',
      action: 'LOGIN_SUCCESS',
      outcome: 'SUCCESS',
      details: { mfaEnforced: rec.mfaEnabled },
    });
    return session;
  }

  public verifyBearerToken(authHeader?: string): SessionInfo | null {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
    const token = authHeader.slice(7).trim();
    const session = this.sessions.get(token);
    if (!session) return null;
    if (Date.now() > Date.parse(session.expiresAt)) {
      this.sessions.delete(token);
      return null;
    }
    const freshUser = this.users.get(session.user.username);
    if (freshUser) {
      session.user = this.toPublicUser(freshUser);
    }
    return session;
  }

  public logout(token: string): void {
    const sess = this.sessions.get(token);
    if (sess) {
      this.sessions.delete(token);
      this.appendAudit({
        actor: sess.user.username,
        role: sess.user.role,
        category: 'auth',
        severity: 'info',
        action: 'LOGOUT',
        outcome: 'SUCCESS',
        details: {},
      });
    }
  }

  /**
   * Generates a real RFC 6238 TOTP secret + otpauth URI for the authenticated user.
   */
  public beginMfaEnrollment(username: string): { secretBase32: string; otpauthUri: string } {
    const rec = this.users.get(username);
    if (!rec) throw new Error('User not found');
    const secret = base32Encode(crypto.randomBytes(20));
    rec.totpSecretBase32 = secret;
    this.store?.upsertUser(rec);
    const issuer = 'VKLM-Diode-OS';
    const otpauthUri = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(rec.username)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
    return {
      secretBase32: secret,
      otpauthUri,
    };
  }

  public confirmMfaEnrollment(username: string, code: string): boolean {
    const rec = this.users.get(username);
    if (!rec || !rec.totpSecretBase32) throw new Error('MFA enrollment not initiated');
    const ok = verifyTotpCode(rec.totpSecretBase32, code);
    if (!ok) {
      this.appendAudit({
        actor: username,
        role: rec.role,
        category: 'auth',
        severity: 'warning',
        action: 'MFA_ENROLLMENT_VERIFY',
        outcome: 'DENIED',
        details: { reason: 'Invalid 6-digit TOTP verification code' },
      });
      return false;
    }
    rec.mfaEnabled = true;
    this.store?.upsertUser(rec);
    this.appendAudit({
      actor: username,
      role: rec.role,
      category: 'auth',
      severity: 'info',
      action: 'MFA_ENABLED',
      outcome: 'SUCCESS',
      details: { standard: 'RFC-6238-TOTP' },
    });
    return true;
  }

  /**
   * AES-256-GCM encryption for OAuth2 client secrets & API credentials.
   */
  public encryptValue(plaintext: string): { ivHex: string; authTagHex: string; ciphertextHex: string } {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.vaultKey, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      ivHex: iv.toString('hex'),
      authTagHex: authTag.toString('hex'),
      ciphertextHex: encrypted.toString('hex'),
    };
  }

  public decryptValue(ivHex: string, authTagHex: string, ciphertextHex: string): string {
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.vaultKey, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(ciphertextHex, 'hex')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  }

  public storeOAuthCredential(
    actor: SecurityUser,
    input: { label: string; provider: string; clientId: string; clientSecret: string; scopes: string[] }
  ): EncryptedVaultItem {
    if (actor.role === 'auditor') {
      throw new Error('RBAC_DENIED: Auditor role is read-only.');
    }
    const enc = this.encryptValue(input.clientSecret);
    const item: EncryptedVaultItem = {
      id: `vault_${crypto.randomBytes(5).toString('hex')}`,
      label: input.label.trim(),
      provider: input.provider.trim(),
      clientId: input.clientId.trim(),
      scopes: input.scopes,
      ivHex: enc.ivHex,
      authTagHex: enc.authTagHex,
      ciphertextHex: enc.ciphertextHex,
      algorithm: 'aes-256-gcm',
      createdBy: actor.username,
      createdAt: new Date().toISOString(),
    };
    this.vaultItems.set(item.id, item);
    this.store?.insertVaultItem(item);
    this.appendAudit({
      actor: actor.username,
      role: actor.role,
      category: 'vault',
      severity: 'info',
      action: 'OAUTH2_CREDENTIAL_ENCRYPTED',
      outcome: 'SUCCESS',
      details: { vaultId: item.id, provider: item.provider, cipher: 'AES-256-GCM' },
    });
    return item;
  }

  public listVaultItems(): EncryptedVaultItem[] {
    return Array.from(this.vaultItems.values());
  }

  public listUsers(): SecurityUser[] {
    return Array.from(this.users.values()).map((u) => this.toPublicUser(u));
  }

  /**
   * Appends a SHA-256 hash-chained & AES-256-GCM envelope-encrypted audit entry.
   */
  public appendAudit(input: Omit<AuditLogEntry, 'seq' | 'id' | 'timestamp' | 'prevHash' | 'entryHash' | 'encryptedEnvelopeHex'>): AuditLogEntry {
    const seq = this.auditLog.length > 0 ? this.auditLog[this.auditLog.length - 1].seq + 1 : 1;
    const prevHash = this.auditLog.length > 0 ? this.auditLog[this.auditLog.length - 1].entryHash : '0'.repeat(64);
    const timestamp = new Date().toISOString();
    const id = `aud_${seq.toString().padStart(5, '0')}_${crypto.randomBytes(3).toString('hex')}`;

    const envelopePayload = canonicalizeJson({
      seq,
      id,
      timestamp,
      actor: input.actor,
      role: input.role,
      category: input.category,
      severity: input.severity,
      action: input.action,
      outcome: input.outcome,
      details: input.details,
    });

    const encrypted = this.encryptValue(envelopePayload);
    const encryptedEnvelopeHex = `${encrypted.ivHex}:${encrypted.authTagHex}:${encrypted.ciphertextHex}`;
    const entryHash = crypto
      .createHash('sha256')
      .update(`${prevHash}|${envelopePayload}`)
      .digest('hex');

    const entry: AuditLogEntry = {
      seq,
      id,
      timestamp,
      actor: input.actor,
      role: input.role,
      category: input.category,
      severity: input.severity,
      action: input.action,
      outcome: input.outcome,
      details: input.details,
      encryptedEnvelopeHex,
      prevHash,
      entryHash,
    };

    this.auditLog.push(entry);
    this.store?.insertAuditRow(entry);
    if (this.auditLog.length > this.loggingConfig.retentionMaxEntries) {
      this.auditLog.shift();
    }
    return entry;
  }

  public decryptAuditEnvelope(encryptedEnvelopeHex: string): Record<string, unknown> {
    const parts = encryptedEnvelopeHex.split(':');
    if (parts.length !== 3) {
      throw new Error('Malformed AES-256-GCM audit envelope.');
    }
    const plaintext = this.decryptValue(parts[0], parts[1], parts[2]);
    return JSON.parse(plaintext) as Record<string, unknown>;
  }

  /**
   * Cryptographically verifies the entire SHA-256 audit hash chain:
   * - Recomputes SHA-256(prevHash | canonicalEntryPayload) for every entry
   * - Verifies prevHash linkage across consecutive entries
   */
  public verifyAuditChain(): { intact: boolean; checkedEntries: number; headHash: string } {
    for (let i = 0; i < this.auditLog.length; i++) {
      const e = this.auditLog[i];
      if (i > 0 && e.prevHash !== this.auditLog[i - 1].entryHash) {
        return {
          intact: false,
          checkedEntries: i + 1,
          headHash: this.auditLog[this.auditLog.length - 1]?.entryHash ?? '0'.repeat(64),
        };
      }
      const canonical = canonicalizeJson({
        seq: e.seq,
        id: e.id,
        timestamp: e.timestamp,
        actor: e.actor,
        role: e.role,
        category: e.category,
        severity: e.severity,
        action: e.action,
        outcome: e.outcome,
        details: e.details,
      });
      const expectedHash = crypto.createHash('sha256').update(`${e.prevHash}|${canonical}`).digest('hex');
      if (expectedHash !== e.entryHash) {
        return {
          intact: false,
          checkedEntries: i + 1,
          headHash: this.auditLog[this.auditLog.length - 1]?.entryHash ?? '0'.repeat(64),
        };
      }
    }
    return {
      intact: true,
      checkedEntries: this.auditLog.length,
      headHash: this.auditLog[this.auditLog.length - 1]?.entryHash ?? '0'.repeat(64),
    };
  }

  public getAuditLog(filter?: { category?: string; severity?: string; search?: string }): AuditLogEntry[] {
    return this.auditLog
      .filter((e) => {
        if (filter?.category && filter.category !== 'all' && e.category !== filter.category) return false;
        if (filter?.severity && filter.severity !== 'all' && e.severity !== filter.severity) return false;
        if (filter?.search) {
          const q = filter.search.toLowerCase();
          const blob = `${e.action} ${e.actor} ${e.outcome} ${JSON.stringify(e.details)}`.toLowerCase();
          if (!blob.includes(q)) return false;
        }
        return true;
      })
      .slice()
      .reverse();
  }

  public exportAuditCsv(filter?: { category?: string; severity?: string; search?: string }): string {
    const header = 'seq,id,timestamp,actor,role,category,severity,action,outcome,entryHash,prevHash,encryptedEnvelopeHex,details';
    const items = filter ? this.getAuditLog(filter).slice().reverse() : this.auditLog;
    const rows = items.map((e) => {
      const safeDetails = JSON.stringify(e.details).replace(/"/g, '""');
      return `${e.seq},"${e.id}","${e.timestamp}","${e.actor}","${e.role}","${e.category}","${e.severity}","${e.action}","${e.outcome}","${e.entryHash}","${e.prevHash}","${e.encryptedEnvelopeHex}","${safeDetails}"`;
    });
    return [header, ...rows].join('\n');
  }

  public exportAuditNdjson(filter?: { category?: string; severity?: string; search?: string }): string {
    const items = filter ? this.getAuditLog(filter).slice().reverse() : this.auditLog;
    const chain = this.verifyAuditChain();
    const manifestLine = JSON.stringify({
      recordType: 'COMPLIANCE_CHAIN_MANIFEST',
      exportedAt: new Date().toISOString(),
      chainIntact: chain.intact,
      checkedEntries: chain.checkedEntries,
      headHash: chain.headHash,
      exportedCount: items.length,
    });
    const eventLines = items.map((e) =>
      JSON.stringify({
        recordType: 'AUDIT_EVENT',
        ...e,
      })
    );
    return [manifestLine, ...eventLines].join('\n') + '\n';
  }

  private createSession(rec: InternalUserRecord, mfaVerified: boolean): SessionInfo {
    const token = crypto.randomBytes(32).toString('hex');
    const session: SessionInfo = {
      token,
      user: this.toPublicUser(rec),
      expiresAt: new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString(),
      mfaVerified,
    };
    this.sessions.set(token, session);
    return session;
  }

  private toPublicUser(rec: InternalUserRecord): SecurityUser {
    return {
      id: rec.id,
      username: rec.username,
      role: rec.role,
      mfaEnabled: rec.mfaEnabled,
      createdAt: rec.createdAt,
      lastLoginAt: rec.lastLoginAt,
    };
  }
}
