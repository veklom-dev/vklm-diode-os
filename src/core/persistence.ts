import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export interface PersistedEnclaveState {
  enclaveId: string;
  monotonicEpoch: number;
  pufFingerprint: string;
  publicKeyHex: string;
  estopLatched: boolean;
  estopReason: string | null;
  estopTriggeredAt: string | null;
  totalSignaturesIssued: number;
  totalLeasesMinted: number;
  keyProviderKind: string;
}

export interface PersistedUserRow {
  id: string;
  username: string;
  role: 'admin' | 'operator' | 'auditor';
  mfaEnabled: boolean;
  createdAt: string;
  lastLoginAt: string | null;
  passwordHash: string;
  passwordSalt: string;
  totpSecretBase32: string | null;
}

export interface PersistedVaultRow {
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

export interface PersistedAuditRow {
  seq: number;
  id: string;
  timestamp: string;
  actor: string;
  role: 'admin' | 'operator' | 'auditor' | 'system';
  category: 'auth' | 'optical' | 'virtualdb' | 'bsd_tcp' | 'threat_hunt' | 'scaling' | 'rbac' | 'vault';
  severity: 'info' | 'warning' | 'critical';
  action: string;
  outcome: 'SUCCESS' | 'DENIED' | 'ESTOP_TRIGGERED' | 'ALERT';
  details: Record<string, unknown>;
  encryptedEnvelopeHex: string;
  prevHash: string;
  entryHash: string;
}

export interface EgressTargetRecord {
  id: string;
  label: string;
  protocol: 'tcp' | 'tls' | 'udp' | 'webhook';
  host: string;
  port: number;
  url: string | null;
  enabled: boolean;
  createdBy: string;
  createdAt: string;
}

export type CommercialTier = 'pilot_community' | 'enclave_standard' | 'sovereign_airgap';

export interface EnclaveMeteringState {
  enclaveId: string;
  siteName: string;
  tier: CommercialTier;
  deploymentMode: 'airgap' | 'on_prem' | 'customer_vpc';
  maxEgressTargets: number;
  maxAiCallsPerDay: number;
  packetsIngestedTotal: number;
  egressTransmissionsTotal: number;
  aiCallsToday: number;
  aiCallsDate: string;
  telemetryTaxFree: true;
  updatedAt: string;
}

/**
 * Durable Control-Plane State Store (Node 22 Built-in SQLite WAL)
 *
 * Persists strictly control-plane security invariants across restarts:
 * - V-Chip monotonic epoch ratchet (CR1) & burned Law 0 CapabilityLeases (anti-rollback / anti-replay)
 * - RBAC users, TOTP MFA secrets, AES-256-GCM vault items, and SHA-256 hash-chained audit log
 * - Admin-managed egress target allowlist & enclave-based commercial metering
 *
 * VirtualDB speculative CoW overlays remain 100% volatile RAM (0 B disk mutation).
 */
export class DiodeStateStore {
  private readonly db: DatabaseSync;
  public readonly dbPath: string;
  public readonly persistent: boolean;

  constructor(dbPath = ':memory:') {
    this.dbPath = dbPath;
    this.persistent = dbPath !== ':memory:';
    if (this.persistent) {
      const dir = path.dirname(path.resolve(dbPath));
      fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    if (this.persistent) {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = FULL;');
    }
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS enclave_state (
        enclave_id TEXT PRIMARY KEY,
        monotonic_epoch INTEGER NOT NULL,
        puf_fingerprint TEXT NOT NULL,
        public_key_hex TEXT NOT NULL,
        estop_latched INTEGER NOT NULL DEFAULT 0,
        estop_reason TEXT,
        estop_triggered_at TEXT,
        total_signatures INTEGER NOT NULL DEFAULT 0,
        total_leases INTEGER NOT NULL DEFAULT 0,
        key_provider_kind TEXT NOT NULL DEFAULT 'software-ram'
      );

      CREATE TABLE IF NOT EXISTS burned_leases (
        lease_id TEXT PRIMARY KEY,
        epoch INTEGER NOT NULL,
        burned_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        id TEXT NOT NULL UNIQUE,
        role TEXT NOT NULL,
        mfa_enabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_login_at TEXT,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        totp_secret_base32 TEXT
      );

      CREATE TABLE IF NOT EXISTS vault_items (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        provider TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        client_id TEXT NOT NULL,
        iv_hex TEXT NOT NULL,
        auth_tag_hex TEXT NOT NULL,
        ciphertext_hex TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_log (
        seq INTEGER PRIMARY KEY,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        role TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        action TEXT NOT NULL,
        outcome TEXT NOT NULL,
        details_json TEXT NOT NULL,
        encrypted_envelope_hex TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS egress_allowlist (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        protocol TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        url TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS enclave_metering (
        enclave_id TEXT PRIMARY KEY,
        site_name TEXT NOT NULL,
        tier TEXT NOT NULL,
        deployment_mode TEXT NOT NULL,
        max_egress_targets INTEGER NOT NULL,
        max_ai_calls_per_day INTEGER NOT NULL,
        packets_ingested_total INTEGER NOT NULL DEFAULT 0,
        egress_transmissions_total INTEGER NOT NULL DEFAULT 0,
        ai_calls_today INTEGER NOT NULL DEFAULT 0,
        ai_calls_date TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
  }

  // ── Enclave State & Burned Leases ──────────────────────────────────────────

  public loadEnclaveState(enclaveId: string): PersistedEnclaveState | null {
    const row = this.db
      .prepare('SELECT * FROM enclave_state WHERE enclave_id = ?')
      .get(enclaveId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      enclaveId: String(row.enclave_id),
      monotonicEpoch: Number(row.monotonic_epoch),
      pufFingerprint: String(row.puf_fingerprint),
      publicKeyHex: String(row.public_key_hex),
      estopLatched: Boolean(row.estop_latched),
      estopReason: row.estop_reason ? String(row.estop_reason) : null,
      estopTriggeredAt: row.estop_triggered_at ? String(row.estop_triggered_at) : null,
      totalSignaturesIssued: Number(row.total_signatures),
      totalLeasesMinted: Number(row.total_leases),
      keyProviderKind: String(row.key_provider_kind),
    };
  }

  public saveEnclaveState(state: PersistedEnclaveState): void {
    this.db
      .prepare(
        `INSERT INTO enclave_state (
          enclave_id, monotonic_epoch, puf_fingerprint, public_key_hex,
          estop_latched, estop_reason, estop_triggered_at,
          total_signatures, total_leases, key_provider_kind
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(enclave_id) DO UPDATE SET
          monotonic_epoch = MAX(enclave_state.monotonic_epoch, excluded.monotonic_epoch),
          puf_fingerprint = excluded.puf_fingerprint,
          public_key_hex = excluded.public_key_hex,
          estop_latched = excluded.estop_latched,
          estop_reason = excluded.estop_reason,
          estop_triggered_at = excluded.estop_triggered_at,
          total_signatures = excluded.total_signatures,
          total_leases = excluded.total_leases,
          key_provider_kind = excluded.key_provider_kind`
      )
      .run(
        state.enclaveId,
        state.monotonicEpoch,
        state.pufFingerprint,
        state.publicKeyHex,
        state.estopLatched ? 1 : 0,
        state.estopReason,
        state.estopTriggeredAt,
        state.totalSignaturesIssued,
        state.totalLeasesMinted,
        state.keyProviderKind
      );
  }

  public loadBurnedLeases(): { leaseIds: string[]; maxEpoch: number } {
    const rows = this.db
      .prepare('SELECT lease_id, epoch FROM burned_leases ORDER BY epoch ASC')
      .all() as Array<{ lease_id: string; epoch: number }>;
    let maxEpoch = 0;
    const leaseIds: string[] = [];
    for (const r of rows) {
      leaseIds.push(r.lease_id);
      if (r.epoch > maxEpoch) maxEpoch = r.epoch;
    }
    return { leaseIds, maxEpoch };
  }

  public recordBurnedLease(leaseId: string, epoch: number): void {
    this.db
      .prepare('INSERT OR IGNORE INTO burned_leases (lease_id, epoch, burned_at) VALUES (?, ?, ?)')
      .run(leaseId, epoch, new Date().toISOString());
  }

  // ── Users, Vault, Audit Log ────────────────────────────────────────────────

  public loadUsers(): PersistedUserRow[] {
    const rows = this.db.prepare('SELECT * FROM users').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      username: String(r.username),
      role: String(r.role) as PersistedUserRow['role'],
      mfaEnabled: Boolean(r.mfa_enabled),
      createdAt: String(r.created_at),
      lastLoginAt: r.last_login_at ? String(r.last_login_at) : null,
      passwordHash: String(r.password_hash),
      passwordSalt: String(r.password_salt),
      totpSecretBase32: r.totp_secret_base32 ? String(r.totp_secret_base32) : null,
    }));
  }

  public upsertUser(user: PersistedUserRow): void {
    this.db
      .prepare(
        `INSERT INTO users (
          username, id, role, mfa_enabled, created_at, last_login_at,
          password_hash, password_salt, totp_secret_base32
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
          role = excluded.role,
          mfa_enabled = excluded.mfa_enabled,
          last_login_at = excluded.last_login_at,
          password_hash = excluded.password_hash,
          password_salt = excluded.password_salt,
          totp_secret_base32 = excluded.totp_secret_base32`
      )
      .run(
        user.username,
        user.id,
        user.role,
        user.mfaEnabled ? 1 : 0,
        user.createdAt,
        user.lastLoginAt,
        user.passwordHash,
        user.passwordSalt,
        user.totpSecretBase32
      );
  }

  public loadVaultItems(): PersistedVaultRow[] {
    const rows = this.db.prepare('SELECT * FROM vault_items').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      label: String(r.label),
      provider: String(r.provider),
      scopes: JSON.parse(String(r.scopes_json)) as string[],
      clientId: String(r.client_id),
      ivHex: String(r.iv_hex),
      authTagHex: String(r.auth_tag_hex),
      ciphertextHex: String(r.ciphertext_hex),
      algorithm: 'aes-256-gcm',
      createdBy: String(r.created_by),
      createdAt: String(r.created_at),
    }));
  }

  public insertVaultItem(item: PersistedVaultRow): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO vault_items (
          id, label, provider, scopes_json, client_id, iv_hex, auth_tag_hex,
          ciphertext_hex, algorithm, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        item.id,
        item.label,
        item.provider,
        JSON.stringify(item.scopes),
        item.clientId,
        item.ivHex,
        item.authTagHex,
        item.ciphertextHex,
        item.algorithm,
        item.createdBy,
        item.createdAt
      );
  }

  public loadAuditLog(limit = 5000): PersistedAuditRow[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_log ORDER BY seq ASC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      seq: Number(r.seq),
      id: String(r.id),
      timestamp: String(r.timestamp),
      actor: String(r.actor),
      role: String(r.role) as PersistedAuditRow['role'],
      category: String(r.category) as PersistedAuditRow['category'],
      severity: String(r.severity) as PersistedAuditRow['severity'],
      action: String(r.action),
      outcome: String(r.outcome) as PersistedAuditRow['outcome'],
      details: JSON.parse(String(r.details_json)) as Record<string, unknown>,
      encryptedEnvelopeHex: String(r.encrypted_envelope_hex),
      prevHash: String(r.prev_hash),
      entryHash: String(r.entry_hash),
    }));
  }

  public insertAuditRow(entry: PersistedAuditRow): void {
    this.db
      .prepare(
        `INSERT INTO audit_log (
          seq, id, timestamp, actor, role, category, severity, action, outcome,
          details_json, encrypted_envelope_hex, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        entry.seq,
        entry.id,
        entry.timestamp,
        entry.actor,
        entry.role,
        entry.category,
        entry.severity,
        entry.action,
        entry.outcome,
        JSON.stringify(entry.details),
        entry.encryptedEnvelopeHex,
        entry.prevHash,
        entry.entryHash
      );
  }

  // ── Egress Allowlist ───────────────────────────────────────────────────────

  public listEgressTargets(): EgressTargetRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM egress_allowlist ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      label: String(r.label),
      protocol: String(r.protocol) as EgressTargetRecord['protocol'],
      host: String(r.host),
      port: Number(r.port),
      url: r.url ? String(r.url) : null,
      enabled: Boolean(r.enabled),
      createdBy: String(r.created_by),
      createdAt: String(r.created_at),
    }));
  }

  public upsertEgressTarget(target: EgressTargetRecord): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO egress_allowlist (
          id, label, protocol, host, port, url, enabled, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        target.id,
        target.label,
        target.protocol,
        target.host,
        target.port,
        target.url,
        target.enabled ? 1 : 0,
        target.createdBy,
        target.createdAt
      );
  }

  public deleteEgressTarget(id: string): boolean {
    const res = this.db.prepare('DELETE FROM egress_allowlist WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  // ── Commercial Enclave Metering (Win-Win: Zero Telemetry Tax) ──────────────

  public loadOrInitMetering(params: {
    enclaveId: string;
    siteName?: string;
    tier?: CommercialTier;
    deploymentMode?: 'airgap' | 'on_prem' | 'customer_vpc';
  }): EnclaveMeteringState {
    const existing = this.db
      .prepare('SELECT * FROM enclave_metering WHERE enclave_id = ?')
      .get(params.enclaveId) as Record<string, unknown> | undefined;
    const today = new Date().toISOString().slice(0, 10);

    if (existing) {
      const sameDay = String(existing.ai_calls_date) === today;
      return {
        enclaveId: String(existing.enclave_id),
        siteName: String(existing.site_name),
        tier: String(existing.tier) as CommercialTier,
        deploymentMode: String(existing.deployment_mode) as EnclaveMeteringState['deploymentMode'],
        maxEgressTargets: Number(existing.max_egress_targets),
        maxAiCallsPerDay: Number(existing.max_ai_calls_per_day),
        packetsIngestedTotal: Number(existing.packets_ingested_total),
        egressTransmissionsTotal: Number(existing.egress_transmissions_total),
        aiCallsToday: sameDay ? Number(existing.ai_calls_today) : 0,
        aiCallsDate: today,
        telemetryTaxFree: true,
        updatedAt: String(existing.updated_at),
      };
    }

    const tier: CommercialTier = params.tier ?? 'pilot_community';
    const limits =
      tier === 'sovereign_airgap'
        ? { maxEgressTargets: 100, maxAiCallsPerDay: 50000 }
        : tier === 'enclave_standard'
        ? { maxEgressTargets: 16, maxAiCallsPerDay: 5000 }
        : { maxEgressTargets: 3, maxAiCallsPerDay: 250 };

    const initial: EnclaveMeteringState = {
      enclaveId: params.enclaveId,
      siteName: params.siteName ?? 'Primary Enclave',
      tier,
      deploymentMode: params.deploymentMode ?? 'airgap',
      maxEgressTargets: limits.maxEgressTargets,
      maxAiCallsPerDay: limits.maxAiCallsPerDay,
      packetsIngestedTotal: 0,
      egressTransmissionsTotal: 0,
      aiCallsToday: 0,
      aiCallsDate: today,
      telemetryTaxFree: true,
      updatedAt: new Date().toISOString(),
    };
    this.saveMetering(initial);
    return initial;
  }

  public saveMetering(state: EnclaveMeteringState): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO enclave_metering (
          enclave_id, site_name, tier, deployment_mode, max_egress_targets,
          max_ai_calls_per_day, packets_ingested_total, egress_transmissions_total,
          ai_calls_today, ai_calls_date, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        state.enclaveId,
        state.siteName,
        state.tier,
        state.deploymentMode,
        state.maxEgressTargets,
        state.maxAiCallsPerDay,
        state.packetsIngestedTotal,
        state.egressTransmissionsTotal,
        state.aiCallsToday,
        state.aiCallsDate,
        state.updatedAt
      );
  }

  public close(): void {
    this.db.close();
  }
}
