import dgram from 'node:dgram';
import { BdsSocketAndIndexEngine, IndexedOpticalPacket } from './bdsSocket';
import { PacketType, build1460BytePacket, canonicalizeJson } from './packetizer';
import { disarmAndSanitizePayload } from './pitcherCatcher';
import { SecurityEngine } from './security';
import { TelemetryAndScalingEngine } from './telemetry';
import { AutonomousThreatHunter } from './threatHunter';
import { VChipEnclave } from './vchip';
import { VirtualDbEngine } from './virtualdb';
import { AlertTriggerEngine } from './alertTriggers';

export interface ParsedSyslogMessage {
  raw: string;
  pri: number | null;
  facility: number | null;
  severity: number | null;
  timestamp: string;
  hostname: string;
  appName: string;
  message: string;
  rfc: 'RFC5424' | 'RFC3164' | 'RAW';
}

export interface IndustrialTelemetrySample {
  protocol: 'opcua' | 'modbus';
  sourceAssetId: string;
  operation: string;
  nodeOrRegister: string;
  value: number | string | boolean;
  unit?: string;
  quality?: 'GOOD' | 'UNCERTAIN' | 'BAD';
  timestamp?: string;
}

const FORBIDDEN_INDUSTRIAL_WRITE_OPS = new Set([
  'write',
  'write_single_coil',
  'write_single_register',
  'write_multiple_coils',
  'write_multiple_registers',
  'opcua_write',
  'opcua_call',
  'control_command',
  'actuate',
  'setpoint_override',
]);

/**
 * Parses an RFC 5424 or RFC 3164 Syslog UDP payload (RFC 5426 transport).
 */
export function parseSyslogDatagram(rawText: string): ParsedSyslogMessage {
  const trimmed = rawText.replace(/\r?\n$/, '');
  const priMatch = /^<(\d{1,3})>(.*)$/.exec(trimmed);
  let pri: number | null = null;
  let facility: number | null = null;
  let severity: number | null = null;
  let rest = trimmed;

  if (priMatch) {
    pri = Number(priMatch[1]);
    facility = Math.floor(pri / 8);
    severity = pri % 8;
    rest = priMatch[2];
  }

  // RFC 5424: VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD SP MSG
  const rfc5424 = /^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(?:\[.*?\]|-)\s*(.*)$/.exec(rest);
  if (rfc5424) {
    return {
      raw: trimmed,
      pri,
      facility,
      severity,
      timestamp: rfc5424[2] === '-' ? new Date().toISOString() : rfc5424[2],
      hostname: rfc5424[3],
      appName: rfc5424[4],
      message: rfc5424[5] || '',
      rfc: 'RFC5424',
    };
  }

  // RFC 3164: MMM DD HH:MM:SS HOSTNAME TAG: MSG
  const rfc3164 = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$/.exec(rest);
  if (rfc3164) {
    return {
      raw: trimmed,
      pri,
      facility,
      severity,
      timestamp: rfc3164[1],
      hostname: rfc3164[2],
      appName: rfc3164[3],
      message: rfc3164[4],
      rfc: 'RFC3164',
    };
  }

  return {
    raw: trimmed,
    pri,
    facility,
    severity,
    timestamp: new Date().toISOString(),
    hostname: 'unknown',
    appName: 'syslog',
    message: rest,
    rfc: 'RAW',
  };
}

/**
 * Drop-In Ecosystem Connectors Manager
 * - Syslog UDP Listener (RFC 5426) -> packs signed 1,460B frames into the Diode pipeline
 * - Webhook Ingestion Proxy (CDR + PCI PAN/CVV masking + stateful header stripping)
 * - SCADA / Industrial Historian Mirror (OPC-UA & Modbus read-only enforcement)
 */
export class DiodeConnectorsEngine {
  private syslogSocket: dgram.Socket | null = null;
  private syslogPort = 0;
  private syslogHost = '127.0.0.1';
  private syslogMessagesIngested = 0;
  private webhookEventsIngested = 0;
  private industrialSamplesIngested = 0;
  private industrialWriteBlocks = 0;
  private pciRedactionsTotal = 0;

  public getStatus() {
    return {
      syslogUdp: {
        active: Boolean(this.syslogSocket && this.syslogPort > 0),
        host: this.syslogHost,
        port: this.syslogPort,
        rfc: 'RFC 5426 / RFC 5424',
        messagesIngested: this.syslogMessagesIngested,
      },
      webhookProxy: {
        active: true,
        cdrSanitization: true,
        pciPanCvvMasking: true,
        eventsIngested: this.webhookEventsIngested,
        redactionsTotal: this.pciRedactionsTotal,
      },
      industrialMirror: {
        active: true,
        protocols: ['OPC-UA', 'Modbus'],
        readOnlyEnforced: true,
        samplesIngested: this.industrialSamplesIngested,
        writeCommandsBlocked: this.industrialWriteBlocks,
      },
    };
  }

  public async startSyslogUdpListener(params: {
    port?: number;
    host?: string;
    deps: {
      bds: BdsSocketAndIndexEngine;
      vchip: VChipEnclave;
      virtualDb: VirtualDbEngine;
      threatHunter: AutonomousThreatHunter;
      telemetry: TelemetryAndScalingEngine;
      security: SecurityEngine;
      alertTriggers?: AlertTriggerEngine;
    };
  }): Promise<{ host: string; port: number }> {
    if (this.syslogSocket && this.syslogPort > 0) {
      return { host: this.syslogHost, port: this.syslogPort };
    }
    const bindHost = params.host ?? '127.0.0.1';
    const bindPort = params.port ?? 0;

    return new Promise((resolve, reject) => {
      const sock = dgram.createSocket('udp4');
      sock.on('message', (msg) => {
        try {
          const parsed = parseSyslogDatagram(msg.toString('utf8'));
          this.ingestNormalizedEvent({
            streamId: `syslog_${parsed.appName.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 24) || 'default'}`,
            connector: 'syslog',
            payload: {
              connector: 'syslog_rfc5426',
              rfc: parsed.rfc,
              facility: parsed.facility,
              severity: parsed.severity,
              hostname: parsed.hostname,
              appName: parsed.appName,
              timestamp: parsed.timestamp,
              message: parsed.message.slice(0, 800),
            },
            actor: 'syslog-rfc5426-connector',
            deps: params.deps,
          });
          this.syslogMessagesIngested += 1;
        } catch {
          // Drop malformed or post-ESTOP syslog datagrams cleanly
        }
      });
      sock.on('error', reject);
      sock.bind(bindPort, bindHost, () => {
        const addr = sock.address();
        this.syslogSocket = sock;
        this.syslogHost = addr.address;
        this.syslogPort = addr.port;
        resolve({ host: this.syslogHost, port: this.syslogPort });
      });
    });
  }

  public async close(): Promise<void> {
    if (!this.syslogSocket) return;
    await new Promise<void>((resolve) => {
      this.syslogSocket!.close(() => resolve());
    });
    this.syslogSocket = null;
    this.syslogPort = 0;
  }

  public ingestWebhookEvent(params: {
    source: string;
    payload: Record<string, unknown>;
    maskPciPanCvv?: boolean;
    actor?: string;
    deps: {
      bds: BdsSocketAndIndexEngine;
      vchip: VChipEnclave;
      virtualDb: VirtualDbEngine;
      threatHunter: AutonomousThreatHunter;
      telemetry: TelemetryAndScalingEngine;
      security: SecurityEngine;
      alertTriggers?: AlertTriggerEngine;
    };
  }): { packet: IndexedOpticalPacket; redactionsApplied: number } {
    const { sanitized, redactionsApplied } = disarmAndSanitizePayload(params.payload, {
      maskPciPanCvv: params.maskPciPanCvv ?? true,
      stripStatefulHeaders: true,
    });
    this.pciRedactionsTotal += redactionsApplied;

    const cleanSource = params.source.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 24) || 'webhook';
    const packet = this.ingestNormalizedEvent({
      streamId: `webhook_${cleanSource}`,
      connector: 'webhook',
      payload: {
        connector: 'webhook_cdr_proxy',
        source: cleanSource,
        redactionsApplied,
        event: sanitized,
      },
      actor: params.actor ?? 'webhook-cdr-proxy',
      deps: params.deps,
    });
    this.webhookEventsIngested += 1;
    return { packet, redactionsApplied };
  }

  /**
   * Industrial SCADA / Historian Telemetry Mirror (OPC-UA / Modbus).
   * Strictly enforces read-only outward telemetry — blocks any write/control opcode.
   */
  public ingestIndustrialTelemetry(params: {
    sample: IndustrialTelemetrySample;
    actor?: string;
    deps: {
      bds: BdsSocketAndIndexEngine;
      vchip: VChipEnclave;
      virtualDb: VirtualDbEngine;
      threatHunter: AutonomousThreatHunter;
      telemetry: TelemetryAndScalingEngine;
      security: SecurityEngine;
      alertTriggers?: AlertTriggerEngine;
    };
  }): IndexedOpticalPacket {
    const opNorm = String(params.sample.operation ?? 'read').trim().toLowerCase();
    if (FORBIDDEN_INDUSTRIAL_WRITE_OPS.has(opNorm) || opNorm.includes('write') || opNorm.includes('command')) {
      this.industrialWriteBlocks += 1;
      params.deps.security.appendAudit({
        actor: params.actor ?? 'industrial-mirror',
        role: 'system',
        category: 'threat_hunt',
        severity: 'critical',
        action: 'INDUSTRIAL_WRITE_COMMAND_BLOCKED',
        outcome: 'DENIED',
        details: {
          protocol: params.sample.protocol,
          sourceAssetId: params.sample.sourceAssetId,
          operation: params.sample.operation,
          nodeOrRegister: params.sample.nodeOrRegister,
        },
      });
      throw new Error(
        `UNIDIRECTIONAL_READ_ONLY_VIOLATION: Industrial control/write operation "${params.sample.operation}" is prohibited across the diode boundary.`
      );
    }

    const cleanAsset = params.sample.sourceAssetId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 24) || 'plc';
    const packet = this.ingestNormalizedEvent({
      streamId: `${params.sample.protocol}_${cleanAsset}`,
      connector: 'industrial',
      payload: {
        connector: `industrial_${params.sample.protocol}`,
        asset: cleanAsset,
        op: opNorm,
        node: params.sample.nodeOrRegister,
        val: params.sample.value,
        unit: params.sample.unit ?? null,
        quality: params.sample.quality ?? 'GOOD',
        ts: params.sample.timestamp ?? new Date().toISOString(),
      },
      actor: params.actor ?? `industrial-${params.sample.protocol}-mirror`,
      deps: params.deps,
    });
    this.industrialSamplesIngested += 1;
    return packet;
  }

  private ingestNormalizedEvent(params: {
    streamId: string;
    connector: string;
    payload: Record<string, unknown>;
    actor: string;
    deps: {
      bds: BdsSocketAndIndexEngine;
      vchip: VChipEnclave;
      virtualDb: VirtualDbEngine;
      threatHunter: AutonomousThreatHunter;
      telemetry: TelemetryAndScalingEngine;
      security: SecurityEngine;
      alertTriggers?: AlertTriggerEngine;
    };
  }): IndexedOpticalPacket {
    const { bds, vchip, virtualDb, threatHunter, telemetry, security, alertTriggers } = params.deps;
    const encoded = new TextEncoder().encode(canonicalizeJson(params.payload));
    if (encoded.length > 1376) {
      throw new Error(`Normalized ${params.connector} event (${encoded.length}B) exceeds 1,376B single-frame MSS limit; use Pitcher-Catcher FEC batch transport for multi-frame payloads.`);
    }
    const epoch = vchip.advanceEpoch();
    const seq = bds.listPackets().length + 1;
    const rawPacket = build1460BytePacket(
      { type: PacketType.STATE_DIFF, sequence: seq, totalPackets: seq, epoch },
      encoded,
      (signable) => vchip.signBytes(signable)
    );
    return bds.ingestRaw1460Packet({
      streamId: params.streamId,
      rawPacket,
      vchip,
      virtualDb,
      threatHunter,
      telemetry,
      security,
      alertTriggers,
      actor: params.actor,
    });
  }
}
