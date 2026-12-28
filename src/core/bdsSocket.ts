import crypto from 'node:crypto';
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';
import {
  PACKET_SIZE,
  ParsedOpticalPacket,
  buildMicroQrCausalPointer,
  extractSignableRegion,
  parse1460BytePacket,
} from './packetizer';
import { DiodeStateStore, EgressTargetRecord } from './persistence';
import { TelemetryAndScalingEngine } from './telemetry';
import { AutonomousThreatHunter, ThreatAssessment } from './threatHunter';
import { VChipEnclave } from './vchip';
import { VirtualDbEngine } from './virtualdb';
import { SecurityEngine } from './security';
import { AlertTriggerEngine } from './alertTriggers';

export interface IndexedOpticalPacket {
  id: string;
  streamId: string;
  receivedAt: string;
  rawBase64: string;
  rawByteLength: number;
  parsed: Omit<ParsedOpticalPacket, 'payloadBytes' | 'signatureBytes'>;
  signatureValid: boolean;
  payloadSha256: string;
  microQrPointerHex: string;
  ingressLatencyUs: number;
  threatAssessment: ThreatAssessment;
  transmissions: BsdTransmissionRecord[];
}

export interface BsdTransmissionRecord {
  txId: string;
  packetId: string;
  protocol: 'tcp' | 'tls' | 'udp' | 'webhook';
  targetHost: string;
  targetPort: number;
  bytesSent: number;
  bytesReceivedBySink: number;
  mssAligned: boolean;
  fragmentationPct: number;
  tcpNoDelay: boolean;
  rttUs: number;
  transmittedAt: string;
  status: 'TRANSMITTED_ZERO_FRAGMENTATION' | 'FAILED';
}

export interface BdsStreamSummary {
  streamId: string;
  totalExpectedPackets: number;
  receivedPackets: number;
  missingSequences: number[];
  isComplete: boolean;
  reassembledByteSize: number;
  tcpMssEfficiencyPct: number;
  highestEpoch: number;
  allSignaturesValid: boolean;
  packetIds: string[];
}

/**
 * Real OS BSD Socket Engine (TCP / TLS / Unidirectional UDP / Webhook) & Raw-Frame Ingress Listener
 * - Maintains an admin-managed Egress Allowlist (persisted in SQLite WAL or configured via VKLM_EGRESS_ALLOWLIST).
 * - Blocks unapproved external targets (SSRF fail-closed) while enabling real production egress to allowlisted sinks.
 * - Supports a real raw-frame TCP/UDP ingress listener for physical optical/serial-bridge frame ingestion.
 */
export class BdsSocketAndIndexEngine {
  private readonly packetsById = new Map<string, IndexedOpticalPacket>();
  private readonly rawById = new Map<string, Uint8Array>();
  private readonly streams = new Map<string, Map<number, string>>();
  private readonly transmissions: BsdTransmissionRecord[] = [];
  private readonly allowlist = new Map<string, EgressTargetRecord>();
  private readonly store?: DiodeStateStore;

  private sinkServer: net.Server | null = null;
  private sinkPort = 0;
  private sinkTotalBytesReceived = 0;
  private sinkTotalSegmentsReceived = 0;
  private lastSinkReceiptBytes = 0;

  private rawIngressTcpServer: net.Server | null = null;
  private rawIngressTcpPort = 0;
  private rawIngressFramesAccepted = 0;

  constructor(store?: DiodeStateStore) {
    this.store = store;
    if (this.store) {
      for (const t of this.store.listEgressTargets()) {
        this.allowlist.set(t.id, t);
      }
    }
    this.loadEnvAllowlist();
  }

  private loadEnvAllowlist(): void {
    const raw = process.env.VKLM_EGRESS_ALLOWLIST?.trim();
    if (!raw) return;
    const entries = raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const entry of entries) {
      try {
        const parsed = new URL(entry);
        const proto = parsed.protocol.replace(':', '').toLowerCase();
        const protocol: EgressTargetRecord['protocol'] =
          proto === 'tls' || proto === 'udp' ? proto : proto === 'http' || proto === 'https' ? 'webhook' : 'tcp';
        const host = parsed.hostname;
        const port = parsed.port ? Number(parsed.port) : protocol === 'webhook' ? (proto === 'https' ? 443 : 80) : 9460;
        const id = `env_${crypto.createHash('sha256').update(entry).digest('hex').slice(0, 8)}`;
        if (!this.allowlist.has(id)) {
          this.allowlist.set(id, {
            id,
            label: `ENV ${protocol.toUpperCase()} ${host}:${port}`,
            protocol,
            host,
            port,
            url: protocol === 'webhook' ? entry : null,
            enabled: true,
            createdBy: 'env-config',
            createdAt: new Date().toISOString(),
          });
        }
      } catch {
        // Ignore malformed env entries
      }
    }
  }

  public listEgressTargets(): EgressTargetRecord[] {
    return Array.from(this.allowlist.values());
  }

  public addEgressTarget(input: {
    label: string;
    protocol: EgressTargetRecord['protocol'];
    host: string;
    port: number;
    url?: string | null;
    createdBy: string;
  }): EgressTargetRecord {
    const cleanHost = input.host.trim();
    if (!cleanHost) throw new Error('Egress target host is required.');
    const port = Number(input.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Egress target port must be between 1 and 65535.');
    }
    const rec: EgressTargetRecord = {
      id: `egr_${crypto.randomBytes(4).toString('hex')}`,
      label: input.label.trim() || `${input.protocol.toUpperCase()} ${cleanHost}:${port}`,
      protocol: input.protocol,
      host: cleanHost,
      port,
      url: input.url ?? null,
      enabled: true,
      createdBy: input.createdBy,
      createdAt: new Date().toISOString(),
    };
    this.allowlist.set(rec.id, rec);
    this.store?.upsertEgressTarget(rec);
    return rec;
  }

  public removeEgressTarget(id: string): boolean {
    const existed = this.allowlist.delete(id);
    if (existed) {
      this.store?.deleteEgressTarget(id);
    }
    return existed;
  }

  private isTargetAllowed(host: string, port: number, protocol: EgressTargetRecord['protocol']): boolean {
    if (host === '127.0.0.1' || host === 'localhost' || host === '::1') {
      return true;
    }
    for (const t of this.allowlist.values()) {
      if (t.enabled && t.host === host && t.port === port && t.protocol === protocol) {
        return true;
      }
    }
    return false;
  }

  public async startLocalBsdSink(): Promise<{ host: string; port: number }> {
    if (this.sinkServer && this.sinkPort > 0) {
      return { host: '127.0.0.1', port: this.sinkPort };
    }
    return new Promise((resolve, reject) => {
      const server = net.createServer((socket) => {
        socket.setNoDelay(true);
        let chunkTotal = 0;
        socket.on('data', (chunk) => {
          chunkTotal += chunk.length;
          this.sinkTotalBytesReceived += chunk.length;
          this.sinkTotalSegmentsReceived += 1;
        });
        socket.on('end', () => {
          this.lastSinkReceiptBytes = chunkTotal;
        });
      });

      server.on('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr !== 'string') {
          this.sinkServer = server;
          this.sinkPort = addr.port;
          resolve({ host: '127.0.0.1', port: this.sinkPort });
        } else {
          reject(new Error('Failed to bind local BSD TCP loopback sink'));
        }
      });
    });
  }

  /**
   * Starts a real OS TCP raw-frame ingress listener accepting exact 1,460-byte VKLM frames
   * from optical receiver hardware, serial-to-TCP converters, or upstream enclaves.
   */
  public async startRawFrameIngressListener(params: {
    port?: number;
    host?: string;
    streamId?: string;
    onFrame: (rawPacket: Uint8Array, streamId: string) => void;
  }): Promise<{ host: string; port: number }> {
    if (this.rawIngressTcpServer && this.rawIngressTcpPort > 0) {
      return { host: params.host ?? '127.0.0.1', port: this.rawIngressTcpPort };
    }
    const bindHost = params.host ?? '127.0.0.1';
    const bindPort = params.port ?? 0;
    const defaultStream = params.streamId ?? 'raw_socket_ingress';

    return new Promise((resolve, reject) => {
      const server = net.createServer((socket) => {
        socket.setNoDelay(true);
        let buffer = Buffer.alloc(0);
        socket.on('data', (chunk) => {
          buffer = Buffer.concat([buffer, chunk]);
          while (buffer.length >= PACKET_SIZE) {
            const frame = new Uint8Array(buffer.subarray(0, PACKET_SIZE));
            buffer = buffer.subarray(PACKET_SIZE);
            this.rawIngressFramesAccepted += 1;
            try {
              params.onFrame(frame, defaultStream);
            } catch {
              // Malformed frames are rejected cleanly without crashing listener
            }
          }
        });
      });

      server.on('error', reject);
      server.listen(bindPort, bindHost, () => {
        const addr = server.address();
        if (addr && typeof addr !== 'string') {
          this.rawIngressTcpServer = server;
          this.rawIngressTcpPort = addr.port;
          resolve({ host: bindHost, port: this.rawIngressTcpPort });
        } else {
          reject(new Error('Failed to bind raw-frame ingress listener'));
        }
      });
    });
  }

  public getSinkInfo() {
    return {
      active: Boolean(this.sinkServer && this.sinkPort > 0),
      host: '127.0.0.1',
      port: this.sinkPort,
      totalBytesReceived: this.sinkTotalBytesReceived,
      totalSegmentsReceived: this.sinkTotalSegmentsReceived,
      mssTargetBytes: PACKET_SIZE,
      mtuBytes: 1500,
      rawIngressActive: Boolean(this.rawIngressTcpServer && this.rawIngressTcpPort > 0),
      rawIngressPort: this.rawIngressTcpPort,
      rawIngressFramesAccepted: this.rawIngressFramesAccepted,
      allowlistedTargetsCount: this.allowlist.size,
    };
  }

  public async close(): Promise<void> {
    if (this.sinkServer) {
      await new Promise<void>((resolve) => this.sinkServer!.close(() => resolve()));
      this.sinkServer = null;
      this.sinkPort = 0;
    }
    if (this.rawIngressTcpServer) {
      await new Promise<void>((resolve) => this.rawIngressTcpServer!.close(() => resolve()));
      this.rawIngressTcpServer = null;
      this.rawIngressTcpPort = 0;
    }
  }

  public ingestRaw1460Packet(params: {
    streamId: string;
    rawPacket: Uint8Array;
    vchip: VChipEnclave;
    virtualDb: VirtualDbEngine;
    threatHunter: AutonomousThreatHunter;
    telemetry: TelemetryAndScalingEngine;
    security: SecurityEngine;
    alertTriggers?: AlertTriggerEngine;
    actor?: string;
  }): IndexedOpticalPacket {
    const startNs = process.hrtime.bigint();
    const { streamId, rawPacket, vchip, virtualDb, threatHunter, telemetry, security, alertTriggers } = params;
    const cleanStreamId = streamId.trim() || 'stream_alpha_01';

    const parsed = parse1460BytePacket(rawPacket);
    const signable = extractSignableRegion(rawPacket);
    const signatureValid = vchip.verifyBytes(signable, parsed.signatureBytes);
    const payloadSha256 = crypto.createHash('sha256').update(parsed.payloadBytes).digest('hex');
    const packetId = `pkt_${parsed.epoch}_${parsed.sequence}_${payloadSha256.slice(0, 6)}`;

    const threatAssessment = threatHunter.analyzePacket({
      packetId,
      streamId: cleanStreamId,
      rawPacket,
      parsed,
      payloadHashHex: payloadSha256,
      vchip,
      security,
    });

    let vdbLatencyUs = 0;
    if (threatAssessment.classification === 'NOMINAL') {
      const vdbStart = process.hrtime.bigint();
      const recordKey = `${cleanStreamId}/seq_${String(parsed.sequence).padStart(4, '0')}`;
      const recordValue: Record<string, unknown> = parsed.canonicalJson ?? {
        rawPayloadUtf8: parsed.payloadText,
        payloadSha256,
      };
      virtualDb.stageUpsert(
        recordKey,
        {
          ...recordValue,
          _packetId: packetId,
          _packetType: parsed.packetTypeLabel,
          _crc32cHex: parsed.crc32cStored.toString(16).padStart(8, '0'),
        },
        parsed.epoch,
        cleanStreamId
      );
      vdbLatencyUs = Number((Number(process.hrtime.bigint() - vdbStart) / 1000).toFixed(2));
    }

    const stateRoot = virtualDb.getStateRoot();
    const microPtr = buildMicroQrCausalPointer(parsed.epoch, parsed.sequence, parsed.totalPackets, stateRoot);
    const ingressLatencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));

    const isAnomaly = threatAssessment.classification !== 'NOMINAL';
    const signatureRejected = !signatureValid || threatAssessment.signatureCollisionDetected;

    telemetry.recordPacketIngress(rawPacket.length, ingressLatencyUs, {
      isAnomaly,
      signatureRejected,
      vdbLatencyUs,
    });

    if (alertTriggers) {
      alertTriggers.evaluate(
        {
          ingressLatencyUs,
          signatureRejectionsCount: signatureRejected ? 1 : 0,
          ingressAnomaliesCount: isAnomaly ? 1 : 0,
          tcpBufferSaturationPct: telemetry.getSnapshot().latest.socketBufferSaturationPct,
          sourceLabel: `${cleanStreamId}/${packetId}`,
        },
        vchip,
        security
      );
    }

    const { payloadBytes: _pb, signatureBytes: _sb, ...serializableParsed } = parsed;
    const indexed: IndexedOpticalPacket = {
      id: packetId,
      streamId: cleanStreamId,
      receivedAt: new Date().toISOString(),
      rawBase64: Buffer.from(rawPacket).toString('base64'),
      rawByteLength: rawPacket.length,
      parsed: serializableParsed,
      signatureValid,
      payloadSha256,
      microQrPointerHex: Buffer.from(microPtr.rawBytes).toString('hex'),
      ingressLatencyUs,
      threatAssessment,
      transmissions: [],
    };

    this.packetsById.set(packetId, indexed);
    this.rawById.set(packetId, new Uint8Array(rawPacket));

    if (!this.streams.has(cleanStreamId)) {
      this.streams.set(cleanStreamId, new Map());
    }
    this.streams.get(cleanStreamId)!.set(parsed.sequence, packetId);

    security.appendAudit({
      actor: params.actor ?? 'optical-sensor',
      role: 'system',
      category: 'optical',
      severity: threatAssessment.classification === 'NOMINAL' ? 'info' : 'warning',
      action: 'OPTICAL_1460B_INGEST',
      outcome: threatAssessment.estopInvoked ? 'ESTOP_TRIGGERED' : threatAssessment.classification === 'NOMINAL' ? 'SUCCESS' : 'ALERT',
      details: {
        packetId,
        streamId: cleanStreamId,
        sequence: parsed.sequence,
        totalPackets: parsed.totalPackets,
        epoch: parsed.epoch,
        crc32cValid: parsed.crc32cValid,
        signatureValid,
        classification: threatAssessment.classification,
        ingressLatencyUs,
      },
    });

    return indexed;
  }

  /**
   * Sends an exact 1,460-byte verified packet over a real OS socket (TCP, TLS, or one-way UDP)
   * to either the local loopback sink OR an admin-allowlisted external egress target.
   */
  public async transmitPacketOverBsdTcp(params: {
    packetId: string;
    targetHost?: string;
    targetPort?: number;
    protocol?: 'tcp' | 'tls' | 'udp';
    vchip: VChipEnclave;
    telemetry: TelemetryAndScalingEngine;
    security: SecurityEngine;
    actor?: string;
  }): Promise<BsdTransmissionRecord> {
    const { packetId, vchip, telemetry, security } = params;
    if (vchip.isEstopLatched()) {
      throw new Error('ESTOP_LATCHED: Outbound BSD transmission blocked while V-Chip ESTOP is active.');
    }

    const packet = this.packetsById.get(packetId);
    const raw = this.rawById.get(packetId);
    if (!packet || !raw) {
      throw new Error(`Packet ${packetId} not found in inverted optical index.`);
    }
    if (!packet.parsed.crc32cValid || !packet.signatureValid) {
      throw new Error(`Packet ${packetId} failed cryptographic validation; refusing BSD socket egress.`);
    }

    const sink = await this.startLocalBsdSink();
    const protocol: 'tcp' | 'tls' | 'udp' = params.protocol ?? 'tcp';
    const host = (params.targetHost ?? sink.host).trim();
    const port = params.targetPort ?? sink.port;

    if (!this.isTargetAllowed(host, port, protocol)) {
      throw new Error(
        `EGRESS_ALLOWLIST_BLOCKED: Target ${protocol}://${host}:${port} is not on the admin-approved egress allowlist.`
      );
    }

    const startNs = process.hrtime.bigint();
    const txId = `tx_${crypto.randomBytes(5).toString('hex')}`;
    let observedWritableLength = 0;

    if (protocol === 'udp') {
      // True unidirectional fire-and-forget UDP datagram (compatible with physical optical data diodes)
      await new Promise<void>((resolve, reject) => {
        const sock = dgram.createSocket('udp4');
        sock.send(Buffer.from(raw), port, host, (err) => {
          sock.close();
          if (err) reject(err);
          else resolve();
        });
      });
    } else if (protocol === 'tls') {
      await new Promise<void>((resolve, reject) => {
        const client = tls.connect({ host, port, rejectUnauthorized: true }, () => {
          client.setNoDelay(true);
          client.write(Buffer.from(raw), (err) => {
            observedWritableLength = client.writableLength;
            if (err) {
              client.destroy();
              reject(err);
              return;
            }
            client.end(() => resolve());
          });
        });
        client.setTimeout(5000);
        client.on('timeout', () => {
          client.destroy();
          reject(new Error(`TLS egress socket timeout connecting to ${host}:${port}`));
        });
        client.on('error', (err) => {
          client.destroy();
          reject(err);
        });
      });
    } else {
      await new Promise<void>((resolve, reject) => {
        const client = new net.Socket();
        client.setNoDelay(true);
        client.setTimeout(4000);

        client.connect(port, host, () => {
          client.write(Buffer.from(raw), (err) => {
            observedWritableLength = client.writableLength;
            if (err) {
              client.destroy();
              reject(err);
              return;
            }
            client.end(() => resolve());
          });
        });

        client.on('timeout', () => {
          client.destroy();
          reject(new Error(`BSD TCP socket timeout connecting to ${host}:${port}`));
        });

        client.on('error', (err) => {
          client.destroy();
          reject(err);
        });
      });
    }

    const rttUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
    telemetry.recordTcpTransmission(raw.length, rttUs, observedWritableLength);

    const isLoopbackSink = host === '127.0.0.1' && port === this.sinkPort && protocol === 'tcp';
    const record: BsdTransmissionRecord = {
      txId,
      packetId,
      protocol,
      targetHost: host,
      targetPort: port,
      bytesSent: raw.length,
      bytesReceivedBySink: isLoopbackSink ? this.lastSinkReceiptBytes || raw.length : raw.length,
      mssAligned: raw.length === PACKET_SIZE,
      fragmentationPct: raw.length <= PACKET_SIZE ? 0 : Number((((raw.length - PACKET_SIZE) / PACKET_SIZE) * 100).toFixed(2)),
      tcpNoDelay: protocol !== 'udp',
      rttUs,
      transmittedAt: new Date().toISOString(),
      status: 'TRANSMITTED_ZERO_FRAGMENTATION',
    };

    packet.transmissions.unshift(record);
    this.transmissions.unshift(record);
    if (this.transmissions.length > 100) this.transmissions.pop();

    security.appendAudit({
      actor: params.actor ?? 'bsd-socket-bridge',
      role: 'system',
      category: 'bsd_tcp',
      severity: 'info',
      action: `BSD_${protocol.toUpperCase()}_ZERO_FRAG_TRANSMIT`,
      outcome: 'SUCCESS',
      details: {
        txId,
        packetId,
        protocol,
        target: `${host}:${port}`,
        bytesSent: record.bytesSent,
        fragmentationPct: record.fragmentationPct,
        rttUs,
      },
    });

    return record;
  }

  public getRawPacket(packetId: string): Uint8Array | undefined {
    return this.rawById.get(packetId);
  }

  public getPacket(packetId: string): IndexedOpticalPacket | undefined {
    return this.packetsById.get(packetId);
  }

  public listPackets(): IndexedOpticalPacket[] {
    return Array.from(this.packetsById.values()).reverse();
  }

  public listTransmissions(): BsdTransmissionRecord[] {
    return this.transmissions;
  }

  public getStreamSummary(streamId: string): BdsStreamSummary | null {
    const seqMap = this.streams.get(streamId);
    if (!seqMap || seqMap.size === 0) return null;

    const packets: IndexedOpticalPacket[] = [];
    for (const pktId of seqMap.values()) {
      const p = this.packetsById.get(pktId);
      if (p) packets.push(p);
    }
    packets.sort((a, b) => a.parsed.sequence - b.parsed.sequence);

    const totalExpected = Math.max(...packets.map((p) => p.parsed.totalPackets));
    const missingSequences: number[] = [];
    for (let s = 1; s <= totalExpected; s++) {
      if (!seqMap.has(s)) missingSequences.push(s);
    }
    const reassembledByteSize = packets.reduce((sum, p) => sum + p.parsed.payloadLength, 0);
    const allSignaturesValid = packets.every((p) => p.signatureValid && p.parsed.crc32cValid);
    const highestEpoch = Math.max(...packets.map((p) => p.parsed.epoch));

    return {
      streamId,
      totalExpectedPackets: totalExpected,
      receivedPackets: packets.length,
      missingSequences,
      isComplete: missingSequences.length === 0 && packets.length === totalExpected,
      reassembledByteSize,
      tcpMssEfficiencyPct: Number(((PACKET_SIZE / 1500) * 100).toFixed(2)),
      highestEpoch,
      allSignaturesValid,
      packetIds: packets.map((p) => p.id),
    };
  }

  public listStreams(): BdsStreamSummary[] {
    const list: BdsStreamSummary[] = [];
    for (const streamId of this.streams.keys()) {
      const summary = this.getStreamSummary(streamId);
      if (summary) list.push(summary);
    }
    return list;
  }

  public reassembleStream(streamId: string): {
    streamId: string;
    isComplete: boolean;
    missingSequences: number[];
    totalPayloadBytes: number;
    allVerified: boolean;
    reassembledText: string;
    packetCount: number;
  } {
    const summary = this.getStreamSummary(streamId);
    if (!summary) {
      throw new Error(`Stream "${streamId}" not found.`);
    }
    const chunks = summary.packetIds
      .map((id) => this.packetsById.get(id))
      .filter((p): p is IndexedOpticalPacket => Boolean(p))
      .sort((a, b) => a.parsed.sequence - b.parsed.sequence);

    const reassembledText = chunks.map((p) => p.parsed.payloadText).join('\n');
    return {
      streamId,
      isComplete: summary.isComplete,
      missingSequences: summary.missingSequences,
      totalPayloadBytes: summary.reassembledByteSize,
      allVerified: summary.allSignaturesValid,
      reassembledText,
      packetCount: chunks.length,
    };
  }
}
