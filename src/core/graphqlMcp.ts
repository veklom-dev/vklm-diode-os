import { buildSchema, graphql } from 'graphql';
import { BdsSocketAndIndexEngine } from './bdsSocket';
import { SecurityEngine } from './security';
import { TelemetryAndScalingEngine } from './telemetry';
import { AutonomousThreatHunter } from './threatHunter';
import { CapabilityLease, VChipEnclave } from './vchip';
import { VirtualDbEngine } from './virtualdb';

export const GRAPHQL_SDL = `
type OpticalPacket {
  id: ID!
  streamId: String!
  magic: String!
  packetType: Int!
  packetTypeLabel: String!
  sequence: Int!
  totalPackets: Int!
  payloadLength: Int!
  epoch: Int!
  crc32cValid: Boolean!
  signatureValid: Boolean!
  entropyBitsPerByte: Float!
  microQrPointerHex: String!
  payloadText: String!
  ingressLatencyUs: Float!
  threatClassification: String!
  receivedAt: String!
}

type BdsStream {
  streamId: ID!
  totalExpectedPackets: Int!
  receivedPackets: Int!
  missingSequences: [Int!]!
  isComplete: Boolean!
  reassembledByteSize: Int!
  tcpMssEfficiencyPct: Float!
  highestEpoch: Int!
  allSignaturesValid: Boolean!
}

type VirtualDbState {
  stateRoot: String!
  baseRoot: String!
  physicalDiskBytesMutated: Int!
  baseCount: Int!
  insertsCount: Int!
  updatesCount: Int!
  tombstonesCount: Int!
  lastBurnedEpoch: Int!
}

type VChipInfo {
  enclaveId: String!
  pufFingerprint: String!
  publicKeyHex: String!
  monotonicEpoch: Int!
  estopLatched: Boolean!
  keyZeroized: Boolean!
}

type McpToolDescriptor {
  name: String!
  description: String!
  law0Required: Boolean!
}

type Query {
  packets(streamId: String): [OpticalPacket!]!
  packet(id: ID!): OpticalPacket
  streams: [BdsStream!]!
  bdsStream(id: ID!): BdsStream
  virtualDb: VirtualDbState!
  vchip: VChipInfo!
  mcpTools: [McpToolDescriptor!]!
}
`;

export const MCP_TOOLS = [
  {
    name: 'bds_index_qr_packet',
    description: 'Ingests a raw Base64-encoded 1,460-byte optical frame, verifies Castagnoli CRC-32C & Ed25519 signature, runs threat hunting, and indexes it in VirtualDB RAM.',
    law0Required: false,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['streamId', 'raw1460BytesBase64'],
      properties: {
        streamId: { type: 'string' },
        raw1460BytesBase64: { type: 'string' },
      },
    },
  },
  {
    name: 'bds_reassemble_stream',
    description: 'Verifies completeness, CRC-32C, and Ed25519 attestations across all frames in a stream and reconstructs the ordered payload.',
    law0Required: false,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['streamId'],
      properties: {
        streamId: { type: 'string' },
      },
    },
  },
  {
    name: 'bds_transmit_tcp',
    description: 'Transmits an exact verified 1,460-byte frame over a native OS BSD socket (TCP/TLS/UDP) to an allowlisted sink with 0% IP fragmentation.',
    law0Required: false,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['packetId'],
      properties: {
        packetId: { type: 'string' },
        protocol: { type: 'string', enum: ['tcp', 'tls', 'udp'], default: 'tcp' },
        targetHost: { type: 'string', default: '127.0.0.1' },
        targetPort: { type: 'number' },
      },
    },
  },
  {
    name: 'bds_query_graphql',
    description: 'Executes a declarative GraphQL query against the indexed optical packet DAG and VirtualDB state, filtering out unqueried metadata in RAM.',
    law0Required: false,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['query'],
      properties: {
        query: { type: 'string' },
        variables: { type: 'object' },
      },
    },
  },
  {
    name: 'vchip_verify_lease',
    description: 'Verifies a single-use Ed25519-signed V-Chip CapabilityLease under Law 0 before allowing state commits.',
    law0Required: true,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['lease'],
      properties: {
        lease: { type: 'object' },
      },
    },
  },
];

const compiledSchema = buildSchema(GRAPHQL_SDL);

export interface GraphQlExecutionReport {
  data: unknown;
  errors?: Array<{ message: string }>;
  metrics: {
    executionLatencyUs: number;
    rawUnfilteredBytes: number;
    graphqlResponseBytes: number;
    tokenReductionPct: number;
    allocatedMcpThreads: number;
  };
}

/**
 * Executes a real GraphQL query using the official `graphql` runtime against live engine state.
 */
export async function executeLiveGraphQl(params: {
  query: string;
  variables?: Record<string, unknown>;
  bds: BdsSocketAndIndexEngine;
  virtualDb: VirtualDbEngine;
  vchip: VChipEnclave;
  telemetry: TelemetryAndScalingEngine;
}): Promise<GraphQlExecutionReport> {
  const { query, variables, bds, virtualDb, vchip, telemetry } = params;
  await telemetry.acquireMcpSlot();
  const startNs = process.hrtime.bigint();

  try {
    const mapPacket = (p: ReturnType<BdsSocketAndIndexEngine['listPackets']>[number]) => ({
      id: p.id,
      streamId: p.streamId,
      magic: p.parsed.magic,
      packetType: p.parsed.packetType,
      packetTypeLabel: p.parsed.packetTypeLabel,
      sequence: p.parsed.sequence,
      totalPackets: p.parsed.totalPackets,
      payloadLength: p.parsed.payloadLength,
      epoch: p.parsed.epoch,
      crc32cValid: p.parsed.crc32cValid,
      signatureValid: p.signatureValid,
      entropyBitsPerByte: p.parsed.entropyBitsPerByte,
      microQrPointerHex: p.microQrPointerHex,
      payloadText: p.parsed.payloadText,
      ingressLatencyUs: p.ingressLatencyUs,
      threatClassification: p.threatAssessment.classification,
      receivedAt: p.receivedAt,
    });

    const rootValue = {
      packets: ({ streamId }: { streamId?: string }) => {
        const list = bds.listPackets();
        const filtered = streamId ? list.filter((p) => p.streamId === streamId) : list;
        return filtered.map(mapPacket);
      },
      packet: ({ id }: { id: string }) => {
        const p = bds.getPacket(id);
        return p ? mapPacket(p) : null;
      },
      streams: () => bds.listStreams(),
      bdsStream: ({ id }: { id: string }) => bds.getStreamSummary(id),
      virtualDb: () => {
        const s = virtualDb.getSnapshot();
        return {
          stateRoot: s.stateRoot,
          baseRoot: s.baseRoot,
          physicalDiskBytesMutated: s.physicalDiskBytesMutated,
          baseCount: s.baseCount,
          insertsCount: s.insertsCount,
          updatesCount: s.updatesCount,
          tombstonesCount: s.tombstonesCount,
          lastBurnedEpoch: s.lastBurnedEpoch,
        };
      },
      vchip: () => {
        const st = vchip.getStatus();
        return {
          enclaveId: st.enclaveId,
          pufFingerprint: st.pufFingerprint,
          publicKeyHex: st.publicKeyHex,
          monotonicEpoch: st.monotonicEpoch,
          estopLatched: st.estopLatched,
          keyZeroized: st.keyZeroized,
        };
      },
      mcpTools: () => MCP_TOOLS,
    };

    const result = await graphql({
      schema: compiledSchema,
      source: query,
      rootValue,
      variableValues: variables,
    });

    const latencyUs = Number((Number(process.hrtime.bigint() - startNs) / 1000).toFixed(2));
    telemetry.recordMcpExecutionLatency(latencyUs);
    // Calculate real byte/token savings compared to dumping all raw 1,460-byte frames + VirtualDB state
    const rawUnfilteredBytes = Math.max(
      1460,
      bds.listPackets().length * 1460 + JSON.stringify(virtualDb.getSnapshot()).length
    );
    const graphqlResponseBytes = Buffer.byteLength(JSON.stringify(result.data ?? {}), 'utf8');
    const reduction = Math.max(
      0,
      Math.min(99.5, Number(((1 - graphqlResponseBytes / rawUnfilteredBytes) * 100).toFixed(1)))
    );

    return {
      data: result.data,
      errors: result.errors?.map((e) => ({ message: e.message })),
      metrics: {
        executionLatencyUs: latencyUs,
        rawUnfilteredBytes,
        graphqlResponseBytes,
        tokenReductionPct: reduction,
        allocatedMcpThreads: telemetry.getAllocatedMcpThreads(),
      },
    };
  } finally {
    telemetry.releaseMcpSlot();
  }
}

/**
 * JSON-RPC 2.0 MCP Tool Dispatcher
 */
export async function dispatchMcpToolCall(params: {
  toolName: string;
  args: Record<string, unknown>;
  bds: BdsSocketAndIndexEngine;
  virtualDb: VirtualDbEngine;
  vchip: VChipEnclave;
  threatHunter: AutonomousThreatHunter;
  telemetry: TelemetryAndScalingEngine;
  security: SecurityEngine;
}): Promise<unknown> {
  const { toolName, args, bds, virtualDb, vchip, threatHunter, telemetry, security } = params;

  switch (toolName) {
    case 'bds_index_qr_packet': {
      const streamId = String(args.streamId ?? 'stream_mcp_01');
      const rawB64 = String(args.raw1460BytesBase64 ?? '');
      if (!rawB64) throw new Error('raw1460BytesBase64 is required');
      const rawBytes = new Uint8Array(Buffer.from(rawB64, 'base64'));
      return bds.ingestRaw1460Packet({
        streamId,
        rawPacket: rawBytes,
        vchip,
        virtualDb,
        threatHunter,
        telemetry,
        security,
        actor: 'mcp-agent',
      });
    }

    case 'bds_reassemble_stream': {
      const streamId = String(args.streamId ?? '');
      if (!streamId) throw new Error('streamId is required');
      return bds.reassembleStream(streamId);
    }

    case 'bds_transmit_tcp': {
      const packetId = String(args.packetId ?? '');
      if (!packetId) throw new Error('packetId is required');
      const proto = args.protocol === 'tls' || args.protocol === 'udp' ? args.protocol : 'tcp';
      return bds.transmitPacketOverBsdTcp({
        packetId,
        protocol: proto,
        targetHost: args.targetHost ? String(args.targetHost) : undefined,
        targetPort: typeof args.targetPort === 'number' ? args.targetPort : undefined,
        vchip,
        telemetry,
        security,
        actor: 'mcp-agent',
      });
    }

    case 'bds_query_graphql': {
      const query = String(args.query ?? '');
      if (!query) throw new Error('GraphQL query string is required');
      return executeLiveGraphQl({
        query,
        variables: (args.variables as Record<string, unknown>) ?? undefined,
        bds,
        virtualDb,
        vchip,
        telemetry,
      });
    }

    case 'vchip_verify_lease': {
      const lease = args.lease as CapabilityLease | undefined;
      if (!lease) throw new Error('lease object is required');
      return {
        ...vchip.verifyCapabilityLease(lease),
        enclaveEpoch: vchip.getCurrentEpoch(),
        estopLatched: vchip.isEstopLatched(),
      };
    }

    default:
      throw new Error(`Unknown MCP tool: ${toolName}`);
  }
}
