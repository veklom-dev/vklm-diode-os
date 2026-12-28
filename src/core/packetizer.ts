/**
 * Exact 1,460-Byte Wire Framing Engine (Ethernet 1500B MTU - 20B IPv4 - 20B TCP = 1460B MSS)
 * All multi-byte header fields strictly enforce Big-Endian Network Byte Order.
 *
 * Byte Layout (1,460 bytes total):
 *   [0..3]     Magic: 0x56 0x4B 0x4C 0x4D ("VKLM")
 *   [4]        Version: 0x01
 *   [5]        Packet Type (0x10 StateDiff | 0x20 SpendAuth | 0x30 MerkleReceipt | 0x40 C2Policy | 0x50 FountainParity | 0x99 Estop)
 *   [6..7]     Sequence Number (uint16 BE)
 *   [8..9]     Total Packets in Stream (uint16 BE)
 *   [10..11]   Payload Length (uint16 BE, 0..1376)
 *   [12..15]   Monotonic Epoch Counter CR1 (uint32 BE)
 *   [16..19]   Castagnoli CRC-32C Checksum (uint32 BE, polynomial 0x82F63B78) over entire frame with [16..19] zeroed
 *   [20..1395] Payload Buffer (1,376 bytes max, zero-padded to exact boundary)
 *   [1396..1459] Ed25519 Detached Cryptographic Signature (64 bytes, signed over [0..15] || [20..1395])
 */

export const PACKET_SIZE = 1460;
export const HEADER_SIZE = 20;
export const MAX_PAYLOAD_SIZE = 1376;
export const SIGNATURE_OFFSET = 1396;
export const SIGNATURE_SIZE = 64;
export const ETHERNET_MTU = 1500;
export const IPV4_TCP_HEADER_OVERHEAD = 40;
export const MICRO_QR_POINTER_SIZE = 15;

export const VKLM_MAGIC = new Uint8Array([0x56, 0x4b, 0x4c, 0x4d]); // "VKLM"
export const PROTOCOL_VERSION = 0x01;

export enum PacketType {
  STATE_DIFF = 0x10,
  SPEND_AUTH = 0x20,
  MERKLE_RECEIPT = 0x30,
  C2_POLICY = 0x40,
  FOUNTAIN_PARITY = 0x50,
  ESTOP_TRIPPED = 0x99,
}

export const PACKET_TYPE_LABELS: Record<number, string> = {
  [PacketType.STATE_DIFF]: 'State Diff',
  [PacketType.SPEND_AUTH]: 'Spend Authorization',
  [PacketType.MERKLE_RECEIPT]: 'Merkle Receipt',
  [PacketType.C2_POLICY]: 'C2 Policy',
  [PacketType.FOUNTAIN_PARITY]: 'Fountain Parity',
  [PacketType.ESTOP_TRIPPED]: 'Hardware ESTOP',
};

export interface OpticalPacketHeader {
  type: number;
  sequence: number;
  totalPackets: number;
  epoch: number;
}

export interface ParsedOpticalPacket {
  magic: string;
  magicValid: boolean;
  version: number;
  packetType: number;
  packetTypeLabel: string;
  sequence: number;
  totalPackets: number;
  payloadLength: number;
  epoch: number;
  crc32cStored: number;
  crc32cComputed: number;
  crc32cValid: boolean;
  payloadBytes: Uint8Array;
  payloadText: string;
  canonicalJson: Record<string, unknown> | null;
  signatureBytes: Uint8Array;
  signatureHex: string;
  entropyBitsPerByte: number;
  byteLength: number;
  mssAligned: boolean;
}

export interface MicroQrCausalPointer {
  epoch: number;
  sequence: number;
  totalPackets: number;
  truncatedRootHex: string; // 7 bytes = 14 hex chars
  rawBytes: Uint8Array; // exact 15 bytes (ISO/IEC 18004 Micro QR M4 ceiling)
}

export interface ByteOffsetSpec {
  field: string;
  startOffset: number;
  endOffset: number;
  lengthBytes: number;
  endianness: 'Big-Endian' | 'Byte Stream' | 'ASCII';
  hexValue: string;
  decodedValue: string;
}

// Precomputed Castagnoli CRC-32C table (reversed polynomial 0x82F63B78)
const CRC32C_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let crc = i;
  for (let j = 0; j < 8; j++) {
    crc = (crc & 1) !== 0 ? (crc >>> 1) ^ 0x82f63b78 : crc >>> 1;
  }
  CRC32C_TABLE[i] = crc >>> 0;
}

/**
 * Computes RFC 3720 Castagnoli CRC-32C checksum.
 * Verified standard vector: computeCrc32c(utf8("123456789")) === 0xE3069283.
 */
export function computeCrc32c(buf: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32C_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Extracts the canonical 1,392-byte signed message: header[0..15] || payload[20..1395].
 * Excludes CRC[16..19] and Signature[1396..1459] so signature verification is deterministic.
 */
export function extractSignableRegion(packet: Uint8Array): Uint8Array {
  if (packet.length !== PACKET_SIZE) {
    throw new Error(`Invalid packet size: expected ${PACKET_SIZE} bytes, got ${packet.length}`);
  }
  const region = new Uint8Array(16 + MAX_PAYLOAD_SIZE);
  region.set(packet.subarray(0, 16), 0);
  region.set(packet.subarray(HEADER_SIZE, SIGNATURE_OFFSET), 16);
  return region;
}

/**
 * Computes CRC-32C over the complete 1,460-byte frame with the CRC field [16..19] zeroed.
 */
export function computeFrameCrc32c(packet: Uint8Array): number {
  if (packet.length !== PACKET_SIZE) {
    throw new Error(`Invalid packet size: expected ${PACKET_SIZE} bytes, got ${packet.length}`);
  }
  const copy = new Uint8Array(packet);
  copy[16] = 0;
  copy[17] = 0;
  copy[18] = 0;
  copy[19] = 0;
  return computeCrc32c(copy);
}

/**
 * Deterministic RFC 8785-style canonical JSON serialization (sorted keys, no extra whitespace).
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJson(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return (
    '{' +
    keys
      .map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`)
      .join(',') +
    '}'
  );
}

/**
 * Calculates exact Shannon entropy in bits per byte (0.0 to 8.0) for real-time anomaly detection.
 */
export function calculateShannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(4));
}

/**
 * Builds an exact 1,460-byte wire packet aligned 1:1 to TCP MSS.
 * Optional signer receives the 1,392-byte canonical region and returns a 64-byte Ed25519 signature.
 */
export function build1460BytePacket(
  header: OpticalPacketHeader,
  payloadBytes: Uint8Array,
  signer?: (signableRegion: Uint8Array) => Uint8Array
): Uint8Array {
  if (payloadBytes.length > MAX_PAYLOAD_SIZE) {
    throw new Error(
      `Payload length ${payloadBytes.length} exceeds strict 1,460-byte MSS payload limit (${MAX_PAYLOAD_SIZE} bytes)`
    );
  }
  if (header.sequence < 1 || header.sequence > 0xffff) {
    throw new Error(`Sequence ${header.sequence} out of uint16 range (1..65535)`);
  }
  if (header.totalPackets < 1 || header.totalPackets > 0xffff) {
    throw new Error(`totalPackets ${header.totalPackets} out of uint16 range (1..65535)`);
  }
  if (header.epoch < 0 || header.epoch > 0xffffffff) {
    throw new Error(`Epoch ${header.epoch} out of uint32 range`);
  }

  const packet = new Uint8Array(PACKET_SIZE);
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);

  // 1. Magic "VKLM"
  packet.set(VKLM_MAGIC, 0);

  // 2. Version & Packet Type
  packet[4] = PROTOCOL_VERSION;
  packet[5] = header.type & 0xff;

  // 3. Sequence & Total Packets (Big-Endian)
  view.setUint16(6, header.sequence, false);
  view.setUint16(8, header.totalPackets, false);

  // 4. Payload Length (Big-Endian)
  view.setUint16(10, payloadBytes.length, false);

  // 5. Monotonic Epoch Counter CR1 (Big-Endian)
  view.setUint32(12, header.epoch >>> 0, false);

  // 6. Payload Data [20..20+len] (zero-padded through 1395)
  packet.set(payloadBytes, HEADER_SIZE);

  // 7. Ed25519 Detached Signature [1396..1459]
  if (signer) {
    const signable = extractSignableRegion(packet);
    const sig = signer(signable);
    if (sig.length !== SIGNATURE_SIZE) {
      throw new Error(`Signature must be exact ${SIGNATURE_SIZE} bytes, got ${sig.length}`);
    }
    packet.set(sig, SIGNATURE_OFFSET);
  }

  // 8. Castagnoli CRC-32C over full frame (with [16..19] zeroed)
  const crc = computeFrameCrc32c(packet);
  view.setUint32(16, crc, false);

  return packet;
}

/**
 * Parses and validates a raw 1,460-byte wire frame.
 */
export function parse1460BytePacket(packet: Uint8Array): ParsedOpticalPacket {
  if (packet.length !== PACKET_SIZE) {
    throw new Error(`Frame length mismatch: expected exact ${PACKET_SIZE} bytes, received ${packet.length} bytes`);
  }
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const magic = String.fromCharCode(packet[0], packet[1], packet[2], packet[3]);
  const magicValid = magic === 'VKLM';
  const version = packet[4];
  const packetType = packet[5];
  const sequence = view.getUint16(6, false);
  const totalPackets = view.getUint16(8, false);
  const payloadLength = view.getUint16(10, false);
  const epoch = view.getUint32(12, false);
  const crc32cStored = view.getUint32(16, false);
  const crc32cComputed = computeFrameCrc32c(packet);
  const crc32cValid = crc32cStored === crc32cComputed;

  const safeLen = Math.min(payloadLength, MAX_PAYLOAD_SIZE);
  const payloadBytes = packet.slice(HEADER_SIZE, HEADER_SIZE + safeLen);
  const payloadText = new TextDecoder('utf-8', { fatal: false }).decode(payloadBytes);

  let canonicalJson: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(payloadText);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      canonicalJson = parsed as Record<string, unknown>;
    }
  } catch {
    canonicalJson = null;
  }

  const signatureBytes = packet.slice(SIGNATURE_OFFSET, PACKET_SIZE);
  const signatureHex = bytesToHex(signatureBytes);
  const entropyBitsPerByte = calculateShannonEntropy(payloadBytes);

  return {
    magic,
    magicValid,
    version,
    packetType,
    packetTypeLabel: PACKET_TYPE_LABELS[packetType] ?? `0x${packetType.toString(16).toUpperCase()}`,
    sequence,
    totalPackets,
    payloadLength,
    epoch,
    crc32cStored,
    crc32cComputed,
    crc32cValid,
    payloadBytes,
    payloadText,
    canonicalJson,
    signatureBytes,
    signatureHex,
    entropyBitsPerByte,
    byteLength: packet.length,
    mssAligned: packet.length === PACKET_SIZE && payloadLength <= MAX_PAYLOAD_SIZE,
  };
}

/**
 * Generates exact byte-offset breakdown for forensic wire inspection.
 */
export function inspectByteOffsets(packet: Uint8Array): ByteOffsetSpec[] {
  const parsed = parse1460BytePacket(packet);
  return [
    {
      field: 'Magic Header',
      startOffset: 0,
      endOffset: 3,
      lengthBytes: 4,
      endianness: 'ASCII',
      hexValue: bytesToHex(packet.subarray(0, 4)),
      decodedValue: `"${parsed.magic}" (${parsed.magicValid ? 'VALID' : 'INVALID'})`,
    },
    {
      field: 'Protocol Version',
      startOffset: 4,
      endOffset: 4,
      lengthBytes: 1,
      endianness: 'Byte Stream',
      hexValue: bytesToHex(packet.subarray(4, 5)),
      decodedValue: `v${parsed.version}`,
    },
    {
      field: 'Packet Type',
      startOffset: 5,
      endOffset: 5,
      lengthBytes: 1,
      endianness: 'Byte Stream',
      hexValue: bytesToHex(packet.subarray(5, 6)),
      decodedValue: `${parsed.packetTypeLabel} (0x${parsed.packetType.toString(16).padStart(2, '0').toUpperCase()})`,
    },
    {
      field: 'Sequence Number',
      startOffset: 6,
      endOffset: 7,
      lengthBytes: 2,
      endianness: 'Big-Endian',
      hexValue: bytesToHex(packet.subarray(6, 8)),
      decodedValue: `${parsed.sequence}`,
    },
    {
      field: 'Total Packets in Stream',
      startOffset: 8,
      endOffset: 9,
      lengthBytes: 2,
      endianness: 'Big-Endian',
      hexValue: bytesToHex(packet.subarray(8, 10)),
      decodedValue: `${parsed.totalPackets}`,
    },
    {
      field: 'Payload Length',
      startOffset: 10,
      endOffset: 11,
      lengthBytes: 2,
      endianness: 'Big-Endian',
      hexValue: bytesToHex(packet.subarray(10, 12)),
      decodedValue: `${parsed.payloadLength} B (max ${MAX_PAYLOAD_SIZE} B)`,
    },
    {
      field: 'Monotonic Epoch Counter (CR1)',
      startOffset: 12,
      endOffset: 15,
      lengthBytes: 4,
      endianness: 'Big-Endian',
      hexValue: bytesToHex(packet.subarray(12, 16)),
      decodedValue: `Epoch #${parsed.epoch}`,
    },
    {
      field: 'Castagnoli CRC-32C Checksum',
      startOffset: 16,
      endOffset: 19,
      lengthBytes: 4,
      endianness: 'Big-Endian',
      hexValue: bytesToHex(packet.subarray(16, 20)),
      decodedValue: `0x${parsed.crc32cStored.toString(16).padStart(8, '0').toUpperCase()} (${parsed.crc32cValid ? 'MATCH' : 'CORRUPT'})`,
    },
    {
      field: 'Payload Field (Zero-Padded)',
      startOffset: 20,
      endOffset: 1395,
      lengthBytes: 1376,
      endianness: 'Byte Stream',
      hexValue: bytesToHex(packet.subarray(20, 36)) + '…',
      decodedValue: `${parsed.payloadLength} active bytes · Entropy ${parsed.entropyBitsPerByte.toFixed(2)} bits/B`,
    },
    {
      field: 'Ed25519 Detached Signature',
      startOffset: 1396,
      endOffset: 1459,
      lengthBytes: 64,
      endianness: 'Byte Stream',
      hexValue: parsed.signatureHex.slice(0, 32) + '…',
      decodedValue: '64-byte Curve25519 Hardware Attestation',
    },
  ];
}

/**
 * Encodes a 15-byte causal claim-check pointer fitting strictly inside an ISO/IEC 18004 17x17 Micro QR M4.
 * Layout: [EpochID: 4B BE | Sequence: 2B BE | Total: 2B BE | TruncatedRootHash: 7B] = 15 Bytes.
 */
export function buildMicroQrCausalPointer(
  epoch: number,
  sequence: number,
  totalPackets: number,
  stateRootHex: string
): MicroQrCausalPointer {
  const buf = new Uint8Array(MICRO_QR_POINTER_SIZE);
  const view = new DataView(buf.buffer);
  view.setUint32(0, epoch >>> 0, false);
  view.setUint16(4, sequence & 0xffff, false);
  view.setUint16(6, totalPackets & 0xffff, false);
  const cleanHex = stateRootHex.replace(/^0x/i, '').padEnd(14, '0').slice(0, 14);
  const rootBytes = hexToBytes(cleanHex);
  buf.set(rootBytes.subarray(0, 7), 8);

  return {
    epoch,
    sequence,
    totalPackets,
    truncatedRootHex: cleanHex.toLowerCase(),
    rawBytes: buf,
  };
}

export function parseMicroQrCausalPointer(buf: Uint8Array): MicroQrCausalPointer {
  if (buf.length !== MICRO_QR_POINTER_SIZE) {
    throw new Error(`Micro QR pointer must be exact ${MICRO_QR_POINTER_SIZE} bytes, got ${buf.length}`);
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return {
    epoch: view.getUint32(0, false),
    sequence: view.getUint16(4, false),
    totalPackets: view.getUint16(6, false),
    truncatedRootHex: bytesToHex(buf.subarray(8, 15)),
    rawBytes: new Uint8Array(buf),
  };
}

/**
 * Generates an XOR Fountain Parity block (GF(2) systematic erasure coding) over K 1,460-byte frames.
 * Allows unidirectional optical recovery of any 1 dropped frame without a return channel.
 */
export function generateFountainParityBlock(frames: Uint8Array[]): Uint8Array {
  if (frames.length === 0) {
    throw new Error('At least one frame is required to compute a fountain parity block');
  }
  const parity = new Uint8Array(PACKET_SIZE);
  for (const frame of frames) {
    if (frame.length !== PACKET_SIZE) {
      throw new Error(`All fountain source frames must be ${PACKET_SIZE} bytes`);
    }
    for (let i = 0; i < PACKET_SIZE; i++) {
      parity[i] ^= frame[i];
    }
  }
  return parity;
}

/**
 * Reconstructs a single dropped 1,460-byte optical frame from surviving frames + parity block.
 */
export function recoverDroppedOpticalFrame(
  survivingFrames: Uint8Array[],
  parityBlock: Uint8Array
): Uint8Array {
  if (parityBlock.length !== PACKET_SIZE) {
    throw new Error(`Parity block must be ${PACKET_SIZE} bytes`);
  }
  const recovered = new Uint8Array(parityBlock);
  for (const frame of survivingFrames) {
    if (frame.length !== PACKET_SIZE) {
      throw new Error(`Surviving frame must be ${PACKET_SIZE} bytes`);
    }
    for (let i = 0; i < PACKET_SIZE; i++) {
      recovered[i] ^= frame[i];
    }
  }
  return recovered;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, '');
  if (clean.length % 2 !== 0) {
    throw new Error('Hex string must have even length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
