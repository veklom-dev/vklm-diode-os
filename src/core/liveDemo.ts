import dgram from 'node:dgram';
import { FecMode } from './fecEngine';
import {
  CatcherHardeningStats,
  CatcherReassembledEvent,
  HardenedCatcher,
  UnidirectionalPitcher,
} from './pitcherCatcher';
import { VChipEnclave } from './vchip';

export interface LiveImpairmentDemoResult {
  fecMode: FecMode;
  simulatedDropCount: number;
  datagramsSent: number;
  datagramsDroppedInTransit: number;
  datagramsForwarded: number;
  reconstructed: boolean;
  recoveredMissingShards: number;
  manifestSignatureVerified: boolean;
  payloadHashVerified: boolean;
  redactionsApplied: number;
  payloadByteLength: number;
  payloadSha256: string;
  latencyMs: number;
  catcherStats: CatcherHardeningStats;
}

/**
 * Interactive Live Demonstration Suite (Real Local UDP Sockets + Real Packet Drop Impairment Bridge)
 *
 * Launches a dual-enclave Pitcher -> [UDP Impairment Bridge] -> Hardened Catcher topology on localhost,
 * emits a real Skies/ActiveCore telemetry batch containing a PCI test PAN (auto-redacted by CDR),
 * deliberately drops real UDP FEC data shards in transit, and verifies bit-exact FEC reconstruction,
 * Ed25519 manifest signature, and SHA-256 payload integrity on the Catcher.
 */
export async function runLiveImpairmentFecDemo(params?: {
  fecMode?: FecMode;
  dropDataShards?: number;
  vchip?: VChipEnclave;
}): Promise<LiveImpairmentDemoResult> {
  const t0 = Date.now();
  const fecMode: FecMode = params?.fecMode ?? 'reed_solomon';
  const dropDataShards = Math.max(0, Math.min(4, params?.dropDataShards ?? 2));
  const enclave = params?.vchip ?? new VChipEnclave('DEMO-DIODE-ENCLAVE');

  let reassembledEvent: CatcherReassembledEvent | null = null;
  const catcher = new HardenedCatcher({
    trustedPublicKeyHex: enclave.getPublicKeyHex(),
    onReassembled: (evt) => {
      reassembledEvent = evt;
    },
  });

  const catcherAddr = await catcher.start(0, '127.0.0.1');

  // Real UDP impairment bridge between Pitcher and Catcher
  let forwarded = 0;
  let dropped = 0;
  let dataShardsSeen = 0;
  const bridge = dgram.createSocket('udp4');
  const forwardSock = dgram.createSocket('udp4');

  const bridgePort = await new Promise<number>((resolve, reject) => {
    bridge.on('message', (msg) => {
      // FrameKind byte is at offset 5 (0x01 = FEC_SHARD, 0x02 = SIGNED_MANIFEST)
      const isFecShard = msg.length > 6 && msg[5] === 0x01;
      if (isFecShard) {
        dataShardsSeen += 1;
        // Deterministically drop the first `dropDataShards` systematic data shards to prove FEC recovery!
        if (dataShardsSeen <= dropDataShards) {
          dropped += 1;
          return;
        }
      }
      forwarded += 1;
      forwardSock.send(msg, catcherAddr.port, catcherAddr.host);
    });
    bridge.on('error', reject);
    bridge.bind(0, '127.0.0.1', () => {
      resolve(bridge.address().port);
    });
  });

  try {
    const pitcher = new UnidirectionalPitcher(50_000_000);
    // Build a multi-shard Skies + ActiveCore telemetry batch (~3.5 KB -> 6+ shards at 512B)
    const sampleEvents = Array.from({ length: 18 }, (_, i) => ({
      seq: i + 1,
      suite: i % 2 === 0 ? 'skies-by-veklom' : 'veklom-activecore',
      enclave: enclave.getStatus().enclaveId,
      receiptId: `RCPT-DEMO-${1000 + i}`,
      zeroDiskMutationBytes: 0,
      status: 'VERIFIED_SAFE',
      // Include a synthetic PAN + stateful header to prove CDR redaction works in live transit
      sampleCardNote: i === 0 ? 'Card 4532-1234-5678-9012 authorized' : 'No cardholder data',
      authorization: i === 0 ? 'Bearer MUST_BE_STRIPPED' : undefined,
    }));

    const tx = await pitcher.transmitBatch({
      targetHost: '127.0.0.1',
      targetPort: bridgePort,
      connector: 'demo',
      relativePath: 'skies/enclave-telemetry/batch-demo.json',
      payload: {
        demoSuite: 'vklm-diode-os-sealed-release-kit',
        fecMode,
        events: sampleEvents,
      },
      fecMode,
      shardSize: 512,
      parityShards: Math.max(4, dropDataShards + 2),
      vchip: enclave,
      maskPciPanCvv: true,
    });

    // Wait briefly for UDP datagrams to traverse localhost bridge -> Catcher
    for (let i = 0; i < 30 && !reassembledEvent; i++) {
      await new Promise((r) => setTimeout(r, 20));
    }

    const evt = reassembledEvent as CatcherReassembledEvent | null;
    return {
      fecMode,
      simulatedDropCount: dropDataShards,
      datagramsSent: tx.datagramsSent,
      datagramsDroppedInTransit: dropped,
      datagramsForwarded: forwarded,
      reconstructed: Boolean(evt),
      recoveredMissingShards: evt?.recoveredMissingShards ?? 0,
      manifestSignatureVerified: Boolean(evt?.manifestSignatureVerified),
      payloadHashVerified: Boolean(evt?.payloadHashVerified),
      redactionsApplied: tx.redactionsApplied,
      payloadByteLength: evt?.payloadByteLength ?? 0,
      payloadSha256: evt?.payloadSha256 ?? tx.payloadSha256,
      latencyMs: Date.now() - t0,
      catcherStats: catcher.getStats(),
    };
  } finally {
    bridge.close();
    forwardSock.close();
    await catcher.close();
  }
}
