#!/usr/bin/env node
/**
 * Turnkey Sealed Release Kit — Interactive Live Impairment & FEC Demonstration Runner
 * Runs both Reed-Solomon (n,k) and Rateless Fountain FEC over real local UDP sockets
 * with deliberate packet loss injection and prints verifiable JSON results.
 *
 * Usage:
 *   npx tsx scripts/sealed-demo.mjs
 */
import { runLiveImpairmentFecDemo } from '../src/core/liveDemo.ts';

async function main() {
  const rsResult = await runLiveImpairmentFecDemo({ fecMode: 'reed_solomon', dropDataShards: 3 });
  const fqResult = await runLiveImpairmentFecDemo({ fecMode: 'raptorq_fountain', dropDataShards: 3 });

  const allPassed =
    rsResult.reconstructed &&
    rsResult.manifestSignatureVerified &&
    rsResult.payloadHashVerified &&
    rsResult.recoveredMissingShards === 3 &&
    fqResult.reconstructed &&
    fqResult.manifestSignatureVerified &&
    fqResult.payloadHashVerified &&
    fqResult.recoveredMissingShards === 3;

  console.log(
    JSON.stringify(
      {
        suite: 'vklm-diode-os-live-impairment-demo',
        allPassed,
        reedSolomon: rsResult,
        raptorqFountain: fqResult,
      },
      null,
      2
    )
  );

  process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
