import fs from 'node:fs';
import path from 'node:path';
import {
  bridgeSkiesReceipt,
  parseSyslogLine,
  formatSplunkHecEvent,
  formatSentinelLogEvent,
  dispatchSiemEgress,
  encodeOpticalQrFrame,
} from '../server/connectors.ts';

async function main() {
  const outDir = path.resolve(process.cwd(), 'pilot-output');
  fs.mkdirSync(outDir, { recursive: true });

  console.log('=== VKLM Diode OS — 5-Minute Sealed Air-Gap Pilot ===');

  // 1. Live Skies (:5000) Bridge (falls back cleanly to Syslog CEF if Skies is offline)
  let env;
  try {
    env = await bridgeSkiesReceipt('http://127.0.0.1:5000', '/api/ready');
    console.log(`[1/4] LIVE Skies (:5000) bridged -> sha256=${env.sha256.slice(0, 16)}... (${env.payloadBytes} B / 1460B MTU)`);
  } catch (err) {
    env = parseSyslogLine('<134>1 ' + new Date().toISOString() + ' skies-local CEF:0|Veklom|Skies|1.0|200|Offline Pilot Frame|3|');
    console.log(`[1/4] Offline Syslog CEF frame packed -> sha256=${env.sha256.slice(0, 16)}... (${env.payloadBytes} B)`);
  }

  // 2. Format Splunk HEC + Microsoft Sentinel SIEM payloads
  const splunk = formatSplunkHecEvent(env);
  const sentinel = formatSentinelLogEvent(env);
  fs.writeFileSync(path.join(outDir, 'siem-splunk-hec.json'), JSON.stringify(splunk, null, 2));
  fs.writeFileSync(path.join(outDir, 'siem-ms-sentinel.json'), JSON.stringify(sentinel, null, 2));
  console.log('[2/4] SIEM payloads written (Splunk HEC + Microsoft Sentinel)');

  // 3. Fail-Closed Egress Proof
  const blocked = await dispatchSiemEgress('webhook', 'https://untrusted.example.com/hook', env, ['siem.internal.ca']);
  if (blocked.ok) throw new Error('FAIL: untrusted egress was not blocked!');
  console.log(`[3/4] Fail-closed egress verified -> ${blocked.error}`);

  // 4. Optical QR Air-Gap Frame
  const qr = await encodeOpticalQrFrame(env);
  fs.writeFileSync(path.join(outDir, 'airgap-optical-qr.svg'), qr.qrSvg, 'utf8');
  console.log(`[4/4] Optical QR frame saved -> pilot-output/airgap-optical-qr.svg (${qr.byteLength} B)`);

  console.log('PILOT_VERIFIED_OK');
}

main().catch((err) => {
  console.error('PILOT_FAILED:', err);
  process.exit(1);
});
