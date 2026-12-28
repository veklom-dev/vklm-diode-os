import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  parseSyslogLine,
  ingestNdjsonFile,
  formatSplunkHecEvent,
  formatSentinelLogEvent,
  dispatchSiemEgress,
  encodeOpticalQrFrame,
} from './connectors.ts';

test('parseSyslogLine parses RFC5424/CEF into <=1460B unfragmented envelope', () => {
  const env = parseSyslogLine('<131>1 2026-12-14T12:00:00Z ot-plc-01 CEF:0|Veklom|Sentinel|1.0|100|Egress Blocked|9|');
  assert.equal(env.source, 'syslog');
  assert.equal(env.severity, 'critical');
  assert.equal(env.maxMtuBytes, 1460);
  assert.equal(env.fragmented, false);
  assert.equal(env.sha256.length, 64);
});

test('ingestNdjsonFile reads dropped NDJSON records into signed diode envelopes', () => {
  const tmp = path.join(os.tmpdir(), `vklm-drop-${Date.now()}.ndjson`);
  fs.writeFileSync(
    tmp,
    JSON.stringify({ event: 'pii_redacted', count: 2 }) +
      '\n' +
      JSON.stringify({ event: 'merkle_anchor', severity: 'warn', root: 'abc123' }) +
      '\n',
  );
  try {
    const envs = ingestNdjsonFile(tmp);
    assert.equal(envs.length, 2);
    assert.equal(envs[0].severity, 'info');
    assert.equal(envs[1].severity, 'warn');
  } finally {
    fs.unlinkSync(tmp);
  }
});

test('Splunk HEC and Microsoft Sentinel formatters preserve SHA-256 and payload', () => {
  const env = parseSyslogLine('<134>1 2026-12-14T12:00:00Z skies-01 receipt synced');
  const splunk = formatSplunkHecEvent(env);
  const sentinel = formatSentinelLogEvent(env);
  assert.equal(splunk.sourcetype, 'vklm:diode:receipt');
  assert.equal(sentinel.LogType, 'VeklomDiodeEvidence_CL');
  assert.equal(sentinel.Sha256, env.sha256);
});

test('dispatchSiemEgress fails closed on non-allowlisted hosts', async () => {
  const env = parseSyslogLine('<134>1 2026-12-14T12:00:00Z skies-01 test');
  const res = await dispatchSiemEgress(
    'splunk-hec',
    'https://evil.example.com/services/collector',
    env,
    ['siem.internal.ca'],
  );
  assert.equal(res.ok, false);
  assert.match(res.error || '', /EGRESS_HOST_DENIED/);
});

test('encodeOpticalQrFrame generates valid SVG QR frame for air-gap transfer', async () => {
  const env = parseSyslogLine('<134>1 2026-12-14T12:00:00Z skies-01 airgap-qr-ok');
  const qr = await encodeOpticalQrFrame(env);
  assert.equal(qr.sha256, env.sha256);
  assert.ok(qr.byteLength > 0);
  assert.ok(qr.qrSvg.includes('<svg'));
});
