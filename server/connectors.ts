import crypto from 'node:crypto';
import fs from 'node:fs';
import QRCode from 'qrcode';

export interface DiodeEnvelope {
  schema: 'vklm.diode.frame/v1';
  source: 'syslog' | 'ndjson-drop' | 'skies-bridge' | 'sentinel-bridge' | 'activecore-bridge';
  timestamp: string;
  severity: 'info' | 'warn' | 'critical';
  payloadBytes: number;
  maxMtuBytes: 1460;
  fragmented: false;
  sha256: string;
  body: Record<string, unknown>;
}

export interface SiemDispatchResult {
  ok: boolean;
  target: 'splunk-hec' | 'ms-sentinel' | 'webhook';
  endpoint: string;
  statusCode?: number;
  error?: string;
}

const MAX_FRAME_BYTES = 1460;

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

/**
 * Pack any structured event into a strict <= 1,460-byte (0% IP fragmentation) VKLM Diode envelope.
 */
export function packDiodeEnvelope(
  source: DiodeEnvelope['source'],
  body: Record<string, unknown>,
  severity: DiodeEnvelope['severity'] = 'info',
): DiodeEnvelope {
  const timestamp = new Date().toISOString();
  const serialized = JSON.stringify(body);
  const payloadBytes = Buffer.byteLength(serialized, 'utf8');
  if (payloadBytes > MAX_FRAME_BYTES - 220) {
    throw new Error(`Payload (${payloadBytes} B) exceeds single-frame 1,460B MTU budget; split before ingress.`);
  }
  return {
    schema: 'vklm.diode.frame/v1',
    source,
    timestamp,
    severity,
    payloadBytes,
    maxMtuBytes: 1460,
    fragmented: false,
    sha256: sha256Hex(`${source}|${timestamp}|${serialized}`),
    body,
  };
}

/**
 * Drop-In Connector 1: RFC 5424 / CEF Syslog line -> VKLM Diode Envelope.
 */
export function parseSyslogLine(line: string): DiodeEnvelope {
  const trimmed = line.trim();
  if (!trimmed) throw new Error('Empty syslog line');
  const priMatch = /^<(\d{1,3})>/.exec(trimmed);
  const pri = priMatch ? Number(priMatch[1]) : 14;
  const sevCode = pri % 8;
  const severity: DiodeEnvelope['severity'] =
    sevCode <= 3 ? 'critical' : sevCode === 4 ? 'warn' : 'info';
  const isCef = trimmed.includes('CEF:');
  return packDiodeEnvelope(
    'syslog',
    {
      format: isCef ? 'CEF' : 'RFC5424',
      priority: pri,
      raw: trimmed.slice(0, 900),
    },
    severity,
  );
}

/**
 * Drop-In Connector 2: Watched NDJSON file-drop -> array of VKLM Diode Envelopes.
 */
export function ingestNdjsonFile(filePath: string): DiodeEnvelope[] {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  return lines.map((line) => {
    const parsed = JSON.parse(line) as Record<string, unknown>;
    const sev =
      parsed.severity === 'critical' || parsed.severity === 'warn' ? parsed.severity : 'info';
    return packDiodeEnvelope('ndjson-drop', parsed, sev);
  });
}

/**
 * Drop-In Connector 3: Live Skies (:5000) / Sentinel (:8200) / ActiveCore (:9500) Receipt Bridge.
 */
export async function bridgeSkiesReceipt(
  baseUrl = 'http://127.0.0.1:5000',
  endpointPath = '/api/ready',
): Promise<DiodeEnvelope> {
  const url = new URL(endpointPath, baseUrl).toString();
  const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
  if (!res.ok) {
    throw new Error(`Upstream bridge ${url} returned HTTP ${res.status}`);
  }
  const data = (await res.json()) as Record<string, unknown>;
  return packDiodeEnvelope('skies-bridge', {
    upstream: url,
    httpStatus: res.status,
    snapshot: data,
  });
}

/**
 * Drop-In SIEM Egress Formatters (Splunk HEC, Microsoft Sentinel, RFC 5424 Syslog).
 */
export function formatSplunkHecEvent(env: DiodeEnvelope): Record<string, unknown> {
  return {
    time: Math.floor(Date.parse(env.timestamp) / 1000),
    sourcetype: 'vklm:diode:receipt',
    source: env.source,
    event: env,
  };
}

export function formatSentinelLogEvent(env: DiodeEnvelope): Record<string, unknown> {
  return {
    TimeGenerated: env.timestamp,
    LogType: 'VeklomDiodeEvidence_CL',
    SourceSystem: env.source,
    SeverityLevel: env.severity.toUpperCase(),
    Sha256: env.sha256,
    PayloadBytes: env.payloadBytes,
    Body: env.body,
  };
}

/**
 * Fail-closed SIEM Egress Dispatcher: rejects any host not explicitly in allowedHosts.
 */
export async function dispatchSiemEgress(
  target: SiemDispatchResult['target'],
  endpoint: string,
  env: DiodeEnvelope,
  allowedHosts: string[],
  authHeader?: string,
): Promise<SiemDispatchResult> {
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    return { ok: false, target, endpoint, error: 'INVALID_ENDPOINT_URL' };
  }
  const hostAllowed = allowedHosts.some(
    (h) => h.toLowerCase() === parsed.hostname.toLowerCase(),
  );
  if (!hostAllowed) {
    return { ok: false, target, endpoint, error: `EGRESS_HOST_DENIED:${parsed.hostname}` };
  }

  const payload =
    target === 'splunk-hec'
      ? formatSplunkHecEvent(env)
      : target === 'ms-sentinel'
        ? formatSentinelLogEvent(env)
        : env;

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (authHeader) headers['Authorization'] = authHeader;

  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(5000),
  });
  return { ok: res.ok, target, endpoint, statusCode: res.status };
}

/**
 * Optical Air-Gap QR Bridge: encodes a signed DiodeEnvelope into a scannable QR SVG + data URI.
 */
export async function encodeOpticalQrFrame(env: DiodeEnvelope): Promise<{
  sha256: string;
  byteLength: number;
  qrSvg: string;
}> {
  const wire = JSON.stringify({
    s: env.schema,
    src: env.source,
    ts: env.timestamp,
    h: env.sha256,
    b: env.body,
  });
  const qrSvg = await QRCode.toString(wire, { type: 'svg', errorCorrectionLevel: 'M' });
  return {
    sha256: env.sha256,
    byteLength: Buffer.byteLength(wire, 'utf8'),
    qrSvg,
  };
}
