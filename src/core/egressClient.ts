/**
 * Embedded Veklom Diode Egress Client
 *
 * Lightweight zero-dependency ESM client for Skies (:5000), Veklom ActiveCore (:9500),
 * and V-Chip Sentinel (:8200) to push signed audit receipts, diagnostic telemetry, and
 * compliance events across the unidirectional vklm-diode-os boundary (:3145).
 */
export interface DiodeEgressClientOptions {
  baseUrl?: string; // Defaults to locked local port http://127.0.0.1:3145
  bearerToken?: string;
  sourceSuite: 'skies' | 'activecore' | 'sentinel' | 'custom';
  timeoutMs?: number;
}

export class VeklomDiodeEgressClient {
  private readonly baseUrl: string;
  private readonly bearerToken?: string;
  private readonly sourceSuite: DiodeEgressClientOptions['sourceSuite'];
  private readonly timeoutMs: number;

  constructor(options: DiodeEgressClientOptions) {
    this.baseUrl = (options.baseUrl ?? 'http://127.0.0.1:3145').replace(/\/+$/, '');
    this.bearerToken = options.bearerToken;
    this.sourceSuite = options.sourceSuite;
    this.timeoutMs = options.timeoutMs ?? 5000;
  }

  private async request<T>(path: string, method: 'GET' | 'POST', body?: unknown): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (this.bearerToken) {
        headers['Authorization'] = `Bearer ${this.bearerToken}`;
      }
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(String(json.error ?? `HTTP ${res.status}`));
      }
      return json as T;
    } finally {
      clearTimeout(timer);
    }
  }

  public async health(): Promise<Record<string, unknown>> {
    return this.request('/api/v4/health', 'GET');
  }

  /**
   * Pushes a Skies / ActiveCore / Sentinel receipt or structured telemetry event
   * through the Webhook CDR Proxy (auto-strips stateful headers & masks PCI PAN/CVV).
   */
  public async pushAuditReceipt(receipt: Record<string, unknown>, maskPciPanCvv = true): Promise<Record<string, unknown>> {
    return this.request('/api/v4/connectors/webhook/ingest', 'POST', {
      source: this.sourceSuite,
      maskPciPanCvv,
      payload: {
        suite: this.sourceSuite,
        emittedAt: new Date().toISOString(),
        receipt,
      },
    });
  }

  /**
   * Pushes read-only OPC-UA / Modbus industrial telemetry through the diode mirror.
   */
  public async pushIndustrialSample(sample: {
    protocol: 'opcua' | 'modbus';
    sourceAssetId: string;
    operation?: 'read';
    nodeOrRegister: string;
    value: number | string | boolean;
    unit?: string;
    quality?: 'GOOD' | 'UNCERTAIN' | 'BAD';
  }): Promise<Record<string, unknown>> {
    return this.request('/api/v4/connectors/industrial/ingest', 'POST', {
      ...sample,
      operation: sample.operation ?? 'read',
    });
  }
}
