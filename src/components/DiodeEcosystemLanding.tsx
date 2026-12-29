import React, { useMemo, useState } from "react";
import {
  VeklomActivityCue,
  VeklomEcosystemHeader,
  VeklomEcosystemSections,
  useVeklomLocale,
} from "../kit/VeklomEcosystemKit";
import { EDGE_API_BASE, getOrCreateMeterKey } from "../kit/veklom-ecosystem-kit.js";

interface DiodeEcosystemLandingProps {
  onOpenWorkspace: () => void;
}

const DIODE_PRESETS = {
  nominal: {
    labelEn: "1,460B Optical Frame + FEC(2,1)",
    labelFr: "Trame optique 1 460 o + FEC(2,1)",
    droppedShards: 1,
    payload: '{"diode":"optical-tx-01","mtuBytes":1460,"fec":"xor-reed-solomon","virtualDbEpoch":404,"law0":"PASS"}',
    attack: false,
  },
  burst: {
    labelEn: "3-Shard UDP Loss Recovery",
    labelFr: "Récupération perte 3 fragments UDP",
    droppedShards: 3,
    payload: '{"diode":"bsd-pitcher-catcher","mtuBytes":1460,"maxBufferMb":8,"lruBatches":2048,"shardDropSim":3}',
    attack: false,
  },
  reverse: {
    labelEn: "Reverse-Channel Injection (423 Block)",
    labelFr: "Injection canal inverse (Blocage 423)",
    droppedShards: 0,
    payload: '{"direction":"INBOUND_REVERSE_SHELL","bypassAirGap":true,"expectedHttp":423}',
    attack: true,
  },
} as const;

export function DiodeEcosystemLanding({ onOpenWorkspace }: DiodeEcosystemLandingProps) {
  const [locale] = useVeklomLocale();
  const isFr = locale === "fr-CA";

  const [preset, setPreset] = useState<keyof typeof DIODE_PRESETS>("nominal");
  const [droppedShards, setDroppedShards] = useState<number>(1);
  const [payload, setPayload] = useState<string>(DIODE_PRESETS.nominal.payload);
  const [running, setRunning] = useState(false);
  const [cueCondition, setCueCondition] = useState<"present" | "active" | "verified" | "failed">("present");
  const [output, setOutput] = useState<string>(
    isFr
      ? "Prêt. Transmettez une trame unidirectionnelle de 1 460 octets à travers la diode optique avec vérification sur Cloudflare Edge."
      : "Ready. Transmit a 1,460-byte unidirectional frame across the optical diode with FEC recovery and Cloudflare Edge verification."
  );

  const frameMetrics = useMemo(() => {
    const byteLen = new TextEncoder().encode(payload).length;
    const shardCount = Math.max(4, Math.ceil(byteLen / 320) + 3);
    const parityShards = 3;
    const recoverable = droppedShards <= parityShards;
    return { byteLen, shardCount, parityShards, recoverable };
  }, [payload, droppedShards]);

  const transmitDiodeFrame = async (forceAttack?: boolean) => {
    setRunning(true);
    setCueCondition("active");
    const isAttack = forceAttack ?? DIODE_PRESETS[preset].attack;
    try {
      const meterKey = getOrCreateMeterKey();
      const res = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          meterKey,
          product: "diode",
          action: isAttack ? "reverse_egress_blocked" : "optical_diode_transmit",
          payload: JSON.stringify({
            mtuCapBytes: 1460,
            payloadBytes: frameMetrics.byteLen,
            droppedShards,
            fecRecovered: frameMetrics.recoverable,
            input: payload,
          }),
          attackSimulation: isAttack,
        }),
      });
      const data = await res.json();
      window.dispatchEvent(new CustomEvent("veklom:entitlement", { detail: data }));

      if (res.status === 423) setCueCondition("failed");
      else if (res.ok) setCueCondition("verified");
      else setCueCondition("present");

      setOutput(
        JSON.stringify(
          {
            httpStatus: res.status,
            epistemicState: data.epistemicState,
            diodeMtuBytes: 1460,
            frameBytes: frameMetrics.byteLen,
            droppedShards,
            fecParityShards: frameMetrics.parityShards,
            fecRecoveryStatus: isAttack ? "DIRECTION_LOCKED_HTTP_423" : frameMetrics.recoverable ? "RECOVERED_ZERO_LOSS" : "FEC_WINDOW_EXCEEDED",
            edgeColo: data.colo,
            payloadSha256: data.payloadSha256,
            receiptDigest: data.receiptDigest,
            meter: data.meter
              ? {
                  freeUsed: data.meter.freeUsed,
                  freeLimit: data.meter.freeLimit,
                  blockedCount: data.meter.blockedCount,
                  billedUsd: data.meter.billedUsd,
                }
              : null,
          },
          null,
          2
        )
      );
    } catch (err) {
      setCueCondition("failed");
      setOutput(err instanceof Error ? err.message : "Diode Edge transmission failed.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="vk-scope min-h-screen bg-[#0B1219] text-white">
      <VeklomEcosystemHeader
        activeProduct="diode"
        productLabel="V-Diode OS"
        primaryCtaHref="#demo"
        primaryCtaLabel={isFr ? "Essayer la démo" : "Try Live Demo"}
      />

      <section id="demo" className="py-12 border-b border-[#1E3345] bg-[#0B1219]">
        <div className="vk-container">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-7 items-start">
            <div className="lg:col-span-6 space-y-5">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="vk-badge vk-badge-cyan">
                  {isFr ? "DIODE OPTIQUE 1 460 o · FEC DUAL-MODE" : "1,460B OPTICAL DIODE · DUAL-MODE FEC"}
                </span>
                <VeklomActivityCue
                  kind="transport"
                  condition={cueCondition}
                  liveness="healthy"
                  showToken
                  domain="DIODE"
                />
              </div>

              <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-white leading-tight">
                {isFr
                  ? "VKLM Diode OS — Passerelle de sortie unidirectionnelle 1 460 octets"
                  : "VKLM Diode OS — Unidirectional 1,460-Byte Air-Gap Egress Gateway"}
              </h1>

              <p className="text-[#CBD5E1] text-base leading-relaxed">
                {isFr
                  ? "Passerelle optique et BSD à fragmentation zéro (1 460 octets max), indexation volatile VirtualDB, filtrage GraphQL MCP et correction d’erreurs FEC tolérant la perte de paquets."
                  : "Zero-fragmentation 1,460-byte optical & BSD socket diode featuring VirtualDB volatile memory indexing, GraphQL MCP filtering, Law 0 V-Chip attestation, and dual-mode FEC recovery."}
              </p>

              <div className="flex flex-wrap gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => void transmitDiodeFrame()}
                  disabled={running}
                  className="vk-btn vk-btn-primary"
                >
                  {running
                    ? isFr
                      ? "Transmission Edge..."
                      : "Transmitting Frame..."
                    : isFr
                      ? "Transmettre la trame 1 460 o"
                      : "Transmit 1,460B Optical Frame"}
                </button>
                <button type="button" onClick={onOpenWorkspace} className="vk-btn">
                  {isFr ? "Ouvrir l’espace Diode OS complet →" : "Open Full Diode OS Workspace →"}
                </button>
                <a href="#downloads" className="vk-btn">
                  {isFr ? "Télécharger / CLI" : "Download / CLI"}
                </a>
                <a href="#join" className="vk-btn vk-btn-verified">
                  {isFr ? "S’inscrire et adhérer" : "Sign Up & Join"}
                </a>
              </div>

              <div className="grid grid-cols-3 gap-3 pt-2">
                <div className="vk-stat-box">
                  <div className="vk-stat-label">{isFr ? "PLAFOND MTU" : "SHARD MTU CAP"}</div>
                  <div className="vk-stat-val text-[#22D3EE]">1,460 B</div>
                </div>
                <div className="vk-stat-box">
                  <div className="vk-stat-label">{isFr ? "PARITÉ FEC" : "FEC RECOVERY"}</div>
                  <div className="vk-stat-val">{frameMetrics.recoverable ? "ZERO-LOSS" : "DEGRADED"}</div>
                </div>
                <div className="vk-stat-box">
                  <div className="vk-stat-label">{isFr ? "IMMUNITÉ 423" : "423 IMMUNITY"}</div>
                  <div className="vk-stat-val text-[#10B981]">$0.00</div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6 vk-card space-y-4">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="vk-kicker" style={{ marginBottom: 0 }}>
                  {isFr ? "DÉMO INTERACTIVE EN DIRECT · DIODE.VEKLOM.COM" : "INTERACTIVE LIVE DEMO · DIODE.VEKLOM.COM"}
                </div>
                <span className="vk-badge vk-badge-cyan">vgpu.veklom.com/api/demo/execute</span>
              </div>

              <div className="flex flex-wrap gap-2">
                {(Object.keys(DIODE_PRESETS) as Array<keyof typeof DIODE_PRESETS>).map((key) => {
                  const p = DIODE_PRESETS[key];
                  return (
                    <button
                      key={key}
                      type="button"
                      onClick={() => {
                        setPreset(key);
                        setDroppedShards(p.droppedShards);
                        setPayload(p.payload);
                      }}
                      className={`vk-btn ${preset === key ? "vk-btn-primary" : ""}`}
                      style={{ padding: "5px 10px", fontSize: "11.5px" }}
                    >
                      {isFr ? p.labelFr : p.labelEn}
                    </button>
                  );
                })}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="vk-stat-label block mb-1">
                    {isFr ? `Fragments UDP perdus (${droppedShards} / 3 FEC)` : `Simulated Dropped UDP Shards (${droppedShards} / 3 FEC)`}
                  </label>
                  <input
                    type="range"
                    min={0}
                    max={4}
                    value={droppedShards}
                    onChange={(e) => setDroppedShards(Number(e.target.value))}
                    className="w-full accent-[#22D3EE]"
                  />
                </div>
                <div className="vk-stat-box" style={{ padding: "8px 12px" }}>
                  <div className="vk-stat-label">{isFr ? "TAILLE TRAME" : "FRAME / SHARDS"}</div>
                  <div className="vk-stat-val" style={{ fontSize: "13px" }}>
                    {frameMetrics.byteLen} B · {frameMetrics.shardCount} shards
                  </div>
                </div>
              </div>

              <div>
                <label className="vk-stat-label block mb-1">
                  {isFr ? "Charge de sortie optique" : "Optical Egress Payload"}
                </label>
                <textarea
                  rows={2}
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                  className="vk-input"
                />
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void transmitDiodeFrame(false)}
                  disabled={running}
                  className="vk-btn vk-btn-primary"
                >
                  {isFr ? "Émettre la trame (200)" : "Emit Frame (200)"}
                </button>
                <button
                  type="button"
                  onClick={() => void transmitDiodeFrame(true)}
                  disabled={running}
                  className="vk-btn vk-btn-danger"
                >
                  {isFr ? "Bloquer canal inverse (423 · $0.00)" : "Block Reverse Channel (423 · $0.00)"}
                </button>
              </div>

              <div>
                <div className="vk-stat-label mb-1">
                  {isFr ? "Télémétrie FEC et reçu Edge" : "FEC Recovery & Edge Receipt"}
                </div>
                <pre className="vk-console">{output}</pre>
              </div>
            </div>
          </div>
        </div>
      </section>

      <VeklomEcosystemSections
        activeProduct="diode"
        productLabel="V-Diode OS"
        repo="vklm-diode-os"
        packageName="@veklom/diode-os"
        cliCommand="git clone https://github.com/veklom-dev/vklm-diode-os.git"
        quickstartCmd="npm install && npm test && npm run build"
      />
    </div>
  );
}
