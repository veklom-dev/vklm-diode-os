import React, { useEffect, useState } from "react";
import "./VeklomActivityCue.css";

/**
 * VeklomActivityCue (Canonical Ecosystem Component)
 * `condition`, `phase`, and `liveness` must always come from real system state
 * (HTTP status, Base Sepolia RPC, D1 meter, V-Bridge heartbeat, CAPPO response).
 * Never runs fake timers or generic spinners.
 */

export type ActivityKind = "discovery" | "authority" | "execution" | "transport" | "system";
export type ActivityCondition = "unknown" | "active" | "present" | "verified" | "degraded" | "failed";
export type ActivityLiveness = "healthy" | "waiting" | "stalled" | "disconnected";

export interface VeklomActivityCueProps {
  kind: ActivityKind;
  condition?: ActivityCondition;
  liveness?: ActivityLiveness;
  phase?: string;
  label?: string;
  startedAt?: number | Date;
  lastHeartbeatAt?: number | Date;
  size?: number;
  showCaption?: boolean;
  showToken?: boolean;
  domain?: string;
  surface?: "dark" | "light" | "grayscale";
  className?: string;
  style?: React.CSSProperties;
}

const CONDITION_VAR: Record<ActivityCondition, string> = {
  unknown: "var(--vac-unknown, #64748B)",
  active: "var(--vac-info, #22D3EE)",
  present: "var(--vac-present, #B7C4D6)",
  verified: "var(--vac-verified, #10B981)",
  degraded: "var(--vac-warn, #F59E0B)",
  failed: "var(--vac-danger, #EF4444)",
};

const STEEL_VAR = "var(--vac-present, #B7C4D6)";
const EYE_INK = "#0B1219";

const DEFAULT_PHASE_LABEL: Record<string, string> = {
  discovering: "Discovering capabilities",
  authorizing: "Binding authority",
  materializing: "Materializing execution",
  executing: "Executing",
  observing: "Observing consequence",
  reconciling: "Reconciling outcome",
  settling: "Settling evidence",
};

const BASE_DURATION: Record<ActivityKind, number> = {
  discovery: 3.2,
  authority: 2.2,
  execution: 1.7,
  transport: 2.4,
  system: 1.9,
};

function toMs(v: number | Date): number {
  return typeof v === "number" ? v : v.getTime();
}

function formatElapsed(ms: number): string {
  const s = Math.max(0, ms) / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  const rem = Math.floor(s % 60);
  return `${m}m ${rem.toString().padStart(2, "0")}s`;
}

function describeHeartbeat(ageMs: number, liveness: ActivityLiveness): string {
  if (liveness === "disconnected") return `heartbeat lost \u00b7 ${formatElapsed(ageMs)} ago`;
  if (ageMs < 2000) return "heartbeat live";
  if (liveness === "stalled" || liveness === "waiting") return `no heartbeat \u00b7 ${formatElapsed(ageMs)}`;
  return `heartbeat ${formatElapsed(ageMs)} ago`;
}

function capitalize(s: string): string {
  return s.length ? s[0].toUpperCase() + s.slice(1) : s;
}

export function getActivityToken(domain: string, condition: ActivityCondition): string {
  return `${domain.toUpperCase()}.${condition.toUpperCase()}`;
}

function Glyph({
  kind,
  color,
  animate,
  duration,
  size,
}: {
  kind: ActivityKind;
  color: string;
  animate: boolean;
  duration: number;
  size: number;
}) {
  const style = animate ? { animationDuration: `${duration}s` } : undefined;

  switch (kind) {
    case "discovery":
      return (
        <svg className="vac-glyph" width={size} height={size} viewBox="0 0 48 48" aria-hidden="true">
          <rect x="6" y="12" width="36" height="26" rx="13" fill={color} />
          <ellipse className={animate ? "vac-eye" : undefined} style={style} cx="18" cy="25" rx="3" ry="4.5" fill={EYE_INK} />
          <ellipse
            className={animate ? "vac-eye" : undefined}
            style={style ? { ...style, animationDelay: "0.15s" } : undefined}
            cx="30"
            cy="25"
            rx="3"
            ry="4.5"
            fill={EYE_INK}
          />
        </svg>
      );

    case "authority":
      return (
        <svg className="vac-glyph" width={size} height={size} viewBox="0 0 48 48" aria-hidden="true">
          <g className={animate ? "vac-hex" : undefined} style={style}>
            <polygon points="24,3 42,14 42,35 24,45 6,35 6,14" fill="none" stroke={STEEL_VAR} strokeWidth={1.8} />
            <path d="M15,15 L24,34 L33,15" fill="none" stroke={color} strokeWidth={2.8} strokeLinecap="round" strokeLinejoin="round" />
          </g>
        </svg>
      );

    case "execution":
      return (
        <svg className="vac-glyph" width={size} height={size} viewBox="0 0 48 48" aria-hidden="true">
          <circle className={animate ? "vac-ring" : undefined} style={style} cx="24" cy="24" r="9" fill="none" stroke={STEEL_VAR} strokeWidth={1.5} />
          <circle className={animate ? "vac-ring vac-ring-delay" : undefined} style={style} cx="24" cy="24" r="9" fill="none" stroke={STEEL_VAR} strokeWidth={1.5} />
          <circle cx="24" cy="24" r="7" fill={color} />
        </svg>
      );

    case "transport":
      return (
        <svg className="vac-glyph" width={size} height={size} viewBox="0 0 48 48" aria-hidden="true">
          {[7, 19, 31, 43].map((cx, i) => (
            <circle
              key={cx}
              className={animate ? `vac-dot${i > 0 ? ` vac-dot-${i + 1}` : ""}` : undefined}
              style={style}
              cx={cx}
              cy="24"
              r="4.2"
              fill={color}
            />
          ))}
        </svg>
      );

    case "system":
      return (
        <svg className="vac-glyph" width={size} height={size} viewBox="0 0 48 48" aria-hidden="true">
          <circle className={animate ? "vac-ring" : undefined} style={style} cx="24" cy="24" r="11" fill="none" stroke={STEEL_VAR} strokeWidth={1.5} />
          <circle className={animate ? "vac-ring vac-ring-delay" : undefined} style={style} cx="24" cy="24" r="11" fill="none" stroke={STEEL_VAR} strokeWidth={1.5} />
          <path d="M15,17 L24,32 L33,17" fill="none" stroke={color} strokeWidth={2.8} strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
  }
}

export function VeklomActivityCue({
  kind,
  condition = "unknown",
  liveness = "healthy",
  phase,
  label,
  startedAt,
  lastHeartbeatAt,
  size = 24,
  showCaption = true,
  showToken = false,
  domain,
  surface = "dark",
  className,
  style,
}: VeklomActivityCueProps) {
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!startedAt && !lastHeartbeatAt) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [startedAt, lastHeartbeatAt]);

  const isTerminal = condition === "verified" || condition === "failed";
  const frozen = isTerminal || liveness === "disconnected";
  const speedScale = liveness === "stalled" ? 2.5 : liveness === "waiting" ? 1.6 : 1;
  const duration = BASE_DURATION[kind] * speedScale;
  const color = CONDITION_VAR[condition];
  const elapsed = startedAt ? formatElapsed(now - toMs(startedAt)) : null;
  const heartbeatText = lastHeartbeatAt ? describeHeartbeat(now - toMs(lastHeartbeatAt), liveness) : null;
  const defaultLabel = label ?? (phase ? DEFAULT_PHASE_LABEL[phase] ?? capitalize(phase) : capitalize(kind));
  const token = getActivityToken(domain ?? kind, condition);

  const rootClass = ["vac-root", frozen ? "vac-frozen" : "", className].filter(Boolean).join(" ");

  return (
    <div
      className={rootClass}
      data-kind={kind}
      data-condition={condition}
      data-liveness={liveness}
      data-surface={surface}
      role="status"
      aria-label={`${token}: ${defaultLabel}`}
      style={style}
    >
      <Glyph kind={kind} color={color} animate={!frozen} duration={duration} size={size} />
      {showCaption && (
        <div className="vac-caption">
          <div className="vac-label">{defaultLabel}</div>
          {(elapsed || heartbeatText) && (
            <div className="vac-caption-sub">{[elapsed, heartbeatText].filter(Boolean).join(" \u00b7 ")}</div>
          )}
          {showToken && <div className="vac-token">{token}</div>}
        </div>
      )}
      {!showCaption && showToken && <span className="vac-token">{token}</span>}
    </div>
  );
}

export default VeklomActivityCue;
