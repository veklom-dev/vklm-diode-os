export const EDGE_API_BASE: string;
export const LOCAL_VBRIDGE_URL: string;

export const VAC_KINDS: readonly ["discovery", "authority", "execution", "transport", "system"];
export const VAC_CONDITIONS: readonly ["unknown", "active", "present", "verified", "degraded", "failed"];
export const VAC_LIVENESS: readonly ["healthy", "waiting", "stalled", "disconnected"];

export interface VeklomActivityCueOptions {
  kind?: "discovery" | "authority" | "execution" | "transport" | "system";
  condition?: "unknown" | "active" | "present" | "verified" | "degraded" | "failed";
  liveness?: "healthy" | "waiting" | "stalled" | "disconnected";
  showToken?: boolean;
  label?: string;
  surface?: "dark" | "light" | "grayscale";
  size?: number;
  container?: Element | null;
}

export class VeklomActivityCue {
  el: HTMLElement;
  constructor(options?: VeklomActivityCueOptions);
  setState(options?: Partial<VeklomActivityCueOptions>): this;
  syncDom(): void;
}

export function createVeklomActivityCue(options?: VeklomActivityCueOptions): VeklomActivityCue;

export interface X402NetworkConfig {
  id: "eip155:84532" | "eip155:8453";
  chainId: number;
  name: string;
  usdc: string;
  faucetUrl: string;
  explorerBase: string;
}

export const CANONICAL_X402: {
  payTo: string;
  ens: string;
  defaultNetwork: "eip155:84532";
  networks: Record<"eip155:84532" | "eip155:8453", X402NetworkConfig>;
};

export interface EcosystemProduct {
  id: string;
  name: string;
  host: string;
  url: string;
  repo: string;
  tier: string;
  primary: boolean;
  descEn: string;
  descFr: string;
}

export const ECOSYSTEM_PRODUCTS: readonly EcosystemProduct[];
export const BASE_SEPOLIA_CONTRACTS: readonly { name: string; address: string }[];
export const DICTIONARIES: Record<"en-CA" | "fr-CA", Record<string, any>>;

export type VeklomLocale = "en-CA" | "fr-CA";

export interface KitMountConfig {
  activeProduct?: string;
  productLabel?: string;
  brandHref?: string;
  primaryCtaHref?: string;
  primaryCtaLabel?: string;
  apiBase?: string;
  repo?: string;
  isPrivateRepo?: boolean;
  repoUrl?: string;
  zipUrl?: string;
  releaseUrl?: string;
  packageName?: string;
  cliCommand?: string;
  quickstartCmd?: string;
}

export function getLocale(): VeklomLocale;
export function setLocale(nextLocale: VeklomLocale): VeklomLocale;
export function t(path: string, locale?: VeklomLocale): string;
export function getOrCreateMeterKey(): string;
export function mountEcosystemHeader(containerOrSelector: string | Element, config?: KitMountConfig): { destroy?: () => void } | null;
export function mountTelemetryStrip(containerOrSelector: string | Element, config?: KitMountConfig): { refresh?: () => Promise<void>; probeLocal?: () => Promise<void> } | null;
export function mountDownloadRail(containerOrSelector: string | Element, config?: KitMountConfig): { destroy?: () => void } | null;
export function mountMeteringWidget(containerOrSelector: string | Element, config?: KitMountConfig): { sync?: () => Promise<void> } | null;
export function mountMonetizationRail(containerOrSelector: string | Element, config?: KitMountConfig): { destroy?: () => void } | null;
export function mountEcosystemFooter(containerOrSelector: string | Element): { destroy?: () => void } | null;
export function mountVeklomKit(config: KitMountConfig & {
  header?: string | Element;
  telemetry?: string | Element;
  downloads?: string | Element;
  metering?: string | Element;
  monetization?: string | Element;
  footer?: string | Element;
}): Record<string, unknown>;
export const VeklomKit: Record<string, unknown>;
