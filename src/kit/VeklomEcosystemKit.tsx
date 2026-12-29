import React, { useEffect, useRef, useState } from "react";
import "./veklom-ecosystem-kit.css";
import {
  BASE_SEPOLIA_CONTRACTS,
  CANONICAL_X402,
  ECOSYSTEM_PRODUCTS,
  getLocale,
  mountDownloadRail,
  mountEcosystemFooter,
  mountEcosystemHeader,
  mountMeteringWidget,
  mountMonetizationRail,
  mountTelemetryStrip,
  setLocale,
  type KitMountConfig,
  type VeklomLocale,
} from "./veklom-ecosystem-kit.js";
export { VeklomActivityCue, getActivityToken } from "./VeklomActivityCue";
export type {
  ActivityCondition,
  ActivityKind,
  ActivityLiveness,
  VeklomActivityCueProps,
} from "./VeklomActivityCue";
export { BASE_SEPOLIA_CONTRACTS, CANONICAL_X402, ECOSYSTEM_PRODUCTS, getLocale, setLocale };

export function useVeklomLocale(): [VeklomLocale, (next: VeklomLocale) => void] {
  const [locale, setLoc] = useState<VeklomLocale>(() => getLocale());

  useEffect(() => {
    const onLang = (ev: Event) => {
      const custom = ev as CustomEvent<{ locale?: VeklomLocale }>;
      if (custom.detail?.locale) {
        setLoc(custom.detail.locale);
      } else {
        setLoc(getLocale());
      }
    };
    window.addEventListener("veklom:langchange", onLang);
    return () => window.removeEventListener("veklom:langchange", onLang);
  }, []);

  const updateLocale = (next: VeklomLocale) => {
    setLocale(next);
    setLoc(next);
  };

  return [locale, updateLocale];
}

export const VeklomEcosystemHeader: React.FC<KitMountConfig> = (props) => {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    const handle = mountEcosystemHeader(ref.current, props);
    return () => handle?.destroy?.();
  }, [props.activeProduct, props.productLabel, props.brandHref, props.primaryCtaHref, props.primaryCtaLabel]);
  return <div ref={ref} />;
};

export const VeklomHybridTelemetry: React.FC<KitMountConfig> = (props) => {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    mountTelemetryStrip(ref.current, props);
  }, [props.apiBase, props.activeProduct]);
  return <div ref={ref} />;
};

export const VeklomDownloadRail: React.FC<KitMountConfig> = (props) => {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    const handle = mountDownloadRail(ref.current, props);
    return () => handle?.destroy?.();
  }, [props.repo, props.isPrivateRepo, props.cliCommand, props.quickstartCmd, props.zipUrl, props.packageName]);
  return <div ref={ref} />;
};

export const VeklomMeteringWidget: React.FC<KitMountConfig> = (props) => {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    mountMeteringWidget(ref.current, props);
  }, [props.apiBase, props.activeProduct]);
  return <div ref={ref} />;
};

export const VeklomMonetizationRail: React.FC<KitMountConfig> = (props) => {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    const handle = mountMonetizationRail(ref.current, props);
    return () => handle?.destroy?.();
  }, [props.apiBase, props.activeProduct]);
  return <div ref={ref} />;
};

export const VeklomEcosystemFooter: React.FC = () => {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    const handle = mountEcosystemFooter(ref.current);
    return () => handle?.destroy?.();
  }, []);
  return <div ref={ref} />;
};

export const VeklomEcosystemSections: React.FC<KitMountConfig> = (props) => (
  <>
    <VeklomHybridTelemetry {...props} />
    <VeklomDownloadRail {...props} />
    <VeklomMeteringWidget {...props} />
    <VeklomMonetizationRail {...props} />
    <VeklomEcosystemFooter />
  </>
);
