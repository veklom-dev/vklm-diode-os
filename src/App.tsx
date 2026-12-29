import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Code2,
  Database,
  GitBranch,
  Globe,
  HardDriveDownload,
  Layers,
  Menu,
  Radio,
  Settings,
  Shield,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import { DrawerStack, NestedDrawerItem } from './components/DrawerStack';
import { GraphQlMcpWorkspace } from './components/GraphQlMcpWorkspace';
import {
  AppDockDrawerContent,
  BusinessPlanDrawerContent,
  FalsifierAuditorDrawerContent,
  LifecycleDistributionDrawerContent,
  MerkleProofDrawerContent,
  OsPreferencesDrawerContent,
  PacketInspectPayload,
  PacketInspectorDrawerContent,
} from './components/LifecycleDrawers';
import { PipelineWorkspace } from './components/PipelineWorkspace';
import { MultiScaleInspectorDrawer } from './components/MultiScaleInspectorDrawer';
import { SecurityComplianceWorkspace } from './components/SecurityComplianceWorkspace';
import { TelemetryThreatWorkspace } from './components/TelemetryThreatWorkspace';
import { VirtualDbWorkspace } from './components/VirtualDbWorkspace';
import {
  AiRoutingPolicy,
  AuditLoggingConfig,
  BootstrapPayload,
  CapabilityLease,
  IndexedOpticalPacket,
  ScalingPolicy,
  WorkspaceTab,
} from './types/system';
import { DICTIONARIES, LOCALE_LABELS, LocaleCode, tx } from './utils/i18n';
import { DiodeEcosystemLanding } from './components/DiodeEcosystemLanding';

function isLocalRuntimeOrigin(): boolean {
  if (typeof window === 'undefined') return false;
  const h = window.location.hostname;
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

function readInitialLocale(): LocaleCode {
  try {
    const saved = window.localStorage.getItem('vklm_locale') as LocaleCode | null;
    if (saved && saved in DICTIONARIES) return saved;
  } catch {
    // ignore storage access errors
  }
  return 'en';
}

function DiodeWorkspace({ onBackToEcosystem }: { onBackToEcosystem?: () => void }) {
  const [data, setData] = useState<BootstrapPayload | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('pipeline');
  const [telemetrySubView, setTelemetrySubView] = useState<'monitoring' | 'ai-router'>('monitoring');
  const [authToken, setAuthToken] = useState<string | null>(null); // Strictly in-memory Bearer token
  const [activeLease, setActiveLease] = useState<CapabilityLease | null>(null);
  const [lastCommitFeedback, setLastCommitFeedback] = useState<{
    allowed: boolean;
    code: string;
    message: string;
    latencyUs?: number;
  } | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [bannerNotice, setBannerNotice] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);
  const [drawerStack, setDrawerStack] = useState<NestedDrawerItem[]>([]);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // OS Preferences
  const [darkMode, setDarkMode] = useState(true);
  const [locale, setLocale] = useState<LocaleCode>(readInitialLocale);
  const [highContrast, setHighContrast] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [rawGrayscale, setRawGrayscale] = useState(false);

  const dict = DICTIONARIES[locale];

  const handleLocaleChange = useCallback((next: LocaleCode) => {
    setLocale(next);
    try {
      window.localStorage.setItem('vklm_locale', next);
    } catch {
      // ignore storage errors
    }
  }, []);

  // Sync HTML accessibility, lang & theme classes
  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  useEffect(() => {
    document.documentElement.classList.toggle('high-contrast', highContrast);
  }, [highContrast]);

  useEffect(() => {
    document.documentElement.classList.toggle('reduced-motion', reducedMotion);
  }, [reducedMotion]);

  useEffect(() => {
    document.documentElement.classList.toggle('raw-grayscale', rawGrayscale);
  }, [rawGrayscale]);

  const apiFetch = useCallback(
    async <T,>(url: string, options?: RequestInit): Promise<T> => {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        ...(options?.headers as Record<string, string> | undefined),
      };
      if (authToken) {
        headers['Authorization'] = `Bearer ${authToken}`;
      }
      const res = await fetch(url, { ...options, headers });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json?.error ?? `HTTP ${res.status}`);
      }
      return json as T;
    },
    [authToken]
  );

  const refreshBootstrap = useCallback(async () => {
    if (!isLocalRuntimeOrigin()) {
      setLoadError('Static Cloud Preview: local VKLM Diode OS backend (:3145) is not attached on static Pages. Return to the Ecosystem Landing for live Cloudflare Edge optical diode verification.');
      return;
    }
    try {
      const payload = await apiFetch<BootstrapPayload>('/api/v4/bootstrap');
      setData(payload);
      setLoadError(null);
    } catch (err) {
      setLoadError((err as Error).message);
    }
  }, [apiFetch]);

  useEffect(() => {
    refreshBootstrap();
  }, [refreshBootstrap]);

  // Live SSE Telemetry & Alert Triggers Stream
  useEffect(() => {
    if (!isLocalRuntimeOrigin()) return;
    const es = new EventSource('/api/v4/telemetry/stream');
    es.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        setData((prev) => {
          if (!prev) return prev;
          const nextHistory = [...prev.telemetry.history, msg.sample].slice(-90);
          return {
            ...prev,
            vchip: msg.vchip ?? prev.vchip,
            bsdSink: msg.sink ?? prev.bsdSink,
            alertTriggers: msg.alertTriggers ?? prev.alertTriggers,
            telemetry: {
              ...prev.telemetry,
              latest: msg.sample,
              history: nextHistory,
              scalingHistory: msg.scalingHistory ?? prev.telemetry.scalingHistory,
            },
          };
        });
      } catch {
        // Ignore malformed SSE keep-alives
      }
    };
    return () => es.close();
  }, []);

  const pushDrawer = useCallback((drawer: NestedDrawerItem) => {
    setDrawerStack((prev) => [...prev.filter((d) => d.id !== drawer.id), drawer]);
  }, []);

  const popToDrawer = useCallback((index: number) => {
    setDrawerStack((prev) => prev.slice(0, index + 1));
  }, []);

  const closeTopDrawer = useCallback(() => {
    setDrawerStack((prev) => prev.slice(0, -1));
  }, []);

  const closeAllDrawers = useCallback(() => {
    setDrawerStack([]);
  }, []);

  const notify = (tone: 'info' | 'error', text: string) => {
    setBannerNotice({ tone, text });
  };

  // ── Action Handlers ────────────────────────────────────────────────────────
  const handleEmitPacket = async (input: { streamId: string; packetType: number; payload: string }) => {
    setBusyAction('emit');
    try {
      let parsedPayload: unknown = input.payload;
      try {
        parsedPayload = JSON.parse(input.payload);
      } catch {
        parsedPayload = input.payload;
      }
      const res = await apiFetch<{ packet: IndexedOpticalPacket }>('/api/v4/optical/emit', {
        method: 'POST',
        body: JSON.stringify({
          streamId: input.streamId,
          packetType: input.packetType,
          payload: parsedPayload,
        }),
      });
      await refreshBootstrap();
      notify(
        'info',
        tx(
          locale,
          `Emitted & indexed 1,460 B frame ${res.packet.id} (Epoch #${res.packet.parsed.epoch}) with 0 B physical disk mutation.`,
          `Trame de 1 460 o ${res.packet.id} émise et indexée (Époque #${res.packet.parsed.epoch}) avec 0 o de modification disque.`
        )
      );
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusyAction(null);
    }
  };

  const handleTransmitPacket = async (packetId: string) => {
    setBusyAction(`tx:${packetId}`);
    try {
      const res = await apiFetch<{
        transmission: { txId: string; bytesSent: number; fragmentationPct: number; rttUs: number; targetHost: string; targetPort: number };
      }>('/api/v4/bsd/transmit', {
        method: 'POST',
        body: JSON.stringify({ packetId }),
      });
      await refreshBootstrap();
      notify(
        'info',
        tx(
          locale,
          `BSD TCP socket sent ${res.transmission.bytesSent} B to ${res.transmission.targetHost}:${res.transmission.targetPort} (${res.transmission.fragmentationPct}% frag · ${res.transmission.rttUs} µs RTT).`,
          `Socket BSD TCP : ${res.transmission.bytesSent} o transmis vers ${res.transmission.targetHost}:${res.transmission.targetPort} (${res.transmission.fragmentationPct} % frag · ${res.transmission.rttUs} µs RTT).`
        )
      );
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusyAction(null);
    }
  };

  const openFalsifierDrawer = useCallback(() => {
    if (!data) return;
    pushDrawer({
      id: 'falsifier-auditor',
      title: dict.drawerFalsifier,
      subtitle: '8-Gate Proof + Gemini XHIGH',
      widthClass: 'max-w-3xl',
      content: (
        <FalsifierAuditorDrawerContent
          report={data.falsifier}
          onRerunFalsifier={async () => {
            await apiFetch('/api/v4/falsifier/run', { method: 'POST', body: '{}' });
            await refreshBootstrap();
          }}
          onRunAiAudit={(focusPrompt) =>
            apiFetch('/api/v4/ai/falsify-audit', {
              method: 'POST',
              body: JSON.stringify({ focusPrompt }),
            })
          }
        />
      ),
    });
  }, [apiFetch, data, dict.drawerFalsifier, pushDrawer, refreshBootstrap]);

  const handleInspectMerkleProof = async (key: string) => {
    try {
      const res = await apiFetch<{
        proof: {
          key: string;
          leafHash: string;
          rootHash: string;
          steps: Array<{ position: 'left' | 'right'; hash: string }>;
          verified: boolean;
        };
      }>(`/api/v4/virtualdb/proof?key=${encodeURIComponent(key)}`);
      pushDrawer({
        id: `merkle-${key}`,
        title: tx(locale, 'Merkle Inclusion Proof', 'Preuve d’inclusion Merkle'),
        subtitle: key,
        widthClass: 'max-w-2xl',
        content: <MerkleProofDrawerContent proof={res.proof} />,
      });
    } catch (err) {
      notify('error', (err as Error).message);
    }
  };

  const handleInspectPacket = async (pkt: IndexedOpticalPacket) => {
    try {
      const inspect = await apiFetch<PacketInspectPayload>(
        `/api/v4/optical/packet/${encodeURIComponent(pkt.id)}/inspect`
      );
      pushDrawer({
        id: `packet-${pkt.id}`,
        title: `${tx(locale, 'Packet', 'Paquet')} ${pkt.id}`,
        subtitle: tx(locale, '1,460 B Wire Offsets & QR Carriers', 'Décalages 1 460 o et porteurs QR'),
        widthClass: 'max-w-3xl',
        content: (
          <PacketInspectorDrawerContent
            inspect={inspect}
            estopLatched={Boolean(data?.vchip.estopLatched)}
            busyAction={busyAction}
            onTransmit={handleTransmitPacket}
            onOpenMerkleSubDrawer={() =>
              pushDrawer({
                id: `merkle-sub-${pkt.id}`,
                title: tx(locale, 'Merkle Inclusion Proof', 'Preuve d’inclusion Merkle'),
                subtitle: inspect.merkleProof?.key ?? pkt.id,
                widthClass: 'max-w-2xl',
                content: <MerkleProofDrawerContent proof={inspect.merkleProof} />,
              })
            }
            onOpenFalsifierSubDrawer={openFalsifierDrawer}
          />
        ),
      });
    } catch (err) {
      notify('error', (err as Error).message);
    }
  };

  const openSubsystemDrawer = (target: 'falsifier' | 'lifecycle' | 'business' | 'settings' | 'ai-router') => {
    if (!data) return;
    if (target === 'ai-router') {
      closeAllDrawers();
      setActiveTab('telemetry');
      setTelemetrySubView('ai-router');
      return;
    }
    if (target === 'falsifier') {
      openFalsifierDrawer();
    } else if (target === 'lifecycle') {
      pushDrawer({
        id: 'lifecycle-dist',
        title: dict.drawerLifecycle,
        subtitle: tx(locale, 'Ownership, Restraints & Reproducible Downloads', 'Responsabilités, limites et téléchargements'),
        widthClass: 'max-w-3xl',
        content: <LifecycleDistributionDrawerContent data={data} />,
      });
    } else if (target === 'business') {
      pushDrawer({
        id: 'business-plan',
        title: dict.drawerBusiness,
        subtitle: tx(locale, 'Tiers, OEM Co-Licensing & Growth Flywheel', 'Forfaits, colicences OEM et croissance'),
        widthClass: 'max-w-3xl',
        content: <BusinessPlanDrawerContent />,
      });
    } else {
      pushDrawer({
        id: 'os-preferences',
        title: dict.drawerSettings,
        subtitle: tx(locale, 'Theme, Localization (fr-CA) & Accessibility', 'Thème, langue (fr-CA) et accessibilité'),
        widthClass: 'max-w-xl',
        content: (
          <OsPreferencesDrawerContent
            darkMode={darkMode}
            onToggleDark={() => setDarkMode((d) => !d)}
            locale={locale}
            onChangeLocale={handleLocaleChange}
            highContrast={highContrast}
            onToggleHighContrast={() => setHighContrast((h) => !h)}
            reducedMotion={reducedMotion}
            onToggleReducedMotion={() => setReducedMotion((r) => !r)}
          />
        ),
      });
    }
  };

  const openAppDock = () => {
    if (!data) return;
    pushDrawer({
      id: 'app-dock',
      title: dict.openAppDock,
      subtitle: tx(locale, 'Nested OS Subsystem Launcher', 'Lanceur de sous-systèmes OS'),
      widthClass: 'max-w-xl',
      content: <AppDockDrawerContent data={data} locale={locale} onLaunch={openSubsystemDrawer} />,
    });
  };

  // Re-sync Preferences & App Dock drawers cleanly when preferences change while open
  useEffect(() => {
    setDrawerStack((prev) =>
      prev.map((d) =>
        d.id === 'os-preferences'
          ? {
              ...d,
              title: DICTIONARIES[locale].drawerSettings,
              subtitle: tx(locale, 'Theme, Localization (fr-CA) & Accessibility', 'Thème, langue (fr-CA) et accessibilité'),
              content: (
                <OsPreferencesDrawerContent
                  darkMode={darkMode}
                  onToggleDark={() => setDarkMode((v) => !v)}
                  locale={locale}
                  onChangeLocale={handleLocaleChange}
                  highContrast={highContrast}
                  onToggleHighContrast={() => setHighContrast((h) => !h)}
                  reducedMotion={reducedMotion}
                  onToggleReducedMotion={() => setReducedMotion((r) => !r)}
                />
              ),
            }
          : d
      )
    );
  }, [darkMode, locale, highContrast, reducedMotion, handleLocaleChange]);

  // Re-sync Falsifier drawer when re-run updates data.falsifier
  useEffect(() => {
    if (!data) return;
    setDrawerStack((prev) =>
      prev.map((d) =>
        d.id === 'falsifier-auditor'
          ? {
              ...d,
              content: (
                <FalsifierAuditorDrawerContent
                  report={data.falsifier}
                  onRerunFalsifier={async () => {
                    await apiFetch('/api/v4/falsifier/run', { method: 'POST', body: '{}' });
                    await refreshBootstrap();
                  }}
                  onRunAiAudit={(focusPrompt) =>
                    apiFetch('/api/v4/ai/falsify-audit', {
                      method: 'POST',
                      body: JSON.stringify({ focusPrompt }),
                    })
                  }
                />
              ),
            }
          : d
      )
    );
  }, [apiFetch, data, refreshBootstrap]);

  if (loadError) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="max-w-md w-full border border-red-300 dark:border-red-900 rounded-lg p-6 space-y-3 bg-white dark:bg-[#0F1521]">
          <h1 className="text-lg font-semibold text-red-600 dark:text-red-400">{dict.connectionError}</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">{loadError}</p>
          <div className="flex flex-wrap gap-2">
            {onBackToEcosystem && (
              <button
                type="button"
                onClick={onBackToEcosystem}
                className="px-4 py-2 text-xs font-medium text-cyan-300 border border-cyan-500/40 rounded-md cursor-pointer"
              >
                ← Ecosystem Landing
              </button>
            )}
            <button
              type="button"
              onClick={refreshBootstrap}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md cursor-pointer"
            >
              {dict.retryConnection}
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="text-sm font-mono text-slate-500 dark:text-slate-400">{dict.initializing}</div>
      </div>
    );
  }

  const navItems: Array<{ id: WorkspaceTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'pipeline', label: dict.navPipeline, icon: Radio },
    { id: 'telemetry', label: dict.navTelemetry, icon: Activity },
    { id: 'virtualdb', label: dict.navVirtualDb, icon: Database },
    { id: 'graphql', label: dict.navGraphQl, icon: Code2 },
    { id: 'security', label: dict.navSecurity, icon: Shield },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 h-14 px-4 sm:px-6 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#0B0F17]/95 backdrop-blur flex items-center justify-between gap-8">
        {/* Zone 1: Single-line Brand Wordmark */}
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            aria-label={tx(locale, 'Toggle workspace menu', 'Ouvrir le menu des espaces de travail')}
            onClick={() => setMobileMenuOpen((v) => !v)}
            className="lg:hidden p-1.5 text-slate-600 dark:text-slate-300 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <Menu className="w-5 h-5" aria-hidden="true" />
          </button>
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('pipeline');
            }}
            className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap shrink-0"
          >
            VKLM Diode OS
          </a>
        </div>

        {/* Zone 2: 5 Clean Single-Line Nav Links */}
        <nav aria-label={tx(locale, 'Primary workspaces', 'Espaces de travail principaux')} className="hidden md:flex items-center gap-6 text-sm font-medium">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className={`py-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                activeTab === item.id
                  ? 'border-blue-600 text-slate-900 dark:text-slate-50'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>

        {/* Zone 3: 1 Primary Action */}
        <div className="shrink-0">
          <button
            type="button"
            onClick={openAppDock}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Layers className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{dict.openAppDock}</span>
          </button>
        </div>
      </header>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <nav
          aria-label={tx(locale, 'Mobile workspace navigation', 'Navigation mobile')}
          className="lg:hidden border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521] px-4 py-3 space-y-2.5"
        >
          <div className="flex flex-wrap gap-2">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                  activeTab === item.id
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
            <Globe className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            <label htmlFor="mobile-locale-select" className="text-xs text-slate-500 dark:text-slate-400">
              {dict.languageLabel}:
            </label>
            <select
              id="mobile-locale-select"
              value={locale}
              onChange={(e) => handleLocaleChange(e.target.value as LocaleCode)}
              className="px-2 py-1 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
            >
              {(Object.keys(LOCALE_LABELS) as LocaleCode[]).map((code) => (
                <option key={code} value={code}>
                  {LOCALE_LABELS[code]}
                </option>
              ))}
            </select>
          </div>
        </nav>
      )}

      {/* Workspace Body: Left Slim OS Drawer Rail + Main Viewport */}
      <div className="flex-1 flex min-h-0">
        <aside
          aria-label={tx(locale, 'OS subsystem rail', 'Barre latérale des sous-systèmes OS')}
          className="hidden lg:flex w-60 shrink-0 flex-col justify-between border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1521] p-4"
        >
          <div className="space-y-6">
            <div className="space-y-1">
              <div className="px-2.5 text-xs font-medium text-slate-400 dark:text-slate-500 mb-2">
                {dict.coreSubsystems}
              </div>
              {navItems.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      if (item.id === 'telemetry') setTelemetrySubView('monitoring');
                    }}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm rounded-md transition-colors cursor-pointer ${
                      activeTab === item.id && !(item.id === 'telemetry' && telemetrySubView === 'ai-router')
                        ? 'bg-slate-100 dark:bg-slate-800/80 text-slate-900 dark:text-slate-50 font-medium'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/40 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}

              <button
                type="button"
                onClick={() => {
                  setActiveTab('telemetry');
                  setTelemetrySubView('ai-router');
                }}
                className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm rounded-md transition-colors cursor-pointer ${
                  activeTab === 'telemetry' && telemetrySubView === 'ai-router'
                    ? 'bg-slate-100 dark:bg-slate-800/80 text-slate-900 dark:text-slate-50 font-medium'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/40 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <GitBranch className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{dict.drawerAiRouter}</span>
              </button>
            </div>

            <div className="space-y-1 pt-4 border-t border-slate-200 dark:border-slate-800">
              <div className="px-2.5 text-xs font-medium text-slate-400 dark:text-slate-500 mb-2">
                {dict.nestedOsDrawers}
              </div>
              <button
                type="button"
                onClick={() => openSubsystemDrawer('falsifier')}
                className="w-full flex items-center gap-2.5 px-2.5 py-2 text-sm text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/40 rounded-md transition-colors cursor-pointer"
              >
                <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{dict.drawerFalsifier}</span>
              </button>
              <button
                type="button"
                onClick={() => openSubsystemDrawer('lifecycle')}
                className="w-full flex items-center gap-2.5 px-2.5 py-2 text-sm text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/40 rounded-md transition-colors cursor-pointer"
              >
                <HardDriveDownload className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{dict.drawerLifecycle}</span>
              </button>
              <button
                type="button"
                onClick={() => openSubsystemDrawer('business')}
                className="w-full flex items-center gap-2.5 px-2.5 py-2 text-sm text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/40 rounded-md transition-colors cursor-pointer"
              >
                <TrendingUp className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{dict.drawerBusiness}</span>
              </button>
              <button
                type="button"
                onClick={() => openSubsystemDrawer('settings')}
                className="w-full flex items-center gap-2.5 px-2.5 py-2 text-sm text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/40 rounded-md transition-colors cursor-pointer"
              >
                <Settings className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{dict.drawerSettings}</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  pushDrawer({
                    id: 'multi-scale-inspector',
                    title: tx(locale, '4-Scale Inspector (100x–100,000x)', 'Inspecteur 4 échelles (100x–100 000x)'),
                    subtitle: tx(locale, 'Multi-instrument proof & raw grayscale mode', 'Preuve multi-instrument et niveaux de gris bruts'),
                    content: (
                      <MultiScaleInspectorDrawer
                        data={data}
                        locale={locale}
                        rawGrayscale={rawGrayscale}
                        onToggleRawGrayscale={() => setRawGrayscale((v) => !v)}
                        onRunFecDemo={(fecMode) =>
                          apiFetch<Record<string, unknown>>('/api/v4/diode/demo/run', {
                            method: 'POST',
                            body: JSON.stringify({ fecMode, dropDataShards: 3 }),
                          })
                        }
                      />
                    ),
                  })
                }
                className="w-full flex items-center gap-2.5 px-2.5 py-2 text-sm text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/40 rounded-md transition-colors cursor-pointer"
              >
                <Activity className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{tx(locale, '4-Scale Inspector', 'Inspecteur 4 échelles')}</span>
              </button>
            </div>
          </div>

          <div className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800">
            {/* Quick Interface Language Selector (incl. Français (Canada) fr-CA) */}
            <div className="space-y-1">
              <label
                htmlFor="rail-locale-select"
                className="flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400"
              >
                <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{dict.languageLabel}</span>
              </label>
              <select
                id="rail-locale-select"
                value={locale}
                onChange={(e) => handleLocaleChange(e.target.value as LocaleCode)}
                className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-200 cursor-pointer"
              >
                {(Object.keys(LOCALE_LABELS) as LocaleCode[]).map((code) => (
                  <option key={code} value={code}>
                    {LOCALE_LABELS[code]}
                  </option>
                ))}
              </select>
            </div>

            <div className="text-xs font-mono text-slate-500 dark:text-slate-400 space-y-1">
              <div>API v{data.apiVersion} · CLI v{data.cliVersion}</div>
              <div>
                {tx(locale, 'Epoch CR1:', 'Époque CR1 :')} #{data.vchip.monotonicEpoch}
              </div>
              <div className={data.vchip.estopLatched ? 'text-red-500 font-semibold' : 'text-emerald-600 dark:text-emerald-400'}>
                {data.vchip.estopLatched ? dict.estopLatched : dict.law0Enforced}
              </div>
            </div>
          </div>
        </aside>

        {/* Main Scrollable Viewport */}
        <main id="top" className="flex-1 min-w-0 p-5 sm:p-8 max-w-7xl mx-auto w-full space-y-6">
          {bannerNotice && (
            <div
              role="status"
              className={`px-4 py-3 rounded-md border text-xs flex items-center justify-between gap-4 ${
                bannerNotice.tone === 'error'
                  ? 'border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-300'
                  : 'border-blue-200 dark:border-blue-900 bg-blue-50/70 dark:bg-blue-950/30 text-blue-800 dark:text-blue-200'
              }`}
            >
              <span>{bannerNotice.text}</span>
              <button
                type="button"
                onClick={() => setBannerNotice(null)}
                className="underline shrink-0 cursor-pointer"
              >
                {dict.dismiss}
              </button>
            </div>
          )}

          {activeTab === 'pipeline' && (
            <PipelineWorkspace
              data={data}
              dict={dict}
              locale={locale}
              onEmitPacket={handleEmitPacket}
              onTransmitPacket={handleTransmitPacket}
              onInspectPacket={handleInspectPacket}
              onOpenFalsifier={openFalsifierDrawer}
              busyAction={busyAction}
            />
          )}

          {activeTab === 'telemetry' && (
            <TelemetryThreatWorkspace
              data={data}
              locale={locale}
              subView={telemetrySubView}
              onChangeSubView={setTelemetrySubView}
              activeLease={activeLease}
              busyAction={busyAction}
              onRunBurst={async (count) => {
                setBusyAction('burst');
                try {
                  const res = await apiFetch<{ emittedCount: number; telemetry: { latest: { allocatedMcpThreads: number } } }>(
                    '/api/v4/telemetry/burst',
                    { method: 'POST', body: JSON.stringify({ count }) }
                  );
                  await refreshBootstrap();
                  notify(
                    'info',
                    tx(
                      locale,
                      `Completed ${res.emittedCount}-packet real 1,460 B burst. GraphQL MCP threads allocated: ${res.telemetry.latest.allocatedMcpThreads}.`,
                      `Rafale de ${res.emittedCount} paquets de 1 460 o terminée. Fils GraphQL MCP alloués : ${res.telemetry.latest.allocatedMcpThreads}.`
                    )
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onRerunFalsifier={async () => {
                setBusyAction('falsifier');
                try {
                  const res = await apiFetch<{ falsifier: { passedGates: number; totalGates: number; totalLatencyUs: number } }>(
                    '/api/v4/falsifier/run',
                    { method: 'POST', body: '{}' }
                  );
                  await refreshBootstrap();
                  notify(
                    'info',
                    tx(
                      locale,
                      `8-Gate Falsifier completed (${res.falsifier.passedGates}/${res.falsifier.totalGates} passed in ${res.falsifier.totalLatencyUs} µs).`,
                      `Falsificateur 8 portes terminé (${res.falsifier.passedGates}/${res.falsifier.totalGates} réussies en ${res.falsifier.totalLatencyUs} µs).`
                    )
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onUpdateScalingPolicy={async (patch: Partial<ScalingPolicy>) => {
                try {
                  await apiFetch('/api/v4/telemetry/policy', {
                    method: 'POST',
                    body: JSON.stringify(patch),
                  });
                  await refreshBootstrap();
                  notify('info', tx(locale, 'Predictive MCP scaling policy updated.', 'Politique de mise à l’échelle prédictive MCP mise à jour.'));
                } catch (err) {
                  notify('error', (err as Error).message);
                }
              }}
              onUpdateThreatConfig={async (patch) => {
                try {
                  await apiFetch('/api/v4/threat-hunter/config', {
                    method: 'POST',
                    body: JSON.stringify(patch),
                  });
                  await refreshBootstrap();
                } catch (err) {
                  notify('error', (err as Error).message);
                }
              }}
              onInjectAnomaly={async (mode) => {
                setBusyAction(`probe:${mode}`);
                try {
                  const res = await apiFetch<{
                    threatAssessment: { classification: string; estopInvoked: boolean };
                  }>('/api/v4/optical/inject-anomaly', {
                    method: 'POST',
                    body: JSON.stringify({ mode }),
                  });
                  await refreshBootstrap();
                  notify(
                    res.threatAssessment.estopInvoked ? 'error' : 'info',
                    tx(
                      locale,
                      `Threat Hunter classified [${res.threatAssessment.classification}]. ${
                        res.threatAssessment.estopInvoked
                          ? 'V-Chip ESTOP automatically invoked and logged to encrypted Audit Dashboard.'
                          : 'Logged to Audit Dashboard.'
                      }`,
                      `Chasseur de menaces : [${res.threatAssessment.classification}]. ${
                        res.threatAssessment.estopInvoked
                          ? 'Arrêt d’urgence V-Chip ESTOP déclenché et consigné dans le journal d’audit chiffré.'
                          : 'Consigné dans le journal d’audit.'
                      }`
                    )
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onTriageThreatAi={async (assessmentId) => {
                setBusyAction(`triage:${assessmentId}`);
                try {
                  const res = await apiFetch<{ triage: { modelUsed: string; latencyMs: number } }>(
                    '/api/v4/ai/triage-threat',
                    { method: 'POST', body: JSON.stringify({ assessmentId }) }
                  );
                  await refreshBootstrap();
                  notify(
                    'info',
                    tx(
                      locale,
                      `Lightweight AI triage completed via ${res.triage.modelUsed} in ${res.triage.latencyMs} ms.`,
                      `Triage IA léger terminé via ${res.triage.modelUsed} en ${res.triage.latencyMs} ms.`
                    )
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onRekeyEnclave={async () => {
                setBusyAction('rekey');
                try {
                  await apiFetch('/api/v4/vchip/rekey', { method: 'POST', body: '{}' });
                  await refreshBootstrap();
                  notify(
                    'info',
                    tx(
                      locale,
                      'V-Chip hardware re-key ceremony completed with monotonic epoch advance.',
                      'Cérémonie de régénération des clés V-Chip terminée avec incrément d’époque monotone.'
                    )
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onUpdateAlertRule={async (ruleId, patch) => {
                try {
                  await apiFetch(`/api/v4/alerts/rules/${encodeURIComponent(ruleId)}`, {
                    method: 'PATCH',
                    body: JSON.stringify(patch),
                  });
                  await refreshBootstrap();
                  notify('info', tx(locale, 'Alert trigger rule updated.', 'Règle de déclenchement d’alerte mise à jour.'));
                } catch (err) {
                  notify('error', (err as Error).message);
                }
              }}
              onCreateAlertRule={async (input) => {
                try {
                  await apiFetch('/api/v4/alerts/rules', {
                    method: 'POST',
                    body: JSON.stringify(input),
                  });
                  await refreshBootstrap();
                  notify('info', tx(locale, 'Custom alert trigger rule created.', 'Nouvelle règle de déclenchement d’alerte créée.'));
                } catch (err) {
                  notify('error', (err as Error).message);
                }
              }}
              onAcknowledgeAlert={async (alertId) => {
                try {
                  await apiFetch('/api/v4/alerts/acknowledge', {
                    method: 'POST',
                    body: JSON.stringify(alertId ? { alertId } : {}),
                  });
                  await refreshBootstrap();
                } catch (err) {
                  notify('error', (err as Error).message);
                }
              }}
              onUpdateAiRouterPolicy={async (patch: Partial<AiRoutingPolicy>) => {
                setBusyAction('ai-policy');
                try {
                  await apiFetch('/api/v4/ai/router/policy', {
                    method: 'POST',
                    body: JSON.stringify(patch),
                  });
                  await refreshBootstrap();
                  notify('info', tx(locale, 'AI Intelligence Routing policy updated.', 'Politique du moteur de routage IA mise à jour.'));
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onExecuteAiRoute={async (input) => {
                setBusyAction(input.workload === 'optical_packet_indexing' ? 'ai-route:fast' : 'ai-route:deep');
                try {
                  const res = await apiFetch<{
                    decision: { lane: string; model: string; thinkingLevel: string; latencyMs: number; liveAiError: string | null };
                  }>('/api/v4/ai/router/execute', {
                    method: 'POST',
                    body: JSON.stringify(input),
                  });
                  await refreshBootstrap();
                  notify(
                    res.decision.liveAiError ? 'error' : 'info',
                    res.decision.liveAiError
                      ? `${res.decision.lane} (${res.decision.model} · ${res.decision.thinkingLevel}): ${res.decision.liveAiError}`
                      : tx(
                          locale,
                          `Routed to ${res.decision.lane} (${res.decision.model} · ${res.decision.thinkingLevel}) in ${res.decision.latencyMs} ms.`,
                          `Acheminé vers ${res.decision.lane} (${res.decision.model} · ${res.decision.thinkingLevel}) en ${res.decision.latencyMs} ms.`
                        )
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
            />
          )}

          {activeTab === 'virtualdb' && (
            <VirtualDbWorkspace
              data={data}
              locale={locale}
              activeLease={activeLease}
              lastCommitFeedback={lastCommitFeedback}
              busyAction={busyAction}
              onStageRecord={async (key, valueJson) => {
                setBusyAction('stage');
                try {
                  await apiFetch('/api/v4/virtualdb/stage', {
                    method: 'POST',
                    body: JSON.stringify({ key, value: JSON.parse(valueJson), op: 'upsert' }),
                  });
                  await refreshBootstrap();
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onStageDelete={async (key) => {
                try {
                  await apiFetch('/api/v4/virtualdb/stage', {
                    method: 'POST',
                    body: JSON.stringify({ key, op: 'delete' }),
                  });
                  await refreshBootstrap();
                } catch (err) {
                  notify('error', (err as Error).message);
                }
              }}
              onRollback={async () => {
                setBusyAction('rollback');
                try {
                  const res = await apiFetch<{ rollback: { latencyUs: number; droppedInserts: number; droppedUpdates: number } }>(
                    '/api/v4/virtualdb/rollback',
                    { method: 'POST', body: '{}' }
                  );
                  await refreshBootstrap();
                  notify(
                    'info',
                    tx(
                      locale,
                      `O(1) RAM Rollback completed in ${res.rollback.latencyUs} µs (0 B physical disk mutation).`,
                      `Rétrogradation RAM O(1) effectuée en ${res.rollback.latencyUs} µs (0 o de modification disque).`
                    )
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onMintLease={async () => {
                setBusyAction('lease');
                try {
                  const res = await apiFetch<{ lease: CapabilityLease }>('/api/v4/vchip/lease', {
                    method: 'POST',
                    body: JSON.stringify({ scope: 'vdb:commit', targetKey: '*' }),
                  });
                  setActiveLease(res.lease);
                  await refreshBootstrap();
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onCommit={async (lease) => {
                setBusyAction('commit');
                try {
                  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
                  if (authToken) headers['Authorization'] = `Bearer ${authToken}`;
                  const res = await fetch('/api/v4/virtualdb/commit', {
                    method: 'POST',
                    headers,
                    body: JSON.stringify({ lease }),
                  });
                  const json = await res.json();
                  setLastCommitFeedback(json.commit);
                  await refreshBootstrap();
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
              onInspectMerkleProof={handleInspectMerkleProof}
              onTripEstop={async (reason) => {
                setBusyAction('estop');
                try {
                  await apiFetch('/api/v4/vchip/estop', { method: 'POST', body: JSON.stringify({ reason }) });
                  await refreshBootstrap();
                  notify(
                    'error',
                    tx(
                      locale,
                      'Physical Master ESTOP tripped. Volatile Ed25519 key zeroized.',
                      'Arrêt d’urgence matériel ESTOP déclenché. Clé Ed25519 volatile effacée.'
                    )
                  );
                } finally {
                  setBusyAction(null);
                }
              }}
              onRekeyEnclave={async () => {
                setBusyAction('rekey');
                try {
                  await apiFetch('/api/v4/vchip/rekey', { method: 'POST', body: '{}' });
                  await refreshBootstrap();
                  notify(
                    'info',
                    tx(locale, 'Hardware Re-Key Ceremony completed.', 'Cérémonie de régénération matérielle terminée.')
                  );
                } catch (err) {
                  notify('error', (err as Error).message);
                } finally {
                  setBusyAction(null);
                }
              }}
            />
          )}

          {activeTab === 'graphql' && (
            <GraphQlMcpWorkspace
              data={data}
              locale={locale}
              onExecuteGraphQl={(query) =>
                apiFetch('/api/v4/graphql', { method: 'POST', body: JSON.stringify({ query }) })
              }
              onCompileGraphQlWithAi={(intent) =>
                apiFetch('/api/v4/ai/compile-graphql', { method: 'POST', body: JSON.stringify({ intent }) })
              }
              onInvokeMcpTool={async (toolName, args) => {
                const res = await apiFetch('/api/v4/mcp/call', {
                  method: 'POST',
                  body: JSON.stringify({
                    jsonrpc: '2.0',
                    id: Date.now(),
                    method: 'tools/call',
                    params: { name: toolName, arguments: args },
                  }),
                });
                await refreshBootstrap();
                return res;
              }}
            />
          )}

          {activeTab === 'security' && (
            <SecurityComplianceWorkspace
              data={data}
              locale={locale}
              authToken={authToken}
              onClaimAdmin={async (username, password) => {
                const res = await apiFetch<{ session: { token: string } }>('/api/v4/auth/claim-admin', {
                  method: 'POST',
                  body: JSON.stringify({ username, password }),
                });
                setAuthToken(res.session.token);
              }}
              onLogin={async (username, password, totpCode) => {
                const res = await apiFetch<{ session: { token: string } }>('/api/v4/auth/login', {
                  method: 'POST',
                  body: JSON.stringify({ username, password, totpCode }),
                });
                setAuthToken(res.session.token);
              }}
              onLogout={async () => {
                await apiFetch('/api/v4/auth/logout', { method: 'POST', body: '{}' });
                setAuthToken(null);
              }}
              onCreateUser={async (username, password, role) => {
                await apiFetch('/api/v4/auth/users', {
                  method: 'POST',
                  body: JSON.stringify({ username, password, role }),
                });
                await refreshBootstrap();
              }}
              onBeginMfa={() => apiFetch('/api/v4/auth/mfa/begin', { method: 'POST', body: '{}' })}
              onConfirmMfa={async (code) => {
                await apiFetch('/api/v4/auth/mfa/confirm', {
                  method: 'POST',
                  body: JSON.stringify({ code }),
                });
                await refreshBootstrap();
              }}
              onStoreVaultItem={async (input) => {
                await apiFetch('/api/v4/vault', { method: 'POST', body: JSON.stringify(input) });
                await refreshBootstrap();
              }}
              onUpdateLoggingConfig={async (patch: Partial<AuditLoggingConfig>) => {
                await apiFetch('/api/v4/audit/config', { method: 'POST', body: JSON.stringify(patch) });
                await refreshBootstrap();
              }}
            />
          )}
        </main>
      </div>

      {/* Nested OS App-Drawer Stack */}
      <DrawerStack
        stack={drawerStack}
        onPopTo={popToDrawer}
        onCloseTop={closeTopDrawer}
        onCloseAll={closeAllDrawers}
        closeLabel={dict.closeDrawer}
      />
    </div>
  );
}

export default function App() {
  const [showWorkspace, setShowWorkspace] = useState(false);
  if (showWorkspace) {
    return <DiodeWorkspace onBackToEcosystem={() => setShowWorkspace(false)} />;
  }
  return <DiodeEcosystemLanding onOpenWorkspace={() => setShowWorkspace(true)} />;
}
