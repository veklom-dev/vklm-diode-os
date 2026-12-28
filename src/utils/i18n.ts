export type LocaleCode = 'en' | 'fr-CA' | 'fr' | 'es' | 'de' | 'ja';

export interface Dictionary {
  navPipeline: string;
  navTelemetry: string;
  navVirtualDb: string;
  navGraphQl: string;
  navSecurity: string;
  openAppDock: string;
  drawerFalsifier: string;
  drawerLifecycle: string;
  drawerBusiness: string;
  drawerSettings: string;
  drawerAiRouter: string;
  heroTitle: string;
  heroSubtitle: string;
  emitFrame: string;
  transmitTcp: string;
  runFalsifier: string;
  exportCompliance: string;
  rollbackRam: string;
  tripEstop: string;
  rekeyEnclave: string;
  closeDrawer: string;
  coreSubsystems: string;
  nestedOsDrawers: string;
  languageLabel: string;
  dismiss: string;
  estopLatched: string;
  law0Enforced: string;
  initializing: string;
  connectionError: string;
  retryConnection: string;
}

export const LOCALE_LABELS: Record<LocaleCode, string> = {
  en: 'English',
  'fr-CA': 'Français (Canada)',
  fr: 'Français',
  es: 'Español',
  de: 'Deutsch',
  ja: '日本語',
};

export function isFrenchLocale(locale: LocaleCode): boolean {
  return locale === 'fr-CA' || locale === 'fr';
}

/**
 * Guarantees 100% Canadian French (fr-CA) UI coverage across all workspaces and drawers
 * while preserving authentic OQLF / Canadian IT terminology.
 */
export function tx(locale: LocaleCode, en: string, frCa: string): string {
  return isFrenchLocale(locale) ? frCa : en;
}

export const DICTIONARIES: Record<LocaleCode, Dictionary> = {
  en: {
    navPipeline: 'Pipeline',
    navTelemetry: 'Telemetry',
    navVirtualDb: 'VirtualDB',
    navGraphQl: 'GraphQL MCP',
    navSecurity: 'Security',
    openAppDock: 'App Dock',
    drawerFalsifier: 'Falsifier & AI Auditor',
    drawerLifecycle: 'Lifecycle & .exe Kit',
    drawerBusiness: 'Business & Co-Licensing',
    drawerSettings: 'OS Preferences',
    drawerAiRouter: 'AI Intelligence Router',
    heroTitle: 'Air-Gapped 1,460-Byte Optical Diode Gateway',
    heroSubtitle:
      'Signed 1,460-byte optical frames cross a unidirectional gap into VirtualDB volatile RAM, filter through GraphQL MCP, and egress over native OS BSD TCP sockets with zero fragmentation.',
    emitFrame: 'Emit Signed 1460B Frame',
    transmitTcp: 'Transmit Over BSD TCP',
    runFalsifier: 'Run 8-Gate Falsifier',
    exportCompliance: 'Export Compliance Report',
    rollbackRam: 'Instant O(1) Rollback',
    tripEstop: 'Trip Master ESTOP',
    rekeyEnclave: 'Re-Key Enclave',
    closeDrawer: 'Close',
    coreSubsystems: 'Core Subsystems',
    nestedOsDrawers: 'Nested OS Drawers',
    languageLabel: 'Language',
    dismiss: 'Dismiss',
    estopLatched: 'ESTOP LATCHED',
    law0Enforced: 'Law 0 Enforced',
    initializing: 'Initializing VKLM Diode OS & V-Chip Enclave…',
    connectionError: 'Gateway Connection Error',
    retryConnection: 'Retry Connection',
  },
  'fr-CA': {
    navPipeline: 'Diode',
    navTelemetry: 'Télémétrie',
    navVirtualDb: 'VirtualDB',
    navGraphQl: 'GraphQL MCP',
    navSecurity: 'Sécurité',
    openAppDock: 'Tiroir OS',
    drawerFalsifier: 'Falsificateur et auditeur IA',
    drawerLifecycle: 'Cycle de vie et trousse .exe',
    drawerBusiness: 'Plan d’affaires et colicences',
    drawerSettings: 'Préférences OS',
    drawerAiRouter: 'Routeur d’intelligence IA',
    heroTitle: 'Passerelle à diode optique isolée de 1 460 octets',
    heroSubtitle:
      'Les trames optiques signées de 1 460 octets traversent l’isolation physique vers la mémoire vive (RAM) volatile de VirtualDB, sont filtrées par GraphQL MCP et sortent sur des sockets BSD TCP natifs sans aucune fragmentation.',
    emitFrame: 'Émettre une trame signée de 1 460 o',
    transmitTcp: 'Transmettre par BSD TCP',
    runFalsifier: 'Lancer le falsificateur 8 portes',
    exportCompliance: 'Exporter le rapport de conformité',
    rollbackRam: 'Rétrogradation O(1) en RAM',
    tripEstop: 'Déclencher l’arrêt d’urgence ESTOP',
    rekeyEnclave: 'Régénérer les clés de l’enclave',
    closeDrawer: 'Fermer',
    coreSubsystems: 'Sous-systèmes principaux',
    nestedOsDrawers: 'Tiroirs OS imbriqués',
    languageLabel: 'Langue',
    dismiss: 'Masquer',
    estopLatched: 'ARRÊT D’URGENCE VERROUILLÉ',
    law0Enforced: 'Loi 0 appliquée',
    initializing: 'Initialisation de VKLM Diode OS et de l’enclave V-Chip…',
    connectionError: 'Erreur de connexion à la passerelle',
    retryConnection: 'Réessayer la connexion',
  },
  fr: {
    navPipeline: 'Diode',
    navTelemetry: 'Télémétrie',
    navVirtualDb: 'VirtualDB',
    navGraphQl: 'GraphQL MCP',
    navSecurity: 'Sécurité',
    openAppDock: 'Tiroir OS',
    drawerFalsifier: 'Falsificateur et auditeur IA',
    drawerLifecycle: 'Cycle de vie et kit .exe',
    drawerBusiness: 'Plan commercial et colicences',
    drawerSettings: 'Préférences OS',
    drawerAiRouter: 'Routeur d’intelligence IA',
    heroTitle: 'Passerelle à diode optique isolée de 1 460 octets',
    heroSubtitle:
      'Les trames optiques signées de 1 460 octets traversent l’isolation physique vers la mémoire vive (RAM) volatile de VirtualDB, sont filtrées via GraphQL MCP et transmises sur des sockets BSD TCP sans fragmentation.',
    emitFrame: 'Émettre une trame signée de 1 460 o',
    transmitTcp: 'Transmettre par BSD TCP',
    runFalsifier: 'Exécuter le falsificateur 8 portes',
    exportCompliance: 'Exporter le rapport de conformité',
    rollbackRam: 'Rétrogradation O(1) en RAM',
    tripEstop: 'Déclencher l’ESTOP maître',
    rekeyEnclave: 'Régénérer l’enclave',
    closeDrawer: 'Fermer',
    coreSubsystems: 'Sous-systèmes principaux',
    nestedOsDrawers: 'Tiroirs OS imbriqués',
    languageLabel: 'Langue',
    dismiss: 'Fermer',
    estopLatched: 'ESTOP VERROUILLÉ',
    law0Enforced: 'Loi 0 active',
    initializing: 'Initialisation de VKLM Diode OS et de l’enclave V-Chip…',
    connectionError: 'Erreur de connexion à la passerelle',
    retryConnection: 'Réessayer',
  },
  es: {
    navPipeline: 'Diodo',
    navTelemetry: 'Telemetría',
    navVirtualDb: 'VirtualDB',
    navGraphQl: 'GraphQL MCP',
    navSecurity: 'Seguridad',
    openAppDock: 'Cajón OS',
    drawerFalsifier: 'Falsificador y Auditor IA',
    drawerLifecycle: 'Ciclo de Vida y .exe',
    drawerBusiness: 'Plan y Co-Licencias',
    drawerSettings: 'Preferencias OS',
    drawerAiRouter: 'Enrutador de IA',
    heroTitle: 'Pasarela de Diodo Óptico de 1,460 Bytes',
    heroSubtitle:
      'Tramas ópticas firmadas de 1,460 bytes cruzan la brecha de aire hacia VirtualDB en RAM volátil, se filtran vía GraphQL MCP y salen por sockets BSD TCP sin fragmentación.',
    emitFrame: 'Emitir Trama 1460B',
    transmitTcp: 'Transmitir BSD TCP',
    runFalsifier: 'Ejecutar Falsificador',
    exportCompliance: 'Exportar Auditoría',
    rollbackRam: 'Reversión O(1) RAM',
    tripEstop: 'Activar ESTOP',
    rekeyEnclave: 'Regenerar Clave',
    closeDrawer: 'Cerrar',
    coreSubsystems: 'Subsistemas',
    nestedOsDrawers: 'Cajones OS',
    languageLabel: 'Idioma',
    dismiss: 'Descartar',
    estopLatched: 'ESTOP ACTIVO',
    law0Enforced: 'Ley 0 Activa',
    initializing: 'Inicializando VKLM Diode OS y V-Chip…',
    connectionError: 'Error de conexión',
    retryConnection: 'Reintentar',
  },
  de: {
    navPipeline: 'Pipeline',
    navTelemetry: 'Telemetrie',
    navVirtualDb: 'VirtualDB',
    navGraphQl: 'GraphQL MCP',
    navSecurity: 'Sicherheit',
    openAppDock: 'App-Dock',
    drawerFalsifier: 'Falsifizierer & KI-Audit',
    drawerLifecycle: 'Lifecycle & .exe-Kit',
    drawerBusiness: 'Geschäftsmodell',
    drawerSettings: 'OS-Einstellungen',
    drawerAiRouter: 'KI-Routing-Engine',
    heroTitle: 'Air-Gap 1.460-Byte Optisches Dioden-Gateway',
    heroSubtitle:
      'Signierte 1.460-Byte-Lichtrahmen passieren die physische Luftbrücke in den flüchtigen VirtualDB-RAM, werden per GraphQL MCP gefiltert und fragmentierungsfrei über BSD-TCP-Sockets gesendet.',
    emitFrame: '1460B-Rahmen senden',
    transmitTcp: 'Über BSD-TCP senden',
    runFalsifier: '8-Gate Falsifizierer',
    exportCompliance: 'Compliance-Export',
    rollbackRam: 'Sofort-Rollback O(1)',
    tripEstop: 'Master-ESTOP auslösen',
    rekeyEnclave: 'Enklave neu schlüsseln',
    closeDrawer: 'Schließen',
    coreSubsystems: 'Kernsysteme',
    nestedOsDrawers: 'OS-Schubladen',
    languageLabel: 'Sprache',
    dismiss: 'Schließen',
    estopLatched: 'ESTOP GESPERRT',
    law0Enforced: 'Gesetz 0 aktiv',
    initializing: 'VKLM Diode OS & V-Chip werden initialisiert…',
    connectionError: 'Verbindungsfehler',
    retryConnection: 'Erneut verbinden',
  },
  ja: {
    navPipeline: 'パイプライン',
    navTelemetry: 'テレメトリ',
    navVirtualDb: 'VirtualDB',
    navGraphQl: 'GraphQL MCP',
    navSecurity: 'セキュリティ',
    openAppDock: 'アプリドック',
    drawerFalsifier: '反証検証 & AI監査',
    drawerLifecycle: '配布 & .exeキット',
    drawerBusiness: '事業計画・協業',
    drawerSettings: 'OS設定',
    drawerAiRouter: 'AIルーティングエンジン',
    heroTitle: 'エアギャップ 1,460バイト光ダイオードゲートウェイ',
    heroSubtitle:
      '署名済み1,460バイト光フレームを揮発性VirtualDB RAMへ索引化し、GraphQL MCPで宣言的にフィルタリングしてOS BSD TCPソケットへ非断片化転送します。',
    emitFrame: '1460Bフレーム発行',
    transmitTcp: 'BSD TCP送信',
    runFalsifier: '8ゲート反証実行',
    exportCompliance: '監査レポート出力',
    rollbackRam: 'O(1) 即時ロールバック',
    tripEstop: 'マスターESTOP遮断',
    rekeyEnclave: 'エンクレーブ再鍵生成',
    closeDrawer: '閉じる',
    coreSubsystems: 'コアシステム',
    nestedOsDrawers: 'OSドロワー',
    languageLabel: '言語',
    dismiss: '閉じる',
    estopLatched: 'ESTOP作動中',
    law0Enforced: 'Law 0 適用中',
    initializing: 'VKLM Diode OS & V-Chipを初期化中…',
    connectionError: '接続エラー',
    retryConnection: '再接続',
  },
};
