/**
 * VEKLOM Canonical Ecosystem UI Kit (v1.0)
 * Dependency-free ES Module for static HTML, Vite, Next.js, or React wrappers.
 * Exposes named exports + window.VeklomKit global + declarative [data-veklom-mount] auto-init.
 */

export const EDGE_API_BASE = "https://vgpu.veklom.com";
export const LOCAL_VBRIDGE_URL = "http://127.0.0.1:47821/health";

export const CANONICAL_X402 = Object.freeze({
  payTo: "0x3a74772e925b54F7dAD7FD95c9Ba30825033f970",
  ens: "veklom.base.eth",
  defaultNetwork: "eip155:84532",
  networks: {
    "eip155:84532": {
      id: "eip155:84532",
      chainId: 84532,
      name: "Base Sepolia (Testnet)",
      usdc: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
      faucetUrl: "https://portal.cdp.coinbase.com/products/faucet",
      explorerBase: "https://sepolia.basescan.org",
    },
    "eip155:8453": {
      id: "eip155:8453",
      chainId: 8453,
      name: "Base Mainnet (Production)",
      usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      faucetUrl: "https://www.coinbase.com/onramp",
      explorerBase: "https://basescan.org",
    },
  },
});

export const BASE_SEPOLIA_CONTRACTS = Object.freeze([
  { name: "VeklomSafetyRegistry", address: "0xAe5739b51d325f2df74de88E22099769102e1FbE" },
  { name: "VeklomEthicalSlashingDispatcher", address: "0x5529DDEb6603EDa7C6e10261Be0dd40C42B6718C" },
  { name: "VeklomAuthorityGate", address: "0xAbA7BC2d6a2157e64F642BBF4DA6e98e0e0800a6" },
  { name: "OperatorStakingFactory", address: "0xd7B5F1bEC0D8E1603849fB4F273525b76eA07215" },
  { name: "TriadMerkleAnchor", address: "0x3B8440107BAD4901a5F23cE4fA8e1D138Fd5B09F" },
]);

export const ECOSYSTEM_PRODUCTS = Object.freeze([
  { id: "hub", name: "Hub", host: "veklom.dev", url: "https://veklom.dev/", repo: "veklom-dev", tier: "Portal", primary: true, descEn: "Developer portal, shared UI kit, and live readiness matrix.", descFr: "Portail développeur, trousse partagée et matrice de préparation." },
  { id: "skies", name: "Skies", host: "veklom.com", url: "https://veklom.com/", repo: "skies-by-veklom", tier: "Core", primary: true, descEn: "Flagship Canadian sovereign privacy proxy (Law 25 PII blinding) & SQL sandbox.", descFr: "Passerelle canadienne de confidentialité (masquage Loi 25) et bac à sable SQL." },
  { id: "box", name: "Box", host: "box.veklom.com", url: "https://box.veklom.com/", repo: "agent-in-a-box", tier: "Core", primary: true, descEn: "Governed p5.js + WebGLU spatial studio and x402/WebMCP drive-through.", descFr: "Studio spatial p5.js + WebGLU gouverné et passerelle x402/WebMCP." },
  { id: "dome", name: "Dome", host: "dome.veklom.com", url: "https://dome.veklom.com/", repo: "veklom-sovereign-perimeter", tier: "Core", primary: true, descEn: "Fail-closed deterministic execution boundary with HTTP 423 containment.", descFr: "Frontière d’exécution déterministe à sécurité intégrée avec blocage HTTP 423." },
  { id: "triad", name: "Triad", host: "triad.veklom.com", url: "https://triad.veklom.com/", repo: "triad-by-veklom", tier: "Core", primary: true, descEn: "0.8 mm physics deadband, 0.42 ms sharded locks, and 0.10 µs E-Stop.", descFr: "Zone morte physique 0,8 mm, verrous 0,42 ms et arrêt d’urgence 0,10 µs." },
  { id: "activecore", name: "ActiveCore", host: "data.veklom.com", url: "https://data.veklom.com/", repo: "veklom-activecore", tier: "Core", primary: true, descEn: "Sovereign SQL branch pods, virtualized data vaults, and verifiable replay.", descFr: "Grappes SQL souveraines, coffres virtualisés et relecture vérifiable." },
  { id: "kinetic3d", name: "Kinetic3D", host: "kinetic3d.veklom.com", url: "https://kinetic3d.veklom.com/", repo: "kinetic3d", tier: "Core", primary: true, descEn: "60 Hz spatial physics IDE with bidirectional AST and URDF/MuJoCo export.", descFr: "IDE physique spatial 60 Hz avec AST bidirectionnel et export URDF/MuJoCo." },
  { id: "raftslab", name: "RaftSlab", host: "raftslab.veklom.com", url: "https://raftslab.veklom.com/", repo: "-RaftSlab", tier: "Core", primary: false, descEn: "Real-time structural fabric canvas and WebMCP command graph workbench.", descFr: "Canevas structurel temps réel et banc de graphe de commandes WebMCP." },
  { id: "apex", name: "Apex Blueprint", host: "apex.veklom.com", url: "https://apex.veklom.com/", repo: "apex-blueprint", tier: "Evaluated", primary: false, descEn: "Spatial blueprint studio translating human intent into deterministic specs.", descFr: "Studio de plans spatiaux traduisant l’intention en spécifications déterministes." },
  { id: "runtime", name: "Agent Runtime", host: "runtime.veklom.com", url: "https://runtime.veklom.com/", repo: "veklom-agent-runtime", tier: "Evaluated", primary: false, descEn: "Exact F-distribution anomaly gate, hash-chained audit logs, SSRF safety.", descFr: "Détection d’anomalies F-distribution, journal SHA-256 et protection SSRF." },
  { id: "modular", name: "Modular Factory", host: "modular.veklom.com", url: "https://modular.veklom.com/", repo: "modular-command-factory", tier: "Beta", primary: false, descEn: "Zero-copy seqlock telemetry runtime & SCITT/RFC 8785 receipts.", descFr: "Télémétrie seqlock zéro copie et reçus SCITT/RFC 8785." },
  { id: "gnode", name: "GNode", host: "gnode.veklom.com", url: "https://gnode.veklom.com/", repo: "veklom-gnode", tier: "Beta", primary: false, descEn: "Real-time 3D spatial mesh routing arena (Luminode).", descFr: "Arène de routage maillé spatial 3D en temps réel (Luminode)." },
  { id: "sentinel", name: "V-Chip Sentinel", host: "sentinel.veklom.com", url: "https://sentinel.veklom.com/", repo: "v-chip-sentinel", tier: "Beta", primary: false, descEn: "Hardware-calibrated entropy & sliding-window telemetry sentinel.", descFr: "Sentinelle d’entropie calibrée et fenêtre glissante haute cadence." },
  { id: "diode", name: "V-Diode OS", host: "diode.veklom.com", url: "https://diode.veklom.com/", repo: "vklm-diode-os", tier: "Evaluated", primary: false, descEn: "Unidirectional 1,460-byte air-gap egress gateway with dual-mode FEC.", descFr: "Passerelle unidirectionnelle 1 460 octets isolée avec correction FEC." },
  { id: "vekbot", name: "Vekbot", host: "vekbot.veklom.com", url: "https://vekbot.veklom.com/", repo: "vekbot", tier: "Beta", primary: false, descEn: "3D autonomous consequence cockpit and policy-gated actuation.", descFr: "Poste de pilotage 3D des conséquences autonomes et actionnement gouverné." },
  { id: "vekbot-zero", name: "Vekbot Zero", host: "vekbot-zero.veklom.com", url: "https://vekbot-zero.veklom.com/", repo: "vekbot-zero-by-veklom", tier: "Beta", primary: false, descEn: "Zero-trust fabric bridge for embodied and simulated robotics.", descFr: "Pont zéro-confiance pour robotique simulée et physique." },
  { id: "ops-showcase", name: "Ops Showcase", host: "ops-showcase.veklom.com", url: "https://ops-showcase.veklom.com/", repo: "veklom-ops-command", tier: "Beta", primary: false, descEn: "Public showcase of the VEKLOM multi-region fleet operations console.", descFr: "Vitrine publique de la console d’opérations multi-régions VEKLOM." },
  { id: "co2", name: "CO2 Router", host: "co2.veklom.com", url: "https://co2.veklom.com/", repo: "quantum-co2-router", tier: "Beta", primary: false, descEn: "Carbon-aware compute workload router across clean hydro grids.", descFr: "Routeur de charges de calcul sensibles à l’intensité carbone." },
  { id: "bench", name: "Frontier Cut Bench", host: "bench.veklom.com", url: "https://bench.veklom.com/", repo: "frontier-cut-bench", tier: "Beta", primary: false, descEn: "Reproducible kernel & quantization falsification benchmark suite.", descFr: "Banc de falsification reproductible pour noyaux et quantification." },
  { id: "knight", name: "Knight", host: "knight.veklom.com", url: "https://knight.veklom.com/", repo: "knight", tier: "Beta", primary: false, descEn: "3D adversarial boundary testing and policy stress-test harness.", descFr: "Banc de test adversarial 3D et mise à l’épreuve des politiques." },
  { id: "sovereign", name: "Sovereign", host: "sovereign.veklom.com", url: "https://sovereign.veklom.com/", repo: "veklom-sovereign", tier: "Beta", primary: false, descEn: "Sovereign workspace provisioning and customer-held key vault.", descFr: "Provisionnement d’espaces souverains et coffre à clés géré par le client." },
  { id: "console", name: "Operator Console", host: "console.veklom.com", url: "https://console.veklom.com/", repo: "operator-console-by-veklom", tier: "Beta", primary: false, descEn: "3D operator console for human-in-the-loop authority approvals.", descFr: "Console opérateur 3D pour approbations humaines dans la boucle." },
  { id: "daemon", name: "Veklomd Daemon", host: "daemon.veklom.com", url: "https://daemon.veklom.com/", repo: "veklomd", tier: "Open Core", primary: false, descEn: "Open-source Rust/Apache-2.0 local capability enforcement daemon.", descFr: "Démon local ouvert (Rust / Apache-2.0) d’application des capacités." },
  { id: "terminal", name: "VSwitch Terminal", host: "terminal.veklom.com", url: "https://terminal.veklom.com/", repo: "veklom-vswitch", tier: "Beta", primary: false, descEn: "VSwitch 0→1 permit terminal and Epoch E-Stop operator shell.", descFr: "Terminal de permis VSwitch 0→1 et console d’arrêt d’urgence Epoch." },
  { id: "standard", name: "VGS-004 Standard", host: "standard.veklom.com", url: "https://standard.veklom.com/", repo: "vgs-004-standard", tier: "Standard", primary: false, descEn: "VGS-004 Corporate Release Gate v1.0 schema and automated validator.", descFr: "Schéma VGS-004 Corporate Release Gate v1.0 et validateur automatisé." },
  { id: "reapex", name: "ReApex", host: "reapex.veklom.com", url: "https://reapex.veklom.com/", repo: "reapex", tier: "Beta", primary: false, descEn: "Abide & Apex-Judge verification specification and adjudication harness.", descFr: "Spécification de vérification Abide et banc d’arbitrage Apex-Judge." },
  { id: "geostats", name: "Subsurface Geostats", host: "geostats.veklom.com", url: "https://geostats.veklom.com/", repo: "subsurface-geostats", tier: "Beta", primary: false, descEn: "Deterministic subsurface geostatistics & spatial interpolation engine.", descFr: "Moteur déterministe de géostatistique souterraine et d’interpolation." },
  { id: "guardian", name: "Privacy Guardian", host: "guardian.veklom.com", url: "https://guardian.veklom.com/", repo: "privacy-guardian", tier: "Beta", primary: false, descEn: "Zero-leak PII inspection, Canadian identifier scrubber, and audit trail.", descFr: "Inspection sans fuite des renseignements personnels et journal d’audit." },
  { id: "perimeter", name: "Sovereign Perimeter", host: "perimeter.veklom.com", url: "https://perimeter.veklom.com/", repo: "veklom-sovereign-perimeter", tier: "Core", primary: false, descEn: "Full Sovereign Perimeter SPA with WAL replay and vault inspector.", descFr: "Application complète du périmètre souverain avec relecture WAL." },
  { id: "safety", name: "Safety Registry", host: "safety.veklom.com", url: "https://safety.veklom.com/", repo: "veklom-launch", tier: "Governance", primary: false, descEn: "Public Base Sepolia safety registry, E-Stop rules, and ethical slashing.", descFr: "Registre public de sécurité Base Sepolia, arrêt d’urgence et sanctions." },
  { id: "legal", name: "Legal & Compliance", host: "legal.veklom.com", url: "https://legal.veklom.com/", repo: "veklom-legal", tier: "Governance", primary: false, descEn: "CBCA #1846466-9 incorporation notices, Law 25, PIPEDA, and terms.", descFr: "Avis LCSA #1846466-9, conformité Loi 25, LPRPDE et conditions d’usage." },
  { id: "vgpu", name: "vGPU Edge Fabric", host: "vgpu.veklom.com", url: "https://vgpu.veklom.com/", repo: "vgpu-fabric-os", tier: "Edge API", primary: false, descEn: "Shared Cloudflare Edge O(1) entropy API, D1 meter, Stripe & x402 gateway.", descFr: "API Edge O(1) partagée, compteur D1 et passerelle Stripe & x402." },
]);

export const DICTIONARIES = {
  "en-CA": {
    locale: "en-CA",
    switchTo: "FR-CA",
    brandTagline: "INTELLIGENCE. ENGINEERED. VERIFIED.",
    nav: {
      hub: "Hub", skies: "Skies", box: "Box", dome: "Dome", triad: "Triad", activecore: "ActiveCore", kinetic3d: "Kinetic3D",
      allProducts: "All Products (29+)",
      allProductsTitle: "Complete VEKLOM Ecosystem Directory",
      allProductsSub: "Core flagships, security boundaries, spatial compute engines, and evaluated standards under CBCA #1846466-9.",
      close: "Close",
      readiness: "Readiness Matrix",
    },
    epistemic: {
      legend: "Discoverable ≠ Authorized ≠ Executed ≠ Verified",
      unknown: "Idle / Unmeasured",
      active: "Live / In Progress",
      present: "Present / HTTP 200 (Not Independently Verified)",
      verified: "Independently Verified",
      degraded: "Degraded / Waiting",
      failed: "Failed / Denied (HTTP 423)",
    },
    telemetry: {
      title: "Hybrid Cloud & Local Telemetry",
      cloudPlaneLabel: "CLOUD PLANE",
      cloudActive: "ACTIVE (CF EDGE)",
      cloudDegraded: "DEGRADED (EDGE FALLBACK)",
      edgePop: "Edge POP",
      chainLabel: "Base Sepolia (84532)",
      blockLabel: "Block",
      latencyLabel: "Edge RPC Latency",
      localHybridLabel: "LOCAL HYBRID",
      localStandby: "STANDBY (PROBE ON DEMAND)",
      localConnected: "ACTIVE (V-BRIDGE :47821)",
      localOffline: "OFFLINE (CLOUD EDGE MODE)",
      probeBtn: "Probe Local V-Bridge",
      refreshBtn: "Refresh Telemetry",
      probeNote: "On HTTPS origins, local 127.0.0.1:47821 is probed only on explicit click to keep page loads free of mixed-content errors.",
    },
    downloads: {
      title: "Public Download & Immediate Usage",
      sub: "Download the source, install via CLI/SDK, or pull the verified release directly. Zero gated sign-up required for local evaluation.",
      repoBtn: "GitHub Repository ↗",
      zipBtn: "Download ZIP Archive ↓",
      releaseBtn: "Releases ↗",
      copyBtn: "Copy",
      copiedBtn: "Copied ✓",
      cliLabel: "CLI / Install Command",
      quickstartLabel: "Quickstart Verification",
    },
    meter: {
      title: "Free-to-Paid Limit Switchover & Attack Immunity",
      sub: "Every visitor starts with 10,000 free governed actions/month on a scoped meter key. Blocked attacks incur $0.00 (HTTP 423), and metered overage is hard-capped at $49/mo.",
      freeQuotaLabel: "Free Monthly Allowance",
      usedLabel: "Governed Actions Used",
      blockedLabel: "Blocked Attacks ($0.00 Immunity)",
      capLabel: "Monthly Spend Auto-Cap",
      statusLabel: "Metering State",
      statusFree: "FREE ALLOWANCE ACTIVE",
      status402: "QUOTA EXHAUSTED — HTTP 402 PAYMENT-REQUIRED",
      statusUnlocked: "PAID ENTITLEMENT ACTIVE",
      runActionBtn: "Run Governed Action",
      testImmunityBtn: "Test Attack Immunity ($0.00 · HTTP 423)",
      testSwitchoverBtn: "Test Quota Switchover (10,001st Call → HTTP 402)",
      refreshBtn: "Sync Meter",
      meterKeyLabel: "Visitor Meter Key",
      lastResponseLabel: "Live Edge Response",
    },
    monetization: {
      title: "Sign Up & Join — Dual Card & x402 Monetization",
      sub: "No existing crypto wallet required. Subscribe by credit card via Stripe Checkout, or follow the 60-second Base USDC x402 onboarding rail below.",
      cardTabTitle: "Option A · Card / Fiat Checkout (No Crypto Required)",
      cardModeSandbox: "TEST MODE (Stripe Sandbox · acct_1UO8nXHsNxA3m5RY)",
      cardModeLive: "LIVE MODE (Stripe Production)",
      cardBtn: "Sign Up & Join (Card) →",
      cardOpening: "Creating Stripe Checkout Session...",
      cardErrorPrefix: "Checkout unavailable:",
      tiers: {
        free: { name: "Sovereign Free", price: "$0", period: "/ mo", desc: "10,000 free governed actions/mo · Local CLI & Edge telemetry · Attack Immunity ($0.00)" },
        creator: { name: "Creator / Pro", price: "$29", period: "USD / mo", desc: "100,000 governed actions/mo · Signed Ed25519 receipts · Priority Edge POP routing" },
        team: { name: "Pro Team", price: "$49", period: "USD / mo (Auto-Cap)", desc: "Hard $49/mo bill-shock cap · Multi-seat workspaces · Shared D1 metering & SIEM export" },
        enterprise: { name: "Enterprise Sovereign", price: "$2,500", period: "USD / mo", desc: "Dedicated Quebec/Canada boundary · Law 25 / OSFI E-23 compliance packs · Air-gapped V-Diode" },
      },
      x402Title: "Option B · New to x402? Join in 60s (Base USDC)",
      x402NetworkLabel: "Settlement Network",
      x402Sepolia: "Base Sepolia Testnet (eip155:84532 · Default)",
      x402Mainnet: "Base Mainnet (eip155:8453 · Opt-In Production)",
      x402TreasuryLabel: "Canonical Treasury",
      x402UsdcLabel: "USDC Contract",
      step1Title: "Step 1 · Get a Base Wallet",
      step1Body: "Create a passkey Base Smart Wallet in 15 seconds — no browser extension required.",
      step1Link1: "Coinbase Smart Wallet ↗",
      step1Link2: "Coinbase Wallet App ↗",
      connectWalletBtn: "Connect Browser Wallet",
      walletConnected: "Connected:",
      walletUnavailable: "No injected EVM wallet detected — use Coinbase Smart Wallet link above.",
      step2Title: "Step 2 · Get Base USDC",
      step2BodySepolia: "Claim free Base Sepolia testnet ETH & USDC from the official Coinbase CDP Faucet.",
      step2BodyMainnet: "Fund your Base Mainnet wallet with USDC via Coinbase Onramp or Base Bridge.",
      step2LinkSepolia: "Open Base Sepolia Faucet ↗",
      step2LinkMainnet: "Fund Base Mainnet USDC ↗",
      step3Title: "Step 3 · Pay & Verify Entitlement",
      step3Body: "Send USDC to 0x3a74772e925b54F7dAD7FD95c9Ba30825033f970 (veklom.base.eth) or paste your settlement tx hash to unlock your meter immediately.",
      txPlaceholder: "0x... settlement transaction hash or X-PAYMENT receipt",
      verifyBtn: "Verify & Unlock via x402",
      challengeBtn: "Fetch HTTP 402 Challenge",
      verifying: "Verifying on-chain settlement...",
    },
    footer: {
      legalEntity: "© 2026 Veklom Inc. (CBCA #1846466-9 · Ontario, Canada). All rights reserved.",
      legal: "Legal & Policies",
      safety: "Safety & Governance",
      readiness: "Readiness Matrix",
      partnerships: "partnerships@veklom.com",
      security: "security@veklom.com",
    },
  },
  "fr-CA": {
    locale: "fr-CA",
    switchTo: "EN-CA",
    brandTagline: "INTELLIGENCE. INGÉNIERIE. VÉRIFIÉE.",
    nav: {
      hub: "Portail", skies: "Skies", box: "Box", dome: "Dome", triad: "Triad", activecore: "ActiveCore", kinetic3d: "Kinetic3D",
      allProducts: "Tous les produits (29+)",
      allProductsTitle: "Répertoire complet de l’écosystème VEKLOM",
      allProductsSub: "Produits phares, frontières de sécurité, moteurs spatiaux et normes évaluées sous LCSA #1846466-9.",
      close: "Fermer",
      readiness: "Matrice de préparation",
    },
    epistemic: {
      legend: "Découvrable ≠ Autorisé ≠ Exécuté ≠ Vérifié",
      unknown: "Inactif / Non mesuré",
      active: "En direct / En cours",
      present: "Présent / HTTP 200 (Non vérifié indépendamment)",
      verified: "Vérifié indépendamment",
      degraded: "Dégradé / En attente",
      failed: "Échoué / Refusé (HTTP 423)",
    },
    telemetry: {
      title: "Télémétrie hybride infonuagique et locale",
      cloudPlaneLabel: "PLAN INFONUAGIQUE",
      cloudActive: "ACTIF (CF EDGE)",
      cloudDegraded: "DÉGRADÉ (REPLI EDGE)",
      edgePop: "Point d’accès Edge",
      chainLabel: "Base Sepolia (84532)",
      blockLabel: "Bloc",
      latencyLabel: "Latence RPC Edge",
      localHybridLabel: "HYBRIDE LOCAL",
      localStandby: "EN VEILLE (SONDAGE SUR DEMANDE)",
      localConnected: "ACTIF (V-BRIDGE :47821)",
      localOffline: "HORS LIGNE (MODE INFONUAGIQUE)",
      probeBtn: "Sonder V-Bridge local",
      refreshBtn: "Actualiser la télémétrie",
      probeNote: "En HTTPS, l’adresse locale 127.0.0.1:47821 est sondée uniquement sur clic explicite afin d’éviter toute erreur de contenu mixte dans la console.",
    },
    downloads: {
      title: "Téléchargement public et utilisation immédiate",
      sub: "Téléchargez les sources, installez via CLI/SDK ou récupérez la version publiée directement. Aucune inscription requise pour l’évaluation locale.",
      repoBtn: "Dépôt GitHub ↗",
      zipBtn: "Télécharger l’archive ZIP ↓",
      releaseBtn: "Versions publiées ↗",
      copyBtn: "Copier",
      copiedBtn: "Copié ✓",
      cliLabel: "Commande CLI / Installation",
      quickstartLabel: "Vérification de démarrage rapide",
    },
    meter: {
      title: "Basculement gratuit-à-payant et immunité aux attaques",
      sub: "Chaque visiteur reçoit 10 000 actions gouvernées gratuites/mois sur un compteur dédié. Les attaques bloquées coûtent 0,00 $ (HTTP 423) et le dépassement est plafonné automatiquement à 49 $/mois.",
      freeQuotaLabel: "Allocation mensuelle gratuite",
      usedLabel: "Actions gouvernées utilisées",
      blockedLabel: "Attaques bloquées (Immunité 0,00 $)",
      capLabel: "Plafond automatique mensuel",
      statusLabel: "État du compteur",
      statusFree: "ALLOCATION GRATUITE ACTIVE",
      status402: "QUOTA ATTEINT — HTTP 402 PAIEMENT REQUIS",
      statusUnlocked: "DROIT PAYANT ACTIF",
      runActionBtn: "Exécuter une action gouvernée",
      testImmunityBtn: "Tester l’immunité (0,00 $ · HTTP 423)",
      testSwitchoverBtn: "Tester le basculement (10 001e appel → HTTP 402)",
      refreshBtn: "Synchroniser le compteur",
      meterKeyLabel: "Clé de compteur visiteur",
      lastResponseLabel: "Réponse Edge en direct",
    },
    monetization: {
      title: "S’inscrire et adhérer — Paiement par carte et x402",
      sub: "Aucun portefeuille crypto requis. Abonnez-vous par carte bancaire via Stripe Checkout ou suivez le parcours x402 Base USDC en 60 secondes ci-dessous.",
      cardTabTitle: "Option A · Paiement par carte (Sans cryptomonnaie)",
      cardModeSandbox: "MODE TEST (Bac à sable Stripe · acct_1UO8nXHsNxA3m5RY)",
      cardModeLive: "MODE PRODUCTION (Stripe en direct)",
      cardBtn: "S’inscrire et adhérer (Carte) →",
      cardOpening: "Création de la session Stripe Checkout...",
      cardErrorPrefix: "Paiement indisponible :",
      tiers: {
        free: { name: "Souverain Gratuit", price: "0 $", period: "/ mois", desc: "10 000 actions gouvernées gratuites/mois · CLI local et télémétrie Edge · Immunité (0,00 $)" },
        creator: { name: "Créateur / Pro", price: "29 $", period: "USD / mois", desc: "100 000 actions gouvernées/mois · Reçus signés Ed25519 · Routage Edge prioritaire" },
        team: { name: "Équipe Pro", price: "49 $", period: "USD / mois (Plafond auto.)", desc: "Plafond automatique 49 $/mois anti-surprise · Espaces d’équipe · Journal d’audit et export SIEM" },
        enterprise: { name: "Entreprise Souveraine", price: "2 500 $", period: "USD / mois", desc: "Frontière Québec/Canada dédiée · Conformité Loi 25 / OSFI E-23 · Diode unidirectionnelle" },
      },
      x402Title: "Option B · Nouveau sur x402 ? Adhérez en 60 s (USDC sur Base)",
      x402NetworkLabel: "Réseau de règlement",
      x402Sepolia: "Réseau test Base Sepolia (eip155:84532 · Par défaut)",
      x402Mainnet: "Réseau principal Base Mainnet (eip155:8453 · Production)",
      x402TreasuryLabel: "Trésorerie canonique",
      x402UsdcLabel: "Contrat USDC",
      step1Title: "Étape 1 · Obtenir un portefeuille Base",
      step1Body: "Créez un portefeuille intelligent Base avec clé d’accès en 15 secondes — sans extension requise.",
      step1Link1: "Portefeuille intelligent Coinbase ↗",
      step1Link2: "Application Coinbase Wallet ↗",
      connectWalletBtn: "Connecter le portefeuille du navigateur",
      walletConnected: "Connecté :",
      walletUnavailable: "Aucun portefeuille EVM détecté — utilisez le lien Coinbase Smart Wallet ci-dessus.",
      step2Title: "Étape 2 · Obtenir des USDC sur Base",
      step2BodySepolia: "Réclamez gratuitement des ETH et USDC de test Base Sepolia via le robinet officiel Coinbase CDP.",
      step2BodyMainnet: "Approvisionnez votre portefeuille Base Mainnet en USDC via Coinbase Onramp ou Base Bridge.",
      step2LinkSepolia: "Ouvrir le robinet Base Sepolia ↗",
      step2LinkMainnet: "Approvisionner Base Mainnet USDC ↗",
      step3Title: "Étape 3 · Payer et activer l’accès",
      step3Body: "Envoyez des USDC vers 0x3a74772e925b54F7dAD7FD95c9Ba30825033f970 (veklom.base.eth) ou collez votre empreinte de transaction pour déverrouiller votre compteur.",
      txPlaceholder: "0x... hachage de transaction ou reçu X-PAYMENT",
      verifyBtn: "Vérifier et déverrouiller via x402",
      challengeBtn: "Obtenir le défi HTTP 402",
      verifying: "Vérification du règlement sur chaîne...",
    },
    footer: {
      legalEntity: "© 2026 Veklom Inc. (LCSA #1846466-9 · Ontario, Canada). Tous droits réservés.",
      legal: "Mentions légales et confidentialité",
      safety: "Sécurité et gouvernance",
      readiness: "Matrice de préparation",
      partnerships: "partnerships@veklom.com",
      security: "security@veklom.com",
    },
  },
};

const SVG_NS = "http://www.w3.org/2000/svg";
export const VAC_KINDS = Object.freeze(["discovery", "authority", "execution", "transport", "system"]);
export const VAC_CONDITIONS = Object.freeze(["unknown", "active", "present", "verified", "degraded", "failed"]);
export const VAC_LIVENESS = Object.freeze(["healthy", "waiting", "stalled", "disconnected"]);

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null) continue;
    if (k === "className") node.className = String(v);
    else if (k === "textContent") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, String(v));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}

export function buildHexVLogoSvg(size = 34) {
  const svg = svgEl("svg", { width: size, height: size, viewBox: "0 0 64 64", fill: "none", "aria-hidden": "true" });
  svg.append(
    svgEl("polygon", { points: "32,4.5 55.82,18.25 55.82,45.75 32,59.5 8.18,45.75 8.18,18.25", fill: "none", stroke: "#FFFFFF", "stroke-width": "4.4", "stroke-linejoin": "miter" }),
    svgEl("path", { d: "M 14,25 L 14,21.6 L 32,11.2 L 50,21.6 L 50,25", fill: "none", stroke: "#22D3EE", "stroke-width": "2.2" }),
    svgEl("path", { d: "M 14,29 L 14,42.4 L 23.4,47.82", fill: "none", stroke: "#22D3EE", "stroke-width": "2.2" }),
    svgEl("path", { d: "M 50,29 L 50,42.4 L 40.6,47.82", fill: "none", stroke: "#22D3EE", "stroke-width": "2.2" }),
    svgEl("path", { d: "M 18.6,23.79 L 25.3,23.79 L 32,35.4 L 38.7,23.79 L 45.4,23.79 L 32,47 Z", fill: "#FFFFFF" }),
  );
  return svg;
}

function buildCueGlyphSvg(kind, size = 20) {
  const svg = svgEl("svg", { class: "vac-glyph", width: size, height: size, viewBox: "0 0 48 48", "aria-hidden": "true" });
  if (kind === "discovery") {
    svg.append(
      svgEl("rect", { x: 6, y: 12, width: 36, height: 26, rx: 13, fill: "var(--vac-color)" }),
      svgEl("ellipse", { class: "vac-eye", cx: 18, cy: 25, rx: 3, ry: 4.5, fill: "#0B1219" }),
      svgEl("ellipse", { class: "vac-eye", cx: 30, cy: 25, rx: 3, ry: 4.5, fill: "#0B1219" }),
    );
  } else if (kind === "authority") {
    const g = svgEl("g", { class: "vac-hex" });
    g.append(
      svgEl("polygon", { points: "24,3 42,14 42,35 24,45 6,35 6,14", fill: "none", stroke: "var(--vac-present)", "stroke-width": 2 }),
      svgEl("path", { d: "M15,15 L24,34 L33,15", fill: "none", stroke: "var(--vac-color)", "stroke-width": 2.8, "stroke-linecap": "round", "stroke-linejoin": "round" }),
    );
    svg.append(g);
  } else if (kind === "execution") {
    svg.append(
      svgEl("circle", { class: "vac-ring", cx: 24, cy: 24, r: 9, fill: "none", stroke: "var(--vac-present)", "stroke-width": 1.6 }),
      svgEl("circle", { class: "vac-ring vac-ring-delay", cx: 24, cy: 24, r: 9, fill: "none", stroke: "var(--vac-present)", "stroke-width": 1.6 }),
      svgEl("circle", { cx: 24, cy: 24, r: 7, fill: "var(--vac-color)" }),
    );
  } else if (kind === "transport") {
    [7, 19, 31, 43].forEach((cx, i) => {
      svg.append(svgEl("circle", { class: i > 0 ? `vac-dot vac-dot-${i + 1}` : "vac-dot", cx, cy: 24, r: 4.2, fill: "var(--vac-color)" }));
    });
  } else {
    svg.append(
      svgEl("circle", { class: "vac-ring", cx: 24, cy: 24, r: 11, fill: "none", stroke: "var(--vac-present)", "stroke-width": 1.6 }),
      svgEl("circle", { class: "vac-ring vac-ring-delay", cx: 24, cy: 24, r: 11, fill: "none", stroke: "var(--vac-present)", "stroke-width": 1.6 }),
      svgEl("path", { d: "M15,17 L24,32 L33,17", fill: "none", stroke: "var(--vac-color)", "stroke-width": 2.8, "stroke-linecap": "round", "stroke-linejoin": "round" }),
    );
  }
  return svg;
}

export class VeklomActivityCue {
  constructor({ kind = "system", condition = "unknown", liveness = "healthy", showToken = true, label = "", surface = "dark", size = 20, container = null } = {}) {
    this.kind = VAC_KINDS.includes(kind) ? kind : "system";
    this.condition = VAC_CONDITIONS.includes(condition) ? condition : "unknown";
    this.liveness = VAC_LIVENESS.includes(liveness) ? liveness : "healthy";
    this.showToken = Boolean(showToken);
    this.label = label;
    this.surface = surface;
    this.el = el("span", { className: "vac-root", role: "status" });
    this.svg = buildCueGlyphSvg(this.kind, size);
    this.labelEl = el("span", { className: "vac-label" });
    this.tokenEl = el("span", { className: "vac-token" });
    this.el.append(this.svg, this.labelEl, this.tokenEl);
    if (container) container.append(this.el);
    this.syncDom();
  }
  setState({ condition, liveness, label, showToken, surface } = {}) {
    if (condition && VAC_CONDITIONS.includes(condition)) this.condition = condition;
    if (liveness && VAC_LIVENESS.includes(liveness)) this.liveness = liveness;
    if (label !== undefined) this.label = String(label);
    if (showToken !== undefined) this.showToken = Boolean(showToken);
    if (surface) this.surface = surface;
    this.syncDom();
    return this;
  }
  syncDom() {
    this.el.dataset.kind = this.kind;
    this.el.dataset.condition = this.condition;
    this.el.dataset.liveness = this.liveness;
    this.el.dataset.surface = this.surface;
    const token = `${this.kind.toUpperCase()}.${this.condition.toUpperCase()}`;
    this.tokenEl.textContent = token;
    this.tokenEl.style.display = this.showToken ? "" : "none";
    this.labelEl.textContent = this.label;
    this.labelEl.style.display = this.label ? "" : "none";
    this.el.setAttribute("aria-label", this.label ? `${token}: ${this.label}` : token);
  }
}

export function createVeklomActivityCue(options) {
  return new VeklomActivityCue(options);
}

// Locale state
let currentLocale = (() => {
  try {
    const saved = localStorage.getItem("veklom_locale");
    if (saved === "fr-CA" || saved === "en-CA") return saved;
  } catch { /* ignore */ }
  return "en-CA";
})();

export function getLocale() {
  return currentLocale;
}

export function t(path, locale = currentLocale) {
  const dict = DICTIONARIES[locale] || DICTIONARIES["en-CA"];
  return path.split(".").reduce((acc, part) => (acc && typeof acc === "object" ? acc[part] : undefined), dict) ?? path;
}

export function setLocale(nextLocale) {
  if (nextLocale !== "en-CA" && nextLocale !== "fr-CA") return currentLocale;
  currentLocale = nextLocale;
  try {
    localStorage.setItem("veklom_locale", nextLocale);
    document.documentElement.lang = nextLocale;
  } catch { /* ignore */ }
  window.dispatchEvent(new CustomEvent("veklom:langchange", { detail: { locale: nextLocale } }));
  return currentLocale;
}

export function getOrCreateMeterKey() {
  try {
    const existing = localStorage.getItem("veklom_meter_key");
    if (existing && existing.startsWith("vis_")) return existing;
    const fresh = "vis_" + (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2) + Date.now().toString(36));
    localStorage.setItem("veklom_meter_key", fresh);
    return fresh;
  } catch {
    return "vis_" + Date.now().toString(36);
  }
}

function getApiBase(opts = {}) {
  return (opts.apiBase || EDGE_API_BASE).replace(/\/+$/, "");
}

async function fetchJsonSafe(url, init = {}, timeoutMs = 6000) {
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    const res = await fetch(url, { ...init, signal: ctrl ? ctrl.signal : undefined });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
    return { ok: res.ok, status: res.status, headers: res.headers, data };
  } catch (err) {
    return { ok: false, status: 0, headers: null, data: { error: err?.message || "Network unreachable" } };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Shared Header + Switcher + Epistemic Legend
export function mountEcosystemHeader(containerOrSelector, config = {}) {
  const container = typeof containerOrSelector === "string" ? document.querySelector(containerOrSelector) : containerOrSelector;
  if (!container) return null;
  const activeId = config.activeProduct || "hub";
  const productLabel = config.productLabel || (ECOSYSTEM_PRODUCTS.find((p) => p.id === activeId)?.name ?? "Ecosystem");

  const headerCue = new VeklomActivityCue({ kind: "system", condition: "active", liveness: "healthy", showToken: true, label: "" });
  window.addEventListener("veklom:telemetrychange", (ev) => {
    const detail = ev.detail || {};
    headerCue.setState({
      condition: detail.edgeOk ? "verified" : detail.degraded ? "degraded" : "active",
      liveness: detail.edgeOk ? "healthy" : "waiting",
      label: detail.colo ? `${detail.colo}` : "",
    });
  });

  const drawerBackdrop = el("div", { className: "vk-drawer-backdrop vk-scope", hidden: "hidden" });
  const render = () => {
    const loc = getLocale();
    const d = DICTIONARIES[loc];
    container.innerHTML = "";
    container.classList.add("vk-scope");

    const primaryIds = ["hub", "skies", "box", "dome", "triad", "activecore", "kinetic3d"];
    const navLinks = primaryIds.map((id) => {
      const item = ECOSYSTEM_PRODUCTS.find((p) => p.id === id);
      return el("a", {
        href: item.url,
        className: `vk-nav-link${id === activeId ? " is-active" : ""}`,
        title: `${item.host}`,
      }, d.nav[id] || item.name);
    });

    const allBtn = el("button", {
      type: "button",
      className: "vk-nav-link",
      onClick: () => { drawerBackdrop.removeAttribute("hidden"); },
    }, `${d.nav.allProducts} ▾`);

    const langBtn = el("button", {
      type: "button",
      className: "vk-btn vk-mono",
      "data-vk-lang-toggle": "true",
      onClick: () => setLocale(loc === "en-CA" ? "fr-CA" : "en-CA"),
    }, d.switchTo);

    const header = el("header", { className: "vk-header" }, [
      el("div", { className: "vk-header-inner" }, [
        el("a", { className: "vk-brand", href: config.brandHref || "https://veklom.dev/" }, [
          buildHexVLogoSvg(34),
          el("div", {}, [
            el("div", { className: "vk-brand-word" }, `VEKLOM · ${productLabel.toUpperCase()}`),
            el("div", { className: "vk-brand-sub" }, d.brandTagline),
          ]),
        ]),
        el("nav", { className: "vk-nav", "aria-label": "VEKLOM Ecosystem" }, [...navLinks, allBtn]),
        el("div", { className: "vk-header-actions" }, [
          headerCue.el,
          langBtn,
          config.primaryCtaHref
            ? el("a", { className: "vk-btn vk-btn-primary", href: config.primaryCtaHref }, config.primaryCtaLabel || (loc === "fr-CA" ? "Démarrer" : "Get Started"))
            : null,
        ]),
      ]),
      el("div", { className: "vk-epistemic-bar" }, [
        el("div", { className: "vk-epistemic-inner" }, [
          el("span", { className: "vk-epistemic-legend" }, d.epistemic.legend),
          el("div", { className: "vk-epistemic-pills" }, [
            el("span", { className: "vk-pill" }, [el("span", { className: "vk-dot", style: "background:#22D3EE" }), d.epistemic.active]),
            el("span", { className: "vk-pill" }, [el("span", { className: "vk-dot", style: "background:#B7C4D6" }), d.epistemic.present]),
            el("span", { className: "vk-pill" }, [el("span", { className: "vk-dot", style: "background:#10B981" }), d.epistemic.verified]),
            el("span", { className: "vk-pill" }, [el("span", { className: "vk-dot", style: "background:#EF4444" }), d.epistemic.failed]),
          ]),
        ]),
      ]),
    ]);

    // Populate Drawer
    drawerBackdrop.innerHTML = "";
    drawerBackdrop.append(
      el("div", { className: "vk-drawer", role: "dialog", "aria-modal": "true" }, [
        el("div", { className: "vk-drawer-head" }, [
          el("div", {}, [
            el("div", { className: "vk-kicker" }, "VEKLOM ECOSYSTEM · 32 PROPERTIES"),
            el("h3", { style: "font-size:20px;margin-bottom:4px;" }, d.nav.allProductsTitle),
            el("p", { style: "font-size:13px;color:var(--vk-muted);" }, d.nav.allProductsSub),
          ]),
          el("div", { style: "display:flex;gap:8px;" }, [
            el("a", { className: "vk-btn vk-btn-primary", href: "https://veklom.dev/#readiness" }, d.nav.readiness),
            el("button", { type: "button", className: "vk-btn", onClick: () => drawerBackdrop.setAttribute("hidden", "hidden") }, d.nav.close),
          ]),
        ]),
        el("div", { className: "vk-drawer-grid" }, ECOSYSTEM_PRODUCTS.map((p) =>
          el("a", { className: "vk-product-tile", href: p.url }, [
            el("div", { className: "vk-product-tile-top" }, [
              el("span", {}, p.name),
              el("span", { className: "vk-product-tier" }, p.tier),
            ]),
            el("div", { className: "vk-product-host" }, p.host),
            el("div", { className: "vk-product-desc" }, loc === "fr-CA" ? p.descFr : p.descEn),
          ])
        )),
      ])
    );
    drawerBackdrop.onclick = (e) => {
      if (e.target === drawerBackdrop) drawerBackdrop.setAttribute("hidden", "hidden");
    };

    container.append(header, drawerBackdrop);
  };

  render();
  window.addEventListener("veklom:langchange", render);
  return { destroy: () => window.removeEventListener("veklom:langchange", render) };
}

// Hybrid Cloud & Local Telemetry Strip
export function mountTelemetryStrip(containerOrSelector, config = {}) {
  const container = typeof containerOrSelector === "string" ? document.querySelector(containerOrSelector) : containerOrSelector;
  if (!container) return null;
  const apiBase = getApiBase(config);
  const cue = new VeklomActivityCue({ kind: "transport", condition: "active", liveness: "healthy", showToken: true });

  const state = {
    cloudStatus: "checking",
    colo: "—",
    blockNumber: "—",
    rpcLatencyMs: "—",
    localStatus: "standby",
    localDetail: "",
  };

  async function refreshCloudTelemetry() {
    cue.setState({ condition: "active", liveness: "healthy" });
    const t0 = performance.now();
    // Primary: /api/telemetry (M1); fallback gracefully to /healthz + /api/chain/status if /api/telemetry is not yet deployed
    const res = await fetchJsonSafe(`${apiBase}/api/telemetry`);
    const elapsed = Math.round(performance.now() - t0);
    if (res.ok && res.data) {
      state.cloudStatus = "active";
      state.colo = res.data.colo || res.data.edge?.colo || "CF-EDGE";
      state.blockNumber = res.data.baseSepolia?.latestBlock ?? res.data.latestBlock ?? res.data.chain?.latestBlock ?? "84532";
      const rpcMs = res.data.baseSepolia?.rpcLatencyMs ?? res.data.rpcLatencyMs ?? elapsed;
      state.rpcLatencyMs = `${rpcMs} ms`;
      cue.setState({ condition: "verified", liveness: "healthy" });
      window.dispatchEvent(new CustomEvent("veklom:telemetrychange", { detail: { edgeOk: true, colo: state.colo } }));
    } else {
      const hz = await fetchJsonSafe(`${apiBase}/healthz`);
      const ch = await fetchJsonSafe(`${apiBase}/api/chain/status`);
      const fallbackElapsed = Math.round(performance.now() - t0);
      if (hz.ok) {
        state.cloudStatus = "active";
        state.colo = hz.data?.colo || "CF-EDGE";
        state.blockNumber = ch.ok && ch.data?.latestBlock ? ch.data.latestBlock : "84532";
        state.rpcLatencyMs = `${fallbackElapsed} ms`;
        cue.setState({ condition: "present", liveness: "healthy" });
        window.dispatchEvent(new CustomEvent("veklom:telemetrychange", { detail: { edgeOk: true, colo: state.colo } }));
      } else {
        state.cloudStatus = "degraded";
        state.rpcLatencyMs = `${fallbackElapsed} ms`;
        cue.setState({ condition: "degraded", liveness: "waiting" });
        window.dispatchEvent(new CustomEvent("veklom:telemetrychange", { detail: { edgeOk: false, degraded: true } }));
      }
    }
    render();
  }

  async function probeLocalBridge() {
    state.localStatus = "probing";
    render();
    const res = await fetchJsonSafe(LOCAL_VBRIDGE_URL, {}, 1500);
    if (res.ok && res.data?.ok) {
      state.localStatus = "connected";
      state.localDetail = res.data.name || "veklom-bridge";
    } else {
      state.localStatus = "offline";
      state.localDetail = "";
    }
    render();
  }

  const render = () => {
    const d = DICTIONARIES[getLocale()].telemetry;
    container.innerHTML = "";
    container.classList.add("vk-scope");

    const localBadgeText =
      state.localStatus === "connected"
        ? `${d.localConnected}${state.localDetail ? ` (${state.localDetail})` : ""}`
        : state.localStatus === "offline"
          ? d.localOffline
          : d.localStandby;

    const strip = el("div", { className: "vk-telemetry-strip" }, [
      el("div", { className: "vk-container" }, [
        el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;" }, [
          el("div", { style: "display:flex;align-items:center;gap:12px;flex-wrap:wrap;" }, [
            el("span", { className: "vk-kicker", style: "margin:0;" }, d.title),
            cue.el,
          ]),
          el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" }, [
            el("button", { type: "button", className: "vk-btn", onClick: probeLocalBridge }, d.probeBtn),
            el("button", { type: "button", className: "vk-btn", onClick: refreshCloudTelemetry }, d.refreshBtn),
          ]),
        ]),
        el("div", { className: "vk-telemetry-grid" }, [
          el("div", { className: "vk-stat-box" }, [
            el("div", { className: "vk-stat-label" }, d.cloudPlaneLabel),
            el("div", { className: "vk-stat-val", style: `color:${state.cloudStatus === "active" ? "var(--vk-verified)" : "var(--vk-warn)"}` }, state.cloudStatus === "active" ? d.cloudActive : d.cloudDegraded),
          ]),
          el("div", { className: "vk-stat-box" }, [
            el("div", { className: "vk-stat-label" }, d.edgePop),
            el("div", { className: "vk-stat-val" }, String(state.colo)),
          ]),
          el("div", { className: "vk-stat-box" }, [
            el("div", { className: "vk-stat-label" }, `${d.chainLabel} · ${d.blockLabel}`),
            el("div", { className: "vk-stat-val" }, String(state.blockNumber)),
          ]),
          el("div", { className: "vk-stat-box" }, [
            el("div", { className: "vk-stat-label" }, d.latencyLabel),
            el("div", { className: "vk-stat-val" }, String(state.rpcLatencyMs)),
          ]),
          el("div", { className: "vk-stat-box" }, [
            el("div", { className: "vk-stat-label" }, d.localHybridLabel),
            el("div", { className: "vk-stat-val", style: `font-size:13px;color:${state.localStatus === "connected" ? "var(--vk-verified)" : "var(--vk-present)"}` }, localBadgeText),
          ]),
        ]),
        el("div", { className: "vk-note" }, d.probeNote),
      ]),
    ]);
    container.append(strip);
  };

  render();
  // Safe initial check: only auto-probe localhost when running on localhost; always query HTTPS edge telemetry
  if (typeof window !== "undefined") {
    void refreshCloudTelemetry();
    if (window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost") {
      void probeLocalBridge();
    }
  }
  window.addEventListener("veklom:langchange", render);
  return { refresh: refreshCloudTelemetry, probeLocal: probeLocalBridge };
}

// Public Download & Immediate Usage Rail
export function mountDownloadRail(containerOrSelector, config = {}) {
  const container = typeof containerOrSelector === "string" ? document.querySelector(containerOrSelector) : containerOrSelector;
  if (!container) return null;

  const repo = config.repo || "veklom-dev";
  const isPrivate = Boolean(config.isPrivateRepo);
  const repoUrl = config.repoUrl || `https://github.com/veklom-dev/${repo}`;
  const zipUrl = config.zipUrl || `https://github.com/veklom-dev/${repo}/archive/refs/heads/main.zip`;
  const releaseUrl = config.releaseUrl || `https://github.com/veklom-dev/${repo}/releases`;
  const cliCommand = config.cliCommand || `git clone ${repoUrl}.git`;
  const quickstartCmd = config.quickstartCmd || `npm install && npm run build`;

  function makeCopyRow(labelText, cmdText) {
    const btn = el("button", { type: "button", className: "vk-btn", style: "padding:4px 10px;font-size:11px;" }, DICTIONARIES[getLocale()].downloads.copyBtn);
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(cmdText);
        btn.textContent = DICTIONARIES[getLocale()].downloads.copiedBtn;
        setTimeout(() => { btn.textContent = DICTIONARIES[getLocale()].downloads.copyBtn; }, 1600);
      } catch { /* fallback ignored */ }
    });
    return el("div", { style: "margin-top:12px;" }, [
      el("div", { className: "vk-stat-label" }, labelText),
      el("div", { className: "vk-cmd-row" }, [el("code", {}, cmdText), btn]),
    ]);
  }

  const render = () => {
    const d = DICTIONARIES[getLocale()].downloads;
    container.innerHTML = "";
    container.classList.add("vk-scope");

    const section = el("section", { className: "vk-section", id: "downloads" }, [
      el("div", { className: "vk-container" }, [
        el("div", { className: "vk-section-head" }, [
          el("div", { className: "vk-kicker" }, "OPEN EVALUATION & DISTRIBUTION"),
          el("h2", {}, d.title),
          el("p", {}, d.sub),
        ]),
        el("div", { className: "vk-download-grid" }, [
          el("div", { className: "vk-card" }, [
            el("div", { className: "vk-kicker" }, config.packageName || repo),
            makeCopyRow(d.cliLabel, cliCommand),
            makeCopyRow(d.quickstartLabel, quickstartCmd),
          ]),
          el("div", { className: "vk-card", style: "display:flex;flex-direction:column;justify-content:space-between;gap:14px;" }, [
            el("div", {}, [
              el("div", { className: "vk-kicker" }, "DIRECT ARTIFACTS"),
              el("p", { style: "font-size:13px;color:var(--vk-ink-soft);" }, isPrivate
                ? "Public edge endpoints and CLI/SDK artifacts are available via vgpu.veklom.com and veklom-dev releases."
                : "Clone the repository, download the verified main branch ZIP archive, or pull tagged releases."),
            ]),
            el("div", { style: "display:flex;flex-wrap:wrap;gap:10px;" }, [
              !isPrivate ? el("a", { className: "vk-btn vk-btn-primary", href: zipUrl, target: "_blank", rel: "noopener" }, d.zipBtn) : null,
              !isPrivate ? el("a", { className: "vk-btn", href: repoUrl, target: "_blank", rel: "noopener" }, d.repoBtn) : null,
              !isPrivate ? el("a", { className: "vk-btn", href: releaseUrl, target: "_blank", rel: "noopener" }, d.releaseBtn) : null,
              isPrivate ? el("a", { className: "vk-btn vk-btn-primary", href: "https://vgpu.veklom.com/api/mcp/tools", target: "_blank", rel: "noopener" }, "MCP & Edge API ↗") : null,
            ]),
          ]),
        ]),
      ]),
    ]);
    container.append(section);
  };

  render();
  window.addEventListener("veklom:langchange", render);
  return { destroy: () => window.removeEventListener("veklom:langchange", render) };
}

// Visible Free-to-Paid Limit Switchover Widget
export function mountMeteringWidget(containerOrSelector, config = {}) {
  const container = typeof containerOrSelector === "string" ? document.querySelector(containerOrSelector) : containerOrSelector;
  if (!container) return null;
  const apiBase = getApiBase(config);
  const product = config.activeProduct || "hub";
  const meterKey = getOrCreateMeterKey();
  const cue = new VeklomActivityCue({ kind: "authority", condition: "present", liveness: "healthy", showToken: true });

  const state = {
    freeLimit: 10000,
    freeUsed: 0,
    paidUsed: 0,
    blockedCount: 0,
    billedUsd: "0.00",
    autoCapUsd: 49,
    entitlementActive: false,
    entitlementTier: null,
    http402Triggered: false,
    busy: false,
    lastStatus: null,
    lastResponse: "Click 'Run Governed Action' or 'Test Quota Switchover' to verify real D1 metering.",
  };

  function applyMeterPayload(data) {
    if (!data || typeof data !== "object") return;
    const m = data.meter || data;
    if (typeof m.freeUsed === "number") state.freeUsed = m.freeUsed;
    if (typeof m.used === "number") state.freeUsed = m.used;
    if (typeof m.freeLimit === "number") state.freeLimit = m.freeLimit;
    if (typeof m.paidUsed === "number") state.paidUsed = m.paidUsed;
    if (typeof m.blockedCount === "number") state.blockedCount = m.blockedCount;
    if (typeof m.billedUsd === "number") state.billedUsd = m.billedUsd.toFixed(2);
    else if (m.billedMicroUsdc !== undefined) state.billedUsd = (Number(m.billedMicroUsdc) / 1e6).toFixed(2);
    if (m.entitled !== undefined || m.entitlement || m.entitlementActive !== undefined) {
      state.entitlementActive = Boolean(m.entitled ?? m.entitlementActive ?? m.entitlement?.active ?? m.entitlement);
      state.entitlementTier = m.entitlement?.tier || m.tier || state.entitlementTier;
    }
    state.http402Triggered = Boolean(m.requiresPayment) || (state.freeUsed >= state.freeLimit && !state.entitlementActive);
  }

  async function syncMeter() {
    const res = await fetchJsonSafe(`${apiBase}/api/meter?meterKey=${encodeURIComponent(meterKey)}`);
    if (res.ok && res.data) {
      applyMeterPayload(res.data);
      cue.setState({ condition: state.entitlementActive ? "verified" : state.http402Triggered ? "degraded" : "present" });
    }
    render();
  }

  async function runGovernedAction() {
    state.busy = true;
    cue.setState({ condition: "active", liveness: "healthy" });
    render();
    const res = await fetchJsonSafe(`${apiBase}/api/demo/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ meterKey, product, action: "governed_ping", payload: `${product}::${Date.now()}` }),
    });
    state.busy = false;
    state.lastStatus = res.status;
    applyMeterPayload(res.data);
    if (res.status === 402) {
      state.http402Triggered = true;
      cue.setState({ condition: "degraded", liveness: "waiting" });
    } else if (res.ok) {
      cue.setState({ condition: "verified", liveness: "healthy" });
    } else {
      cue.setState({ condition: "failed", liveness: "healthy" });
    }
    state.lastResponse = `HTTP ${res.status}\n${JSON.stringify(res.data, null, 2)}`;
    window.dispatchEvent(new CustomEvent("veklom:meterchange", { detail: { ...state, meterKey } }));
    render();
  }

  async function testAttackImmunity() {
    state.busy = true;
    cue.setState({ condition: "active", liveness: "healthy" });
    render();
    const res = await fetchJsonSafe(`${apiBase}/api/demo/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ meterKey, product, action: "attack_probe", attackSimulation: true, payload: "DROP TABLE audit_ledger; --" }),
    });
    state.busy = false;
    state.lastStatus = res.status;
    applyMeterPayload(res.data);
    cue.setState({ condition: res.status === 423 ? "failed" : "present", liveness: "healthy" });
    state.lastResponse = `HTTP ${res.status} (Attack Immunity = $0.00)\n${JSON.stringify(res.data, null, 2)}`;
    render();
  }

  async function testQuotaSwitchover() {
    state.busy = true;
    cue.setState({ condition: "active", liveness: "healthy" });
    render();
    const adv = await fetchJsonSafe(`${apiBase}/api/meter/demo-advance`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ meterKey, targetUsed: 10000 }),
    });
    if (adv.ok && adv.data) applyMeterPayload(adv.data);
    // Execute 10,001st call to prove real HTTP 402 switchover
    const res = await fetchJsonSafe(`${apiBase}/api/demo/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ meterKey, product, action: "quota_switchover_10001", payload: "10001st-call" }),
    });
    state.busy = false;
    state.lastStatus = res.status;
    applyMeterPayload(res.data);
    if (res.status === 402) state.http402Triggered = true;
    cue.setState({ condition: res.status === 402 ? "degraded" : "verified", liveness: res.status === 402 ? "waiting" : "healthy" });
    state.lastResponse = `HTTP ${res.status} (10,001st Call Switchover)\n${JSON.stringify(res.data, null, 2)}`;
    window.dispatchEvent(new CustomEvent("veklom:meterchange", { detail: { ...state, meterKey } }));
    render();
  }

  const render = () => {
    const d = DICTIONARIES[getLocale()].meter;
    container.innerHTML = "";
    container.classList.add("vk-scope");
    const pct = Math.min(100, Math.round((state.freeUsed / Math.max(1, state.freeLimit)) * 100));
    const statusText = state.entitlementActive
      ? `${d.statusUnlocked}${state.entitlementTier ? ` (${state.entitlementTier})` : ""}`
      : state.http402Triggered
        ? d.status402
        : d.statusFree;
    const badgeClass = state.entitlementActive ? "vk-badge-verified" : state.http402Triggered ? "vk-badge-warn" : "vk-badge-cyan";

    const section = el("section", { className: "vk-section", id: "metering" }, [
      el("div", { className: "vk-container" }, [
        el("div", { className: "vk-section-head" }, [
          el("div", { className: "vk-kicker" }, "LIVE METERING & FAIL-CLOSED CONTAINMENT"),
          el("h2", {}, d.title),
          el("p", {}, d.sub),
        ]),
        el("div", { className: "vk-card" }, [
          el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px;" }, [
            el("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;" }, [
              cue.el,
              el("span", { className: `vk-badge ${badgeClass}` }, statusText),
            ]),
            el("span", { className: "vk-mono", style: "font-size:11px;color:var(--vk-muted);" }, `${d.meterKeyLabel}: ${meterKey.slice(0, 18)}…`),
          ]),
          el("div", { className: "vk-meter-grid" }, [
            el("div", { className: "vk-stat-box" }, [
              el("div", { className: "vk-stat-label" }, d.usedLabel),
              el("div", { className: "vk-stat-val" }, `${state.freeUsed.toLocaleString()} / ${state.freeLimit.toLocaleString()}`),
            ]),
            el("div", { className: "vk-stat-box" }, [
              el("div", { className: "vk-stat-label" }, d.blockedLabel),
              el("div", { className: "vk-stat-val", style: "color:var(--vk-verified);" }, `${state.blockedCount} · $0.00`),
            ]),
            el("div", { className: "vk-stat-box" }, [
              el("div", { className: "vk-stat-label" }, d.capLabel),
              el("div", { className: "vk-stat-val", style: "color:var(--vk-cyan);" }, `$${state.billedUsd} / $${state.autoCapUsd}.00`),
            ]),
          ]),
          el("div", { className: "vk-progress-track" }, [
            el("div", { className: `vk-progress-fill${state.http402Triggered ? " is-exhausted" : ""}`, style: `width:${pct}%` }),
          ]),
          el("div", { className: "vk-actions-row" }, [
            el("button", { type: "button", className: "vk-btn vk-btn-primary", disabled: state.busy ? "disabled" : null, onClick: runGovernedAction }, d.runActionBtn),
            el("button", { type: "button", className: "vk-btn vk-btn-danger", disabled: state.busy ? "disabled" : null, onClick: testAttackImmunity }, d.testImmunityBtn),
            el("button", { type: "button", className: "vk-btn vk-btn-warn", disabled: state.busy ? "disabled" : null, onClick: testQuotaSwitchover }, d.testSwitchoverBtn),
            el("button", { type: "button", className: "vk-btn", disabled: state.busy ? "disabled" : null, onClick: syncMeter }, d.refreshBtn),
          ]),
          el("div", { className: "vk-stat-label", style: "margin-bottom:6px;" }, d.lastResponseLabel),
          el("pre", { className: "vk-console" }, state.lastResponse),
        ]),
      ]),
    ]);
    container.append(section);
  };

  render();
  if (typeof window !== "undefined") {
    void syncMeter();
    window.addEventListener("veklom:entitlement", () => { void syncMeter(); });
  }
  window.addEventListener("veklom:langchange", render);
  return { sync: syncMeter };
}

// Dual Sign Up & Join Monetization Rail (Stripe Card + Guided 60s x402 Onboarding)
export function mountMonetizationRail(containerOrSelector, config = {}) {
  const container = typeof containerOrSelector === "string" ? document.querySelector(containerOrSelector) : containerOrSelector;
  if (!container) return null;
  const apiBase = getApiBase(config);
  const product = config.activeProduct || "hub";
  const meterKey = getOrCreateMeterKey();

  const state = {
    selectedTier: "team",
    network: CANONICAL_X402.defaultNetwork,
    stripeBusy: false,
    stripeMode: "sandbox",
    stripeStatus: "",
    walletAddress: null,
    walletNotice: "",
    txHash: "",
    x402Busy: false,
    x402Status: "",
  };

  async function startStripeCheckout() {
    state.stripeBusy = true;
    state.stripeStatus = DICTIONARIES[getLocale()].monetization.cardOpening;
    render();
    const res = await fetchJsonSafe(`${apiBase}/api/billing/checkout`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tier: state.selectedTier,
        meterKey,
        product,
        successUrl: window.location.href.split("#")[0],
        cancelUrl: window.location.href.split("#")[0],
      }),
    });
    state.stripeBusy = false;
    const checkoutUrl = res.data?.checkoutUrl || res.data?.url;
    if (res.ok && checkoutUrl) {
      state.stripeMode = res.data.livemode ? "live" : "sandbox";
      state.stripeStatus = `Checkout ready (${res.data.badge || state.stripeMode}) → ${checkoutUrl}`;
      render();
      window.open(checkoutUrl, "_blank", "noopener");
    } else {
      state.stripeStatus = `${DICTIONARIES[getLocale()].monetization.cardErrorPrefix} HTTP ${res.status} — ${res.data?.error || "Stripe configuration required on Edge Worker"}`;
      render();
    }
  }

  async function connectBrowserWallet() {
    const eth = typeof window !== "undefined" ? window.ethereum : null;
    if (!eth || typeof eth.request !== "function") {
      state.walletNotice = DICTIONARIES[getLocale()].monetization.walletUnavailable;
      render();
      return;
    }
    try {
      const accounts = await eth.request({ method: "eth_requestAccounts" });
      if (Array.isArray(accounts) && accounts[0]) {
        state.walletAddress = String(accounts[0]);
        state.walletNotice = "";
      }
    } catch (err) {
      state.walletNotice = err?.message || "Wallet connection cancelled.";
    }
    render();
  }

  async function fetchChallenge() {
    state.x402Busy = true;
    render();
    const res = await fetchJsonSafe(`${apiBase}/api/x402/challenge?network=${encodeURIComponent(state.network)}&meterKey=${encodeURIComponent(meterKey)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ network: state.network, meterKey, product }),
    });
    state.x402Busy = false;
    state.x402Status = `HTTP ${res.status}\n${JSON.stringify(res.data, null, 2)}`;
    render();
  }

  async function verifyX402() {
    if (!state.txHash.trim()) {
      state.x402Status = "Enter a Base transaction hash (0x...) or X-PAYMENT receipt first.";
      render();
      return;
    }
    state.x402Busy = true;
    state.x402Status = DICTIONARIES[getLocale()].monetization.verifying;
    render();
    const res = await fetchJsonSafe(`${apiBase}/api/x402/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        meterKey,
        network: state.network,
        txHash: state.txHash.trim(),
        paymentReceipt: state.txHash.trim(),
        product,
      }),
    });
    state.x402Busy = false;
    state.x402Status = `HTTP ${res.status}\n${JSON.stringify(res.data, null, 2)}`;
    if (res.ok) window.dispatchEvent(new CustomEvent("veklom:entitlement", { detail: res.data }));
    render();
  }

  const render = () => {
    const d = DICTIONARIES[getLocale()].monetization;
    const net = CANONICAL_X402.networks[state.network];
    container.innerHTML = "";
    container.classList.add("vk-scope");

    const tierKeys = ["free", "creator", "team", "enterprise"];
    const tierCards = tierKeys.map((k) => {
      const tier = d.tiers[k];
      return el("button", {
        type: "button",
        className: `vk-tier-card${state.selectedTier === k ? " is-selected" : ""}`,
        onClick: () => { state.selectedTier = k; render(); },
      }, [
        el("div", { style: "font-size:12px;font-weight:600;color:var(--vk-cyan);" }, tier.name),
        el("div", { className: "vk-tier-price" }, [tier.price, " ", el("span", { className: "vk-tier-period" }, tier.period)]),
        el("div", { className: "vk-tier-desc" }, tier.desc),
      ]);
    });

    const txInput = el("input", {
      type: "text",
      className: "vk-input",
      placeholder: d.txPlaceholder,
      value: state.txHash,
      onInput: (e) => { state.txHash = e.target.value; },
    });

    const section = el("section", { className: "vk-section", id: "join" }, [
      el("div", { className: "vk-container" }, [
        el("div", { className: "vk-section-head" }, [
          el("div", { className: "vk-kicker" }, "SIGN UP & JOIN · STRIPE + X402"),
          el("h2", {}, d.title),
          el("p", {}, d.sub),
        ]),
        el("div", { className: "vk-monetization-grid" }, [
          // Option A: Card / Stripe
          el("div", { className: "vk-card" }, [
            el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;" }, [
              el("h3", { style: "font-size:17px;" }, d.cardTabTitle),
              el("span", { className: `vk-badge ${state.stripeMode === "live" ? "vk-badge-verified" : "vk-badge-warn"}` }, state.stripeMode === "live" ? d.cardModeLive : d.cardModeSandbox),
            ]),
            el("div", { className: "vk-tier-list" }, tierCards),
            el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:center;" }, [
              el("button", { type: "button", className: "vk-btn vk-btn-primary", disabled: state.stripeBusy ? "disabled" : null, onClick: startStripeCheckout }, d.cardBtn),
            ]),
            state.stripeStatus ? el("pre", { className: "vk-console", style: "margin-top:12px;" }, state.stripeStatus) : null,
          ]),
          // Option B: Guided x402
          el("div", { className: "vk-card" }, [
            el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px;" }, [
              el("h3", { style: "font-size:17px;" }, d.x402Title),
              el("span", { className: `vk-badge ${state.network === "eip155:8453" ? "vk-badge-verified" : "vk-badge-cyan"}` }, net.id),
            ]),
            el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;" }, [
              el("button", {
                type: "button",
                className: `vk-btn${state.network === "eip155:84532" ? " vk-btn-primary" : ""}`,
                onClick: () => { state.network = "eip155:84532"; render(); },
              }, d.x402Sepolia),
              el("button", {
                type: "button",
                className: `vk-btn${state.network === "eip155:8453" ? " vk-btn-verified" : ""}`,
                onClick: () => { state.network = "eip155:8453"; render(); },
              }, d.x402Mainnet),
            ]),
            el("div", { className: "vk-mono", style: "font-size:11px;color:var(--vk-ink-soft);background:#070C11;border:1px solid var(--vk-border);border-radius:6px;padding:10px;" }, [
              el("div", {}, `${d.x402TreasuryLabel}: ${CANONICAL_X402.payTo} (${CANONICAL_X402.ens})`),
              el("div", { style: "margin-top:4px;" }, `${d.x402UsdcLabel}: ${net.usdc}`),
            ]),
            el("div", { className: "vk-step" }, [
              el("h4", {}, d.step1Title),
              el("p", {}, d.step1Body),
              el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" }, [
                el("a", { className: "vk-btn", href: "https://keys.coinbase.com", target: "_blank", rel: "noopener" }, d.step1Link1),
                el("a", { className: "vk-btn", href: "https://wallet.coinbase.com", target: "_blank", rel: "noopener" }, d.step1Link2),
                el("button", { type: "button", className: "vk-btn", onClick: connectBrowserWallet }, d.connectWalletBtn),
              ]),
              state.walletAddress ? el("div", { className: "vk-mono", style: "font-size:11px;color:var(--vk-verified);margin-top:6px;" }, `${d.walletConnected} ${state.walletAddress}`) : null,
              state.walletNotice ? el("div", { style: "font-size:11.5px;color:var(--vk-warn);margin-top:6px;" }, state.walletNotice) : null,
            ]),
            el("div", { className: "vk-step" }, [
              el("h4", {}, d.step2Title),
              el("p", {}, state.network === "eip155:84532" ? d.step2BodySepolia : d.step2BodyMainnet),
              el("a", { className: "vk-btn", href: net.faucetUrl, target: "_blank", rel: "noopener" }, state.network === "eip155:84532" ? d.step2LinkSepolia : d.step2LinkMainnet),
            ]),
            el("div", { className: "vk-step" }, [
              el("h4", {}, d.step3Title),
              el("p", {}, d.step3Body),
              txInput,
              el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;" }, [
                el("button", { type: "button", className: "vk-btn vk-btn-primary", disabled: state.x402Busy ? "disabled" : null, onClick: verifyX402 }, d.verifyBtn),
                el("button", { type: "button", className: "vk-btn", disabled: state.x402Busy ? "disabled" : null, onClick: fetchChallenge }, d.challengeBtn),
              ]),
              state.x402Status ? el("pre", { className: "vk-console", style: "margin-top:10px;" }, state.x402Status) : null,
            ]),
          ]),
        ]),
      ]),
    ]);
    container.append(section);
  };

  // Check if returning from Stripe Checkout with session_id
  if (typeof window !== "undefined") {
    const params = new URLSearchParams(window.location.search);
    const sid = params.get("checkout_session_id") || params.get("session_id");
    if (sid) {
      void fetchJsonSafe(`${apiBase}/api/billing/session-status?session_id=${encodeURIComponent(sid)}`).then((res) => {
        if (res.ok && res.data) {
          state.stripeStatus = `Stripe Session Verified:\n${JSON.stringify(res.data, null, 2)}`;
          window.dispatchEvent(new CustomEvent("veklom:entitlement", { detail: res.data }));
          render();
        }
      });
    }
  }

  render();
  window.addEventListener("veklom:langchange", render);
  return { destroy: () => window.removeEventListener("veklom:langchange", render) };
}

// Federal Incorporation Footer (CBCA #1846466-9)
export function mountEcosystemFooter(containerOrSelector) {
  const container = typeof containerOrSelector === "string" ? document.querySelector(containerOrSelector) : containerOrSelector;
  if (!container) return null;

  const render = () => {
    const d = DICTIONARIES[getLocale()].footer;
    container.innerHTML = "";
    container.classList.add("vk-scope");
    container.append(
      el("footer", { className: "vk-footer" }, [
        el("div", { className: "vk-container vk-footer-inner" }, [
          el("div", {}, d.legalEntity),
          el("div", { className: "vk-footer-links" }, [
            el("a", { href: "https://legal.veklom.com/" }, d.legal),
            el("a", { href: "https://safety.veklom.com/" }, d.safety),
            el("a", { href: "https://veklom.dev/#readiness" }, d.readiness),
            el("a", { href: "mailto:partnerships@veklom.com" }, d.partnerships),
            el("a", { href: "mailto:security@veklom.com" }, d.security),
          ]),
        ]),
      ])
    );
  };

  render();
  window.addEventListener("veklom:langchange", render);
  return { destroy: () => window.removeEventListener("veklom:langchange", render) };
}

// Unified One-Call Mount Helper
export function mountVeklomKit(config = {}) {
  const out = {};
  if (config.header) out.header = mountEcosystemHeader(config.header, config);
  if (config.telemetry) out.telemetry = mountTelemetryStrip(config.telemetry, config);
  if (config.downloads) out.downloads = mountDownloadRail(config.downloads, config);
  if (config.metering) out.metering = mountMeteringWidget(config.metering, config);
  if (config.monetization) out.monetization = mountMonetizationRail(config.monetization, config);
  if (config.footer) out.footer = mountEcosystemFooter(config.footer, config);
  return out;
}

export const VeklomKit = {
  EDGE_API_BASE,
  CANONICAL_X402,
  BASE_SEPOLIA_CONTRACTS,
  ECOSYSTEM_PRODUCTS,
  DICTIONARIES,
  VeklomActivityCue,
  createVeklomActivityCue,
  getLocale,
  setLocale,
  t,
  getOrCreateMeterKey,
  mountEcosystemHeader,
  mountTelemetryStrip,
  mountDownloadRail,
  mountMeteringWidget,
  mountMonetizationRail,
  mountEcosystemFooter,
  mountVeklomKit,
  mount(config) {
    return mountVeklomKit(config);
  },
};

if (typeof window !== "undefined") {
  window.VeklomKit = VeklomKit;
  const autoMount = () => {
    const nodes = document.querySelectorAll("[data-veklom-mount]");
    nodes.forEach((node) => {
      const kind = node.getAttribute("data-veklom-mount");
      const cfg = {
        activeProduct: node.getAttribute("data-product") || "hub",
        productLabel: node.getAttribute("data-product-label") || undefined,
        repo: node.getAttribute("data-repo") || undefined,
        cliCommand: node.getAttribute("data-cli") || undefined,
        quickstartCmd: node.getAttribute("data-quickstart") || undefined,
      };
      if (kind === "header") mountEcosystemHeader(node, cfg);
      else if (kind === "telemetry") mountTelemetryStrip(node, cfg);
      else if (kind === "downloads") mountDownloadRail(node, cfg);
      else if (kind === "metering") mountMeteringWidget(node, cfg);
      else if (kind === "monetization") mountMonetizationRail(node, cfg);
      else if (kind === "footer") mountEcosystemFooter(node, cfg);
    });
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", autoMount);
  else autoMount();
}
