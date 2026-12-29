# VEKLOM Canonical Ecosystem UI Kit — Integration Guide

## 1. Canonical File Paths
- ES Module (dependency-free): `C:\Users\veklom\.gemini\antigravity\scratch\veklom-dev-profile\hub\kit\veklom-ecosystem-kit.js`
- TypeScript declarations: `C:\Users\veklom\.gemini\antigravity\scratch\veklom-dev-profile\hub\kit\veklom-ecosystem-kit.d.ts`
- Stylesheet: `C:\Users\veklom\.gemini\antigravity\scratch\veklom-dev-profile\hub\kit\veklom-ecosystem-kit.css`
- Activity Cue CSS & React: `C:\Users\veklom\.gemini\antigravity\scratch\veklom-dev-profile\hub\kit\VeklomActivityCue.css` & `VeklomActivityCue.tsx`
- React Wrapper: `C:\Users\veklom\.gemini\antigravity\scratch\veklom-dev-profile\hub\kit\VeklomEcosystemKit.tsx`
- Locale Dictionaries: `C:\Users\veklom\.gemini\antigravity\scratch\veklom-dev-profile\hub\kit\i18n\en-CA.json` & `fr-CA.json`
- Hosted CDN URLs (once `veklom-hub` deploys to `veklom.dev`):
  - `https://veklom.dev/kit/veklom-ecosystem-kit.js`
  - `https://veklom.dev/kit/veklom-ecosystem-kit.css`

---

## 2. Option A: Static HTML / Cloudflare Worker / Vite Vanilla Integration

Include the CSS and mount via ES module (either local copy in `public/kit/` or `https://veklom.dev/kit/`):

```html
<link rel="stylesheet" href="https://veklom.dev/kit/veklom-ecosystem-kit.css" />

<div id="vk-header"></div>
<!-- Product Hero + Interactive Demo here -->
<div id="vk-telemetry"></div>
<div id="vk-downloads"></div>
<div id="vk-metering"></div>
<div id="vk-monetization"></div>
<div id="vk-footer"></div>

<script type="module">
  import { mountVeklomKit } from 'https://veklom.dev/kit/veklom-ecosystem-kit.js';

  mountVeklomKit({
    header: '#vk-header',
    telemetry: '#vk-telemetry',
    downloads: '#vk-downloads',
    metering: '#vk-metering',
    monetization: '#vk-monetization',
    footer: '#vk-footer',
    activeProduct: 'box',
    productLabel: 'Box',
    repo: 'agent-in-a-box',
    cliCommand: 'git clone https://github.com/veklom-dev/agent-in-a-box.git',
    quickstartCmd: 'npm install && npm run dev',
  });

  // Sync product-specific hero/demo copy on EN-CA / FR-CA toggle:
  window.addEventListener('veklom:langchange', (e) => {
    console.debug('Locale switched:', e.detail.locale);
  });
</script>
```

---

## 3. Option B: React / Vite App Integration

Copy `hub/kit/` into `src/kit/` (or import from your synced `src/kit/VeklomEcosystemKit`):

```tsx
import {
  VeklomEcosystemHeader,
  VeklomEcosystemSections,
  useVeklomLocale,
} from './kit/VeklomEcosystemKit';

export function LandingShell({ children }: { children: React.ReactNode }) {
  const [locale] = useVeklomLocale();
  return (
    <div className="min-h-screen bg-[#0B1219] text-white">
      <VeklomEcosystemHeader
        activeProduct="triad"
        productLabel="Triad"
        primaryCtaHref="#demo"
        primaryCtaLabel={locale === 'fr-CA' ? 'Essayer la démo' : 'Try Live Demo'}
      />
      {children}
      <VeklomEcosystemSections
        activeProduct="triad"
        repo="triad-by-veklom"
        cliCommand="git clone https://github.com/veklom-dev/triad-by-veklom.git"
        quickstartCmd="npm install && npm run build"
      />
    </div>
  );
}
```
