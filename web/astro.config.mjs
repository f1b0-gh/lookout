import { defineConfig } from 'astro/config';
import { solidIntegration } from '@astrokjs/astro/solid';
import { generateHydrationScript } from '@solidjs/web';
import { createHash } from 'node:crypto';

// Astrok's renderer supplies Solid's bootstrap separately from Astro's bundled
// scripts. Register exactly those installed runtime bytes with Astro's CSP.
const bootstrap = /^<script>([\s\S]*?)<\/script>/.exec(generateHydrationScript());
if (!bootstrap) throw new Error('Unexpected Solid hydration bootstrap format');
const bootstrapHash = `sha256-${createHash('sha256').update(bootstrap[1]).digest('base64')}`;

export default defineConfig({
  output: 'static',
  // The workspace renders SQL as text. Avoid Shiki's inline styles under CSP.
  markdown: { syntaxHighlight: false },
  integrations: [solidIntegration()],
  security: { csp: {
    directives: ["default-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'self'"],
    scriptDirective: { hashes: [bootstrapHash] },
  } },
});
