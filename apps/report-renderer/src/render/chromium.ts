import type { BrowserContextOptions, Page } from 'playwright-core';
import type { RenderHeader } from './contract';
import { footerTemplate, headerTemplate } from './header-footer';

/**
 * Chromium flags of the renderer (design D1; the renderer's own copy, never shared with the
 * url-browser-worker). No name resolves, every proxied connection goes to the discard port of
 * loopback (also for loopback itself), no QUIC, no non-proxied WebRTC UDP, no background,
 * component, sync, domain-reliability, crash-report or ping traffic. Defence in depth only: every
 * request is aborted by the context router before it reaches the network stack.
 */
export const CHROMIUM_ARGS: readonly string[] = [
  '--host-resolver-rules=MAP * ~NOTFOUND',
  '--proxy-server=http://127.0.0.1:9',
  '--proxy-bypass-list=<-loopback>',
  '--disable-quic',
  '--disable-background-networking',
  '--disable-component-update',
  '--disable-sync',
  '--no-first-run',
  '--disable-dev-shm-usage',
  '--disable-domain-reliability',
  '--disable-breakpad',
  '--no-pings',
  '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
];

/** Environment of the Chromium process: nothing of the renderer's (no token). */
export function browserEnvironment(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  return {
    PATH: env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: '/tmp',
    TMPDIR: '/tmp',
    LANG: 'C.UTF-8',
  };
}

/** A4 at 96 dpi (CSS px). */
export const A4_VIEWPORT = { width: 794, height: 1123 } as const;

/** Browser context of every render (D1, normative): incognito, inert, deterministic. */
export const CONTEXT_OPTIONS: BrowserContextOptions = {
  javaScriptEnabled: false,
  acceptDownloads: false,
  serviceWorkers: 'block',
  permissions: [],
  bypassCSP: false,
  viewport: { ...A4_VIEWPORT },
  locale: 'en-US',
  timezoneId: 'UTC',
  colorScheme: 'light',
  reducedMotion: 'reduce',
};

export type PdfOptions = NonNullable<Parameters<Page['pdf']>[0]>;

/** `page.pdf` options (D1): A4, print backgrounds, header/footer, margins, tagged, no outline. */
export function pdfOptions(header: RenderHeader): PdfOptions {
  return {
    format: 'A4',
    printBackground: true,
    displayHeaderFooter: true,
    headerTemplate: headerTemplate(header),
    footerTemplate: footerTemplate(header),
    margin: { top: '18mm', bottom: '16mm', left: '12mm', right: '12mm' },
    preferCSSPageSize: false,
    tagged: true,
    outline: false,
  };
}
