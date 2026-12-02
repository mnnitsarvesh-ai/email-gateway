import type { Browser } from 'playwright-core';
import { describe, expect, it } from 'vitest';
import { A4_VIEWPORT } from './chromium';
import { DOCUMENT_URL } from './contract';
import {
  DOCUMENT,
  FakeBrowser,
  fakePdf,
  fakeRoute,
  type FakeRouteCall,
} from './fake-playwright.test-support';
import { documentRouter, RenderAbortedError, renderJob, RenderTimeoutError } from './render-job';

const header = { title: 'T', period: 'P', generated: 'G' };
const html = Buffer.from('<!doctype html><p>report</p>');

function run(browser: FakeBrowser, deadlineMs = 1000, signal?: AbortSignal) {
  return renderJob(browser as unknown as Browser, { html, header, deadlineMs, signal });
}

describe('documentRouter', () => {
  it('fulfils only the first navigation to the document URL and aborts everything else', async () => {
    const router = documentRouter(html);
    const calls: FakeRouteCall[] = [];
    const requests = [
      { url: 'http://127.0.0.1:8080/x.png', navigation: false },
      DOCUMENT,
      { url: 'https://example.test/style.css', navigation: false },
      { url: 'ws://127.0.0.1:9000/socket', navigation: false },
      { url: 'file:///etc/passwd', navigation: false },
      { url: DOCUMENT_URL, navigation: false },
      DOCUMENT,
      { url: 'http://127.0.0.1:8080/refresh', navigation: true },
      { url: 'https://report-render.invalid/report.html?x=1', navigation: true },
    ];
    for (const request of requests) await router.handler(fakeRoute(request, calls));
    expect(calls.filter((c) => c.action === 'fulfill')).toEqual([
      {
        ...DOCUMENT,
        action: 'fulfill',
        fulfil: { status: 200, contentType: 'text/html; charset=utf-8', body: html },
      },
    ]);
    expect(calls.map((c) => `${c.action}:${c.errorCode ?? ''}`)).toEqual([
      'abort:blockedbyclient',
      'fulfill:',
      'abort:blockedbyclient',
      'abort:blockedbyclient',
      'abort:blockedbyclient',
      'abort:blockedbyclient',
      // Navigations: 'aborted' keeps the document (blockedbyclient would commit an error page).
      'abort:aborted',
      'abort:aborted',
      'abort:aborted',
    ]);
    expect(router.blocked()).toBe(8);
  });
});

describe('renderJob', () => {
  it('uses the inert context options (D1) and the print/PDF sequence; closes the context', async () => {
    const browser = new FakeBrowser();
    browser.behaviour = {
      extraRequests: [
        { url: 'http://127.0.0.1:1/x', navigation: false },
        { url: 'https://cdn.example.test/f.woff2', navigation: false },
      ],
    };
    const out = await run(browser);
    expect(out.blocked).toBe(2);
    expect(out.pdf.equals(fakePdf())).toBe(true);
    const context = browser.contexts[0];
    expect(context?.options).toEqual({
      javaScriptEnabled: false,
      acceptDownloads: false,
      serviceWorkers: 'block',
      permissions: [],
      bypassCSP: false,
      viewport: A4_VIEWPORT,
      locale: 'en-US',
      timezoneId: 'UTC',
      colorScheme: 'light',
      reducedMotion: 'reduce',
    });
    const page = context?.pages[0];
    expect(page?.calls).toEqual([`goto:${DOCUMENT_URL}:load`, 'media:print', 'pdf']);
    expect(page?.pdfOptions).toMatchObject({ format: 'A4', tagged: true, outline: false });
    expect(context?.closed).toBe(true);
  });

  it('closes the context when navigation fails', async () => {
    const browser = new FakeBrowser();
    browser.behaviour = { gotoError: new Error('net::ERR_FAILED') };
    await expect(run(browser)).rejects.toThrow('net::ERR_FAILED');
    expect(browser.contexts[0]?.closed).toBe(true);
  });

  it('fails with RenderTimeoutError at the deadline and closes the context', async () => {
    const browser = new FakeBrowser();
    browser.behaviour = {
      hangPdf: true,
      extraRequests: [{ url: 'http://x.test/', navigation: false }],
    };
    const error = await run(browser, 50).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(RenderTimeoutError);
    expect((error as RenderTimeoutError).code).toBe('render_timeout');
    expect((error as RenderTimeoutError).blocked).toBe(1);
    expect(browser.contexts[0]?.closed).toBe(true);
  });

  it('ends with RenderAbortedError when the caller goes away', async () => {
    const browser = new FakeBrowser();
    browser.behaviour = { hangPdf: true };
    const abort = new AbortController();
    const pending = run(browser, 5000, abort.signal);
    setTimeout(() => abort.abort(), 20);
    await expect(pending).rejects.toBeInstanceOf(RenderAbortedError);
    expect(browser.contexts[0]?.closed).toBe(true);
  });
});
