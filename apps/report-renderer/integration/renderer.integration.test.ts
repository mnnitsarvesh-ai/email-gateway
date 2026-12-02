import { type ChildProcess, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

/**
 * Integration suite of the report renderer (step AI-7b §8, WP1): the BUILT service
 * (`node dist/main.js`, built by `test:integration`) runs as a child process with ONLY its own
 * keys (scrubbed environment, random token, ephemeral port) and renders with the real Chromium
 * headless shell of playwright-core 1.64.1 from the host Playwright cache
 * (~/Library/Caches/ms-playwright or PLAYWRIGHT_BROWSERS_PATH). Synthetic data only, no internet.
 *
 *   pnpm --filter @email-gateway/report-renderer test:integration
 */

const APP = resolve(__dirname, '..');
const FIXTURE = join(__dirname, 'fixtures', 'assistant-report.html.fixture');
const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

interface Renderer {
  url: string;
  token: string;
  child: ChildProcess;
  output: () => string;
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((r) => server.close(() => r()));
  return port;
}

async function startRenderer(extra: Record<string, string> = {}): Promise<Renderer> {
  if (!existsSync(join(APP, 'dist', 'main.js')))
    throw new Error('dist/main.js missing: run the test:integration script (it builds first)');
  const port = await freePort();
  const token = randomBytes(32).toString('base64url');
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: process.env.HOME ?? '/tmp',
    NODE_ENV: 'test',
    APP_ENV: 'local',
    LOG_LEVEL: 'info',
    HTTP_HOST: '127.0.0.1',
    REPORT_RENDER_HTTP_PORT: String(port),
    REPORT_RENDER_TOKEN: token,
    ...extra,
  };
  if (process.env.PLAYWRIGHT_BROWSERS_PATH)
    env.PLAYWRIGHT_BROWSERS_PATH = process.env.PLAYWRIGHT_BROWSERS_PATH;
  const child = spawn(process.execPath, ['dist/main.js'], { cwd: APP, env });
  let output = '';
  child.stdout?.on('data', (d: Buffer) => (output += d.toString()));
  child.stderr?.on('data', (d: Buffer) => (output += d.toString()));
  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null)
      throw new Error(`renderer exited (${child.exitCode}):\n${output.slice(-4000)}`);
    try {
      const ready = await fetch(`${url}/health/ready`);
      if (ready.ok) return { url, token, child, output: () => output };
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  child.kill('SIGKILL');
  throw new Error(
    `renderer not ready within 45 s (is chromium_headless_shell of playwright-core 1.64.1 in the host Playwright cache?):\n${output.slice(-4000)}`,
  );
}

async function stop(r: Renderer | undefined): Promise<void> {
  if (!r || r.child.exitCode !== null) return;
  const exited = new Promise((resolve) => r.child.once('exit', resolve));
  r.child.kill('SIGTERM');
  await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 10_000))]);
  if (r.child.exitCode === null) r.child.kill('SIGKILL');
}

const HEADER = {
  title: 'Security report: Last 7 days',
  period: '2026-11-16 09:00 – 2026-11-23 09:00 UTC',
  generated: '2026-11-23 09:00 UTC',
};

function requestBody(html: Buffer, overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    v: 1,
    htmlBase64: html.toString('base64'),
    sourceSha256: sha256(html),
    header: HEADER,
    ...overrides,
  });
}

function render(r: Renderer, body: string, token = r.token): Promise<Response> {
  return fetch(`${r.url}/v1/render/pdf`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      'x-request-id': `it-${randomBytes(4).toString('hex')}`,
    },
    body,
  });
}

/** Whitespace-free text: pdfjs splits glyph runs at arbitrary points. */
const compact = (s: string) => s.replace(/\s+/g, '');

/** Text (per page, whitespace removed) and page count of a PDF through pdfjs (legacy Node build). */
async function pdfText(pdf: Buffer): Promise<{ pages: number; text: string[] }> {
  const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
  const doc = await pdfjs.getDocument({
    data: new Uint8Array(pdf),
    verbosity: 0,
    isEvalSupported: false,
    useSystemFonts: false,
  }).promise;
  const text: string[] = [];
  for (let n = 1; n <= doc.numPages; n += 1) {
    const content = await (await doc.getPage(n)).getTextContent();
    text.push(compact(content.items.map((item) => ('str' in item ? item.str : '')).join('')));
  }
  await doc.destroy();
  return { pages: doc.numPages, text };
}

describe('report-renderer (real Chromium)', () => {
  let renderer: Renderer | undefined;

  beforeAll(async () => {
    renderer = await startRenderer({ REPORT_RENDER_MAX_PAGES: '200' });
  });

  afterAll(async () => {
    await stop(renderer);
  });

  it('reports readiness with the Chromium sandbox mode', async () => {
    const res = await fetch(`${renderer!.url}/health/ready`);
    expect(res.status).toBe(200);
    const report = (await res.json()) as {
      checks: Array<{ name: string; details?: Record<string, unknown> }>;
    };
    const browser = report.checks.find((c) => c.name === 'browser');
    expect(typeof browser?.details?.chromiumSandbox).toBe('boolean');
    expect(String(browser?.details?.browserVersion)).toMatch(/^\d+\./);
  });

  it('(a) renders a real assistant report: header, "Page 1 of" footer, page counts agree', async () => {
    const html = readFileSync(FIXTURE);
    const res = await render(renderer!, requestBody(html));
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('application/pdf');
    expect(res.headers.get('x-report-render-version')).toBe('report-render/1');
    expect(res.headers.get('x-report-render-source-sha256')).toBe(sha256(html));
    expect(res.headers.get('x-report-render-chromium')).toMatch(/^\d+\.\d+/);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const pdf = Buffer.from(await res.arrayBuffer());
    expect(pdf.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    const pages = Number(res.headers.get('x-report-render-pages'));
    expect(pages).toBeGreaterThanOrEqual(1);
    const parsed = await pdfText(pdf);
    expect(parsed.pages).toBe(pages);
    // R2 verification: Chromium fills pageNumber/totalPages with JavaScript disabled.
    expect(parsed.text[0]).toContain(compact(`Page 1 of ${pages}`));
    expect(parsed.text[pages - 1]).toContain(compact(`Page ${pages} of ${pages}`));
    expect(parsed.text[0]).toContain(compact(HEADER.title));
    expect(parsed.text[0]).toContain(compact(HEADER.period));
    expect(parsed.text[0]).toContain(compact('Generated 2026-11-23 09:00 UTC'));
    // The report body itself (organization name of the fixture).
    expect(parsed.text.join('')).toContain(compact('Example Test Org'));
  });

  it('(b) a hostile document loads nothing, runs no script and prints the noscript text', async () => {
    let connections = 0;
    const listener: Server = createServer((_req, res) => res.end('x'));
    listener.on('connection', () => (connections += 1));
    await new Promise<void>((r) => listener.listen(0, '127.0.0.1', r));
    const port = (listener.address() as AddressInfo).port;
    const origin = `http://127.0.0.1:${port}`;
    try {
      const hostile = Buffer.from(
        `<!doctype html><html><head><meta charset="utf-8">` +
          `<meta http-equiv="refresh" content="0;url=${origin}/r">` +
          `<link rel="stylesheet" href="${origin}/s.css">` +
          `<style>body{background:url(${origin}/b)}</style></head><body>` +
          `<h1>Hostile fixture</h1>` +
          `<script>document.write('SCRIPT-MARKER')</script>` +
          `<noscript>NOSCRIPT-MARKER</noscript>` +
          `<img src="${origin}/x" alt="">` +
          `<iframe src="${origin}/f"></iframe>` +
          `</body></html>`,
      );
      const res = await render(renderer!, requestBody(hostile));
      expect(res.status).toBe(200);
      const pdf = Buffer.from(await res.arrayBuffer());
      const { text } = await pdfText(pdf);
      const all = text.join('');
      expect(all).toContain('Hostilefixture');
      expect(all).toContain('NOSCRIPT-MARKER');
      expect(all.replaceAll('NOSCRIPT-MARKER', '')).not.toContain('SCRIPT-MARKER');
      expect(Number(res.headers.get('x-report-render-blocked-requests'))).toBeGreaterThanOrEqual(1);
      // Give a late request (meta refresh, lazy image) time to arrive if one were allowed.
      await new Promise((r) => setTimeout(r, 1500));
      expect(connections).toBe(0);
    } finally {
      await new Promise<void>((r) => listener.close(() => r()));
    }
  });

  it('(c) refuses a 3 MiB document with 413 render_html_too_large', async () => {
    const big = Buffer.from(`<!doctype html><p>${'a'.repeat(3 * 1024 * 1024)}</p>`);
    const res = await render(renderer!, requestBody(big));
    expect(res.status).toBe(413);
    expect(await res.json()).toEqual({
      code: 'render_html_too_large',
      message: 'The document is too large.',
    });
  });

  it('(d) refuses a ~300-page document with 413 render_too_many_pages (max 200)', async () => {
    const rows = Array.from(
      { length: 15_000 },
      (_, i) => `<tr><td>row ${i}</td><td>alpha.example.test</td><td>${i * 7}</td></tr>`,
    ).join('');
    const html = Buffer.from(
      `<!doctype html><html><body><table><thead><tr><th>#</th><th>Domain</th><th>Count</th></tr></thead><tbody>${rows}</tbody></table></body></html>`,
    );
    const res = await render(renderer!, requestBody(html));
    expect(res.status).toBe(413);
    expect(((await res.json()) as { code: string }).code).toBe('render_too_many_pages');
  });

  it('(f) refuses a SHA-256 mismatch (422), a wrong token (401) and an unknown key (400)', async () => {
    const html = Buffer.from('<!doctype html><p>small</p>');
    const mismatch = await render(
      renderer!,
      requestBody(html, { sourceSha256: sha256(Buffer.from('other')) }),
    );
    expect(mismatch.status).toBe(422);
    expect(((await mismatch.json()) as { code: string }).code).toBe('render_source_mismatch');

    const wrong = await render(renderer!, requestBody(html), randomBytes(32).toString('base64url'));
    expect(wrong.status).toBe(401);
    expect(await wrong.json()).toEqual({
      code: 'render_unauthorized',
      message: 'Authentication is required.',
    });

    const unknown = await render(renderer!, requestBody(html, { extra: 1 }));
    expect(unknown.status).toBe(400);
    expect(((await unknown.json()) as { code: string }).code).toBe('render_invalid_request');
  });

  it('exposes the renderer metrics without organization labels', async () => {
    const text = await (await fetch(`${renderer!.url}/metrics`)).text();
    expect(text).toMatch(/report_render_requests_total\{[^}]*outcome="ok"/);
    expect(text).toContain('report_render_duration_seconds_bucket');
    expect(text).toContain('report_render_blocked_requests_total');
    expect(text).toContain('report_render_inflight');
    expect(text).toContain('report_render_queue_depth');
    expect(text).not.toMatch(/organization/);
  });

  it('never logs the document, the header text or the token', () => {
    const out = renderer!.output();
    expect(out).toContain('report render finished');
    for (const secret of [HEADER.title, 'NOSCRIPT-MARKER', 'Example Test Org', renderer!.token])
      expect(out).not.toContain(secret);
  });
});

describe('report-renderer admission (real Chromium)', () => {
  let renderer: Renderer | undefined;

  beforeAll(async () => {
    renderer = await startRenderer({
      REPORT_RENDER_CONCURRENCY: '1',
      REPORT_RENDER_QUEUE_MAX: '1',
    });
  });

  afterAll(async () => {
    await stop(renderer);
  });

  it('(e) concurrency 1 / queue 1: of 3 parallel requests exactly one is 503 render_busy', async () => {
    // A document that takes a moment to lay out and print, so the three overlap.
    const rows = Array.from({ length: 4000 }, (_, i) => `<tr><td>${i}</td><td>x</td></tr>`).join(
      '',
    );
    const html = Buffer.from(`<!doctype html><table>${rows}</table>`);
    const body = requestBody(html);
    const responses = await Promise.all([1, 2, 3].map(() => render(renderer!, body)));
    const statuses = responses.map((r) => r.status).sort();
    expect(statuses).toEqual([200, 200, 503]);
    const busy = responses.find((r) => r.status === 503)!;
    expect(busy.headers.get('retry-after')).toBe('5');
    expect(await busy.json()).toEqual({
      code: 'render_busy',
      message: 'The renderer is busy. Retry later.',
    });
  });
});

describe('report-renderer refuses forbidden configuration', () => {
  it('exits at start naming the key, never the value', async () => {
    const child = spawn(process.execPath, ['dist/main.js'], {
      cwd: APP,
      env: {
        PATH: process.env.PATH ?? '/usr/bin:/bin',
        REPORT_RENDER_TOKEN: randomBytes(32).toString('hex'),
        DATABASE_URL: 'mysql://it-user:it-secret-value@127.0.0.1:1/x',
      },
    });
    let output = '';
    child.stdout?.on('data', (d: Buffer) => (output += d.toString()));
    child.stderr?.on('data', (d: Buffer) => (output += d.toString()));
    const code = await new Promise<number | null>((r) => child.on('exit', r));
    expect(code).not.toBe(0);
    expect(output).toContain('DATABASE_URL: must not be set');
    expect(output).not.toContain('it-secret-value');
  });
});
