import { createHash, timingSafeEqual } from 'node:crypto';
import type * as NodeCrypto from 'node:crypto';
import type { Logger } from '@email-gateway/logger';
import type { Browser } from 'playwright-core';
import { describe, expect, it, vi } from 'vitest';
import { BrowserPool, type RestartReason } from './browser-pool';
import { RENDER_CONTRACT, RENDER_ERRORS } from './contract';
import {
  type FakeBehaviour,
  type FakeBrowser,
  fakeLauncher,
  fakePdf,
} from './fake-playwright.test-support';
import { RenderController } from './render.controller';
import { RAW_BODY } from './body-reader';
import type { RenderJobInput, RenderJobOutput } from './render-job';
import type { RenderMetricsSink } from './render-metrics';
import { type RawBody, type RenderCall, type RenderConfig, RenderService } from './render.service';

vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof NodeCrypto>();
  return { ...actual, timingSafeEqual: vi.fn(actual.timingSafeEqual) };
});

const TOKEN = 'k'.repeat(48);
const HTML = '<!doctype html><html><body><h1>SECRET-REPORT-CONTENT</h1></body></html>';
const HEADER = {
  title: 'SECRET-TITLE Security report',
  period: 'SECRET-PERIOD 2026-11-25 00:00 – 2026-12-02 00:00 UTC',
  generated: 'SECRET-GENERATED 2026-12-02 09:00 UTC',
};

const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

function body(overrides: Record<string, unknown> = {}, html: Buffer | string = HTML): RawBody {
  const bytes = Buffer.isBuffer(html) ? html : Buffer.from(html);
  const json = {
    v: 1,
    htmlBase64: bytes.toString('base64'),
    sourceSha256: sha256(bytes),
    header: HEADER,
    ...overrides,
  };
  return { kind: 'bytes', bytes: Buffer.from(JSON.stringify(json)) };
}

function call(overrides: Partial<RenderCall> = {}): RenderCall {
  return {
    authorization: `Bearer ${TOKEN}`,
    contentType: 'application/json',
    requestId: 'req-1',
    body: body(),
    ...overrides,
  };
}

interface Harness {
  service: RenderService;
  pool: BrowserPool;
  browsers: FakeBrowser[];
  restarts: RestartReason[];
  outcomes: string[];
  blockedCounts: number[];
  logLines: unknown[][];
  logger: Logger;
  behaviour: FakeBehaviour;
}

async function harness(
  options: {
    config?: Partial<RenderConfig>;
    behaviour?: FakeBehaviour;
    job?: (browser: Browser, input: RenderJobInput) => Promise<RenderJobOutput>;
    launch?: boolean;
    maxRenders?: number;
  } = {},
): Promise<Harness> {
  const logLines: unknown[][] = [];
  const record =
    (level: string) =>
    (...args: unknown[]) => {
      logLines.push([level, ...args]);
    };
  const logger = {
    info: vi.fn(record('info')),
    warn: vi.fn(record('warn')),
    error: vi.fn(record('error')),
    debug: vi.fn(record('debug')),
    fatal: vi.fn(record('fatal')),
    trace: vi.fn(record('trace')),
    child: () => logger,
  } as unknown as Logger;
  const launcher = fakeLauncher({ sandbox: true });
  const behaviour: FakeBehaviour = options.behaviour ?? {};
  const restarts: RestartReason[] = [];
  const pool = new BrowserPool({
    maxRendersPerBrowser: options.maxRenders ?? 100,
    logger,
    onRestart: (r) => restarts.push(r),
    launch: async (o) => {
      const browser = await launcher.launch(o);
      (browser as unknown as FakeBrowser).behaviour = behaviour;
      return browser;
    },
  });
  if (options.launch !== false) await pool.launch();
  const outcomes: string[] = [];
  const blockedCounts: number[] = [];
  const metrics: RenderMetricsSink = {
    request: (outcome) => outcomes.push(outcome),
    blocked: (n) => blockedCounts.push(n),
    restart: () => undefined,
    admission: () => undefined,
  };
  const service = new RenderService({
    config: {
      REPORT_RENDER_TOKEN: TOKEN,
      REPORT_RENDER_CONCURRENCY: 2,
      REPORT_RENDER_QUEUE_MAX: 8,
      REPORT_RENDER_JOB_TIMEOUT_MS: 5000,
      REPORT_RENDER_MAX_HTML_BYTES: 65_536,
      REPORT_RENDER_MAX_PDF_BYTES: 1_048_576,
      REPORT_RENDER_MAX_PAGES: 5,
      ...options.config,
    },
    pool,
    logger,
    metrics,
    ...(options.job ? { job: options.job } : {}),
  });
  return {
    service,
    pool,
    browsers: launcher.browsers,
    restarts,
    outcomes,
    blockedCounts,
    logLines,
    logger,
    behaviour,
  };
}

const codeOf = async (h: Harness, c: RenderCall) => {
  const outcome = await h.service.render(c);
  return outcome.ok ? 'ok' : outcome.code;
};

describe('RenderService authentication', () => {
  it('refuses a missing, malformed or wrong token with render_unauthorized', async () => {
    const h = await harness();
    for (const authorization of [
      undefined,
      '',
      TOKEN,
      `Basic ${TOKEN}`,
      `Bearer ${TOKEN.slice(1)}`,
      `Bearer ${TOKEN}x`,
      `Bearer ${'j'.repeat(48)}`,
      `bearer ${TOKEN}`,
    ])
      expect(await codeOf(h, call({ authorization }))).toBe('render_unauthorized');
    expect(h.browsers[0]?.contexts).toHaveLength(0);
  });

  it('compares with crypto.timingSafeEqual on equal-length buffers', async () => {
    const spy = vi.mocked(timingSafeEqual);
    spy.mockClear();
    const h = await harness();
    expect(h.service.authorized(`Bearer ${'j'.repeat(48)}`)).toBe(false);
    expect(h.service.authorized(`Bearer short`)).toBe(false);
    expect(h.service.authorized(`Bearer ${TOKEN}`)).toBe(true);
    expect(spy).toHaveBeenCalledTimes(3);
    for (const [a, b] of spy.mock.calls) expect((a as Buffer).length).toBe((b as Buffer).length);
  });

  it('checks the token before anything else (no body parsing for strangers)', async () => {
    const h = await harness();
    expect(await codeOf(h, call({ authorization: undefined, body: { kind: 'too_large' } }))).toBe(
      'render_unauthorized',
    );
  });
});

describe('RenderService validation (§4.1)', () => {
  it('renders a valid request with the contract headers data', async () => {
    const h = await harness({
      behaviour: { extraRequests: [{ url: 'http://127.0.0.1:1/x', navigation: false }] },
    });
    const outcome = await h.service.render(call());
    expect(outcome).toEqual({
      ok: true,
      pdf: fakePdf(),
      pages: 2,
      blocked: 1,
      sourceSha256: sha256(HTML),
      chromium: '156.0.8078.4',
    });
    expect(h.outcomes).toEqual(['ok']);
    expect(h.blockedCounts).toEqual([1]);
    expect(RENDER_CONTRACT).toBe('report-render/1');
  });

  it.each<[string, Partial<RenderCall>]>([
    ['no body', { body: { kind: 'none' } }],
    ['not JSON', { body: { kind: 'bytes', bytes: Buffer.from('{"v":1,') } }],
    ['wrong content type', { contentType: 'text/plain' }],
    ['missing content type', { contentType: undefined }],
    ['unknown top-level key', { body: body({ extra: true }) }],
    ['unknown header key', { body: body({ header: { ...HEADER, logo: 'x' } }) }],
    ['missing header', { body: body({ header: undefined }) }],
    ['version 2', { body: body({ v: 2 }) }],
    ['upper-case sha', { body: body({ sourceSha256: sha256(HTML).toUpperCase() }) }],
    ['short sha', { body: body({ sourceSha256: 'ab' }) }],
    ['title over 200', { body: body({ header: { ...HEADER, title: 'x'.repeat(201) } }) }],
    ['generated over 64', { body: body({ header: { ...HEADER, generated: 'x'.repeat(65) } }) }],
    ['invalid base64 characters', { body: body({ htmlBase64: 'PGh0bWw+*A==' }) }],
    ['base64 without padding', { body: body({ htmlBase64: 'PGh0bWw' }) }],
    ['base64url alphabet', { body: body({ htmlBase64: '-_-_' }) }],
    ['empty document', { body: body({ htmlBase64: '' }) }],
  ])('refuses %s with render_invalid_request', async (_name, overrides) => {
    const h = await harness();
    expect(await codeOf(h, call(overrides))).toBe('render_invalid_request');
  });

  it('refuses invalid UTF-8 with render_invalid_request', async () => {
    const h = await harness();
    const bytes = Buffer.from([0x3c, 0x70, 0x3e, 0xc3, 0x28, 0xff]);
    expect(await codeOf(h, call({ body: body({}, bytes) }))).toBe('render_invalid_request');
  });

  it('refuses an over-limit body and a decoded document above the cap with render_html_too_large', async () => {
    const h = await harness();
    expect(await codeOf(h, call({ body: { kind: 'too_large' } }))).toBe('render_html_too_large');
    const big = `<p>${'a'.repeat(65_537)}</p>`;
    expect(await codeOf(h, call({ body: body({}, big) }))).toBe('render_html_too_large');
  });

  it('refuses a SHA-256 mismatch with render_source_mismatch', async () => {
    const h = await harness();
    expect(await codeOf(h, call({ body: body({ sourceSha256: sha256('other') }) }))).toBe(
      'render_source_mismatch',
    );
    expect(h.browsers[0]?.contexts).toHaveLength(0);
  });
});

describe('RenderService output checks', () => {
  it('fails render_failed when the output is not a PDF or has no page', async () => {
    const h1 = await harness({ behaviour: { pdf: Buffer.from('<html>not a pdf</html>') } });
    expect(await codeOf(h1, call())).toBe('render_failed');
    const h2 = await harness({ behaviour: { pdf: Buffer.from('%PDF-1.4\n%%EOF') } });
    expect(await codeOf(h2, call())).toBe('render_failed');
  });

  it('refuses a PDF above REPORT_RENDER_MAX_PDF_BYTES with render_pdf_too_large', async () => {
    const pdf = Buffer.concat([fakePdf(1), Buffer.alloc(1_048_577 - fakePdf(1).length + 1, 0x20)]);
    const h = await harness({ behaviour: { pdf } });
    expect(await codeOf(h, call())).toBe('render_pdf_too_large');
  });

  it('refuses more than REPORT_RENDER_MAX_PAGES pages with render_too_many_pages', async () => {
    const h = await harness({ behaviour: { pdf: fakePdf(6) } });
    expect(await codeOf(h, call())).toBe('render_too_many_pages');
    const ok = await harness({ behaviour: { pdf: fakePdf(5) } });
    expect(await codeOf(ok, call())).toBe('ok');
  });

  it('maps a Chromium error to render_failed and closes the context', async () => {
    const h = await harness({ behaviour: { gotoError: new Error('net::ERR_ABORTED secret') } });
    expect(await codeOf(h, call())).toBe('render_failed');
    expect(h.browsers[0]?.contexts[0]?.closed).toBe(true);
  });
});

describe('RenderService admission and browser', () => {
  it('answers render_not_ready before the first browser launch', async () => {
    const h = await harness({ launch: false });
    expect(await codeOf(h, call())).toBe('render_not_ready');
  });

  it('answers render_busy beyond concurrency + queue (FIFO), and serves the queued request', async () => {
    const gates: Array<() => void> = [];
    const order: number[] = [];
    let n = 0;
    const h = await harness({
      config: { REPORT_RENDER_CONCURRENCY: 1, REPORT_RENDER_QUEUE_MAX: 1 },
      job: () => {
        const id = (n += 1);
        order.push(id);
        return new Promise((resolve) => {
          gates.push(() => resolve({ pdf: fakePdf(1), blocked: 0 }));
        });
      },
    });
    const first = h.service.render(call());
    const second = h.service.render(call());
    const third = await h.service.render(call());
    expect(third).toEqual({ ok: false, code: 'render_busy' });
    await vi.waitFor(() => expect(gates).toHaveLength(1));
    gates[0]?.();
    await vi.waitFor(() => expect(gates).toHaveLength(2));
    gates[1]?.();
    expect((await first).ok).toBe(true);
    expect((await second).ok).toBe(true);
    expect(order).toEqual([1, 2]);
    expect(h.outcomes.sort()).toEqual(['ok', 'ok', 'render_busy']);
  });

  it('removes a queued caller that went away (aborted, no render)', async () => {
    let release!: () => void;
    let jobs = 0;
    const h = await harness({
      config: { REPORT_RENDER_CONCURRENCY: 1, REPORT_RENDER_QUEUE_MAX: 1 },
      job: () => {
        jobs += 1;
        return new Promise((resolve) => {
          release = () => resolve({ pdf: fakePdf(1), blocked: 0 });
        });
      },
    });
    const first = h.service.render(call());
    const abort = new AbortController();
    const queued = h.service.render(call({ signal: abort.signal }));
    abort.abort();
    expect(await queued).toEqual({ ok: false, code: 'aborted' });
    await vi.waitFor(() => expect(jobs).toBe(1));
    release();
    await first;
    expect(jobs).toBe(1);
    // The slot is free again.
    const again = h.service.render(call());
    await vi.waitFor(() => expect(jobs).toBe(2));
    release();
    expect((await again).ok).toBe(true);
  });

  it('answers render_timeout at the deadline and restarts the browser before the next render', async () => {
    const h = await harness({
      config: { REPORT_RENDER_JOB_TIMEOUT_MS: 50 },
      behaviour: { hangPdf: true },
    });
    expect(await codeOf(h, call())).toBe('render_timeout');
    expect(h.browsers[0]?.contexts[0]?.closed).toBe(true);
    h.behaviour.hangPdf = false;
    expect(await codeOf(h, call())).toBe('ok');
    expect(h.restarts).toEqual(['timeout']);
    expect(h.browsers).toHaveLength(2);
    expect(h.browsers[0]?.closed).toBe(true);
  });

  it('restarts after N renders and after a disconnect', async () => {
    const h = await harness({ maxRenders: 2 });
    for (let i = 0; i < 3; i += 1) expect(await codeOf(h, call())).toBe('ok');
    expect(h.restarts).toEqual(['max_renders']);
    h.browsers[1]?.crash();
    expect(await codeOf(h, call())).toBe('ok');
    expect(h.restarts).toEqual(['max_renders', 'crash']);
    expect(h.browsers).toHaveLength(3);
  });
});

describe('RenderService logging (I33)', () => {
  it('never logs the document, the header values, the token or the PDF bytes', async () => {
    const h = await harness({ config: { REPORT_RENDER_MAX_PAGES: 1 } });
    await h.service.render(call());
    await h.service.render(call({ authorization: 'Bearer wrong' }));
    await h.service.render(call({ body: body({ sourceSha256: sha256('x') }) }));
    await h.service.render(call({ body: body({ header: { ...HEADER, extra: 'SECRET-EXTRA' } }) }));
    const bad = await harness({ behaviour: { gotoError: new Error('SECRET-REPORT-CONTENT') } });
    await bad.service.render(call());
    const text = JSON.stringify([...h.logLines, ...bad.logLines]);
    expect(h.logLines.length).toBeGreaterThan(0);
    for (const secret of [
      'SECRET-REPORT-CONTENT',
      'SECRET-TITLE',
      'SECRET-PERIOD',
      'SECRET-GENERATED',
      'SECRET-EXTRA',
      TOKEN,
      Buffer.from(HTML).toString('base64'),
      '%PDF',
    ])
      expect(text).not.toContain(secret);
    const finished = h.logLines.filter((l) => l[2] === 'report render finished');
    expect(finished[0]?.[1]).toMatchObject({
      requestId: 'req-1',
      outcome: 'render_too_many_pages',
      htmlBytes: Buffer.byteLength(HTML),
      pages: 2,
      blocked: 0,
    });
    expect(Object.keys(finished[0]?.[1] as object).sort()).toEqual([
      'blocked',
      'browserRestarts',
      'durationMs',
      'htmlBytes',
      'outcome',
      'pages',
      'pdfBytes',
      'requestId',
    ]);
  });

  it('drops a malformed x-request-id instead of logging it', async () => {
    const h = await harness();
    await h.service.render(call({ requestId: 'bad id <script>' }));
    await h.service.render(call({ requestId: 'x'.repeat(129) }));
    const ids = h.logLines
      .filter((l) => l[2] === 'report render finished')
      .map((l) => (l[1] as { requestId: unknown }).requestId);
    expect(ids).toEqual([null, null]);
  });
});

describe('RenderController', () => {
  type Res = {
    statusCode: number;
    headers: Record<string, string>;
    body: unknown;
    headersSent: boolean;
    destroyed: boolean;
    writableFinished: boolean;
    status(code: number): Res;
    setHeader(k: string, v: string): void;
    json(b: unknown): void;
    end(b: Buffer): void;
    on(): void;
    destroy(): void;
  };
  const response = (): Res => {
    const res: Res = {
      statusCode: 200,
      headers: {},
      body: undefined,
      headersSent: false,
      destroyed: false,
      writableFinished: false,
      status(code) {
        res.statusCode = code;
        return res;
      },
      setHeader(k, v) {
        res.headers[k.toLowerCase()] = v;
      },
      json(b) {
        res.body = b;
      },
      end(b) {
        res.body = b;
      },
      on() {},
      destroy() {
        res.destroyed = true;
      },
    };
    return res;
  };
  const request = (raw: RawBody, headers: Record<string, string>) =>
    ({
      [RAW_BODY]: raw,
      header: (name: string) => headers[name.toLowerCase()],
    }) as never;

  it('answers 200 with the contract headers', async () => {
    const h = await harness();
    const res = response();
    await new RenderController(h.service).pdf(
      request(body(), {
        authorization: `Bearer ${TOKEN}`,
        'content-type': 'application/json',
      }),
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect(res.headers).toMatchObject({
      'content-type': 'application/pdf',
      'x-report-render-version': 'report-render/1',
      'x-report-render-pages': '2',
      'x-report-render-source-sha256': sha256(HTML),
      'x-report-render-blocked-requests': '0',
      'x-report-render-chromium': '156.0.8078.4',
      'cache-control': 'no-store',
    });
    expect(Buffer.isBuffer(res.body)).toBe(true);
  });

  it('answers errors as { code, message } with fixed messages and Retry-After on busy', async () => {
    const h = await harness();
    const res = response();
    await new RenderController(h.service).pdf(request(body(), {}), res as never);
    expect(res.statusCode).toBe(401);
    expect(res.body).toEqual({
      code: 'render_unauthorized',
      message: RENDER_ERRORS.render_unauthorized.message,
    });

    const busy = await harness({
      config: { REPORT_RENDER_CONCURRENCY: 1, REPORT_RENDER_QUEUE_MAX: 0 },
      job: () => new Promise(() => undefined),
    });
    void busy.service.render(call());
    const res2 = response();
    await new RenderController(busy.service).pdf(
      request(body(), { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' }),
      res2 as never,
    );
    expect(res2.statusCode).toBe(503);
    expect(res2.headers['retry-after']).toBe('5');
    expect(res2.body).toEqual({ code: 'render_busy', message: RENDER_ERRORS.render_busy.message });
  });

  it('maps every error code to its status', () => {
    expect(
      Object.fromEntries(Object.entries(RENDER_ERRORS).map(([code, e]) => [code, e.status])),
    ).toEqual({
      render_invalid_request: 400,
      render_unauthorized: 401,
      render_html_too_large: 413,
      render_pdf_too_large: 413,
      render_too_many_pages: 413,
      render_source_mismatch: 422,
      render_busy: 503,
      render_not_ready: 503,
      render_timeout: 504,
      render_failed: 500,
    });
  });
});
