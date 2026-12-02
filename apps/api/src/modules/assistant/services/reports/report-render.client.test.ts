import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Logger } from '@nestjs/common';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { AssistantConfig } from '../../assistant.constants';
import { ReportRenderClient, reportPdfHeader, utcMinute } from './report-render.client';

/**
 * The api → renderer client of step AI-7b (D4, contract `report-render/1`, design §4.1) against a
 * loopback HTTP server: the request it sends, the response contract it accepts, the error
 * mapping, the size bound, the timeout and that no log line carries content or the token.
 */

const TOKEN = 'placeholder-render-token-0123456789abcdef';
const HTML = Buffer.from('<!doctype html><html><body><h1>Report MARKER-HTML</h1></body></html>');
const SHA = createHash('sha256').update(HTML).digest('hex');
const PDF = Buffer.from('%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n', 'latin1');
const HEADER = {
  title: 'Security report MARKER-TITLE',
  period: '2026-11-25 00:00 – 2026-12-02 00:00 UTC',
  generated: '2026-12-02 09:00 UTC',
};

type Handler = (req: IncomingMessage, body: Buffer, res: ServerResponse) => void;
let handler: Handler;
let server: Server;
let base: string;
const received: Array<{ headers: IncomingMessage['headers']; url: string; body: Buffer }> = [];

const ok =
  (patch: Record<string, string | null> = {}, body: Buffer = PDF): Handler =>
  (_req, _body, res) => {
    const headers: Record<string, string> = {
      'content-type': 'application/pdf',
      'x-report-render-version': 'report-render/1',
      'x-report-render-pages': '3',
      'x-report-render-source-sha256': SHA,
    };
    for (const [k, v] of Object.entries(patch)) {
      if (v === null) delete headers[k];
      else headers[k] = v;
    }
    res.writeHead(200, headers);
    res.end(body);
  };
const fail =
  (status: number, code: string, headers: Record<string, string> = {}): Handler =>
  (_req, _body, res) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify({ code, message: 'fixed' }));
  };

beforeAll(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      received.push({ headers: req.headers, url: req.url ?? '', body });
      handler(req, body, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});
afterEach(() => {
  received.length = 0;
  vi.restoreAllMocks();
});

function client(patch: Partial<AssistantConfig> = {}): ReportRenderClient {
  return new ReportRenderClient({
    REPORT_RENDER_URL: base,
    REPORT_RENDER_TOKEN: TOKEN,
    REPORT_RENDER_TIMEOUT_MS: 5000,
    ASSISTANT_REPORT_PDF_MAX_BYTES: 1_048_576,
    ...patch,
  } as AssistantConfig);
}
const request = { requestId: 'req-0193-abc', html: HTML, sourceSha256: SHA, header: HEADER };

const coded = async (
  promise: Promise<unknown>,
): Promise<{ status: number; code: string; retryAfter?: number }> => {
  try {
    await promise;
  } catch (error) {
    const e = error as { getStatus(): number; code: string; retryAfterSeconds?: number };
    return {
      status: e.getStatus(),
      code: e.code,
      ...(e.retryAfterSeconds !== undefined && { retryAfter: e.retryAfterSeconds }),
    };
  }
  throw new Error('expected a coded error');
};

/** Every log line written during `fn` (all levels), as JSON text. */
async function logged(fn: () => Promise<unknown>): Promise<string[]> {
  const lines: string[] = [];
  for (const level of ['log', 'warn', 'error'] as const) {
    vi.spyOn(Logger.prototype, level).mockImplementation(
      (message: unknown, ..._rest: unknown[]) => {
        lines.push(`${level}:${JSON.stringify(message)}`);
      },
    );
  }
  await fn().catch(() => undefined);
  return lines;
}

describe('report header texts (D4)', () => {
  it('formats the period and the generation time in UTC minutes', () => {
    expect(utcMinute(new Date('2026-12-02T09:00:59.999Z'))).toBe('2026-12-02 09:00');
    expect(
      reportPdfHeader({
        title: 'T',
        periodFrom: new Date('2026-11-25T00:00:00.000Z'),
        periodTo: new Date('2026-12-02T00:00:00.000Z'),
        createdAt: new Date('2026-12-02T09:00:31.000Z'),
      }),
    ).toEqual({
      title: 'T',
      period: '2026-11-25 00:00 – 2026-12-02 00:00 UTC',
      generated: '2026-12-02 09:00 UTC',
    });
  });
});

describe('ReportRenderClient (step AI-7b D4, report-render/1)', () => {
  it('posts v1 with the bearer token, the request id, the HTML and its SHA-256', async () => {
    handler = ok();
    const out = await client().render(request);
    expect(out).toEqual({ bytes: PDF, pages: 3, renderer: 'report-render/1' });
    expect(received).toHaveLength(1);
    const sent = received[0]!;
    expect(sent.url).toBe('/v1/render/pdf');
    expect(sent.headers.authorization).toBe(`Bearer ${TOKEN}`);
    expect(sent.headers['content-type']).toBe('application/json');
    expect(sent.headers['x-request-id']).toBe('req-0193-abc');
    const body = JSON.parse(sent.body.toString('utf8')) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(['header', 'htmlBase64', 'sourceSha256', 'v']);
    expect(body.v).toBe(1);
    expect(body.sourceSha256).toBe(SHA);
    expect(body.header).toEqual(HEADER);
    expect(Buffer.from(body.htmlBase64 as string, 'base64').equals(HTML)).toBe(true);
  });

  it('omits an x-request-id the renderer would refuse', async () => {
    handler = ok();
    await client().render({ ...request, requestId: 'bad id with spaces' });
    expect(received[0]!.headers['x-request-id']).toBeUndefined();
  });

  it.each([
    ['content type', { 'content-type': 'application/octet-stream' }],
    ['missing echo', { 'x-report-render-source-sha256': null }],
    ['echo of another source', { 'x-report-render-source-sha256': 'ab'.repeat(32) }],
    ['version', { 'x-report-render-version': 'report-render/2' }],
    ['pages 0', { 'x-report-render-pages': '0' }],
    ['pages not an integer', { 'x-report-render-pages': '1.5' }],
    ['pages missing', { 'x-report-render-pages': null }],
  ])('refuses a contract violation (%s) as 503 unavailable', async (_name, patch) => {
    handler = ok(patch);
    expect(await coded(client().render(request))).toEqual({
      status: 503,
      code: 'assistant_report_pdf_unavailable',
      retryAfter: 10,
    });
  });

  it('refuses a body that is not a PDF', async () => {
    handler = ok({}, Buffer.from('<html>not a pdf</html>'));
    expect(await coded(client().render(request))).toMatchObject({
      status: 503,
      code: 'assistant_report_pdf_unavailable',
    });
  });

  it('maps renderer 503 render_busy to busy with its Retry-After (default 5)', async () => {
    handler = fail(503, 'render_busy', { 'retry-after': '7' });
    expect(await coded(client().render(request))).toEqual({
      status: 503,
      code: 'assistant_report_pdf_busy',
      retryAfter: 7,
    });
    handler = fail(503, 'render_busy');
    expect(await coded(client().render(request))).toMatchObject({ retryAfter: 5 });
    handler = fail(503, 'render_busy', { 'retry-after': 'soon' });
    expect(await coded(client().render(request))).toMatchObject({ retryAfter: 5 });
  });

  it('maps renderer 413 to too large', async () => {
    for (const code of ['render_html_too_large', 'render_pdf_too_large', 'render_too_many_pages']) {
      handler = fail(413, code);
      expect(await coded(client().render(request))).toEqual({
        status: 413,
        code: 'assistant_report_pdf_too_large',
      });
    }
  });

  it('bounds the PDF body by ASSISTANT_REPORT_PDF_MAX_BYTES (declared or streamed)', async () => {
    const big = Buffer.concat([PDF, Buffer.alloc(2_000_000, 0x20)]);
    handler = ok({}, big);
    expect(await coded(client().render(request))).toMatchObject({
      status: 413,
      code: 'assistant_report_pdf_too_large',
    });
    handler = (_req, _body, res) => {
      res.writeHead(200, {
        'content-type': 'application/pdf',
        'x-report-render-version': 'report-render/1',
        'x-report-render-pages': '1',
        'x-report-render-source-sha256': SHA,
        'transfer-encoding': 'chunked',
      });
      res.write(PDF);
      res.end(Buffer.alloc(2_000_000, 0x20));
    };
    expect(await coded(client().render(request))).toMatchObject({
      status: 413,
      code: 'assistant_report_pdf_too_large',
    });
  });

  it('maps 5xx, other 503s and 4xx to unavailable; 400/401/422 log report_render_contract', async () => {
    for (const [status, code, contract] of [
      [500, 'render_failed', false],
      [504, 'render_timeout', false],
      [503, 'render_not_ready', false],
      [404, 'not_found', false],
      [400, 'render_invalid_request', true],
      [401, 'render_unauthorized', true],
      [422, 'render_source_mismatch', true],
    ] as const) {
      handler = fail(status, code);
      let result: Awaited<ReturnType<typeof coded>> | undefined;
      const lines = await logged(async () => {
        result = await coded(client().render(request));
      });
      expect(result, `${status}`).toEqual({
        status: 503,
        code: 'assistant_report_pdf_unavailable',
        retryAfter: 10,
      });
      const errors = lines.filter((l) => l.startsWith('error:'));
      if (contract) expect(errors.join('\n'), `${status}`).toContain('report_render_contract');
      else expect(errors, `${status}`).toEqual([]);
    }
  });

  it('maps a refused connection and a timeout to unavailable', async () => {
    const closed = createServer();
    await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', resolve));
    const port = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) => closed.close(() => resolve()));
    expect(
      await coded(client({ REPORT_RENDER_URL: `http://127.0.0.1:${port}` }).render(request)),
    ).toMatchObject({ status: 503, code: 'assistant_report_pdf_unavailable' });

    handler = () => undefined; // never answers
    const started = Date.now();
    const lines = await logged(async () => {
      expect(await coded(client({ REPORT_RENDER_TIMEOUT_MS: 300 }).render(request))).toMatchObject({
        status: 503,
        code: 'assistant_report_pdf_unavailable',
      });
    });
    expect(Date.now() - started).toBeLessThan(4000);
    expect(lines.join('\n')).toContain('"code":"timeout"');
  });

  it('never logs the HTML, header texts, PDF bytes or the token', async () => {
    const lines: string[] = [];
    for (const h of [ok(), fail(401, 'render_unauthorized'), fail(503, 'render_busy')]) {
      handler = h;
      lines.push(...(await logged(() => client().render(request))));
    }
    const text = lines.join('\n');
    expect(lines.length).toBeGreaterThanOrEqual(3);
    expect(text).toContain('req-0193-abc');
    for (const secret of ['MARKER-HTML', 'MARKER-TITLE', TOKEN, '%PDF', SHA, '2026-11-25'])
      expect(text).not.toContain(secret);
  });
});
