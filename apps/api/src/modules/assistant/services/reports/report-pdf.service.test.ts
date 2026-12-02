import { Logger } from '@nestjs/common';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { testUser } from '../../../../../test/support/assistant-fixtures';
import { createAssistantHarness } from '../../../../../test/support/assistant-harness';
import type { UserPrincipal } from '../../../../auth-contracts/principal';
import { scopeFromPrincipal } from '../../../../auth-contracts/tenant-scope';
import { REPORT_PDF_RENDERS_PER_PROCESS } from '../../assistant.constants';
import { assistantReportPdfBusy, assistantReportPdfTooLarge } from '../../assistant.errors';
import { ownerOf } from '../conversation.service';
import { reportPdfKey, sha256Hex } from './report-object-store';
import { ReportPdfService, reportPdfFileName } from './report-pdf.service';
import type { ReportRenderClient, ReportRenderRequest } from './report-render.client';

/**
 * `ReportPdfService` (step AI-7b D2, D3, I32–I35) over the in-memory report world: the order of
 * refusals, the cache hit rules, single flight and the per-process cap, the re-check after the
 * put (a purge during the render deletes the new PDF), a failed put still serving, the audit
 * metadata and the metrics. Synthetic data only.
 */

const ORG = 7001n;
const HTML = '<!doctype html><html lang="en"><body><h1>Security report</h1></body></html>';
const ID = (n: number) => `0193d000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const PDF = Buffer.from('%PDF-1.7\n%synthetic\n%%EOF\n', 'latin1');
const RENDER_ENV = {
  REPORT_RENDER_URL: 'http://127.0.0.1:3095',
  REPORT_RENDER_TOKEN: 'placeholder-render-token-0123456789abcdef',
};

/** A renderer client double: records the requests; answers with `next()` (default the PDF). */
function fakeClient() {
  const calls: ReportRenderRequest[] = [];
  let gate: Promise<void> | null = null;
  const client = {
    next: (): Promise<{ bytes: Buffer; pages: number; renderer: 'report-render/1' }> =>
      Promise.resolve({ bytes: PDF, pages: 2, renderer: 'report-render/1' }),
    hold(): () => void {
      let release!: () => void;
      gate = new Promise<void>((resolve) => (release = resolve));
      return release;
    },
    async render(request: ReportRenderRequest) {
      calls.push(request);
      if (gate) await gate;
      return client.next();
    },
  };
  return { client, calls };
}

function setup(env: Record<string, string> = RENDER_ENV, user: UserPrincipal = testUser()) {
  const h = createAssistantHarness(env, undefined, user);
  h.world.enable(ORG);
  const scope = scopeFromPrincipal(user);
  const owner = ownerOf(user, scope);
  const conversation = h.world.addConversation(owner);
  const rw = h.world.reportWorld;
  const { client, calls } = fakeClient();
  const service = new ReportPdfService(
    h.config,
    rw.reportsDouble(),
    rw.storeDouble(),
    client as unknown as ReportRenderClient,
    h.audit,
    h.metrics,
  );
  const addReport = (n: number, overrides: Record<string, unknown> = {}) => {
    const publicId = ID(n);
    const key = `org/7001/assistant/report/2026/11/23/${publicId}.html`;
    const bytes = Buffer.from(HTML, 'utf8');
    rw.objects.set(key, bytes);
    rw.reports.push({
      id: rw.id(),
      publicId,
      organizationId: ORG,
      userId: user.userId,
      platformOverrideId: null,
      conversationId: conversation.id,
      conversationPublicId: conversation.publicId,
      executionId: null,
      status: 'available',
      title: 'Security report: Last 7 days',
      periodFrom: new Date('2026-11-16T09:00:00.000Z'),
      periodTo: new Date('2026-11-23T09:00:00.000Z'),
      granularity: 'day',
      sections: { included: ['summary'], omitted: [], atoRange: '7d', label: 'Last 7 days' },
      figures: [],
      templateVersion: 'assistant-report/2',
      objectKey: key,
      sizeBytes: bytes.length,
      sha256: sha256Hex(bytes),
      errorCode: null,
      purgedAt: null,
      objectDeletedAt: null,
      createdAt: new Date('2026-11-23T09:00:31.000Z'),
      updatedAt: new Date('2026-11-23T09:00:31.000Z'),
      ...overrides,
    } as never);
    return { row: rw.reports.at(-1)!, key, pdfKey: reportPdfKey(key) };
  };
  const download = (n: number, who: UserPrincipal = user) =>
    service.download(who, scopeFromPrincipal(who), ID(n), '198.51.100.7');
  const pdfAudits = () =>
    h.audit.entries.filter((e) => e.action === 'assistant.report_pdf_downloaded');
  const outcomes = async () => {
    const metric = await h.metrics.reportPdfRequests.get();
    return Object.fromEntries(
      metric.values.map((v) => [String(v.labels.outcome), v.value]),
    ) as Record<string, number>;
  };
  return { h, rw, user, scope, service, client, calls, addReport, download, pdfAudits, outcomes };
}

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

afterEach(() => vi.restoreAllMocks());

describe('ReportPdfService (step AI-7b D2, D3)', () => {
  it('renders the stored HTML on the first download, caches it with metadata and audits', async () => {
    const t = setup();
    const { row, pdfKey } = t.addReport(1);
    const file = await t.download(1);
    expect(file).toEqual({
      bytes: PDF,
      filename: 'security-report-2026-11-23.pdf',
      sizeBytes: PDF.length,
    });
    // I32: exactly the stored bytes and their SHA-256, with the header texts.
    expect(t.calls).toHaveLength(1);
    expect(t.calls[0]!.html.toString('utf8')).toBe(HTML);
    expect(t.calls[0]!.sourceSha256).toBe(row.sha256);
    expect(t.calls[0]!.header).toEqual({
      title: 'Security report: Last 7 days',
      period: '2026-11-16 09:00 – 2026-11-23 09:00 UTC',
      generated: '2026-11-23 09:00 UTC',
    });
    // D2: the derived key with the source metadata.
    expect(t.rw.objects.get(pdfKey)).toEqual(PDF);
    expect(t.rw.objectMeta.get(pdfKey)).toEqual({
      'source-sha256': row.sha256,
      'pdf-sha256': sha256Hex(PDF),
      renderer: 'report-render/1',
      pages: '2',
    });
    expect(t.pdfAudits()).toEqual([
      {
        organizationId: ORG,
        actor: { type: 'user', id: t.user.userPublicId },
        action: 'assistant.report_pdf_downloaded',
        resourceType: 'assistant_report',
        resourceId: ID(1),
        sourceIp: '198.51.100.7',
        metadata: {
          cached: false,
          sizeBytes: PDF.length,
          pageCount: 2,
          renderer: 'report-render/1',
          templateVersion: 'assistant-report/2',
        },
      },
    ]);
    expect(
      JSON.stringify(t.pdfAudits(), (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v)),
    ).not.toContain('Security report');
    expect(await t.outcomes()).toEqual({ rendered: 1 });
  });

  it('serves a matching cached PDF without calling the renderer (audited cached: true)', async () => {
    const t = setup();
    t.addReport(1);
    await t.download(1);
    const again = await t.download(1);
    expect(again.bytes).toEqual(PDF);
    expect(t.calls).toHaveLength(1);
    expect(t.pdfAudits().map((a) => a.metadata?.cached)).toEqual([false, true]);
    expect(t.pdfAudits()[1]!.metadata).toMatchObject({ pageCount: 2, sizeBytes: PDF.length });
    expect(await t.outcomes()).toEqual({ rendered: 1, cached: 1 });
  });

  it.each([
    ['another source SHA-256', { 'source-sha256': 'ab'.repeat(32) }],
    ['an older renderer', { renderer: 'report-render/0' }],
    ['a wrong pdf-sha256', { 'pdf-sha256': 'cd'.repeat(32) }],
    ['no page count', { pages: '0' }],
    ['no metadata', null],
  ])('re-renders on a cache miss: %s', async (_name, patch) => {
    const t = setup();
    const { pdfKey } = t.addReport(1);
    await t.download(1);
    const meta = t.rw.objectMeta.get(pdfKey)!;
    if (patch === null) t.rw.objectMeta.delete(pdfKey);
    else t.rw.objectMeta.set(pdfKey, { ...meta, ...patch });
    await t.download(1);
    expect(t.calls).toHaveLength(2);
    expect(t.rw.objectMeta.get(pdfKey)).toEqual(meta); // overwritten with valid metadata
  });

  it('re-renders when the cached bytes are not a PDF or exceed the bound', async () => {
    const t = setup({ ...RENDER_ENV, ASSISTANT_REPORT_PDF_MAX_BYTES: '1048576' });
    const { pdfKey } = t.addReport(1);
    await t.download(1);
    const fake = Buffer.from('<html>no</html>');
    t.rw.objects.set(pdfKey, fake);
    t.rw.objectMeta.set(pdfKey, { ...t.rw.objectMeta.get(pdfKey)!, 'pdf-sha256': sha256Hex(fake) });
    await t.download(1);
    expect(t.calls).toHaveLength(2);
    const big = Buffer.concat([PDF, Buffer.alloc(1_048_577)]);
    t.rw.objects.set(pdfKey, big);
    t.rw.objectMeta.set(pdfKey, { ...t.rw.objectMeta.get(pdfKey)!, 'pdf-sha256': sha256Hex(big) });
    await t.download(1);
    expect(t.calls).toHaveLength(3);
  });

  it('refuses in the design order: override, disabled, not found, purged, not ready', async () => {
    const override = testUser({
      override: { id: 'ovr-1', reason: 'support', expiresAt: new Date() },
    } as never);
    const t = setup();
    t.addReport(1);
    expect(await coded(t.service.download(override, t.scope, ID(1)))).toMatchObject({
      status: 403,
      code: 'assistant_own_organization_only',
    });
    const off = setup({ ...RENDER_ENV, ASSISTANT_REPORT_PDF_ENABLED: 'false' });
    off.addReport(1);
    expect(await coded(off.download(1))).toEqual({
      status: 503,
      code: 'assistant_report_pdf_disabled',
    });
    const noUrl = setup({});
    noUrl.addReport(1);
    expect(await coded(noUrl.download(1))).toMatchObject({
      code: 'assistant_report_pdf_disabled',
    });
    expect(await coded(t.download(99))).toEqual({
      status: 404,
      code: 'assistant_report_not_found',
    });
    const colleague = testUser({ userId: 502n, userPublicId: ID(502) });
    expect(await coded(t.download(1, colleague))).toMatchObject({ status: 404 });
    t.addReport(2, { status: 'purged', purgedAt: new Date() });
    expect(await coded(t.download(2))).toEqual({ status: 410, code: 'assistant_report_purged' });
    for (const [n, status] of [
      [3, 'pending'],
      [4, 'queued'],
      [5, 'failed'],
    ] as const) {
      t.addReport(n, { status, ...(status === 'queued' && { objectKey: null, sha256: null }) });
      expect(await coded(t.download(n))).toEqual({
        status: 409,
        code: 'assistant_report_not_ready',
      });
    }
    expect(t.calls).toHaveLength(0);
    expect(t.pdfAudits()).toEqual([]);
    expect(await t.outcomes()).toEqual({ purged: 1, not_ready: 3 });
    expect(await off.outcomes()).toEqual({ disabled: 1 });
  });

  it('answers 503 unavailable when the stored HTML is unreadable or fails its SHA-256', async () => {
    const t = setup();
    const { key } = t.addReport(1);
    t.rw.objects.set(key, Buffer.from('tampered'));
    const lines: string[] = [];
    vi.spyOn(Logger.prototype, 'warn').mockImplementation((m: unknown) => {
      lines.push(JSON.stringify(m));
    });
    expect(await coded(t.download(1))).toEqual({
      status: 503,
      code: 'assistant_report_pdf_unavailable',
      retryAfter: 10,
    });
    expect(lines.join('\n')).toMatch(/"code":"(integrity|too_large)"/);
    expect(lines.join('\n')).not.toContain('org/7001');
    t.rw.objects.delete(key);
    expect(await coded(t.download(1))).toMatchObject({ code: 'assistant_report_pdf_unavailable' });
    expect(t.calls).toHaveLength(0);
    expect(await t.outcomes()).toEqual({ unavailable: 2 });
  });

  it('passes the renderer errors through with their metric outcome', async () => {
    const t = setup();
    t.addReport(1);
    t.client.next = () => Promise.reject(assistantReportPdfBusy(7));
    expect(await coded(t.download(1))).toEqual({
      status: 503,
      code: 'assistant_report_pdf_busy',
      retryAfter: 7,
    });
    t.client.next = () => Promise.reject(assistantReportPdfTooLarge());
    expect(await coded(t.download(1))).toEqual({
      status: 413,
      code: 'assistant_report_pdf_too_large',
    });
    expect(await t.outcomes()).toEqual({ busy: 1, too_large: 1 });
    expect(t.pdfAudits()).toEqual([]);
  });

  it('shares one render between concurrent downloads of a report (single flight)', async () => {
    const t = setup();
    t.addReport(1);
    const release = t.client.hold();
    const downloads = [t.download(1), t.download(1), t.download(1)];
    await vi.waitFor(() => expect(t.calls).toHaveLength(1));
    expect(t.service.rendersInFlight).toBe(1);
    release();
    const files = await Promise.all(downloads);
    expect(files.every((f) => f.bytes.equals(PDF))).toBe(true);
    expect(t.calls).toHaveLength(1);
    expect(t.service.rendersInFlight).toBe(0);
    expect(t.pdfAudits()).toHaveLength(3);
  });

  it(`refuses a render beyond ${REPORT_PDF_RENDERS_PER_PROCESS} per process (busy, Retry-After 5)`, async () => {
    const t = setup();
    for (let n = 1; n <= REPORT_PDF_RENDERS_PER_PROCESS + 1; n += 1) t.addReport(n);
    const release = t.client.hold();
    const running = Array.from({ length: REPORT_PDF_RENDERS_PER_PROCESS }, (_, i) =>
      t.download(i + 1),
    );
    await vi.waitFor(() => expect(t.calls).toHaveLength(REPORT_PDF_RENDERS_PER_PROCESS));
    expect(await coded(t.download(REPORT_PDF_RENDERS_PER_PROCESS + 1))).toEqual({
      status: 503,
      code: 'assistant_report_pdf_busy',
      retryAfter: 5,
    });
    // A download of a report already rendering joins it instead of being refused.
    const joined = t.download(1);
    release();
    await Promise.all([...running, joined]);
    expect(t.calls).toHaveLength(REPORT_PDF_RENDERS_PER_PROCESS);
    await t.download(REPORT_PDF_RENDERS_PER_PROCESS + 1);
  });

  it('a purge during the render deletes the new PDF and answers 410 (I35)', async () => {
    const t = setup();
    const { row, pdfKey } = t.addReport(1);
    const release = t.client.hold();
    const pending = t.download(1);
    await vi.waitFor(() => expect(t.calls).toHaveLength(1));
    row.status = 'purged';
    release();
    expect(await coded(pending)).toEqual({ status: 410, code: 'assistant_report_purged' });
    expect(t.rw.objects.has(pdfKey)).toBe(false);
    expect(t.rw.log.filter((l) => l.endsWith('.pdf'))).toEqual([
      `get:${pdfKey}`,
      `put:${pdfKey}`,
      `delete:${pdfKey}`,
    ]);
    expect(t.pdfAudits()).toEqual([]);
  });

  it('a report changed during the render loses the PDF and answers 409', async () => {
    const t = setup();
    const { row, pdfKey } = t.addReport(1);
    const release = t.client.hold();
    const pending = t.download(1);
    await vi.waitFor(() => expect(t.calls).toHaveLength(1));
    row.sha256 = 'ef'.repeat(32);
    release();
    expect(await coded(pending)).toEqual({ status: 409, code: 'assistant_report_not_ready' });
    expect(t.rw.objects.has(pdfKey)).toBe(false);
  });

  it('still serves the PDF when caching it fails (next download renders again)', async () => {
    const t = setup();
    const { pdfKey } = t.addReport(1);
    t.rw.failNext.put = true;
    const lines: string[] = [];
    vi.spyOn(Logger.prototype, 'warn').mockImplementation((m: unknown) => {
      lines.push(JSON.stringify(m));
    });
    expect((await t.download(1)).bytes).toEqual(PDF);
    expect(t.rw.objects.has(pdfKey)).toBe(false);
    expect(lines.join('\n')).toContain('Assistant report PDF not cached');
    expect(lines.join('\n')).not.toContain(pdfKey);
    await t.download(1);
    expect(t.calls).toHaveLength(2);
  });

  it('an unreadable cache (S3 error) is a miss', async () => {
    const t = setup();
    t.addReport(1);
    await t.download(1);
    t.rw.failNext.get = true;
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    expect((await t.download(1)).bytes).toEqual(PDF);
    expect(t.calls).toHaveLength(2);
  });

  it('names the file after the UTC date of generation', () => {
    expect(reportPdfFileName(new Date('2026-12-01T23:59:59.000Z'))).toBe(
      'security-report-2026-12-01.pdf',
    );
  });
});

describe('ReportsService (step AI-7b D5, D6)', () => {
  it('view.pdf.available: switched on and available only', async () => {
    const t = setup();
    t.addReport(1);
    t.addReport(2, { status: 'purged' });
    t.addReport(3, { status: 'queued', objectKey: null, sha256: null });
    expect((await t.h.reports.get(t.user, t.scope, ID(1))).report.pdf).toEqual({
      available: true,
    });
    expect((await t.h.reports.get(t.user, t.scope, ID(2))).report.pdf).toEqual({
      available: false,
    });
    expect((await t.h.reports.get(t.user, t.scope, ID(3))).report.pdf).toEqual({
      available: false,
    });
    for (const env of [{}, { ...RENDER_ENV, ASSISTANT_REPORT_PDF_ENABLED: 'false' }]) {
      const off = setup(env);
      off.addReport(1);
      expect((await off.h.reports.get(off.user, off.scope, ID(1))).report.pdf).toEqual({
        available: false,
      });
    }
  });

  it('deleteObject deletes the derived PDF key first, then the HTML; a PDF failure keeps the row', async () => {
    const t = setup();
    const { row, key, pdfKey } = t.addReport(1);
    await t.download(1);
    t.rw.log.length = 0;
    expect(await t.h.reports.deleteObject(row as never)).toBe(true);
    expect(t.rw.log).toEqual([`delete:${pdfKey}`, `delete:${key}`]);
    expect(t.rw.objects.has(pdfKey) || t.rw.objects.has(key)).toBe(false);
    expect(row.objectKey).toBeNull();

    const { row: second, key: key2 } = t.addReport(2);
    t.rw.log.length = 0;
    t.rw.failNext.delete = true;
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    expect(await t.h.reports.deleteObject(second as never)).toBe(false);
    expect(t.rw.log).toEqual([`delete:${reportPdfKey(key2)}`]);
    expect(t.rw.objects.has(key2)).toBe(true);
    expect(second.objectKey).toBe(key2);
  });
});
