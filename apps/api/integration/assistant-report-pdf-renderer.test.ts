/**
 * Step AI-7b stack test with the REAL renderer (docs/plan/steps/41-assistant-report-pdf.md §8
 * "Portal, e2e and the stack test", D1–D4, I32; ADR-0112; contracts §42): the BUILT
 * `apps/report-renderer` (`node dist/main.js`, headless Chromium of playwright-core 1.64.1 from
 * the host Playwright cache) runs as a child process with a scrubbed environment (its own keys
 * only, an ephemeral port, a random token generated here); the api runs in-process against the
 * real MySQL, Redis and MinIO of the local `.env` with the deterministic fake provider and points
 * `REPORT_RENDER_URL`/`REPORT_RENDER_TOKEN` at that renderer. A report generated through a chat
 * turn over synthetic `it-*` data is downloaded as a PDF: 200 `application/pdf`, `%PDF-` …
 * `%%EOF`, at least one page object, and the cached object's `source-sha256` equals the row's
 * SHA-256. With the renderer stopped, a report without a cached PDF answers
 * `503 assistant_report_pdf_unavailable`.
 *
 * Prerequisites (the suite FAILS with a clear message, it never skips):
 *   pnpm --filter @email-gateway/report-renderer build
 *   Chromium headless shell of playwright-core 1.64.1 in the host Playwright cache.
 * Run alone:
 *   pnpm --filter @email-gateway/api exec vitest run --config vitest.integration.config.ts \
 *     integration/assistant-report-pdf-renderer.test.ts
 *
 * Every row and object version created here is removed; organizations 1, 2, 16946 and user
 * 21416 are never touched (only the suite's own fixture organizations are created and cleaned).
 */
// @covers get /api/v1/assistant/reports/:reportId/pdf
import { createRequire } from 'node:module';
import { S3Service } from '@email-gateway/common';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { reportPdfKey } from '../src/modules/assistant/services/reports/report-object-store';
import type { IntegrationApp } from './support/app';
import {
  ALL_TENANT_PERMISSIONS,
  allFeatures,
  call,
  clearAssistantCounters,
  createAssistantApp,
  enableAssistant,
  generateReport,
  type Member,
  memberWith,
  newConversation,
  reportObjectKeys,
  reportRow,
  REPORTS,
  platformMember,
  trackReports,
} from './support/assistant';
import { deleteAtoRows } from './support/ato';
import { createFixtures, type Fixtures } from './support/fixtures';
import { uniqueIp } from './support/http';
import { countPdfPages, type RealRenderer, startRealRenderer } from './support/report-renderer';

let renderer: RealRenderer | undefined;
let ctx: IntegrationApp;
let fx: Fixtures;
let owner: Member;
const orgIds: bigint[] = [];

beforeAll(async () => {
  // Fails (not skips) when the renderer is not built or its Chromium is not installed.
  renderer = await startRealRenderer();
  ({ ctx } = await createAssistantApp({
    env: {
      ASSISTANT_REPORT_PDF_ENABLED: 'true',
      REPORT_RENDER_URL: renderer.url,
      REPORT_RENDER_TOKEN: renderer.token,
      REPORT_RENDER_TIMEOUT_MS: '60000',
    },
  }));
  fx = createFixtures(ctx);
  trackReports(ctx, fx, orgIds);
  // ato_detection is on: the live ato-worker may record the fixture users' sign-ins.
  fx.registerCleanup(() => deleteAtoRows(ctx.prisma, orgIds), { rerunOnConflict: true });
  const operator = await platformMember(ctx, fx);
  const org = await fx.createOrganization({ features: allFeatures(), planCode: 'enterprise' });
  orgIds.push(org.id);
  owner = await memberWith(ctx, fx, org, { permissions: [...ALL_TENANT_PERMISSIONS] });
  await enableAssistant(ctx, operator, org, owner);
}, 240_000);

afterAll(async () => {
  await renderer?.stop();
  if (ctx) await clearAssistantCounters(ctx, orgIds);
  await fx?.cleanup();
  if (ctx) {
    // Nothing of this suite is left in the mail bucket (HTML or PDF, any version).
    for (const id of orgIds) expect(await reportObjectKeys(ctx, id)).toEqual([]);
  }
  await ctx?.close();
}, 120_000);

/** `GET …/pdf` with the body as raw bytes. */
function download(reportId: string) {
  return ctx.http
    .get(`${REPORTS}/${reportId}/pdf`)
    .set(owner.headers)
    .set('X-Forwarded-For', uniqueIp())
    .buffer(true)
    .parse((response, done) => {
      const chunks: Buffer[] = [];
      response.on('data', (chunk: Buffer) => chunks.push(chunk));
      response.on('end', () => done(null, Buffer.concat(chunks)));
    });
}

/** A real report of the owner through a `report_generate` chat turn (every section). */
async function generated() {
  const conversation = await newConversation(ctx, owner);
  const { report } = await generateReport(ctx, owner, conversation);
  return { reportId: report.reportId, row: await reportRow(ctx, report.reportId) };
}

interface HeadS3 {
  HeadObjectCommand: new (input: { Bucket: string; Key: string }) => object;
}

/** User metadata and content type of the current version of an object of the mail bucket. */
async function objectHead(
  key: string,
): Promise<{ metadata: Record<string, string>; type: string }> {
  const s3 = ctx.get(S3Service);
  const { HeadObjectCommand } = createRequire(require.resolve('@email-gateway/common'))(
    '@aws-sdk/client-s3',
  ) as HeadS3;
  const head = (await s3.client.send(
    new HeadObjectCommand({ Bucket: s3.mailBucket, Key: key }) as never,
  )) as { Metadata?: Record<string, string>; ContentType?: string };
  return { metadata: head.Metadata ?? {}, type: head.ContentType ?? '' };
}

describe('report PDF with the real renderer (AI-7b stack test)', () => {
  it('renders the stored report HTML with Chromium into a valid PDF and caches it', async () => {
    const { reportId, row } = await generated();
    expect(row.status).toBe('available');
    expect(row.templateVersion).toBe('assistant-report/2');
    const view = await call(ctx, owner.headers, 'get', `${REPORTS}/${reportId}`);
    expect(view.status).toBe(200);
    expect(view.body.report.pdf).toEqual({ available: true });

    const res = await download(reportId);
    expect(res.status, (res.body as Buffer).subarray(0, 400).toString('utf8')).toBe(200);
    expect(res.headers['content-type']).toBe('application/pdf');
    expect(res.headers['content-disposition']).toBe(
      `attachment; filename="security-report-${row.createdAt.toISOString().slice(0, 10)}.pdf"`,
    );
    const pdf = res.body as Buffer;
    expect(pdf.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    expect(pdf.toString('latin1').trimEnd().endsWith('%%EOF')).toBe(true);
    const pages = countPdfPages(pdf);
    expect(pages).toBeGreaterThanOrEqual(1);
    expect(Number(res.headers['content-length'])).toBe(pdf.length);

    // I32: the cached object names the row's SHA-256 as its source (the renderer echoed it).
    const head = await objectHead(reportPdfKey(row.objectKey!));
    expect(head.type).toBe('application/pdf');
    expect(head.metadata['source-sha256']).toBe(row.sha256);
    expect(head.metadata.renderer).toBe('report-render/1');
    expect(head.metadata.pages).toBe(String(pages));

    // The renderer's logs carry no report content (title) — sizes and codes only.
    expect(renderer!.output()).not.toContain(row.title);
  }, 120_000);

  it('answers 503 assistant_report_pdf_unavailable once the renderer is down', async () => {
    const { reportId } = await generated();
    await renderer!.stop();
    expect(renderer!.child.exitCode !== null || renderer!.child.signalCode !== null).toBe(true);
    const res = await download(reportId);
    expect(res.status).toBe(503);
    const body = JSON.parse((res.body as Buffer).toString('utf8')) as { code?: string };
    expect(body.code).toBe('assistant_report_pdf_unavailable');
    expect(res.headers['retry-after']).toBeDefined();
  }, 120_000);
});
