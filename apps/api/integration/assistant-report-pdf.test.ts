/**
 * Step AI-7b report PDF on the real stack (docs/plan/steps/41-assistant-report-pdf.md D2–D6,
 * I32–I35, §4.1–§4.4, §8 "Integration"; ADR-0112; contracts §42): real MySQL writer and replica,
 * Redis and MinIO (the versioned mail bucket) from the local `.env`; the api in-process on its
 * ephemeral loopback port with the deterministic fake provider; and a CONTRACT-FAITHFUL renderer
 * test server started by this suite (contract `report-render/1`: bearer token, strict body, UTF-8
 * and SHA-256 check of the decoded HTML, the echo headers, a fixed minimal valid PDF; it records
 * the HTML it received and can be switched to `503 render_busy`, `413`, a hang, a held answer and
 * a refused connection). The real Chromium renderer is exercised by WP3's stack test
 * (`assistant-report-pdf-renderer.test.ts`).
 *
 * Covered: the owner's download (status, `application/pdf`, attachment file name, no-store,
 * nosniff, CSP sandbox, `%PDF-`), the renderer received exactly the stored HTML (its SHA-256 equals
 * the row's and the JSON route's `html`), the cache (a second download never calls the renderer;
 * metadata of another source → rendered again), another user and another organization → 404, a
 * platform override → 403, an API key → 403 as the HTML route, `pending`/`queued`/`failed` → 409,
 * `purged` → 410, renderer busy / too large / down / hanging → 503 busy, 413, 503 unavailable,
 * the audit row (no title), the retention purge, the conversation delete and the organization
 * purge deleting the PDF (every version) with the HTML, a render finishing after the purge
 * deleting its own object, `view.pdf.available`, and in a second app without a renderer URL
 * `503 assistant_report_pdf_disabled` and the `expensive` class answering 429 after its (lowered)
 * limit. Synthetic `it-*` organizations and `.test`/`.example` addresses only; every row and
 * object version created here is removed.
 */
// @covers get /api/v1/assistant/reports/:reportId/pdf
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createRequire } from 'node:module';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo, Socket } from 'node:net';
import { S3Service, uuidv7 } from '@email-gateway/common';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { TransactionRunner } from '../src/database/transaction-runner';
import { ConversationsRepository } from '../src/modules/assistant/repositories/conversations.repository';
import { AssistantRetentionService } from '../src/modules/assistant/services/assistant-retention.service';
import {
  ReportObjectStore,
  reportObjectKey,
  reportPdfKey,
} from '../src/modules/assistant/services/reports/report-object-store';
import { AssistantTenantDataRepository } from '../src/modules/tenant-data/assistant-tenant-data.repository';
import type { IntegrationApp } from './support/app';
import {
  A,
  ALL_TENANT_PERMISSIONS,
  allFeatures,
  call,
  clearAssistantCounters,
  createAssistantApp,
  DAY_MS,
  enableAssistant,
  generateReport,
  type Member,
  memberWith,
  newConversation,
  platformMember,
  reportObjectBytes,
  reportObjectExists,
  reportObjectKeys,
  reportObjectVersions,
  reportRow,
  REPORTS,
  trackReports,
} from './support/assistant';
import { deleteAtoRows } from './support/ato';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { apiKeyHeader, bearer, uniqueIp } from './support/http';

const TOKEN = `it-render-${randomBytes(24).toString('hex')}`;
const RENDER_TIMEOUT_MS = 5000;

// ---- a minimal valid one-page PDF (fixed bytes, correct xref offsets) ------------------------

function minimalPdf(): Buffer {
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << >> >>',
  ];
  let body = '%PDF-1.7\n';
  const offsets: number[] = [];
  objects.forEach((object, i) => {
    offsets.push(Buffer.byteLength(body, 'latin1'));
    body += `${i + 1} 0 obj\n${object}\nendobj\n`;
  });
  const xref = Buffer.byteLength(body, 'latin1');
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of offsets) body += `${String(offset).padStart(10, '0')} 00000 n \n`;
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(body, 'latin1');
}
const PDF = minimalPdf();

// ---- the contract-faithful renderer test server (report-render/1, design §4.1) ---------------

type RenderMode = 'ok' | 'busy' | 'too_large' | 'hang' | 'hold';

interface RenderCall {
  requestId: string | undefined;
  html: Buffer;
  sourceSha256: string;
  header: { title: string; period: string; generated: string };
}

class FakeRenderer {
  mode: RenderMode = 'ok';
  readonly calls: RenderCall[] = [];
  private server: Server | null = null;
  private readonly sockets = new Set<Socket>();
  private held: Array<() => void> = [];
  port = 0;

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  async start(port = 0): Promise<void> {
    const server = createServer((req, res) => void this.handle(req, res));
    server.on('connection', (socket) => {
      this.sockets.add(socket);
      socket.on('close', () => this.sockets.delete(socket));
    });
    await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve));
    this.port = (server.address() as AddressInfo).port;
    this.server = server;
  }

  /** Stops listening (a refused connection from now on); `start(this.port)` resumes. */
  async stop(): Promise<void> {
    const server = this.server;
    this.server = null;
    if (!server) return;
    for (const socket of this.sockets) socket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  /** Answers the held render requests (mode `hold`). */
  release(): void {
    const held = this.held;
    this.held = [];
    for (const answer of held) answer();
  }

  private error(res: ServerResponse, status: number, code: string, headers = {}): void {
    res.writeHead(status, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify({ code, message: 'fixed' }));
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    if (req.method !== 'POST' || req.url !== '/v1/render/pdf') {
      this.error(res, 404, 'not_found');
      return;
    }
    const auth = Buffer.from(req.headers.authorization ?? '');
    const expected = Buffer.from(`Bearer ${TOKEN}`);
    if (auth.length !== expected.length || !timingSafeEqual(auth, expected)) {
      this.error(res, 401, 'render_unauthorized');
      return;
    }
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
    } catch {
      this.error(res, 400, 'render_invalid_request');
      return;
    }
    const header = body.header as Record<string, unknown> | undefined;
    if (
      Object.keys(body).sort().join(',') !== 'header,htmlBase64,sourceSha256,v' ||
      body.v !== 1 ||
      typeof body.htmlBase64 !== 'string' ||
      typeof body.sourceSha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(body.sourceSha256) ||
      header === undefined ||
      Object.keys(header).sort().join(',') !== 'generated,period,title' ||
      !Object.values(header).every((v) => typeof v === 'string')
    ) {
      this.error(res, 400, 'render_invalid_request');
      return;
    }
    const html = Buffer.from(body.htmlBase64, 'base64');
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(html);
    } catch {
      this.error(res, 400, 'render_invalid_request');
      return;
    }
    if (createHash('sha256').update(html).digest('hex') !== body.sourceSha256) {
      this.error(res, 422, 'render_source_mismatch');
      return;
    }
    const requestId = req.headers['x-request-id'];
    this.calls.push({
      requestId: typeof requestId === 'string' ? requestId : undefined,
      html,
      sourceSha256: body.sourceSha256,
      header: header as RenderCall['header'],
    });
    const answer = () => {
      res.writeHead(200, {
        'content-type': 'application/pdf',
        'content-length': String(PDF.length),
        'x-report-render-version': 'report-render/1',
        'x-report-render-pages': '1',
        'x-report-render-source-sha256': body.sourceSha256 as string,
        'x-report-render-blocked-requests': '0',
        'x-report-render-chromium': 'it-fake',
      });
      res.end(PDF);
    };
    switch (this.mode) {
      case 'busy':
        this.error(res, 503, 'render_busy', { 'retry-after': '7' });
        return;
      case 'too_large':
        this.error(res, 413, 'render_too_many_pages');
        return;
      case 'hang':
        return; // never answers; the api's timeout ends the call
      case 'hold':
        this.held.push(answer);
        return;
      default:
        answer();
    }
  }
}

// ---- suite state ----------------------------------------------------------------------------

const renderer = new FakeRenderer();
let ctx: IntegrationApp;
let fx: Fixtures;
let operator: Member;
let org: FixtureOrganization;
let otherOrg: FixtureOrganization;
let owner: Member;
let colleague: Member;
let foreigner: Member;
const orgIds: bigint[] = [];

async function enabledOrg(): Promise<FixtureOrganization> {
  const created = await fx.createOrganization({ features: allFeatures(), planCode: 'enterprise' });
  orgIds.push(created.id);
  return created;
}

const ALL = { permissions: [...ALL_TENANT_PERMISSIONS] };

beforeAll(async () => {
  await renderer.start();
  ({ ctx } = await createAssistantApp({
    env: {
      ASSISTANT_REPORT_PDF_ENABLED: 'true',
      REPORT_RENDER_URL: renderer.url,
      REPORT_RENDER_TOKEN: TOKEN,
      REPORT_RENDER_TIMEOUT_MS: String(RENDER_TIMEOUT_MS),
    },
  }));
  fx = createFixtures(ctx);
  trackReports(ctx, fx, orgIds);
  // ato_detection is on: the live ato-worker records the fixture users' sign-ins.
  fx.registerCleanup(() => deleteAtoRows(ctx.prisma, orgIds), { rerunOnConflict: true });
  operator = await platformMember(ctx, fx);
  org = await enabledOrg();
  otherOrg = await enabledOrg();
  owner = await memberWith(ctx, fx, org, ALL);
  colleague = await memberWith(ctx, fx, org, ALL);
  foreigner = await memberWith(ctx, fx, otherOrg, ALL);
  await enableAssistant(ctx, operator, org, owner);
  await enableAssistant(ctx, operator, otherOrg, foreigner);
}, 240_000);

afterAll(async () => {
  renderer.release();
  if (ctx) await clearAssistantCounters(ctx, orgIds);
  await fx?.cleanup();
  if (ctx) {
    // Nothing of this suite is left in the mail bucket (HTML or PDF, any version).
    for (const id of orgIds) expect(await reportObjectKeys(ctx, id)).toEqual([]);
  }
  await ctx?.close();
  await renderer.stop();
});

// ---- helpers --------------------------------------------------------------------------------

const pdfPath = (reportId: string) => `${REPORTS}/${reportId}/pdf`;

/** `GET …/pdf` with the body as raw bytes. */
function download(who: Record<string, string>, reportId: string, app: IntegrationApp = ctx) {
  return app.http
    .get(pdfPath(reportId))
    .set(who)
    .set('X-Forwarded-For', uniqueIp())
    .buffer(true)
    .parse((response, done) => {
      const chunks: Buffer[] = [];
      response.on('data', (c: Buffer) => chunks.push(c));
      response.on('end', () => done(null, Buffer.concat(chunks)));
    });
}

/** The JSON error body of a raw-parsed response. */
const errorOf = (res: { body: unknown }): { code?: string } =>
  JSON.parse((res.body as Buffer).toString('utf8')) as { code?: string };

/** A real report of `who` (a `report_generate` turn through the loopback). */
async function generated(who: Member, sections: string[] = ['summary', 'traffic']) {
  const conversation = await newConversation(ctx, who);
  const { report } = await generateReport(ctx, who, conversation, { args: { sections } });
  return { conversation, reportId: report.reportId, row: await reportRow(ctx, report.reportId) };
}

/** A synthetic report row of `who` with a stored HTML object (any status). */
async function seeded(
  who: Member,
  organization: FixtureOrganization,
  status: 'available' | 'pending' | 'queued' | 'failed' | 'purged',
) {
  const conversation = await newConversation(ctx, who);
  const convo = await ctx.prisma.aiChatConversation.findUniqueOrThrow({
    where: { publicId: conversation },
  });
  const createdAt = new Date();
  const publicId = uuidv7(createdAt.getTime());
  const withObject = status !== 'queued';
  const key = reportObjectKey(organization.id, publicId, createdAt);
  const bytes = Buffer.from(
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>IT</title></head>' +
      '<body><h1>Security report</h1><p>Seeded — ünïcode</p></body></html>',
    'utf8',
  );
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (withObject) await ctx.get(ReportObjectStore).put(organization.id, key, bytes, sha256);
  await ctx.prisma.aiChatReport.create({
    data: {
      publicId,
      organizationId: organization.id,
      userId: who.user.id,
      conversationId: convo.id,
      status,
      title: 'Security report: Last 7 days',
      periodFrom: new Date(createdAt.getTime() - 7 * DAY_MS),
      periodTo: createdAt,
      granularity: 'day',
      sections: { included: ['traffic'], omitted: [] },
      figures: [],
      templateVersion: 'assistant-report/2',
      objectKey: withObject ? key : null,
      sizeBytes: withObject ? bytes.length : null,
      sha256: withObject ? sha256 : null,
      createdAt,
      ...(status === 'purged' && { purgedAt: createdAt }),
    },
  });
  return { conversation, reportId: publicId, key };
}

interface PdfS3 {
  PutObjectCommand: new (input: Record<string, unknown>) => object;
  HeadObjectCommand: new (input: { Bucket: string; Key: string }) => object;
}
const pdfS3 = (): PdfS3 =>
  createRequire(require.resolve('@email-gateway/common'))('@aws-sdk/client-s3') as PdfS3;

/** The user metadata of the current PDF object. */
async function pdfMetadata(key: string): Promise<Record<string, string>> {
  const s3 = ctx.get(S3Service);
  const head = (await s3.client.send(
    new (pdfS3().HeadObjectCommand)({ Bucket: s3.mailBucket, Key: key }) as never,
  )) as { Metadata?: Record<string, string>; ContentType?: string };
  return { ...(head.Metadata ?? {}), 'content-type': head.ContentType ?? '' };
}

/** The conversation's scoped content purge of the retention job (as the reports suite). */
async function purgeConversation(publicId: string, organizationId: bigint, now = new Date()) {
  const row = await ctx.prisma.aiChatConversation.findUniqueOrThrow({ where: { publicId } });
  await ctx.prisma.aiChatConversation.update({
    where: { id: row.id },
    data: { purgeAfter: new Date(now.getTime() - 60_000) },
  });
  const repo = ctx.get(ConversationsRepository);
  return ctx.get(TransactionRunner).run(async (tx) => {
    const still = await repo.lockDueForContentPurge(organizationId, [row.id], now, tx);
    await repo.purgeContent(organizationId, still, now, tx);
    return still;
  });
}

const expectGone = async (key: string) => {
  expect(await reportObjectExists(ctx, key)).toBe(false);
  expect(await reportObjectVersions(ctx, key)).toBe(0);
};

// ---- the route ------------------------------------------------------------------------------

describe('GET /assistant/reports/{reportId}/pdf (D2, D3, I32)', () => {
  it('renders the byte-identical stored HTML once, answers an attachment and audits it', async () => {
    renderer.mode = 'ok';
    const { reportId, row } = await generated(owner);
    const view = await call(ctx, owner.headers, 'get', `${REPORTS}/${reportId}`);
    expect(view.status).toBe(200);
    expect(view.body.report.pdf).toEqual({ available: true });
    expect(view.body.report.templateVersion).toBe('assistant-report/2');

    const before = renderer.calls.length;
    const res = await download(owner.headers, reportId);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toBe('application/pdf');
    expect(res.headers['content-disposition']).toBe(
      `attachment; filename="security-report-${row.createdAt.toISOString().slice(0, 10)}.pdf"`,
    );
    expect(res.headers['content-length']).toBe(String(PDF.length));
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['content-security-policy']).toBe("sandbox; default-src 'none'");
    const body = res.body as Buffer;
    expect(body.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    expect(body.equals(PDF)).toBe(true);

    // I32: the renderer received exactly the stored object: SHA-256 = row = the JSON `html`.
    expect(renderer.calls.length).toBe(before + 1);
    const received = renderer.calls.at(-1)!;
    const receivedSha = createHash('sha256').update(received.html).digest('hex');
    expect(receivedSha).toBe(row.sha256);
    expect(received.sourceSha256).toBe(row.sha256);
    expect(
      createHash('sha256')
        .update(view.body.html as string, 'utf8')
        .digest('hex'),
    ).toBe(row.sha256);
    expect(received.html.equals(await reportObjectBytes(ctx, row.objectKey!))).toBe(true);
    expect(received.requestId).toBe(res.headers['x-request-id']);
    expect(received.header).toEqual({
      title: row.title,
      period: `${row.periodFrom.toISOString().slice(0, 10)} ${row.periodFrom.toISOString().slice(11, 16)} – ${row.periodTo.toISOString().slice(0, 10)} ${row.periodTo.toISOString().slice(11, 16)} UTC`,
      generated: `${row.createdAt.toISOString().slice(0, 10)} ${row.createdAt.toISOString().slice(11, 16)} UTC`,
    });

    // D2: cached next to the HTML with its metadata.
    const pdfKey = reportPdfKey(row.objectKey!);
    expect(await reportObjectKeys(ctx, org.id)).toContain(pdfKey);
    expect(await pdfMetadata(pdfKey)).toEqual({
      'source-sha256': row.sha256,
      'pdf-sha256': createHash('sha256').update(PDF).digest('hex'),
      renderer: 'report-render/1',
      pages: '1',
      'content-type': 'application/pdf',
    });

    // A second download is a cache hit: no renderer call.
    const again = await download(owner.headers, reportId);
    expect(again.status).toBe(200);
    expect((again.body as Buffer).equals(PDF)).toBe(true);
    expect(renderer.calls.length).toBe(before + 1);

    // Audit: one row per download, committed before the bytes; no title or content.
    const audit = await ctx.prisma.auditLog.findMany({
      where: {
        organizationId: org.id,
        action: 'assistant.report_pdf_downloaded',
        resourceId: reportId,
      },
      orderBy: { id: 'asc' },
    });
    expect(audit).toHaveLength(2);
    expect(audit[0]).toMatchObject({ resourceType: 'assistant_report', actorType: 'user' });
    expect(audit.map((a) => (a.metadata as Record<string, unknown>).cached)).toEqual([false, true]);
    expect(audit[0]!.metadata).toMatchObject({
      cached: false,
      sizeBytes: PDF.length,
      pageCount: 1,
      renderer: 'report-render/1',
      templateVersion: 'assistant-report/2',
    });
    expect(JSON.stringify(audit.map((a) => a.metadata))).not.toContain('Security report');
    // Logs: never the object key or the report bytes.
    const logs = ctx.logs.join('\n');
    expect(logs).not.toContain(pdfKey);
    expect(logs).not.toContain(row.objectKey!);
    expect(logs).not.toContain('%PDF-');
  });

  it('re-renders when the cached object names another source (metadata mismatch)', async () => {
    renderer.mode = 'ok';
    const { reportId, key } = await seeded(owner, org, 'available');
    expect((await download(owner.headers, reportId)).status).toBe(200);
    const pdfKey = reportPdfKey(key);
    const s3 = ctx.get(S3Service);
    const stale = Buffer.concat([PDF, Buffer.from('% stale\n')]);
    await s3.client.send(
      new (pdfS3().PutObjectCommand)({
        Bucket: s3.mailBucket,
        Key: pdfKey,
        Body: stale,
        ContentType: 'application/pdf',
        Metadata: {
          'source-sha256': 'ab'.repeat(32),
          'pdf-sha256': createHash('sha256').update(stale).digest('hex'),
          renderer: 'report-render/1',
          pages: '1',
        },
      }) as never,
    );
    const before = renderer.calls.length;
    const res = await download(owner.headers, reportId);
    expect(res.status).toBe(200);
    expect((res.body as Buffer).equals(PDF)).toBe(true);
    expect(renderer.calls.length).toBe(before + 1);
    expect((await pdfMetadata(pdfKey))['source-sha256']).toBe(
      (await reportRow(ctx, reportId)).sha256,
    );
    expect(await reportObjectVersions(ctx, pdfKey)).toBe(3); // versioned bucket
  });

  it('answers the owner only: another user or organization 404, an override 403, an API key 403', async () => {
    renderer.mode = 'ok';
    const { reportId } = await seeded(owner, org, 'available');
    for (const who of [colleague, foreigner]) {
      const res = await download(who.headers, reportId);
      expect(res.status).toBe(404);
      expect(errorOf(res).code).toBe('assistant_report_not_found');
    }
    expect((await download({}, reportId)).status).toBe(401);
    const bad = await download(owner.headers, 'not-a-uuid');
    expect(bad.status).toBe(400);

    const key = apiKeyHeader(await fx.createApiKey(org, ['assistant:use', 'report:read']));
    for (const path of [`${REPORTS}/${reportId}`, pdfPath(reportId)]) {
      const res = await ctx.http.get(path).set(key).set('X-Forwarded-For', uniqueIp());
      expect(res.status, path).toBe(403);
      expect(res.body.code, path).toBe('user_required');
    }

    const started = await ctx.http
      .post('/api/v1/platform/overrides')
      .set(operator.headers)
      .set('X-Forwarded-For', uniqueIp())
      .send({ organizationId: org.publicId, reason: 'Assistant report PDF isolation check' });
    expect(started.status).toBe(201);
    try {
      const res = await download(bearer(started.body.accessToken as string), reportId);
      expect(res.status).toBe(403);
      expect(errorOf(res).code).toBe('assistant_own_organization_only');
    } finally {
      await ctx.http
        .delete(`/api/v1/platform/overrides/${started.body.overrideId as string}`)
        .set(operator.headers)
        .set('X-Forwarded-For', uniqueIp());
    }
  });

  it('pending, queued and failed reports answer 409; purged 410; the view says pdf unavailable', async () => {
    const before = renderer.calls.length;
    for (const status of ['pending', 'queued', 'failed'] as const) {
      const { reportId } = await seeded(owner, org, status);
      const res = await download(owner.headers, reportId);
      expect(res.status, status).toBe(409);
      expect(errorOf(res).code, status).toBe('assistant_report_not_ready');
      const view = await call(ctx, owner.headers, 'get', `${REPORTS}/${reportId}`);
      expect(view.body.report.pdf, status).toEqual({ available: false });
    }
    const { reportId } = await seeded(owner, org, 'purged');
    const purged = await download(owner.headers, reportId);
    expect(purged.status).toBe(410);
    expect(errorOf(purged).code).toBe('assistant_report_purged');
    expect(renderer.calls.length).toBe(before);
  });

  it('maps the renderer: busy → 503 busy (Retry-After), 413 → too large, down or hanging → 503 unavailable', async () => {
    const { reportId, key } = await seeded(owner, org, 'available');
    renderer.mode = 'busy';
    const busy = await download(owner.headers, reportId);
    expect(busy.status).toBe(503);
    expect(errorOf(busy).code).toBe('assistant_report_pdf_busy');
    expect(busy.headers['retry-after']).toBe('7');

    renderer.mode = 'too_large';
    const large = await download(owner.headers, reportId);
    expect(large.status).toBe(413);
    expect(errorOf(large).code).toBe('assistant_report_pdf_too_large');

    renderer.mode = 'hang';
    const started = Date.now();
    const hang = await download(owner.headers, reportId);
    expect(hang.status).toBe(503);
    expect(errorOf(hang).code).toBe('assistant_report_pdf_unavailable');
    expect(hang.headers['retry-after']).toBe('10');
    expect(Date.now() - started).toBeGreaterThanOrEqual(RENDER_TIMEOUT_MS - 500);

    const port = renderer.port;
    await renderer.stop();
    try {
      const down = await download(owner.headers, reportId);
      expect(down.status).toBe(503);
      expect(errorOf(down).code).toBe('assistant_report_pdf_unavailable');
      expect(down.headers['retry-after']).toBe('10');
    } finally {
      renderer.mode = 'ok';
      await renderer.start(port);
    }
    // Nothing was cached by the failures; HTML unaffected; the next download works.
    expect(await reportObjectExists(ctx, reportPdfKey(key))).toBe(false);
    expect((await call(ctx, owner.headers, 'get', `${REPORTS}/${reportId}`)).body.html).toMatch(
      /^<!doctype html>/,
    );
    expect((await download(owner.headers, reportId)).status).toBe(200);
    // No audit row for a refused download.
    const audited = await ctx.prisma.auditLog.count({
      where: { action: 'assistant.report_pdf_downloaded', resourceId: reportId },
    });
    expect(audited).toBe(1);
  }, 60_000);
});

// ---- the PDF's lifetime (D5, I35) ----------------------------------------------------------

describe('the PDF lives exactly as long as the HTML (D5, I35)', () => {
  it('the retention purge deletes the PDF (every version) before the HTML', async () => {
    renderer.mode = 'ok';
    const { conversation, reportId, row } = await generated(owner, ['traffic']);
    expect((await download(owner.headers, reportId)).status).toBe(200);
    const pdfKey = reportPdfKey(row.objectKey!);
    expect(await reportObjectVersions(ctx, pdfKey)).toBe(1);
    const now = new Date();
    expect(await purgeConversation(conversation, org.id, now)).toHaveLength(1);
    // Purged, object not deleted yet: the PDF route answers 410 and renders nothing.
    const before = renderer.calls.length;
    expect((await download(owner.headers, reportId)).status).toBe(410);
    expect(renderer.calls.length).toBe(before);
    await ctx.get(AssistantRetentionService).deletePurgedReportObjects(now);
    await expectGone(pdfKey);
    await expectGone(row.objectKey!);
    const view = await call(ctx, owner.headers, 'get', `${REPORTS}/${reportId}`);
    expect(view.body.report).toMatchObject({ status: 'purged', pdf: { available: false } });
  });

  it('DELETE of the conversation deletes the PDF with the HTML right away', async () => {
    renderer.mode = 'ok';
    const { conversation, reportId, row } = await generated(colleague, ['threats']);
    expect((await download(colleague.headers, reportId)).status).toBe(200);
    const pdfKey = reportPdfKey(row.objectKey!);
    expect(await reportObjectExists(ctx, pdfKey)).toBe(true);
    const res = await call(ctx, colleague.headers, 'delete', `${A}/conversations/${conversation}`);
    expect(res.status).toBeLessThan(300);
    await expectGone(pdfKey);
    await expectGone(row.objectKey!);
  });

  it('a render that finishes after the purge deletes its own object and answers 410', async () => {
    const { conversation, reportId, key } = await seeded(owner, org, 'available');
    const pdfKey = reportPdfKey(key);
    renderer.mode = 'hold';
    const before = renderer.calls.length;
    const pending = download(owner.headers, reportId).then((r) => r);
    try {
      for (let i = 0; i < 100 && renderer.calls.length === before; i += 1) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      expect(renderer.calls.length).toBe(before + 1);
      const deleted = await call(
        ctx,
        owner.headers,
        'delete',
        `${A}/conversations/${conversation}`,
      );
      expect(deleted.status).toBeLessThan(300);
      await expectGone(key);
    } finally {
      renderer.mode = 'ok';
      renderer.release();
    }
    const res = await pending;
    expect(res.status).toBe(410);
    expect(errorOf(res).code).toBe('assistant_report_purged');
    await expectGone(pdfKey);
  });

  it('the organization purge deletes the PDF objects with the rows', async () => {
    renderer.mode = 'ok';
    const target = await enabledOrg();
    const admin = await memberWith(ctx, fx, target, ALL);
    await enableAssistant(ctx, operator, target, admin);
    const { reportId, key } = await seeded(admin, target, 'available');
    expect((await download(admin.headers, reportId)).status).toBe(200);
    const pdfKey = reportPdfKey(key);
    expect((await reportObjectKeys(ctx, target.id)).sort()).toEqual([key, pdfKey].sort());
    const counts = await ctx
      .get(AssistantTenantDataRepository)
      .purgeOrganization(systemScope(target.id));
    expect(counts).toMatchObject({ ai_chat_reports: 1, reportObjects: 1 });
    await expectGone(pdfKey);
    await expectGone(key);
    expect(await reportObjectKeys(ctx, target.id)).toEqual([]);
  });
});

// ---- switched off and the expensive class (a second app) --------------------------------------

describe('without a renderer URL and the expensive class (a second app)', () => {
  let off: IntegrationApp;

  beforeAll(async () => {
    ({ ctx: off } = await createAssistantApp({
      env: {
        REPORT_RENDER_URL: '',
        REPORT_RENDER_TOKEN: '',
        // Step 6.1 D8: the class limit of this app only (the main app keeps the generous one).
        API_RATE_EXPENSIVE_PER_MINUTE: '3',
      },
    }));
  }, 120_000);

  afterAll(async () => {
    await off?.close();
  });

  it('answers 503 assistant_report_pdf_disabled, pdf.available false, then 429 after the class limit', async () => {
    // A fresh user (its own class bucket); the report is seeded through the main app.
    const user = await memberWith(ctx, fx, org, ALL);
    const { reportId } = await seeded(user, org, 'available');
    const signIn = (await off.http
      .get(`${REPORTS}/${reportId}`)
      .set(user.headers)
      .set('X-Forwarded-For', uniqueIp())) as { status: number; body: Record<string, unknown> };
    expect(signIn.status).toBe(200);
    expect((signIn.body.report as Record<string, unknown>).pdf).toEqual({ available: false });
    const before = renderer.calls.length;
    for (let i = 0; i < 3; i += 1) {
      const res = await download(user.headers, reportId, off);
      expect(res.status).toBe(503);
      expect(errorOf(res).code).toBe('assistant_report_pdf_disabled');
    }
    const limited = await download(user.headers, reportId, off);
    expect(limited.status).toBe(429);
    expect(errorOf(limited).code).toBe('rate_limited');
    expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
    expect(renderer.calls.length).toBe(before);
  });
});
