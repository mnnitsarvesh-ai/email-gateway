/**
 * Step ATP-9 M5 (docs/plan/steps/48-atp-monitoring-acceptance.md; contracts §49) over HTTP
 * against the real writer, replica and Redis: `GET /false-positives` (the organization's pending
 * signals of the three sources, filters, cursor pages, validation), `PUT
 * /false-positives/{source}/{sourceId}/review` (idempotent on an identical body, one
 * `false_positive.reviewed` audit row per change, the candidate moves from pending to reviewed,
 * 404 for events that are not signals) and `GET /reports/false-positives` (numbers on seeded rows
 * of all three sources, a `null` rate on a zero base, the reviews), RBAC with real roles
 * (`security_analyst` reviews, `compliance_auditor` reads only, `read_only_user` neither), and
 * the latency of both reads (10 calls each, logged for docs/performance/atp-baselines.md) and
 * concurrent first reviews of one event (both answer 200; one row).
 * Synthetic organizations and rows, removed afterwards.
 */
// @covers get /api/v1/reports/false-positives
// @covers get /api/v1/false-positives
// @covers put /api/v1/false-positives/:source/:sourceId/review
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { reportCacheKey } from '../src/modules/reports/domain/report-cache-key';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import {
  deleteFpFixtures,
  FP_BASE,
  FP_HOUR_MS,
  seedFpSources,
  type SeededFpSources,
} from './support/false-positives';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { apiKeyHeader, bearer, loginWithMfa } from './support/http';
import { reader, waitFor } from './support/insights';

const BASE = '/api/v1/false-positives';
const REPORT = '/api/v1/reports/false-positives';
let ctx: IntegrationApp;
let fx: Fixtures;
let org: FixtureOrganization;
let clicksOnly: FixtureOrganization;
let s: SeededFpSources;
let analyst: Record<string, string>;
let auditor: Record<string, string>;
let readOnly: Record<string, string>;
let readKey: string;
let reportKey: string;
let clicksOnlyReportKey: string;

/** Whole-hour window around the fixtures and the reviews written now. */
const WINDOW = {
  from: new Date(FP_BASE.getTime() - FP_HOUR_MS).toISOString(),
  to: new Date(Math.ceil((Date.now() + 2 * FP_HOUR_MS) / FP_HOUR_MS) * FP_HOUR_MS).toISOString(),
};
const windowQuery = `from=${encodeURIComponent(WINDOW.from)}&to=${encodeURIComponent(WINDOW.to)}`;

/** The report without the cached copy (the executor caches per organization and window). */
async function freshReport(
  organizationId: bigint,
  auth: Record<string, string>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  await ctx.kv.del(reportCacheKey(organizationId, 'false_positives', WINDOW));
  return ctx.http.get(`${REPORT}?${windowQuery}`).set(auth);
}

function percentile(samples: number[], p: number): number {
  const sorted = [...samples].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]!;
}

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  org = await fx.createOrganization({ slugPrefix: 'fproutes' });
  clicksOnly = await fx.createOrganization({ slugPrefix: 'fproutes' });
  fx.registerCleanup(async () => {
    for (const o of [org, clicksOnly]) if (o) await deleteFpFixtures(ctx, o.id);
  });
  const analystUser = await fx.createUser(org, { roles: ['security_analyst'], mfa: true });
  const auditorUser = await fx.createUser(org, { roles: ['compliance_auditor'], mfa: true });
  const readOnlyUser = await fx.createUser(org, { roles: ['read_only_user'], mfa: true });
  analyst = bearer((await loginWithMfa(ctx, fx, analystUser)).accessToken);
  auditor = bearer((await loginWithMfa(ctx, fx, auditorUser)).accessToken);
  readOnly = bearer((await loginWithMfa(ctx, fx, readOnlyUser)).accessToken);
  readKey = await fx.createApiKey(org, ['false_positives:read']);
  reportKey = await fx.createApiKey(org, ['report:read']);
  clicksOnlyReportKey = await fx.createApiKey(clicksOnly, ['report:read']);
  s = await seedFpSources(ctx, org, analystUser);
  await seedFpSources(ctx, clicksOnly, null, { clicks: true });
  await waitFor(
    () =>
      reader(ctx).urlClickEvent.count({
        where: { organizationId: { in: [org.id, clicksOnly.id] } },
      }),
    4,
  );
}, 180_000);

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
}, 120_000);

describe('GET /false-positives', () => {
  it('lists the four pending signals of the organization, newest first, content-free', async () => {
    for (const auth of [analyst, auditor, apiKeyHeader(readKey)]) {
      const res = await ctx.http.get(`${BASE}?${windowQuery}`).set(auth).expect(200);
      expect(res.body.data.map((c: { id: string }) => c.id)).toEqual([
        `url_warn_continue:${s.click}`,
        `quarantine_release:${s.policyEntry}`,
        `bec_feedback:${s.becNoCodes}`,
        `bec_feedback:${s.becFeedback}`,
      ]);
      expect(res.body.nextCursor).toBeNull();
      expect(res.body.data[1]).toMatchObject({
        source: 'quarantine_release',
        detector: 'url',
        message: { id: s.messagePublicId },
        detail: { releaseMode: 'operator', releaseStatus: 'delivered' },
        review: null,
      });
      const text = JSON.stringify(res.body);
      expect(text).not.toContain('@fp-routes.test');
      expect(text).not.toContain('.eml');
    }
  });

  it('filters by source, detector and review, and pages with the signed cursor', async () => {
    const q = (extra: string) => ctx.http.get(`${BASE}?${windowQuery}&${extra}`).set(analyst);
    const bec = await q('source=bec_feedback').expect(200);
    expect(bec.body.data.map((c: { sourceId: string }) => c.sourceId)).toEqual([
      s.becNoCodes,
      s.becFeedback,
    ]);
    // The feedback without disputed codes falls back to the BEC result's rule codes.
    expect(bec.body.data[0].reasonCodes).toEqual(['bec.auth.dmarc_fail']);
    const url = await q('detector=url').expect(200);
    expect(url.body.data).toHaveLength(2);
    const page1 = await q('limit=3').expect(200);
    expect(page1.body.data).toHaveLength(3);
    const page2 = await q(
      `limit=3&cursor=${encodeURIComponent(page1.body.nextCursor as string)}`,
    ).expect(200);
    expect(page2.body.data.map((c: { sourceId: string }) => c.sourceId)).toEqual([s.becFeedback]);
    expect(page2.body.nextCursor).toBeNull();
    const foreignFilters = await q(
      `limit=3&source=bec_feedback&cursor=${encodeURIComponent(page1.body.nextCursor as string)}`,
    );
    expect(foreignFilters.status).toBe(400);
    expect(foreignFilters.body.code).toBe('cursor_invalid');
  });

  it('answers 400 validation_failed for invalid queries', async () => {
    for (const query of [
      'unknown=1',
      'limit=0',
      'limit=101',
      'source=other',
      'review=done',
      `from=${encodeURIComponent(new Date(Date.now() - 91 * 86_400_000).toISOString())}`,
      `from=${encodeURIComponent(WINDOW.to)}&to=${encodeURIComponent(WINDOW.from)}`,
    ]) {
      const res = await ctx.http.get(`${BASE}?${query}`).set(analyst);
      expect(res.status, query).toBe(400);
      expect(res.body.code).toBe('validation_failed');
    }
  });
});

describe('PUT /false-positives/{source}/{sourceId}/review', () => {
  const path = (source: string, id: string) => `${BASE}/${source}/${id}/review`;
  const auditRows = (resourceId?: string) =>
    ctx.prisma.auditLog.count({
      where: {
        organizationId: org.id,
        action: 'false_positive.reviewed',
        ...(resourceId !== undefined && { resourceId }),
      },
    });

  it('refuses roles without false_positives:review and principals without read (403)', async () => {
    const body = { verdict: 'inconclusive' };
    expect(
      (await ctx.http.put(path('url_warn_continue', s.click!)).set(auditor).send(body)).status,
    ).toBe(403);
    expect(
      (
        await ctx.http
          .put(path('url_warn_continue', s.click!))
          .set(apiKeyHeader(readKey))
          .send(body)
      ).status,
    ).toBe(403);
    expect((await ctx.http.get(BASE).set(readOnly)).status).toBe(403);
    expect((await ctx.http.get(BASE).set(apiKeyHeader(reportKey))).status).toBe(403);
    expect(await auditRows()).toBe(0);
  });

  it('answers 404 for events that are not signals and 400 for invalid bodies', async () => {
    for (const [source, id] of [
      ['quarantine_release', s.manualEntry!],
      ['quarantine_release', s.refusedEntry!],
      ['bec_feedback', s.becFalseNegative!],
      ['bec_feedback', s.becDuplicate!],
      ['url_warn_continue', s.warnedClick!],
      ['url_warn_continue', randomUUID()],
      ['bec_feedback', s.click!],
    ] as const) {
      const res = await ctx.http
        .put(path(source, id))
        .set(analyst)
        .send({ verdict: 'confirmed_false_positive' });
      expect(res.status, `${source}:${id}`).toBe(404);
      expect(res.body.code).toBe('false_positive_not_found');
    }
    for (const body of [
      {},
      { verdict: 'yes' },
      { verdict: 'inconclusive', note: 'x'.repeat(501) },
    ]) {
      const res = await ctx.http.put(path('url_warn_continue', s.click!)).set(analyst).send(body);
      expect(res.status).toBe(400);
      expect(res.body.code).toBe('validation_failed');
    }
    expect(await auditRows()).toBe(0);
  });

  it('stores a decision idempotently; a verdict change writes exactly one more audit row', async () => {
    const target = path('quarantine_release', s.policyEntry!);
    const body = { verdict: 'confirmed_false_positive', note: 'Known vendor portal' };
    const first = await ctx.http.put(target).set(analyst).send(body).expect(200);
    expect(first.body).toMatchObject({
      id: `quarantine_release:${s.policyEntry}`,
      review: { verdict: 'confirmed_false_positive', note: 'Known vendor portal' },
    });
    expect(first.body.review.reviewedBy).toEqual({
      id: expect.any(String),
      name: expect.any(String),
    });
    const stored = await ctx.prisma.falsePositiveReview.findMany({
      where: { organizationId: org.id },
    });
    expect(stored).toHaveLength(1);
    const reviewId = stored[0]!.publicId;
    expect(await auditRows(reviewId)).toBe(1);
    // Identical body: no new row, no new audit.
    await ctx.http.put(target).set(analyst).send(body).expect(200);
    expect(await ctx.prisma.falsePositiveReview.count({ where: { organizationId: org.id } })).toBe(
      1,
    );
    expect(await auditRows(reviewId)).toBe(1);
    // A changed verdict: the same row, one more audit row with before/after.
    const changed = await ctx.http
      .put(target)
      .set(analyst)
      .send({ verdict: 'not_false_positive', note: 'Known vendor portal' })
      .expect(200);
    expect(changed.body.review.verdict).toBe('not_false_positive');
    expect(await auditRows(reviewId)).toBe(2);
    const audit = await ctx.prisma.auditLog.findFirst({
      where: { organizationId: org.id, resourceId: reviewId },
      orderBy: { id: 'desc' },
    });
    expect(audit?.metadata).toMatchObject({
      source: 'quarantine_release',
      before: 'confirmed_false_positive',
      after: 'not_false_positive',
    });
    expect(JSON.stringify(audit?.metadata)).not.toContain('vendor');
    // Back to confirmed (for the report below) and a BEC review.
    await ctx.http.put(target).set(analyst).send(body).expect(200);
    await ctx.http
      .put(path('bec_feedback', s.becFeedback!))
      .set(analyst)
      .send({ verdict: 'confirmed_false_positive' })
      .expect(200);
    // The candidates move from pending to reviewed (replica).
    await expect
      .poll(
        async () => {
          const res = await ctx.http.get(`${BASE}?${windowQuery}&review=reviewed`).set(analyst);
          const data = (res.body as { data?: { sourceId: string }[] }).data;
          return data?.map((c) => c.sourceId).sort();
        },
        { timeout: 15_000, interval: 200 },
      )
      .toEqual([s.becFeedback, s.policyEntry].sort());
    const pending = await ctx.http.get(`${BASE}?${windowQuery}`).set(analyst).expect(200);
    expect(pending.body.data.map((c: { sourceId: string }) => c.sourceId)).toEqual([
      s.click,
      s.becNoCodes,
    ]);
  });
});

describe('GET /reports/false-positives', () => {
  it('counts the seeded rows of all three sources, the reviews and the confirmed codes', async () => {
    await expect
      .poll(
        async () =>
          (
            (await freshReport(org.id, apiKeyHeader(reportKey))).body.reviews as
              { confirmedFalsePositive: number } | undefined
          )?.confirmedFalsePositive,
        { timeout: 15_000, interval: 200 },
      )
      .toBe(2);
    const res = await freshReport(org.id, apiKeyHeader(reportKey));
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      version: 'fp-report/1',
      window: WINDOW,
      sources: [
        // Two flagged results, each one signal (a second analyst's marking is not counted).
        { source: 'bec_feedback', signals: 2, base: 2, rate: 1 },
        { source: 'quarantine_release', signals: 1, base: 2, rate: 0.5 },
        { source: 'url_warn_continue', signals: 1, base: 2, rate: 0.5 },
      ],
      byDetector: [
        { detector: 'bec', signals: 2 },
        { detector: 'url', signals: 2 },
      ],
      reviews: {
        confirmedFalsePositive: 2,
        notFalsePositive: 0,
        inconclusive: 0,
        pending: 2,
        confirmedRate: 1,
      },
    });
    const codes = (res.body.topConfirmedReasonCodes as { code: string }[]).map((c) => c.code);
    expect(codes).toEqual(expect.arrayContaining(['bec.auth.dmarc_fail', 'url.credential_form']));
  });

  it('answers a null rate on a zero base', async () => {
    const res = await freshReport(clicksOnly.id, apiKeyHeader(clicksOnlyReportKey));
    expect(res.status).toBe(200);
    expect(res.body.sources).toEqual([
      { source: 'bec_feedback', signals: 0, base: 0, rate: null },
      { source: 'quarantine_release', signals: 0, base: 0, rate: null },
      { source: 'url_warn_continue', signals: 1, base: 2, rate: 0.5 },
    ]);
    expect(res.body.reviews).toMatchObject({ pending: 1, confirmedRate: null });
  });

  it('refuses principals without report:read (403)', async () => {
    expect((await ctx.http.get(REPORT).set(apiKeyHeader(readKey))).status).toBe(403);
  });
});

describe('latency (docs/performance/atp-baselines.md, FP endpoints)', () => {
  it('logs p50/p95 of 10 calls of each read', async () => {
    const time = async (fn: () => Promise<unknown>) => {
      const samples: number[] = [];
      for (let i = 0; i < 10; i += 1) {
        const start = performance.now();
        await fn();
        samples.push(performance.now() - start);
      }
      return { p50: percentile(samples, 50), p95: percentile(samples, 95) };
    };
    const list = await time(() =>
      ctx.http.get(`${BASE}?${windowQuery}&review=all`).set(analyst).expect(200),
    );
    const reportMiss = await time(async () => {
      const res = await freshReport(org.id, apiKeyHeader(reportKey));
      expect(res.status).toBe(200);
    });
    const reportHit = await time(() =>
      ctx.http.get(`${REPORT}?${windowQuery}`).set(apiKeyHeader(reportKey)).expect(200),
    );
    const fmt = (x: { p50: number; p95: number }) =>
      `p50 ${x.p50.toFixed(1)} ms, p95 ${x.p95.toFixed(1)} ms`;
    process.stdout.write(
      `[fp-latency] GET /false-positives (review=all, 4 signals): ${fmt(list)}; ` +
        `GET /reports/false-positives cache miss: ${fmt(reportMiss)}; cache hit: ${fmt(reportHit)}\n`,
    );
    expect(list.p95).toBeGreaterThan(0);
  });
});

describe('concurrent first reviews of one event', () => {
  it('two parallel PUTs with different verdicts both answer 200 and store one row', async () => {
    // Fresh continued clicks (signals nobody reviewed yet) plus the still pending BEC signal.
    const clicks: string[] = [];
    for (let i = 0; i < 8; i += 1) {
      const publicId = randomUUID();
      await ctx.prisma.urlClickEvent.create({
        data: {
          clickedAt: new Date(FP_BASE.getTime() + (55 + i) * 60_000),
          publicId,
          organizationId: org.id,
          messageId: s.messageId,
          messageReceivedAt: s.messageReceivedAt,
          urlSeq: 0,
          decision: 'continued',
          verdict: 'suspicious',
          reasonCodes: ['url.credential_form'],
          tokenKid: 1,
          durationMs: 5,
        },
      });
      clicks.push(publicId);
    }
    const targets: Array<['url_warn_continue' | 'bec_feedback', string]> = [
      ...clicks.map((id) => ['url_warn_continue', id] as ['url_warn_continue', string]),
      ['bec_feedback', s.becNoCodes!],
    ];
    const verdicts = ['confirmed_false_positive', 'not_false_positive'] as const;
    // Both first reviews of each event run at once: one insert loses on the unique key (READ
    // COMMITTED; a deadlock under REPEATABLE READ) and is retried.
    const responses = await Promise.all(
      targets.flatMap(([source, id]) =>
        verdicts.map((verdict) =>
          ctx.http.put(`${BASE}/${source}/${id}/review`).set(analyst).send({ verdict }),
        ),
      ),
    );
    const failures = responses
      .filter((r) => r.status !== 200)
      .map((r) => `${r.status} ${(r.body as { code?: string }).code ?? ''}`);
    expect(failures).toEqual([]);
    for (const [source, id] of targets) {
      const rows = await ctx.prisma.falsePositiveReview.findMany({
        where: { organizationId: org.id, source, sourcePublicId: id },
      });
      expect(rows, `${source}:${id}`).toHaveLength(1);
      expect(verdicts).toContain(rows[0]!.verdict);
      // The winner's insert, then the loser's change of verdict.
      expect(
        await ctx.prisma.auditLog.count({
          where: {
            organizationId: org.id,
            action: 'false_positive.reviewed',
            resourceId: rows[0]!.publicId,
          },
        }),
      ).toBe(2);
    }
  });
});
