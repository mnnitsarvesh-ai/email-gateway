/**
 * Tenant isolation of the step ATP-9 false-positive routes against the real writer, replica and
 * Redis (docs/plan/steps/48-atp-monitoring-acceptance.md M5; contracts §49): organization B's
 * users and API keys never see organization A's candidates or reviews (by any filter or source),
 * B's review of A's source event answers `404 false_positive_not_found` and changes nothing of
 * A's, and the false-positive report counts of each organization are exactly its own (identical
 * fixtures in both; a review in A never shows in B's numbers). The tenant comes from the
 * authenticated principal only: an `X-Organization-Id`-style header is ignored.
 */
// @covers get /api/v1/reports/false-positives
// @covers get /api/v1/false-positives
// @covers put /api/v1/false-positives/:source/:sourceId/review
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
const WINDOW = {
  from: new Date(FP_BASE.getTime() - FP_HOUR_MS).toISOString(),
  to: new Date(Math.ceil((Date.now() + 2 * FP_HOUR_MS) / FP_HOUR_MS) * FP_HOUR_MS).toISOString(),
};
const windowQuery = `from=${encodeURIComponent(WINDOW.from)}&to=${encodeURIComponent(WINDOW.to)}`;

let ctx: IntegrationApp;
let fx: Fixtures;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let a: SeededFpSources;
let b: SeededFpSources;
let analystA: Record<string, string>;
let analystB: Record<string, string>;
let keyB: string;
let reportKeyA: string;
let reportKeyB: string;

const sourceIdsOf = (s: SeededFpSources): string[] =>
  [s.becFeedback, s.becNoCodes, s.policyEntry, s.click].filter((x): x is string => !!x);

async function freshReport(organizationId: bigint, key: string) {
  await ctx.kv.del(reportCacheKey(organizationId, 'false_positives', WINDOW));
  return ctx.http.get(`${REPORT}?${windowQuery}`).set(apiKeyHeader(key));
}

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  orgA = await fx.createOrganization({ slugPrefix: 'fpiso' });
  orgB = await fx.createOrganization({ slugPrefix: 'fpiso' });
  fx.registerCleanup(async () => {
    for (const o of [orgA, orgB]) if (o) await deleteFpFixtures(ctx, o.id);
  });
  const userA = await fx.createUser(orgA, { roles: ['security_analyst'], mfa: true });
  const userB = await fx.createUser(orgB, { roles: ['security_analyst'], mfa: true });
  analystA = bearer((await loginWithMfa(ctx, fx, userA)).accessToken);
  analystB = bearer((await loginWithMfa(ctx, fx, userB)).accessToken);
  keyB = await fx.createApiKey(orgB, ['false_positives:read', 'false_positives:review']);
  reportKeyA = await fx.createApiKey(orgA, ['report:read']);
  reportKeyB = await fx.createApiKey(orgB, ['report:read']);
  a = await seedFpSources(ctx, orgA, userA);
  b = await seedFpSources(ctx, orgB, userB);
  await waitFor(
    () =>
      reader(ctx).urlClickEvent.count({ where: { organizationId: { in: [orgA.id, orgB.id] } } }),
    4,
  );
  // A reviews one of its signals (writer), visible on the replica before the assertions.
  await ctx.http
    .put(`${BASE}/quarantine_release/${a.policyEntry}/review`)
    .set(analystA)
    .send({ verdict: 'confirmed_false_positive', note: 'Reviewed by A' })
    .expect(200);
  await waitFor(
    () => reader(ctx).falsePositiveReview.count({ where: { organizationId: orgA.id } }),
    1,
  );
}, 180_000);

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
}, 120_000);

const snapshotA = async () =>
  JSON.stringify(
    await ctx.prisma.falsePositiveReview.findMany({
      where: { organizationId: orgA.id },
      orderBy: { id: 'asc' },
    }),
    (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v),
  );

describe('organization B never reaches organization A’s false-positive data', () => {
  it('B’s lists never contain A’s candidates or reviews, by any filter', async () => {
    for (const auth of [analystB, apiKeyHeader(keyB)]) {
      for (const filter of [
        '',
        '&review=all',
        '&review=reviewed',
        '&source=bec_feedback',
        '&source=quarantine_release',
        '&source=url_warn_continue',
        '&detector=url',
      ]) {
        const res = await ctx.http.get(`${BASE}?${windowQuery}${filter}`).set(auth).expect(200);
        const ids = (res.body.data as { sourceId: string }[]).map((c) => c.sourceId);
        for (const id of sourceIdsOf(a)) expect(ids, filter).not.toContain(id);
        expect(JSON.stringify(res.body)).not.toContain(a.messagePublicId);
        expect(JSON.stringify(res.body)).not.toContain('Reviewed by A');
      }
      const all = await ctx.http.get(`${BASE}?${windowQuery}&review=all`).set(auth).expect(200);
      expect((all.body.data as { sourceId: string }[]).map((c) => c.sourceId).sort()).toEqual(
        sourceIdsOf(b).sort(),
      );
      // B has no review: its reviewed list is empty although A has one.
      const reviewed = await ctx.http
        .get(`${BASE}?${windowQuery}&review=reviewed`)
        .set(auth)
        .expect(200);
      expect(reviewed.body.data).toEqual([]);
    }
  });

  it('B’s review of any of A’s source events answers 404 false_positive_not_found; nothing of A changes', async () => {
    const before = await snapshotA();
    const targets: Array<[string, string]> = [
      ['bec_feedback', a.becFeedback!],
      ['bec_feedback', a.becNoCodes!],
      ['bec_feedback', a.becDuplicate!],
      ['quarantine_release', a.policyEntry!],
      ['url_warn_continue', a.click!],
    ];
    for (const auth of [analystB, apiKeyHeader(keyB)]) {
      for (const [source, id] of targets) {
        const res = await ctx.http
          .put(`${BASE}/${source}/${id}/review`)
          .set(auth)
          .send({ verdict: 'not_false_positive' });
        expect(res.status, `${source}:${id}`).toBe(404);
        expect(res.body.code).toBe('false_positive_not_found');
      }
    }
    expect(await snapshotA()).toBe(before);
    expect(await ctx.prisma.falsePositiveReview.count({ where: { organizationId: orgB.id } })).toBe(
      0,
    );
    expect(
      await ctx.prisma.auditLog.count({
        where: { organizationId: orgB.id, action: 'false_positive.reviewed' },
      }),
    ).toBe(0);
  });

  it('a client-supplied organization header never switches the tenant', async () => {
    const res = await ctx.http
      .get(`${BASE}?${windowQuery}&review=all`)
      .set(analystB)
      .set('X-Organization-Id', orgA.publicId)
      .expect(200);
    const ids = (res.body.data as { sourceId: string }[]).map((c) => c.sourceId);
    for (const id of sourceIdsOf(a)) expect(ids).not.toContain(id);
  });

  it('report counts are per organization: identical fixtures, A’s review only in A', async () => {
    const reportA = await freshReport(orgA.id, reportKeyA);
    const reportB = await freshReport(orgB.id, reportKeyB);
    expect(reportA.status).toBe(200);
    expect(reportB.status).toBe(200);
    const expectedSources = [
      { source: 'bec_feedback', signals: 2, base: 2, rate: 1 },
      { source: 'quarantine_release', signals: 1, base: 2, rate: 0.5 },
      { source: 'url_warn_continue', signals: 1, base: 2, rate: 0.5 },
    ];
    expect(reportA.body.sources).toEqual(expectedSources);
    expect(reportB.body.sources).toEqual(expectedSources);
    expect(reportA.body.reviews).toMatchObject({ confirmedFalsePositive: 1, pending: 3 });
    expect(reportB.body.reviews).toEqual({
      confirmedFalsePositive: 0,
      notFalsePositive: 0,
      inconclusive: 0,
      pending: 4,
      confirmedRate: null,
    });
    expect(reportB.body.topConfirmedReasonCodes).toEqual([]);
  });
});
