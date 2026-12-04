/**
 * The false-positive routes of step ATP-9 (docs/plan/steps/48-atp-monitoring-acceptance.md M5,
 * contracts §49) over HTTP with the dependencies stubbed (in-memory candidate and review
 * repositories that keep the organization boundary, an immediate transaction runner, a recording
 * audit): the candidate list (schema, filters, window rules, signed cursor), the review upsert
 * (idempotent, audited once per change, 404 for another organization's or a malformed source),
 * the false-positive report (`fp-report/1`, null rate on a zero base, `503 report_timeout`), and
 * RBAC (401, 403 without `false_positives:read` / `false_positives:review` / `report:read`).
 */
// @covers get /api/v1/reports/false-positives
// @covers get /api/v1/false-positives
// @covers put /api/v1/false-positives/:source/:sourceId/review
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { TenantScope } from '../src/auth-contracts/tenant-scope';
import {
  FalsePositiveCandidateSchema,
  FalsePositivePageSchema,
} from '../src/modules/false-positives/dto/false-positives.schemas';
import type {
  CandidateFilter,
  CandidateRow,
} from '../src/modules/false-positives/repositories/false-positive-candidates.repository';
import type {
  StoredReview,
  ReviewWrite,
} from '../src/modules/false-positives/repositories/false-positive-reviews.repository';
import { ReportQueryTimeoutError } from '../src/modules/reports/domain/report-errors';
import { FalsePositivesReportSchema } from '../src/modules/reports/reports.schemas';
import { createInsightApp, expectCoded, type InsightApp } from './insights-support';
import { immediateRunner } from './support/api-test-app';

const OTHER_ORG = 2n;
const BASE = '/api/v1/false-positives';
const READ = 'false_positives:read';
const REVIEW = 'false_positives:review';

interface WorldCandidate extends Omit<CandidateRow, 'review'> {
  organizationId: bigint;
}

/** Candidates and reviews in memory, organization-checked like the SQL. */
class FpWorld {
  candidates: WorldCandidate[] = [];
  reviews = new Map<string, StoredReview & { organizationId: bigint; write: ReviewWrite }>();
  messages = new Map<bigint, string>();
  private nextId = 1n;

  reset(): void {
    this.candidates = [];
    this.reviews.clear();
    this.messages.clear();
    this.nextId = 1n;
  }

  private key(org: bigint, source: string, sourceId: string): string {
    return `${org}:${source}:${sourceId}`;
  }

  add(organizationId: bigint, patch: Partial<WorldCandidate> = {}): WorldCandidate {
    const n = this.candidates.length + 1;
    const messageId = BigInt(100 + n);
    this.messages.set(messageId, randomUUID());
    const row: WorldCandidate = {
      organizationId,
      source: 'quarantine_release',
      sourceId: randomUUID(),
      occurredAt: new Date(Date.now() - n * 60_000),
      detector: 'url',
      messageId,
      messageReceivedAt: new Date(Date.now() - n * 60_000 - 30_000),
      reasonCodes: ['url.credential_form'],
      releaseMode: 'operator',
      releaseStatus: 'delivered',
      clickVerdict: null,
      becResultId: null,
      ...patch,
    };
    this.candidates.push(row);
    return row;
  }

  private row(c: WorldCandidate): CandidateRow {
    const { organizationId, ...rest } = c;
    const r = this.reviews.get(this.key(organizationId, c.source, c.sourceId));
    return {
      ...rest,
      review: r
        ? {
            verdict: r.verdict,
            note: r.note,
            reviewedByUserId: r.write.reviewedByUserId,
            reviewedAt: r.write.reviewedAt,
          }
        : null,
    };
  }

  readonly candidatesRepository = {
    list: (scope: TenantScope, filter: CandidateFilter) => {
      const cmp = (a: CandidateRow, b: CandidateRow) =>
        b.occurredAt.getTime() - a.occurredAt.getTime() ||
        (a.source < b.source ? 1 : a.source > b.source ? -1 : 0) ||
        (a.sourceId < b.sourceId ? 1 : a.sourceId > b.sourceId ? -1 : 0);
      const after = filter.after;
      return Promise.resolve(
        this.candidates
          .filter((c) => c.organizationId === scope.organizationId)
          .filter((c) => c.occurredAt >= filter.from && c.occurredAt < filter.to)
          .filter((c) => !filter.source || c.source === filter.source)
          .filter((c) => !filter.detector || c.detector === filter.detector)
          .map((c) => this.row(c))
          .filter((r) =>
            filter.review === 'all'
              ? true
              : filter.review === 'pending'
                ? r.review === null
                : r.review !== null,
          )
          .sort(cmp)
          .filter(
            (r) =>
              !after ||
              cmp(r, {
                ...r,
                occurredAt: after.at,
                source: after.source,
                sourceId: after.sourceId,
              }) > 0,
          )
          .slice(0, filter.take),
      );
    },
    one: (scope: TenantScope, source: string, sourceId: string) => {
      const c = this.candidates.find(
        (x) =>
          x.organizationId === scope.organizationId &&
          x.source === source &&
          x.sourceId === sourceId,
      );
      return Promise.resolve(c ? this.row(c) : null);
    },
    becRules: () => Promise.resolve(new Map<string, unknown>()),
  };

  readonly reviewsRepository = {
    findForUpdate: (_tx: unknown, scope: TenantScope, source: string, sourceId: string) => {
      const r = this.reviews.get(this.key(scope.organizationId, source, sourceId));
      return Promise.resolve(
        r ? { id: r.id, publicId: r.publicId, verdict: r.verdict, note: r.note } : null,
      );
    },
    create: (_tx: unknown, scope: TenantScope, publicId: string, write: ReviewWrite) => {
      const id = this.nextId++;
      this.reviews.set(this.key(scope.organizationId, write.source, write.sourcePublicId), {
        id,
        publicId,
        verdict: write.verdict,
        note: write.note,
        organizationId: scope.organizationId,
        write,
      });
      return Promise.resolve({ id, publicId });
    },
    update: (_tx: unknown, scope: TenantScope, id: bigint, write: ReviewWrite) => {
      for (const r of this.reviews.values()) {
        if (r.id === id && r.organizationId === scope.organizationId) {
          Object.assign(r, { verdict: write.verdict, note: write.note, write });
        }
      }
      return Promise.resolve();
    },
    reviewers: (ids: readonly bigint[]) =>
      Promise.resolve(
        new Map(ids.map((id) => [id, { id: '01937a00-aaaa-7bbb-8ccc-0123456789ab', name: 'T' }])),
      ),
  };

  readonly messagesRepository = {
    publicIdMap: (_scope: TenantScope, ids: readonly bigint[]) =>
      Promise.resolve(
        new Map(ids.flatMap((id) => (this.messages.has(id) ? [[id, this.messages.get(id)!]] : []))),
      ),
  };
}

describe('false-positive routes (e2e, dependencies stubbed)', () => {
  let t: InsightApp;
  const world = new FpWorld();
  let org: bigint;
  let own: WorldCandidate;
  let foreign: WorldCandidate;

  beforeAll(async () => {
    const { FalsePositiveCandidatesRepository } =
      await import('../src/modules/false-positives/repositories/false-positive-candidates.repository');
    const { FalsePositiveReviewsRepository } =
      await import('../src/modules/false-positives/repositories/false-positive-reviews.repository');
    const { MessagesRepository } = await import('../src/modules/tenant-data/messages.repository');
    const { TransactionRunner } = await import('../src/database/transaction-runner');
    t = await createInsightApp(
      {},
      {
        override: (b) =>
          b
            .overrideProvider(FalsePositiveCandidatesRepository)
            .useValue(world.candidatesRepository)
            .overrideProvider(FalsePositiveReviewsRepository)
            .useValue(world.reviewsRepository)
            .overrideProvider(MessagesRepository)
            .useValue(world.messagesRepository)
            .overrideProvider(TransactionRunner)
            .useValue(immediateRunner),
      },
    );
    org = t.principals.organizationId;
  }, 60_000);

  afterAll(async () => {
    await t?.close();
  });

  beforeEach(() => {
    world.reset();
    t.kv.entries.clear();
    t.doubles.audit.entries.length = 0;
    own = world.add(org);
    world.add(org, {
      source: 'url_warn_continue',
      detector: 'url',
      releaseMode: null,
      releaseStatus: null,
      clickVerdict: 'suspicious',
    });
    world.add(org, {
      source: 'bec_feedback',
      detector: 'bec',
      releaseMode: null,
      releaseStatus: null,
      reasonCodes: ['bec.display_name_spoof'],
    });
    foreign = world.add(OTHER_ORG);
  });

  const asUser = (permissions: string[]) =>
    t.principals.user(permissions, { mfaAuthenticated: true }).bearer();
  const reviewPath = (c: { source: string; sourceId: string }) =>
    `${BASE}/${c.source}/${c.sourceId}/review`;

  it('lists the organization’s pending candidates with the schema, filters and a signed cursor', async () => {
    const auth = await asUser([READ]);
    const res = await t.http().get(BASE).set(auth).expect(200);
    const parsed = FalsePositivePageSchema.safeParse(res.body);
    expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
    const ids = (res.body.data as { sourceId: string }[]).map((c) => c.sourceId);
    expect(ids).toHaveLength(3);
    expect(ids).toContain(own.sourceId);
    expect(ids).not.toContain(foreign.sourceId);
    expect(res.body.data[0]).toMatchObject({
      id: `quarantine_release:${own.sourceId}`,
      detector: 'url',
      message: { id: world.messages.get(own.messageId!) },
      detail: { releaseMode: 'operator', releaseStatus: 'delivered' },
      review: null,
    });
    // Filters.
    const clicks = await t.http().get(`${BASE}?source=url_warn_continue`).set(auth).expect(200);
    expect(clicks.body.data).toHaveLength(1);
    expect(clicks.body.data[0].detail).toEqual({ clickVerdict: 'suspicious' });
    const bec = await t.http().get(`${BASE}?detector=bec`).set(auth).expect(200);
    expect(bec.body.data.map((c: { source: string }) => c.source)).toEqual(['bec_feedback']);
    expect((await t.http().get(`${BASE}?review=reviewed`).set(auth).expect(200)).body.data).toEqual(
      [],
    );
    // Paging with a signed cursor bound to the filters.
    const page1 = await t.http().get(`${BASE}?limit=2`).set(auth).expect(200);
    expect(page1.body.data).toHaveLength(2);
    expect(page1.body.nextCursor).toEqual(expect.any(String));
    const cursor = encodeURIComponent(page1.body.nextCursor as string);
    const page2 = await t.http().get(`${BASE}?limit=2&cursor=${cursor}`).set(auth).expect(200);
    expect(page2.body.data).toHaveLength(1);
    expect(page2.body.nextCursor).toBeNull();
    const all = [...page1.body.data, ...page2.body.data].map((c: { id: string }) => c.id);
    expect(new Set(all).size).toBe(3);
    expectCoded(
      (await t.http().get(`${BASE}?limit=2&source=bec_feedback&cursor=${cursor}`).set(auth)).body,
      'cursor_invalid',
    );
    expectCoded((await t.http().get(`${BASE}?cursor=garbage`).set(auth)).body, 'cursor_invalid');
  });

  it('validates the list query (strict, limit, window)', async () => {
    const auth = await asUser([READ]);
    for (const query of [
      'unknown=1',
      'limit=0',
      'limit=101',
      'source=other',
      'review=done',
      'detector=nope',
      'from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z',
      'from=2026-01-01T00:00:00Z&to=2026-12-01T00:00:00Z',
      'to=yesterday',
    ]) {
      const res = await t.http().get(`${BASE}?${query}`).set(auth);
      expect(res.status, query).toBe(400);
      expectCoded(res.body, 'validation_failed');
    }
  });

  it('records a review idempotently, audits each change once, and moves the candidate to reviewed', async () => {
    const auth = await asUser([READ, REVIEW]);
    const body = { verdict: 'confirmed_false_positive', note: 'Vendor portal' };
    const first = await t.http().put(reviewPath(own)).set(auth).send(body).expect(200);
    const parsed = FalsePositiveCandidateSchema.safeParse(first.body);
    expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
    expect(first.body.review).toMatchObject({
      verdict: 'confirmed_false_positive',
      note: 'Vendor portal',
      reviewedBy: { name: 'T' },
    });
    expect(t.doubles.audit.actions()).toEqual(['false_positive.reviewed']);
    const metadata = t.doubles.audit.entries[0]!.metadata as Record<string, unknown>;
    expect(metadata).toMatchObject({
      source: 'quarantine_release',
      sourceId: own.sourceId,
      before: null,
      after: 'confirmed_false_positive',
      noteLength: 'Vendor portal'.length,
    });
    expect(JSON.stringify(metadata)).not.toContain('Vendor portal');
    // Same body again: no write, no audit.
    await t.http().put(reviewPath(own)).set(auth).send(body).expect(200);
    expect(t.doubles.audit.entries).toHaveLength(1);
    expect(world.reviews.size).toBe(1);
    // A changed verdict updates the row and audits once more.
    const changed = await t
      .http()
      .put(reviewPath(own))
      .set(auth)
      .send({ verdict: 'not_false_positive' })
      .expect(200);
    expect(changed.body.review).toMatchObject({ verdict: 'not_false_positive', note: null });
    expect(t.doubles.audit.entries).toHaveLength(2);
    expect(t.doubles.audit.entries[1]!.metadata).toMatchObject({
      before: 'confirmed_false_positive',
      after: 'not_false_positive',
    });
    expect(world.reviews.size).toBe(1);
    // Pending list no longer holds it; reviewed does.
    const pending = await t.http().get(BASE).set(auth).expect(200);
    expect(pending.body.data.map((c: { sourceId: string }) => c.sourceId)).not.toContain(
      own.sourceId,
    );
    const reviewed = await t.http().get(`${BASE}?review=reviewed`).set(auth).expect(200);
    expect(reviewed.body.data.map((c: { sourceId: string }) => c.sourceId)).toEqual([own.sourceId]);
  });

  it('answers 404 false_positive_not_found for foreign, unknown and malformed sources, 400 for a bad body', async () => {
    const auth = await asUser([READ, REVIEW]);
    const ok = { verdict: 'inconclusive' };
    for (const path of [
      reviewPath(foreign),
      reviewPath({ source: 'quarantine_release', sourceId: randomUUID() }),
      reviewPath({ source: 'bec_feedback', sourceId: own.sourceId }),
      reviewPath({ source: 'other', sourceId: own.sourceId }),
      reviewPath({ source: 'quarantine_release', sourceId: 'not-a-uuid' }),
    ]) {
      const res = await t.http().put(path).set(auth).send(ok);
      expect(res.status, path).toBe(404);
      expectCoded(res.body, 'false_positive_not_found');
    }
    expect(world.reviews.size).toBe(0);
    for (const body of [
      {},
      { verdict: 'maybe' },
      { verdict: 'inconclusive', note: 'x'.repeat(501) },
      { verdict: 'inconclusive', extra: true },
    ]) {
      const res = await t.http().put(reviewPath(own)).set(auth).send(body);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expectCoded(res.body, 'validation_failed');
    }
    expect(t.doubles.audit.entries).toHaveLength(0);
  });

  it('refuses without the permissions and without authentication', async () => {
    await t
      .http()
      .get(BASE)
      .set(await asUser(['report:read']))
      .expect(403);
    await t
      .http()
      .put(reviewPath(own))
      .set(await asUser([READ]))
      .send({ verdict: 'inconclusive' })
      .expect(403);
    await t
      .http()
      .get('/api/v1/reports/false-positives')
      .set(await asUser([READ, REVIEW]))
      .expect(403);
    await t.http().get(BASE).expect(401);
    await t.http().put(reviewPath(own)).send({ verdict: 'inconclusive' }).expect(401);
    await t.http().get('/api/v1/reports/false-positives').expect(401);
    expect(world.reviews.size).toBe(0);
  });

  describe('GET /reports/false-positives', () => {
    beforeEach(() => {
      t.doubles.reports.fpBecSignals = () => Promise.resolve({ signals: 2, reviewed: 1 });
      t.doubles.reports.fpBecBase = () => Promise.resolve(8);
      t.doubles.reports.fpReleaseSignals = () =>
        Promise.resolve([
          { detector: 'url', signals: 3, reviewed: 2 },
          { detector: 'rspamd', signals: 1, reviewed: 0 },
        ]);
      t.doubles.reports.fpReleaseBase = () => Promise.resolve(0);
      t.doubles.reports.fpClicks = () =>
        Promise.resolve({ warned: 6, continued: { signals: 4, reviewed: 1 } });
      t.doubles.reports.fpReviews = () =>
        Promise.resolve([
          { verdict: 'confirmed_false_positive', count: 3 },
          { verdict: 'not_false_positive', count: 1 },
        ]);
      t.doubles.reports.fpTopConfirmedCodes = () =>
        Promise.resolve([{ code: 'url.credential_form', count: 2 }]);
    });

    it('serves fp-report/1 with rates, a null rate on a zero base, detectors and reviews', async () => {
      const res = await t
        .http()
        .get('/api/v1/reports/false-positives')
        .set(await asUser(['report:read']))
        .expect(200);
      const parsed = FalsePositivesReportSchema.safeParse(res.body);
      expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
      expect(res.body.sources).toEqual([
        { source: 'bec_feedback', signals: 2, base: 8, rate: 0.25 },
        { source: 'quarantine_release', signals: 4, base: 0, rate: null },
        { source: 'url_warn_continue', signals: 4, base: 10, rate: 0.4 },
      ]);
      expect(res.body.byDetector).toEqual([
        { detector: 'url', signals: 7 },
        { detector: 'bec', signals: 2 },
        { detector: 'rspamd', signals: 1 },
      ]);
      expect(res.body.reviews).toEqual({
        confirmedFalsePositive: 3,
        notFalsePositive: 1,
        inconclusive: 0,
        pending: 6,
        confirmedRate: 0.75,
      });
      expect(res.body.topConfirmedReasonCodes).toEqual([{ code: 'url.credential_form', count: 2 }]);
    });

    it('rejects bad windows and maps a timeout to 503 report_timeout', async () => {
      const auth = await asUser(['report:read']);
      for (const q of ['granularity=hour', 'from=2020-01-01T00:00:00Z', 'unknown=1']) {
        expect((await t.http().get(`/api/v1/reports/false-positives?${q}`).set(auth)).status).toBe(
          400,
        );
      }
      t.doubles.reports.fpClicks = () => Promise.reject(new ReportQueryTimeoutError('fp_clicks'));
      const res = await t.http().get('/api/v1/reports/false-positives').set(auth);
      expect(res.status).toBe(503);
      expectCoded(res.body, 'report_timeout');
    });
  });
});
