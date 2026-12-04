import { randomBytes } from 'node:crypto';
import { Prisma } from '@email-gateway/database';
import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { systemScope } from '../../../auth-contracts/tenant-scope';
import { CursorCodec } from '../../../http/cursor/cursor-codec';
import type { TransactionRunner } from '../../../database/transaction-runner';
import type { MessagesRepository } from '../../tenant-data/messages.repository';
import {
  FalsePositiveCandidateSchema,
  FalsePositivePageSchema,
} from '../dto/false-positives.schemas';
import type {
  CandidateFilter,
  CandidateRow,
  FalsePositiveCandidatesRepository,
} from '../repositories/false-positive-candidates.repository';
import type { FalsePositiveReviewsRepository } from '../repositories/false-positive-reviews.repository';
import type { FalsePositiveMetrics } from './false-positive-metrics';
import {
  candidateView,
  FALSE_POSITIVE_AUDIT,
  FalsePositivesService,
  parseCandidateRef,
  resolveFalsePositiveWindow,
} from './false-positives.service';

const scope = systemScope(7n);
const principal: UserPrincipal = {
  kind: 'user',
  userId: 3n,
  userPublicId: '01937a00-aaaa-7bbb-8ccc-0123456789ab',
  organizationId: 7n,
  organizationPublicId: '01937a00-0000-7000-8000-000000000007',
  organizationKind: 'customer',
  sessionId: 's',
  mfaAuthenticated: true,
  mfaEnrollmentRequired: false,
  permissions: new Set(['false_positives:read', 'false_positives:review']),
};
const ID = '01937a6e-4c2a-7b1e-9f00-5d1c2b3a4e5f';
const now = new Date('2026-12-04T10:00:00.000Z');

const row = (over: Partial<CandidateRow> = {}): CandidateRow => ({
  source: 'url_warn_continue',
  sourceId: ID,
  occurredAt: new Date('2026-12-03T12:00:00.000Z'),
  detector: 'url',
  messageId: 11n,
  messageReceivedAt: new Date('2026-12-03T11:59:00.000Z'),
  reasonCodes: ['url.credential_form'],
  releaseMode: null,
  releaseStatus: null,
  clickVerdict: 'suspicious',
  becResultId: null,
  review: null,
  ...over,
});

function setup(
  rows: CandidateRow[] = [row()],
  stored: { verdict: string; note: string | null } | null = null,
) {
  const list = vi.fn((_s: unknown, f: CandidateFilter) => Promise.resolve(rows.slice(0, f.take)));
  const candidates = {
    list,
    one: vi.fn(() => Promise.resolve(rows[0] ?? null)),
    becRules: vi.fn(() => Promise.resolve(new Map<string, unknown>())),
  };
  const reviews = {
    findForUpdate: vi.fn(() =>
      Promise.resolve(
        stored && { id: 5n, publicId: 'r-public', verdict: stored.verdict, note: stored.note },
      ),
    ),
    create: vi.fn(() => Promise.resolve({ id: 5n, publicId: 'r-public' })),
    update: vi.fn(() => Promise.resolve()),
    reviewers: vi.fn((ids: readonly bigint[]) =>
      Promise.resolve(new Map(ids.map((id) => [id, { id: principal.userPublicId, name: 'Dana' }]))),
    ),
  };
  const messages = {
    publicIdMap: vi.fn((_s: unknown, ids: readonly bigint[]) =>
      Promise.resolve(
        new Map(ids.map((id) => [id, `01937a6d-0f11-7c3d-8a2b-${String(id).padStart(12, '0')}`])),
      ),
    ),
  };
  const tx = {} as Prisma.TransactionClient;
  const transactions = { run: vi.fn((fn: (t: Prisma.TransactionClient) => unknown) => fn(tx)) };
  const audit = {
    record: vi.fn(() => Promise.resolve()),
    actorFrom: vi.fn(() => ({ type: 'user', id: principal.userPublicId })),
  };
  const metrics = { reviews: { inc: vi.fn() } };
  const codec = new CursorCodec({
    API_CURSOR_KEY: randomBytes(32).toString('hex'),
    API_CURSOR_KEY_PREVIOUS: undefined,
    API_CURSOR_TTL_SECONDS: 86_400,
  });
  const service = new FalsePositivesService(
    candidates as unknown as FalsePositiveCandidatesRepository,
    reviews as unknown as FalsePositiveReviewsRepository,
    messages as unknown as MessagesRepository,
    transactions as unknown as TransactionRunner,
    audit as unknown as AuditService,
    codec,
    metrics as unknown as FalsePositiveMetrics,
  );
  return { service, candidates, reviews, audit, metrics, transactions, list };
}

describe('resolveFalsePositiveWindow (M5)', () => {
  it('defaults to the last 7 days and allows at most 90', () => {
    expect(resolveFalsePositiveWindow({}, now)).toEqual({
      from: new Date('2026-11-27T10:00:00.000Z'),
      to: now,
    });
    const to = '2026-12-01T00:00:00.000Z';
    expect(resolveFalsePositiveWindow({ to }, now).from.toISOString()).toBe(
      '2026-11-24T00:00:00.000Z',
    );
    expect(() =>
      resolveFalsePositiveWindow({ from: '2026-09-01T00:00:00.000Z', to }, now),
    ).toThrow();
    expect(() => resolveFalsePositiveWindow({ from: to, to }, now)).toThrow();
    expect(
      resolveFalsePositiveWindow({ from: '2026-09-02T00:00:00.000Z', to }, now).from.toISOString(),
    ).toBe('2026-09-02T00:00:00.000Z');
  });
});

describe('parseCandidateRef', () => {
  it('accepts a known source and a UUID (lower-cased), else 404 false_positive_not_found', () => {
    expect(parseCandidateRef('bec_feedback', ID.toUpperCase())).toEqual({
      source: 'bec_feedback',
      sourceId: ID,
    });
    for (const [s, i] of [
      ['other', ID],
      ['bec_feedback', 'nope'],
      [undefined, ID],
    ]) {
      expect(() => parseCandidateRef(s, i)).toThrow(
        expect.objectContaining({ code: 'false_positive_not_found' }) as Error,
      );
    }
  });
});

describe('candidateView (false-positive-candidate/1)', () => {
  it('maps each source to the content-free view', () => {
    const click = candidateView(row(), 'm-1', null, undefined);
    expect(FalsePositiveCandidateSchema.parse({ ...click, message: null })).toBeTruthy();
    expect(click).toMatchObject({
      id: `url_warn_continue:${ID}`,
      detector: 'url',
      message: { id: 'm-1', receivedAt: '2026-12-03T11:59:00.000Z' },
      detail: { clickVerdict: 'suspicious' },
      review: null,
    });
    const release = candidateView(
      row({
        source: 'quarantine_release',
        detector: 'attachment',
        releaseMode: 'self',
        releaseStatus: 'dispatched',
        clickVerdict: null,
      }),
      null,
      null,
      undefined,
    );
    expect(release.message).toBeNull();
    expect(release.detail).toEqual({ releaseMode: 'self', releaseStatus: 'dispatched' });
    const rules = [
      {
        id: 'A1',
        code: 'bec.auth.dmarc_fail',
        category: 'auth',
        severity: 'medium',
        weight: 20,
        suppressed: null,
      },
    ];
    const bec = candidateView(
      row({
        source: 'bec_feedback',
        detector: 'bec',
        reasonCodes: [],
        clickVerdict: null,
        becResultId: 4n,
      }),
      'm-2',
      { id: principal.userPublicId, name: 'Dana' },
      rules,
    );
    expect(bec.reasonCodes).toEqual(['bec.auth.dmarc_fail']);
    expect(bec.detail).toEqual({ becReasonCodes: ['bec.auth.dmarc_fail'] });
    const reviewed = candidateView(
      row({
        review: { verdict: 'inconclusive', note: null, reviewedByUserId: 3n, reviewedAt: now },
      }),
      'm-1',
      { id: principal.userPublicId, name: 'Dana' },
      undefined,
    );
    expect(reviewed.review).toEqual({
      verdict: 'inconclusive',
      note: null,
      reviewedBy: { id: principal.userPublicId, name: 'Dana' },
      reviewedAt: now.toISOString(),
    });
  });
});

describe('FalsePositivesService.list', () => {
  it('pages with a signed cursor bound to the window and filters', async () => {
    const rows = [0, 1, 2].map((i) =>
      row({
        sourceId: `01937a6e-4c2a-7b1e-9f00-5d1c2b3a4e5${i}`,
        occurredAt: new Date(now.getTime() - (i + 1) * 60_000),
      }),
    );
    const { service, list } = setup(rows);
    const query = { review: 'pending' as const, limit: 2 };
    const first = await service.list(principal, scope, query, now);
    expect(FalsePositivePageSchema.parse(first)).toBeTruthy();
    expect(first.data).toHaveLength(2);
    expect(first.nextCursor).not.toBeNull();
    expect(list.mock.calls[0]![1]).toMatchObject({
      from: new Date('2026-11-27T10:00:00.000Z'),
      to: now,
      review: 'pending',
      take: 3,
      after: undefined,
    });
    // The second page keeps the first page's window even later, and starts after the last row.
    await service.list(
      principal,
      scope,
      { ...query, cursor: first.nextCursor! },
      new Date(now.getTime() + 3_600_000),
    );
    expect(list.mock.calls[1]![1]).toMatchObject({
      from: new Date('2026-11-27T10:00:00.000Z'),
      to: now,
      after: { at: rows[1]!.occurredAt, source: 'url_warn_continue', sourceId: rows[1]!.sourceId },
    });
    // Another filter set refuses the cursor.
    await expect(
      service.list(
        principal,
        scope,
        { ...query, source: 'bec_feedback', cursor: first.nextCursor! },
        now,
      ),
    ).rejects.toMatchObject({ code: 'cursor_invalid' });
  });
});

describe('FalsePositivesService.review (M4)', () => {
  const body = { verdict: 'confirmed_false_positive' as const, note: 'vendor' };

  it('first decision: inserts the snapshot, audits in the transaction, counts', async () => {
    const t = setup();
    const view = await t.service.review(
      principal,
      scope,
      'url_warn_continue',
      ID,
      body,
      '203.0.113.1',
    );
    expect(t.reviews.create).toHaveBeenCalledWith(
      expect.anything(),
      scope,
      expect.any(String),
      expect.objectContaining({
        source: 'url_warn_continue',
        sourcePublicId: ID,
        detector: 'url',
        reasonCodes: ['url.credential_form'],
        verdict: 'confirmed_false_positive',
        note: 'vendor',
        reviewedByUserId: 3n,
      }),
    );
    expect(t.audit.record).toHaveBeenCalledTimes(1);
    const [entry, tx] = t.audit.record.mock.calls[0] as unknown as [
      Record<string, unknown>,
      unknown,
    ];
    expect(tx).toBeDefined();
    expect(entry).toMatchObject({
      organizationId: 7n,
      action: FALSE_POSITIVE_AUDIT.action,
      resourceType: 'false_positive_review',
      resourceId: 'r-public',
      sourceIp: '203.0.113.1',
      metadata: {
        source: 'url_warn_continue',
        sourceId: ID,
        before: null,
        after: 'confirmed_false_positive',
        noteLength: 6,
      },
    });
    expect(JSON.stringify(entry.metadata)).not.toContain('vendor');
    expect(t.metrics.reviews.inc).toHaveBeenCalledWith({
      source: 'url_warn_continue',
      verdict: 'confirmed_false_positive',
    });
    expect(view.review).toMatchObject({ verdict: 'confirmed_false_positive', note: 'vendor' });
  });

  it('an identical verdict and note is a no-op (no write, no audit, no metric)', async () => {
    const t = setup(
      [
        row({
          review: {
            verdict: 'confirmed_false_positive',
            note: 'vendor',
            reviewedByUserId: 3n,
            reviewedAt: now,
          },
        }),
      ],
      { verdict: 'confirmed_false_positive', note: 'vendor' },
    );
    const view = await t.service.review(principal, scope, 'url_warn_continue', ID, body, null);
    expect(t.reviews.create).not.toHaveBeenCalled();
    expect(t.reviews.update).not.toHaveBeenCalled();
    expect(t.audit.record).not.toHaveBeenCalled();
    expect(t.metrics.reviews.inc).not.toHaveBeenCalled();
    expect(view.review?.reviewedAt).toBe(now.toISOString());
  });

  it('a changed verdict updates the row and audits before/after; an empty note is null', async () => {
    const t = setup([row()], { verdict: 'confirmed_false_positive', note: 'vendor' });
    await t.service.review(
      principal,
      scope,
      'url_warn_continue',
      ID,
      { verdict: 'not_false_positive', note: '  ' },
      null,
    );
    expect(t.reviews.update).toHaveBeenCalledWith(
      expect.anything(),
      scope,
      5n,
      expect.objectContaining({ verdict: 'not_false_positive', note: null }),
    );
    const [entry] = t.audit.record.mock.calls[0] as unknown as [{ metadata: unknown }];
    expect(entry.metadata).toMatchObject({
      before: 'confirmed_false_positive',
      after: 'not_false_positive',
      noteLength: 0,
    });
  });

  it('404 when the event is not a signal of the organization; nothing is written', async () => {
    const t = setup([]);
    await expect(
      t.service.review(principal, scope, 'bec_feedback', ID, body, null),
    ).rejects.toMatchObject({ code: 'false_positive_not_found' });
    expect(t.reviews.findForUpdate).not.toHaveBeenCalled();
    expect(t.audit.record).not.toHaveBeenCalled();
  });

  it('retries once when two first reviews raced on the unique key', async () => {
    const t = setup();
    const race = new Prisma.PrismaClientKnownRequestError('dup', {
      code: 'P2002',
      clientVersion: 'x',
      meta: { target: 'false_positive_reviews_organization_id_source_source_public__key' },
    });
    t.reviews.create.mockRejectedValueOnce(race);
    await t.service.review(principal, scope, 'url_warn_continue', ID, body, null);
    expect(t.transactions.run).toHaveBeenCalledTimes(2);
    expect(t.metrics.reviews.inc).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['P2034', {}],
    ['P2010', { code: '1213' }],
  ])('retries when two first reviews deadlocked on their gap locks (%s)', async (code, meta) => {
    const t = setup();
    t.reviews.create.mockRejectedValueOnce(
      new Prisma.PrismaClientKnownRequestError('deadlock', { code, clientVersion: 'x', meta }),
    );
    await t.service.review(principal, scope, 'url_warn_continue', ID, body, null);
    expect(t.transactions.run).toHaveBeenCalledTimes(2);
    expect(t.metrics.reviews.inc).toHaveBeenCalledTimes(1);
  });

  it('gives up after three lost races and does not retry other errors', async () => {
    const t = setup();
    const deadlock = new Prisma.PrismaClientKnownRequestError('deadlock', {
      code: 'P2034',
      clientVersion: 'x',
    });
    t.reviews.create.mockRejectedValue(deadlock);
    await expect(
      t.service.review(principal, scope, 'url_warn_continue', ID, body, null),
    ).rejects.toBe(deadlock);
    expect(t.transactions.run).toHaveBeenCalledTimes(3);

    const u = setup();
    const other = new Prisma.PrismaClientKnownRequestError('fk', {
      code: 'P2003',
      clientVersion: 'x',
    });
    u.reviews.create.mockRejectedValueOnce(other);
    await expect(
      u.service.review(principal, scope, 'url_warn_continue', ID, body, null),
    ).rejects.toBe(other);
    expect(u.transactions.run).toHaveBeenCalledTimes(1);
    expect(u.metrics.reviews.inc).not.toHaveBeenCalled();
  });

  it('an API key review has no reviewer', async () => {
    const t = setup();
    const view = await t.service.review(
      {
        kind: 'api_key',
        apiKeyId: 1n,
        apiKeyPublicId: 'k',
        organizationId: 7n,
        organizationPublicId: 'o',
        permissions: new Set(),
      },
      scope,
      'url_warn_continue',
      ID,
      body,
      null,
    );
    expect((t.reviews.create.mock.calls[0] as unknown[])[3]).toMatchObject({
      reviewedByUserId: null,
    });
    expect(view.review?.reviewedBy).toBeNull();
  });
});
