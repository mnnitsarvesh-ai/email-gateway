/**
 * Step ATP-9 M3/M4, §3 (docs/plan/steps/48-atp-monitoring-acceptance.md) against the real MySQL
 * writer and replica: false-positive candidates computed on read from the three source tables
 * (BEC false-positive feedback, the first dispatched/delivered release of a policy quarantine
 * entry, URL warn-continue clicks), their filters and keyset cursor, the 404 of a non-signal or
 * another organization's event, the review upsert (idempotent on an identical body, audited
 * `false_positive.reviewed` in the same transaction, `fp_reviews_total`), the false-positive
 * report numbers, EXPLAIN of the statements (organization-first indexes) and the organization
 * purge. Two synthetic organizations; every row is removed afterwards. The route-level suites
 * (RBAC, validation, OpenAPI) are WP2's.
 */
import { randomUUID } from 'node:crypto';
import { MetricsService } from '@email-gateway/common';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { UserPrincipal } from '../src/auth-contracts/principal';
import { systemScope, type TenantScope } from '../src/auth-contracts/tenant-scope';
import {
  candidateSql,
  type CandidateFilter,
} from '../src/modules/false-positives/repositories/false-positive-candidates.repository';
import { FalsePositivesService } from '../src/modules/false-positives/services/false-positives.service';
import { FalsePositiveTenantDataRepository } from '../src/modules/tenant-data/false-positive-tenant-data.repository';
import { QuarantineTenantDataRepository } from '../src/modules/tenant-data/quarantine-tenant-data.repository';
import { reportSql } from '../src/modules/reports/reports.repository';
import { ReportsService } from '../src/modules/reports/reports.service';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import {
  createFixtures,
  type FixtureOrganization,
  type Fixtures,
  type FixtureUser,
} from './support/fixtures';
import { explain, reader, waitFor } from './support/insights';

let ctx: IntegrationApp;
let fx: Fixtures;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let userA: FixtureUser;
let service: FalsePositivesService;

const HOUR = 3_600_000;
/** Fixture events lie in the last hours; report windows are whole hours. */
const base = new Date(Math.floor(Date.now() / HOUR) * HOUR - 6 * HOUR);
const at = (minutes: number) => new Date(base.getTime() + minutes * 60_000);

interface Seeded {
  messageId: bigint;
  messagePublicId: string;
  messageReceivedAt: Date;
  becFeedback: string;
  becFalseNegative: string;
  becNoCodes: string;
  becDuplicate: string;
  policyEntry: string;
  manualEntry: string;
  refusedEntry: string;
  click: string;
  warnedClick: string;
}

const seeded = new Map<bigint, Seeded>();

function principalOf(org: FixtureOrganization, user: FixtureUser): UserPrincipal {
  return {
    kind: 'user',
    userId: user.id,
    userPublicId: user.publicId,
    organizationId: org.id,
    organizationPublicId: org.publicId,
    organizationKind: 'customer',
    sessionId: randomUUID(),
    mfaAuthenticated: true,
    mfaEnrollmentRequired: false,
    permissions: new Set(['false_positives:read', 'false_positives:review']),
  };
}

let scanSeq = BigInt(Date.now()) * 1000n;

/** One quarantine entry with release logs `(status, createdAt)` (as the executor writes them). */
async function entryWithReleases(
  org: FixtureOrganization,
  s: Pick<Seeded, 'messageId' | 'messageReceivedAt'>,
  origin: 'policy' | 'manual',
  rcptSeq: number,
  releases: Array<{ status: 'dispatched' | 'delivered' | 'refused'; createdAt: Date }>,
): Promise<string> {
  const p = ctx.prisma;
  const quarantinedAt = at(5 + rcptSeq);
  const entry = await p.quarantineMessage.create({
    data: {
      organizationId: org.id,
      messageId: s.messageId,
      messageReceivedAt: s.messageReceivedAt,
      recipientId: BigInt(900_000 + rcptSeq),
      rcptSeq,
      recipientAddress: `rcpt${rcptSeq}@fp-fixture.test`,
      direction: 'inbound',
      kind: 'quarantine',
      origin,
      reason: origin === 'policy' ? 'phishing' : 'manual',
      status: 'released',
      envelopeFrom: 'sender@fp-fixture.test',
      reasonCodes: ['url.dnsbl_phishing', 'url.credential_form'],
      primaryEngine: 'url',
      emlObjectKey: `org/${org.id}/eml/fp-fixture.eml`,
      quarantinedAt,
      expiresAt: new Date(quarantinedAt.getTime() + 30 * 86_400_000),
      stateChangedAt: quarantinedAt,
    },
    select: { id: true, publicId: true },
  });
  for (const release of releases) {
    const action = await p.quarantineAction.create({
      data: {
        organizationId: org.id,
        quarantineMessageId: entry.id,
        action: 'release',
        actorType: 'user',
        createdAt: release.createdAt,
      },
      select: { id: true },
    });
    await p.quarantineReleaseLog.create({
      data: {
        organizationId: org.id,
        quarantineMessageId: entry.id,
        actionId: action.id,
        releasePublicId: randomUUID(),
        mode: 'operator',
        requestedByType: 'user',
        releasedTo: 'original_recipients',
        status: release.status,
        createdAt: release.createdAt,
      },
    });
  }
  return entry.publicId;
}

async function seed(org: FixtureOrganization, user: FixtureUser): Promise<Seeded> {
  const p = ctx.prisma;
  const messageReceivedAt = at(0);
  const identity = await p.messageIdentity.create({
    data: {
      organizationId: org.id,
      ingestKey: `fp-it-${randomUUID()}`,
      receivedAt: messageReceivedAt,
    },
    select: { id: true, publicId: true },
  });
  const messageId = identity.id;
  /** One suspicious BEC result (its own scan) of the message. */
  const becResult = async () => {
    scanSeq += 1n;
    const scanId = scanSeq;
    const { id } = await p.becScanResult.create({
      data: {
        receivedAt: messageReceivedAt,
        messageId,
        organizationId: org.id,
        scanId,
        lifecycleRound: 0,
        engineVersion: 'bec/1;fixture',
        rulesVersion: 'bec-map/1',
        settingsVersion: 'bec-map/1;fixture',
        lexiconVersion: 'lex/1',
        textVersion: 'bec-text/1',
        deterministicScore: 60,
        score: 60,
        deterministicVerdict: 'suspicious',
        verdict: 'suspicious',
        inputs: {},
        rules: [
          {
            id: 'A1',
            code: 'bec.auth.dmarc_fail',
            category: 'auth',
            severity: 'medium',
            weight: 20,
            suppressed: null,
          },
        ],
        durationMs: 3,
      },
      select: { id: true },
    });
    return { scanId, id };
  };
  const feedback = (
    result: { scanId: bigint; id: bigint },
    kind: 'false_positive' | 'false_negative',
    minute: number,
    codes: string[] | null,
    createdByUserId: bigint | null,
  ) =>
    p.becFeedback
      .create({
        data: {
          publicId: randomUUID(),
          organizationId: org.id,
          messageId,
          messageReceivedAt,
          scanId: result.scanId,
          becResultId: result.id,
          kind,
          ...(codes !== null && { reasonCodes: codes }),
          createdByUserId,
          createdAt: at(minute),
        },
        select: { publicId: true },
      })
      .then((r) => r.publicId);
  const first = await becResult();
  const second = await becResult();
  const becFeedback = await feedback(first, 'false_positive', 30, ['bec.auth.dmarc_fail'], user.id);
  const becFalseNegative = await feedback(first, 'false_negative', 31, null, null);
  // A false-positive feedback of a second result without disputed codes: the view falls back to
  // the result's rule codes.
  const becNoCodes = await feedback(second, 'false_positive', 32, null, null);
  // A second analyst marks the first result too: the same detection, not a second signal.
  const becDuplicate = await feedback(first, 'false_positive', 33, null, null);
  const s = { messageId, messageReceivedAt };
  const policyEntry = await entryWithReleases(org, s, 'policy', 0, [
    { status: 'delivered', createdAt: at(40) },
    // A later release of the same entry: still one signal, at the first release's time.
    { status: 'dispatched', createdAt: at(41) },
  ]);
  const manualEntry = await entryWithReleases(org, s, 'manual', 1, [
    { status: 'delivered', createdAt: at(42) },
  ]);
  const refusedEntry = await entryWithReleases(org, s, 'policy', 2, [
    { status: 'refused', createdAt: at(43) },
  ]);
  const click = async (decision: 'continued' | 'warned', minute: number) => {
    const publicId = randomUUID();
    await p.urlClickEvent.create({
      data: {
        clickedAt: at(minute),
        publicId,
        organizationId: org.id,
        messageId,
        messageReceivedAt,
        urlSeq: 0,
        decision,
        verdict: 'suspicious',
        reasonCodes: ['url.credential_form'],
        tokenKid: 1,
        durationMs: 5,
      },
    });
    return publicId;
  };
  return {
    messageId,
    messagePublicId: identity.publicId,
    messageReceivedAt,
    becFeedback,
    becFalseNegative,
    becNoCodes,
    becDuplicate,
    policyEntry,
    manualEntry,
    refusedEntry,
    click: await click('continued', 50),
    warnedClick: await click('warned', 51),
  };
}

async function cleanupOrg(id: bigint): Promise<void> {
  const p = ctx.prisma;
  const where = { organizationId: id };
  await ctx.get(FalsePositiveTenantDataRepository).purgeOrganization(systemScope(id));
  await ctx.get(QuarantineTenantDataRepository).purgeOrganization(systemScope(id));
  await p.becFeedback.deleteMany({ where });
  await p.becScanResult.deleteMany({ where });
  await p.urlClickEvent.deleteMany({ where });
  await p.messageIdentity.deleteMany({ where });
  await p.auditLog.deleteMany({ where: { ...where, action: 'false_positive.reviewed' } });
}

/** From before the fixtures to after the reviews (written now). */
const WINDOW_TO = new Date(Date.now() + 2 * HOUR);
const windowAll = () => ({ from: at(-60).toISOString(), to: WINDOW_TO.toISOString() });
const listQuery = (over: Record<string, unknown> = {}) => ({
  ...windowAll(),
  review: 'all' as const,
  limit: 50,
  ...over,
});

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  orgA = await fx.createOrganization({ slugPrefix: 'fp' });
  orgB = await fx.createOrganization({ slugPrefix: 'fp' });
  fx.registerCleanup(async () => {
    for (const org of [orgA, orgB]) if (org) await cleanupOrg(org.id);
  });
  userA = await fx.createUser(orgA, { roles: ['security_analyst'] });
  const userB = await fx.createUser(orgB, { roles: ['security_analyst'] });
  seeded.set(orgA.id, await seed(orgA, userA));
  seeded.set(orgB.id, await seed(orgB, userB));
  service = ctx.get(FalsePositivesService);
  // The candidate list reads the replica.
  await waitFor(
    () =>
      reader(ctx).urlClickEvent.count({
        where: { organizationId: { in: [orgA.id, orgB.id] } },
      }),
    4,
  );
}, 180_000);

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
}, 120_000);

describe('false-positive candidates (M4, replica)', () => {
  it('lists exactly the three signals of the organization, newest first, content-free', async () => {
    const a = seeded.get(orgA.id)!;
    const page = await service.list(principalOf(orgA, userA), systemScope(orgA.id), listQuery());
    expect(page.nextCursor).toBeNull();
    expect(page.data.map((c) => c.id)).toEqual([
      `url_warn_continue:${a.click}`,
      `quarantine_release:${a.policyEntry}`,
      `bec_feedback:${a.becNoCodes}`,
      `bec_feedback:${a.becFeedback}`,
    ]);
    const [click, release, becNoCodes, bec] = page.data;
    expect(click).toMatchObject({
      source: 'url_warn_continue',
      detector: 'url',
      occurredAt: at(50).toISOString(),
      message: { id: a.messagePublicId, receivedAt: a.messageReceivedAt.toISOString() },
      reasonCodes: ['url.credential_form'],
      detail: { clickVerdict: 'suspicious' },
      review: null,
    });
    // The first qualifying release is the signal time; the later one is not a second signal.
    expect(release).toMatchObject({
      detector: 'url',
      occurredAt: at(40).toISOString(),
      reasonCodes: ['url.dnsbl_phishing', 'url.credential_form'],
      detail: { releaseMode: 'operator', releaseStatus: 'delivered' },
    });
    expect(bec).toMatchObject({
      detector: 'bec',
      reasonCodes: ['bec.auth.dmarc_fail'],
      detail: { becReasonCodes: ['bec.auth.dmarc_fail'] },
    });
    // Without disputed codes the result's rule codes are shown.
    expect(becNoCodes!.reasonCodes).toEqual(['bec.auth.dmarc_fail']);
    const text = JSON.stringify(page);
    for (const forbidden of ['fp-fixture.test', 'sender@', 'rcpt0']) {
      expect(text).not.toContain(forbidden);
    }
  });

  it('filters by source and detector and pages with the keyset cursor', async () => {
    const scope = systemScope(orgA.id);
    const p = principalOf(orgA, userA);
    const ids = async (over: Record<string, unknown>) =>
      (await service.list(p, scope, listQuery(over))).data.map((c) => c.source);
    expect(await ids({ source: 'bec_feedback' })).toEqual(['bec_feedback', 'bec_feedback']);
    expect(await ids({ detector: 'url' })).toEqual(['url_warn_continue', 'quarantine_release']);
    expect(await ids({ detector: 'bec' })).toEqual(['bec_feedback', 'bec_feedback']);
    expect(await ids({ detector: 'rspamd' })).toEqual([]);
    expect(await ids({ source: 'url_warn_continue', detector: 'bec' })).toEqual([]);

    const all = (await service.list(p, scope, listQuery())).data.map((c) => c.id);
    const seen: string[] = [];
    let cursor: string | undefined;
    for (let i = 0; i < 10; i += 1) {
      const page = await service.list(p, scope, listQuery({ limit: 1, ...(cursor && { cursor }) }));
      seen.push(...page.data.map((c) => c.id));
      if (page.nextCursor === null) break;
      cursor = page.nextCursor;
    }
    expect(seen).toEqual(all);
    // A cursor is bound to its filters.
    const first = await service.list(p, scope, listQuery({ limit: 1 }));
    await expect(
      service.list(
        p,
        scope,
        listQuery({ limit: 1, source: 'bec_feedback', cursor: first.nextCursor! }),
      ),
    ).rejects.toMatchObject({ code: 'cursor_invalid' });
  });

  it('get answers 404 for non-signals and for another organization’s events', async () => {
    const a = seeded.get(orgA.id)!;
    const b = seeded.get(orgB.id)!;
    const scopeA = systemScope(orgA.id);
    expect((await service.get(scopeA, 'quarantine_release', a.policyEntry)).sourceId).toBe(
      a.policyEntry,
    );
    for (const [source, id] of [
      ['bec_feedback', a.becFalseNegative],
      // Not the result's first false-positive feedback: one signal per flagged result.
      ['bec_feedback', a.becDuplicate],
      ['quarantine_release', a.manualEntry],
      ['quarantine_release', a.refusedEntry],
      ['url_warn_continue', a.warnedClick],
      ['bec_feedback', b.becFeedback],
      ['quarantine_release', b.policyEntry],
      ['url_warn_continue', b.click],
      ['url_warn_continue', 'not-a-uuid'],
      ['unknown', a.click],
    ] as const) {
      await expect(service.get(scopeA, source, id), `${source}:${id}`).rejects.toMatchObject({
        code: 'false_positive_not_found',
      });
    }
    // B's list never contains A's events.
    const listB = await service.list(principalOf(orgB, userA), systemScope(orgB.id), listQuery());
    expect(listB.data.map((c) => c.sourceId)).not.toContain(a.click);
    expect(listB.data).toHaveLength(4);
  });
});

describe('review upsert (M4, writer)', () => {
  const metric = async (source: string, verdict: string) => {
    const text = await ctx.get(MetricsService).metrics();
    const line = text
      .split('\n')
      .find(
        (l) =>
          l.startsWith('fp_reviews_total{') &&
          l.includes(`source="${source}"`) &&
          l.includes(`verdict="${verdict}"`),
      );
    return line ? Number(line.split(' ').at(-1)) : 0;
  };
  const audits = (resourceId: string) =>
    ctx.prisma.auditLog.findMany({
      where: { organizationId: orgA.id, action: 'false_positive.reviewed', resourceId },
      orderBy: { id: 'asc' },
      select: { metadata: true, actorId: true },
    });

  it('stores, audits and counts a decision; an identical body is a no-op; a change updates', async () => {
    const a = seeded.get(orgA.id)!;
    const scope = systemScope(orgA.id);
    const p = principalOf(orgA, userA);
    const before = await metric('url_warn_continue', 'confirmed_false_positive');
    const view = await service.review(
      p,
      scope,
      'url_warn_continue',
      a.click,
      { verdict: 'confirmed_false_positive', note: 'Known vendor portal' },
      '203.0.113.9',
    );
    expect(view.review).toMatchObject({
      verdict: 'confirmed_false_positive',
      note: 'Known vendor portal',
      reviewedBy: { id: userA.publicId },
    });
    const row = await ctx.prisma.falsePositiveReview.findUniqueOrThrow({
      where: {
        organizationId_source_sourcePublicId: {
          organizationId: orgA.id,
          source: 'url_warn_continue',
          sourcePublicId: a.click,
        },
      },
    });
    expect(row).toMatchObject({
      detector: 'url',
      reasonCodes: ['url.credential_form'],
      messageId: a.messageId,
      reviewedByUserId: userA.id,
    });
    let rows = await audits(row.publicId);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.metadata).toMatchObject({
      source: 'url_warn_continue',
      sourceId: a.click,
      before: null,
      after: 'confirmed_false_positive',
      noteLength: 19,
      messageId: a.messagePublicId,
    });
    expect(JSON.stringify(rows[0]!.metadata)).not.toContain('vendor portal');
    expect(await metric('url_warn_continue', 'confirmed_false_positive')).toBe(before + 1);

    // Identical body: same row, no audit, no metric.
    await service.review(
      p,
      scope,
      'url_warn_continue',
      a.click,
      { verdict: 'confirmed_false_positive', note: 'Known vendor portal' },
      null,
    );
    expect(await audits(row.publicId)).toHaveLength(1);
    expect(await metric('url_warn_continue', 'confirmed_false_positive')).toBe(before + 1);

    // A changed verdict updates the row and is audited with before/after.
    const changed = await service.review(
      p,
      scope,
      'url_warn_continue',
      a.click,
      { verdict: 'not_false_positive' },
      null,
    );
    expect(changed.review).toMatchObject({ verdict: 'not_false_positive', note: null });
    rows = await audits(row.publicId);
    expect(rows).toHaveLength(2);
    expect(rows[1]!.metadata).toMatchObject({
      before: 'confirmed_false_positive',
      after: 'not_false_positive',
      noteLength: 0,
    });
    expect(await ctx.prisma.falsePositiveReview.count({ where: { organizationId: orgA.id } })).toBe(
      1,
    );
  });

  it('review filter, snapshot of BEC codes, cross-organization refusal and the report', async () => {
    const a = seeded.get(orgA.id)!;
    const b = seeded.get(orgB.id)!;
    const scope = systemScope(orgA.id);
    const p = principalOf(orgA, userA);
    await service.review(
      p,
      scope,
      'bec_feedback',
      a.becNoCodes,
      { verdict: 'confirmed_false_positive' },
      null,
    );
    await service.review(
      p,
      scope,
      'quarantine_release',
      a.policyEntry,
      { verdict: 'confirmed_false_positive' },
      null,
    );
    const snap = await ctx.prisma.falsePositiveReview.findFirstOrThrow({
      where: { organizationId: orgA.id, sourcePublicId: a.becNoCodes },
    });
    expect(snap).toMatchObject({ detector: 'bec', reasonCodes: ['bec.auth.dmarc_fail'] });
    // A's analyst cannot review B's events (404, nothing written).
    await expect(
      service.review(p, scope, 'bec_feedback', b.becFeedback, { verdict: 'inconclusive' }, null),
    ).rejects.toMatchObject({ code: 'false_positive_not_found' });
    expect(await ctx.prisma.falsePositiveReview.count({ where: { organizationId: orgB.id } })).toBe(
      0,
    );
    await expect(
      service.review(
        p,
        scope,
        'url_warn_continue',
        a.warnedClick,
        { verdict: 'inconclusive' },
        null,
      ),
    ).rejects.toMatchObject({ code: 'false_positive_not_found' });
    // A later marking of an already flagged result is not a signal: nothing to review.
    await expect(
      service.review(p, scope, 'bec_feedback', a.becDuplicate, { verdict: 'inconclusive' }, null),
    ).rejects.toMatchObject({ code: 'false_positive_not_found' });

    await waitFor(
      () => reader(ctx).falsePositiveReview.count({ where: { organizationId: orgA.id } }),
      3,
    );
    const pending = await service.list(p, scope, listQuery({ review: 'pending' }));
    expect(pending.data.map((c) => c.sourceId)).toEqual([a.becFeedback]);
    const reviewed = await service.list(p, scope, listQuery({ review: 'reviewed' }));
    expect(reviewed.data.map((c) => c.sourceId).sort()).toEqual(
      [a.click, a.policyEntry, a.becNoCodes].sort(),
    );

    const reportWindow = { from: at(-60), to: new Date(Date.now() + 2 * HOUR) };
    const report = await ctx.get(ReportsService).falsePositives(scope, reportWindow);
    expect(report.version).toBe('fp-report/1');
    expect(report.sources).toEqual([
      // Two flagged results, each marked once (the duplicate marking does not count).
      { source: 'bec_feedback', signals: 2, base: 2, rate: 1 },
      { source: 'quarantine_release', signals: 1, base: 2, rate: 0.5 },
      { source: 'url_warn_continue', signals: 1, base: 2, rate: 0.5 },
    ]);
    expect(report.byDetector).toEqual([
      { detector: 'bec', signals: 2 },
      { detector: 'url', signals: 2 },
    ]);
    expect(report.reviews).toEqual({
      confirmedFalsePositive: 2,
      notFalsePositive: 1,
      inconclusive: 0,
      pending: 1,
      confirmedRate: 0.6667,
    });
    expect(report.topConfirmedReasonCodes).toEqual([
      { code: 'bec.auth.dmarc_fail', count: 1 },
      { code: 'url.credential_form', count: 1 },
      { code: 'url.dnsbl_phishing', count: 1 },
    ]);
    // B: same events, no reviews; nothing of A's reviews leaks into B's numbers.
    const reportB = await ctx
      .get(ReportsService)
      .falsePositives(systemScope(orgB.id), reportWindow);
    expect(reportB.reviews).toEqual({
      confirmedFalsePositive: 0,
      notFalsePositive: 0,
      inconclusive: 0,
      pending: 4,
      confirmedRate: null,
    });
  });
});

describe('statements (EXPLAIN on the replica) and the organization purge', () => {
  const filter = (over: Partial<CandidateFilter> = {}): CandidateFilter => ({
    from: at(-60),
    to: at(120),
    review: 'pending',
    take: 51,
    ...over,
  });

  it('every candidate branch and report statement starts from its organization index', async () => {
    const scope: TenantScope = systemScope(orgA.id);
    // Aliases of the branch tables and the index each must use (§1; no new index).
    const keys: Record<string, string> = {
      f: 'bec_feedback_organization_id_created_at_idx',
      l: 'quarantine_release_logs_organization_id_created_at_idx',
      c: 'url_click_events_organization_id_clicked_at_idx',
      q: 'PRIMARY',
      r: 'false_positive_reviews_organization_id_source_source_public__key',
      e: 'quarantine_release_logs_quarantine_message_id_release_public_key',
      // The first-feedback check of a BEC scan (one signal per flagged result).
      ef: 'bec_feedback_scan_id_created_by_user_id_kind_key',
    };
    const after = { at: at(45), source: 'quarantine_release' as const, sourceId: randomUUID() };
    for (const [sql, aliases] of [
      [candidateSql.list(scope, filter())!, ['f', 'ef', 'l', 'c', 'q', 'r', 'e']],
      [
        candidateSql.list(scope, filter({ after, review: 'all' }))!,
        ['f', 'ef', 'l', 'c', 'q', 'r', 'e'],
      ],
      [
        candidateSql.list(scope, filter({ detector: 'url', review: 'reviewed' }))!,
        ['l', 'c', 'q', 'r', 'e'],
      ],
    ] as const) {
      const { tables, text } = await explain(ctx, sql);
      for (const alias of aliases) {
        const nodes = tables.filter((t) => t.table_name === alias);
        expect(nodes.length, `${alias}\n${text}`).toBeGreaterThan(0);
        for (const node of nodes) expect(node.key, `${alias}\n${text}`).toBe(keys[alias]);
      }
      expect(tables.some((t) => t.table_name === 'f')).toBe(aliases.includes('f' as never));
    }
    const range = { from: at(-60), to: at(120) };
    for (const [sql, table, key] of [
      [
        reportSql.fpBecSignals(scope, range, 10_000),
        'f',
        'bec_feedback_organization_id_created_at_idx',
      ],
      [
        reportSql.fpBecBase(scope, range, 10_000),
        'bec_scan_results',
        'bec_scan_results_organization_id_received_at_idx',
      ],
      [
        reportSql.fpReleaseSignals(scope, range, 10_000),
        'l',
        'quarantine_release_logs_organization_id_created_at_idx',
      ],
      [
        reportSql.fpReleaseBase(scope, range, 10_000),
        'quarantine_messages',
        'quarantine_messages_organization_id_quarantined_at_id_idx',
      ],
      [
        reportSql.fpClicks(scope, range, 10_000),
        'c',
        'url_click_events_organization_id_clicked_at_idx',
      ],
      [
        reportSql.fpReviews(scope, range, 10_000),
        'false_positive_reviews',
        'false_positive_reviews_organization_id_verdict_reviewed_at_idx',
      ],
      [
        reportSql.fpTopConfirmedCodes(scope, range, 10_000),
        'r',
        'false_positive_reviews_organization_id_verdict_reviewed_at_idx',
      ],
    ] as const) {
      const { tables, text } = await explain(ctx, sql);
      const node = tables.find((t) => t.table_name === table);
      expect(node?.key, text).toBe(key);
      if (table === 'f') {
        const first = tables.find((t) => t.table_name === 'ef');
        expect(first?.key, text).toBe('bec_feedback_scan_id_created_by_user_id_kind_key');
      }
      expect(node?.access_type, text).not.toBe('ALL');
    }
  });

  it('the organization purge deletes only that organization’s reviews and is idempotent', async () => {
    const purge = ctx.get(FalsePositiveTenantDataRepository);
    const a = await ctx.prisma.falsePositiveReview.count({ where: { organizationId: orgA.id } });
    expect(a).toBe(3);
    // B gets one review so the purge of A can be shown to leave it.
    const b = seeded.get(orgB.id)!;
    const userB = await fx.createUser(orgB, { roles: ['security_analyst'] });
    await service.review(
      principalOf(orgB, userB),
      systemScope(orgB.id),
      'url_warn_continue',
      b.click,
      { verdict: 'inconclusive' },
      null,
    );
    expect(await purge.purgeOrganization(systemScope(orgA.id), 2)).toEqual({
      false_positive_reviews: 3,
    });
    expect(await ctx.prisma.falsePositiveReview.count({ where: { organizationId: orgA.id } })).toBe(
      0,
    );
    expect(await ctx.prisma.falsePositiveReview.count({ where: { organizationId: orgB.id } })).toBe(
      1,
    );
    expect(await purge.purgeOrganization(systemScope(orgA.id))).toEqual({
      false_positive_reviews: 0,
    });
  });
});
