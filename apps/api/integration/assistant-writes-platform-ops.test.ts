/**
 * Step AI-4 platform operations through chat (docs/plan/steps/32-ai-chat-security-operations.md
 * D2, D5 #57–#64, D6, D11, I19, R3, §9 item 3; the `testedBy` of the platform writes in
 * docs/assistant/UI_TO_CHAT_CAPABILITY_MATRIX.md). A platform `super_admin` proposes through the
 * executor directly and confirms through the confirm service (`DirectExecutor` +
 * `DirectConfirmer`, as step AI-3: a turn of a platform user would need the assistant enabled in
 * the platform organization, which the suites never change); the proposals are stored under a
 * synthetic `it-*` organization. Everything after the turn wrapper is real: pre-filter, schema,
 * precondition read, the confirm route's service with password + TOTP re-authentication, and the
 * write through the api's own `/api/v1` pipeline with the user's bearer (and, step AI-7a, the
 * loopback marker: the api narrows the principal).
 *
 * - The platform's own threat catalogue (hashes, indicators; AI7A-5) stays a confirmed `high`
 *   write: synthetic values (a random SHA-256, a `.test` domain) added and removed through chat;
 *   teardown removes any leftover rows and their audit rows.
 * - Step AI-7a (docs/plan/steps/40-assistant-own-org-scope.md D3, D5, ADR-0111): attachment
 *   rescans (request, cancel, list, get), dead-letter replay and scan training act on other
 *   organizations' mail and are `not_applicable` (`crossOrganization`): a forced call is
 *   `denied_not_applicable` with `error_code assistant_foreign_organization`, no request reaches
 *   the api, no confirmation is stored and nothing changes (no rescan job, no operation audit).
 *   The routes themselves are proven by attachment-scanning.test.ts, dead-letters.test.ts and
 *   scans.test.ts.
 */
// @covers post /api/v1/platform/threat-hashes
// @covers delete /api/v1/platform/threat-hashes/:sha256
// @covers post /api/v1/platform/threat-indicators
// @covers delete /api/v1/platform/threat-indicators/:id
import { createHash, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { IntegrationApp } from './support/app';
import {
  actionsByCorrelation,
  clearAssistantCounters,
  createAssistantApp,
  type DirectAnswer,
  directPlatform,
  type DirectPlatform,
  enableStorage,
  executionRow,
  type Member,
  type Pending,
  platformMember,
  recordLoopback,
  waitForRead,
} from './support/assistant';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';

const run = randomBytes(4).toString('hex');
const sha = (text: string): string => createHash('sha256').update(text).digest('hex');

let ctx: IntegrationApp;
let fx: Fixtures;
let operator: Member;
let storage: FixtureOrganization;
let platform: DirectPlatform;
const hashes = new Set<string>();
const indicatorValues = new Set<string>();

/** A confirmed platform write: executed with this status; returns its operation audit actions. */
async function executed(answer: DirectAnswer, httpStatus: number): Promise<string[]> {
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(answer.body.confirmation).toMatchObject({
    status: 'executed',
    result: { httpStatus, error: null },
  });
  expect(answer.body.execution).toMatchObject({ status: 'succeeded', httpStatus });
  const row = await executionRow(ctx, answer.body.execution.id as string);
  return (await actionsByCorrelation(ctx, row.correlationId)).filter(
    (a) => !a.startsWith('assistant.'),
  );
}

/** A high proposal that says it applies to every organization (D6). */
function everyOrganization(pending: Pending): void {
  expect(pending.confirmation).toMatchObject({ risk: 'high', requiresReauth: true });
  expect(JSON.stringify(pending.confirmation.summary)).toMatch(/every organization/i);
}

beforeAll(async () => {
  ({ ctx } = await createAssistantApp());
  fx = createFixtures(ctx);
  operator = await platformMember(ctx, fx);
  storage = await fx.createOrganization();
  await enableStorage(ctx, fx, operator, storage);
  platform = await directPlatform(ctx, fx, storage, ['super_admin']);
  // Registered last, so it runs first: catalog rows of this run, then their audit rows.
  fx.registerCleanup(async () => {
    await ctx.prisma.malwareSignature.deleteMany({ where: { sha256: { in: [...hashes] } } });
    const indicators = await ctx.prisma.threatIndicator.findMany({
      where: { valueSha256: { in: [...indicatorValues].map(sha) }, organizationId: null },
      select: { id: true },
    });
    await ctx.prisma.threatIndicator.deleteMany({
      where: { id: { in: indicators.map((i) => i.id) } },
    });
    await ctx.prisma.auditLog.deleteMany({
      where: {
        organizationId: null,
        OR: [
          { resourceType: 'malware_signature', resourceId: { in: [...hashes] } },
          { action: { startsWith: 'threat_indicator.' }, actorId: platform.member.user.publicId },
        ],
      },
    });
  });
}, 180_000);

afterAll(async () => {
  if (ctx && storage) await clearAssistantCounters(ctx, [storage.id]);
  await fx?.cleanup();
  await ctx?.close();
}, 180_000);

describe('threat intelligence through chat (D5 #61–#64)', () => {
  it('threat_hashes_add (high) then threat_hashes_remove (high, the selected hash)', async () => {
    const sha256 = sha(`it-assistant-hash-${run}`);
    hashes.add(sha256);
    const add = await platform.propose('threat_hashes_add', {
      body: { sha256, severity: 'high', family: 'Win.Test.Chat', reason: 'assistant suite run' },
    });
    everyOrganization(add);
    // The platform session's first high confirm without re-authentication is refused.
    const refused = await platform.confirm(add, { reauth: false });
    expect(refused.status).toBe(401);
    expect(refused.body.code).toBe('assistant_reauth_required');
    expect(
      await ctx.prisma.malwareSignature.findUnique({
        where: { sha256_source: { sha256, source: 'analyst' } },
      }),
    ).toBeNull();
    expect(await executed(await platform.confirm(add), 201)).toEqual(['threat_hash.added']);
    expect(
      await ctx.prisma.malwareSignature.findUnique({
        where: { sha256_source: { sha256, source: 'analyst' } },
      }),
    ).toMatchObject({
      source: 'analyst',
      addedByUserId: platform.member.user.id,
    });

    await waitForRead(
      ctx,
      platform.member,
      `/api/v1/platform/threat-hashes?sha256=${sha256}`,
      (b) => (b.data as unknown[]).length === 1,
    );
    const remove = await platform.propose('threat_hashes_remove', {
      sha256,
      reason: 'false positive',
    });
    everyOrganization(remove);
    expect(JSON.stringify(remove.confirmation.summary)).toContain('Win.Test.Chat');
    expect(await executed(await platform.confirm(remove), 204)).toEqual(['threat_hash.removed']);
    expect(
      await ctx.prisma.malwareSignature.findUnique({
        where: { sha256_source: { sha256, source: 'analyst' } },
      }),
    ).toBeNull();
  });

  it('threat_indicators_add (high) then threat_indicators_remove (high, the new single read)', async () => {
    const value = `login.it-chat-${run}.test`;
    indicatorValues.add(value);
    const add = await platform.propose('threat_indicators_add', {
      body: {
        type: 'domain',
        value,
        severity: 'high',
        category: 'phishing',
        reason: 'assistant suite run',
      },
    });
    everyOrganization(add);
    expect(await executed(await platform.confirm(add), 201)).toEqual(['threat_indicator.added']);
    const row = await ctx.prisma.threatIndicator.findFirstOrThrow({
      where: { valueSha256: sha(value), organizationId: null },
    });
    expect(row).toMatchObject({ source: 'analyst', indicatorType: 'domain' });

    const id = row.id.toString();
    await waitForRead(ctx, platform.member, `/api/v1/platform/threat-indicators/${id}`);
    const remove = await platform.propose('threat_indicators_remove', {
      id,
      reason: 'false positive',
    });
    everyOrganization(remove);
    expect(await executed(await platform.confirm(remove), 204)).toEqual([
      'threat_indicator.removed',
    ]);
    expect(await ctx.prisma.threatIndicator.findUnique({ where: { id: row.id } })).toBeNull();
  });
});

describe('step AI-7a: cross-organization platform operations are not applicable (D3, D5)', () => {
  const CROSS_ORGANIZATION: Array<[string, Record<string, unknown>]> = [
    [
      'attachment_rescans_request',
      {
        body: {
          windowHours: 1,
          organizationId: '00000000-0000-4000-8000-000000000001',
          reason: 'assistant suite',
          dryRun: true,
        },
      },
    ],
    [
      'attachment_rescans_cancel',
      { jobId: '00000000-0000-4000-8000-000000000002', body: { reason: 'assistant suite' } },
    ],
    ['attachment_rescans_list', {}],
    ['attachment_rescans_get', { jobId: '00000000-0000-4000-8000-000000000002' }],
    [
      'dead_letters_replay',
      {
        body: { sourceQueue: 'email.received', limit: 1, reason: 'assistant suite', dryRun: true },
      },
    ],
    [
      'scan_training_train',
      {
        organizationId: '00000000-0000-4000-8000-000000000001',
        messageId: '00000000-0000-4000-8000-000000000003',
        body: { operation: 'fuzzy_add', fuzzyFlag: 'spam', reason: 'assistant suite' },
      },
    ],
  ];

  it('a forced call is denied_not_applicable (assistant_foreign_organization) with no request and no side effect', async () => {
    const recorder = recordLoopback(ctx);
    const jobsBefore = await ctx.prisma.attachmentRescanJob.count();
    const confirmationsBefore = await ctx.prisma.aiChatActionConfirmation.count({
      where: { organizationId: storage.id },
    });
    try {
      for (const [name, args] of CROSS_ORGANIZATION) {
        const outcome = await platform.executor.execute(name, args);
        expect(outcome, name).toMatchObject({
          decision: 'denied_not_applicable',
          status: 'refused',
          httpStatus: null,
          errorCode: 'assistant_foreign_organization',
          card: null,
          confirmation: null,
          denialMessage:
            'The assistant works only with your own organization; it cannot read or change another organization.',
        });
        const row = await executionRow(ctx, outcome.executionId);
        expect(row).toMatchObject({
          decision: 'denied_not_applicable',
          errorCode: 'assistant_foreign_organization',
          organizationId: storage.id,
        });
        expect(await actionsByCorrelation(ctx, row.correlationId)).toEqual([]);
      }
    } finally {
      recorder.restore();
    }
    expect(recorder.calls).toEqual([]);
    expect(await ctx.prisma.attachmentRescanJob.count()).toBe(jobsBefore);
    expect(
      await ctx.prisma.aiChatActionConfirmation.count({ where: { organizationId: storage.id } }),
    ).toBe(confirmationsBefore);
    const denied = await ctx.prisma.auditLog.count({
      where: {
        organizationId: storage.id,
        action: 'assistant.tool_denied',
        actorId: platform.member.user.publicId,
      },
    });
    expect(denied).toBeGreaterThanOrEqual(CROSS_ORGANIZATION.length);
  });
});
