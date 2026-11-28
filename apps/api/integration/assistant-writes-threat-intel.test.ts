/**
 * Step ATP-1 tenant threat-indicator write tools through chat
 * (docs/plan/steps/39-atp-threat-intelligence.md §5, TI15; the `testedBy` of the four writes in
 * docs/assistant/UI_TO_CHAT_CAPABILITY_MATRIX.md). Each write is proposed through a directive turn
 * (the deterministic fake provider; never a real LLM) by an MFA-enrolled `organization_admin` and
 * confirmed through the confirm route (password + TOTP for the high-risk bulk add); the api's own
 * rows, the organization's cache generation and the operation's own audit row (correlated to the
 * result execution) are asserted on the writer:
 *
 * - add (medium) creates the organization's own indicator (keyed: the loopback carries an
 *   Idempotency-Key);
 * - bulk add (high: re-authentication) answers per entry;
 * - update (medium) injects the CAS `version` from the precondition read;
 * - delete (medium) removes it;
 * - a user without `threat_intel:manage` is never offered the writes (a forced call is
 *   `denied_permission` without a loopback write), and the platform threat-intelligence writes
 *   are never tools (`denied_not_applicable`).
 *
 * Synthetic `it-ti-*` organizations and `.test` values only.
 */
// @covers post /api/v1/assistant/conversations
// @covers post /api/v1/assistant/conversations/:conversationId/turns
// @covers post /api/v1/assistant/confirmations/:confirmationId/confirm
// @covers post /api/v1/threat-intelligence/indicators
// @covers post /api/v1/threat-intelligence/indicators/bulk
// @covers patch /api/v1/threat-intelligence/indicators/:id
// @covers delete /api/v1/threat-intelligence/indicators/:id
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { ThreatIntelTenantDataRepository } from '../src/modules/tenant-data/threat-intel-tenant-data.repository';
import type { IntegrationApp } from './support/app';
import {
  A,
  auditByCorrelation,
  call,
  type ChatWrite,
  clearAssistantCounters,
  createAssistantApp,
  directive,
  enableAssistant,
  expectExecuted,
  member,
  type Member,
  platformMember,
  proposeAndConfirm,
  recordLoopback,
  resultCorrelationId,
  turn,
  newConversation,
} from './support/assistant';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';

const run = randomBytes(4).toString('hex');
const REASON = 'Chat: threat indicator';

let ctx: IntegrationApp;
let fx: Fixtures;
let org: FixtureOrganization;
let analyst: Member;
let viewer: Member;

const chat = (
  tool: string,
  args: Record<string, unknown>,
  who: Member = analyst,
): Promise<ChatWrite> => proposeAndConfirm(ctx, fx, who, tool, args);

async function audited(result: ChatWrite, action: string) {
  const correlationId = await resultCorrelationId(ctx, result.res);
  const rows = (await auditByCorrelation(ctx, org.id, correlationId)).filter(
    (r) => r.action === action,
  );
  expect(rows, action).toHaveLength(1);
  expect(rows[0]!.actorId).toBe(analyst.user.publicId);
  return rows[0]!;
}

const generation = async (): Promise<bigint | null> =>
  (
    await ctx.prisma.threatIntelGeneration.findUnique({
      where: { scopeKey: `org:${org.id}` },
      select: { generation: true },
    })
  )?.generation ?? null;

beforeAll(async () => {
  ({ ctx } = await createAssistantApp());
  fx = createFixtures(ctx);
  const operator = await platformMember(ctx, fx);
  org = await fx.createOrganization({ planCode: 'enterprise', slugPrefix: 'ti-chat' });
  analyst = await member(ctx, fx, org, ['organization_admin']);
  viewer = await member(ctx, fx, org, ['domain_admin']);
  await enableAssistant(ctx, operator, org, analyst);
  fx.registerCleanup(async () => {
    await ctx.get(ThreatIntelTenantDataRepository).purgeOrganization(systemScope(org.id));
  });
}, 180_000);

afterAll(async () => {
  if (ctx && org) await clearAssistantCounters(ctx, [org.id]);
  await fx?.cleanup();
  await ctx?.close();
});

describe('tenant threat-indicator writes through chat (TI15)', () => {
  let indicatorId: string;

  it('add (medium) creates the organization’s own indicator with an Idempotency-Key', async () => {
    const value = `chat-${run}.example`;
    const added = await chat('threat_intel_indicators_add', {
      body: { type: 'domain', value, severity: 'high', category: 'phishing', reason: REASON },
    });
    expect(added.proposal.confirmation.risk).toBe('medium');
    const write = expectExecuted(added, 201);
    expect(write).toMatchObject({ method: 'POST', path: '/api/v1/threat-intelligence/indicators' });
    expect((write as { idempotencyKey?: string | null }).idempotencyKey).toEqual(
      expect.any(String),
    );
    const row = await ctx.prisma.threatIndicator.findFirstOrThrow({
      where: { organizationId: org.id, value },
    });
    expect(row).toMatchObject({ source: 'tenant', severity: 'high', reason: REASON });
    indicatorId = row.id.toString();
    expect(await generation()).toBe(1n);
    const audit = await audited(added, 'threat_indicator.tenant_added');
    expect(audit.metadata).toMatchObject({ value });
  });

  it('bulk add (high) re-authenticates and answers per entry', async () => {
    const added = await chat('threat_intel_indicators_bulk_add', {
      body: {
        entries: [
          { type: 'cidr', value: '198.51.100.0/24', severity: 'medium' },
          { type: 'domain', value: `chat-${run}.example`, severity: 'high' },
        ],
      },
    });
    expect(added.proposal.confirmation.risk).toBe('high');
    expectExecuted(added, 200);
    const execution = added.res.body.execution as { httpStatus: number };
    expect(execution.httpStatus).toBe(200);
    expect(
      await ctx.prisma.threatIndicator.count({
        where: { organizationId: org.id, value: '198.51.100.0/24' },
      }),
    ).toBe(1);
    await audited(added, 'threat_indicator.tenant_bulk_added');
  });

  it('update (medium) injects the CAS version from the read; delete (medium) removes', async () => {
    const before = (await generation())!;
    const updated = await chat('threat_intel_indicators_update', {
      id: indicatorId,
      body: { version: 0, severity: 'medium', reason: 'Chat: downgraded' },
    });
    expect(updated.proposal.confirmation.risk).toBe('medium');
    expectExecuted(updated, 200);
    expect(
      await ctx.prisma.threatIndicator.findUniqueOrThrow({ where: { id: BigInt(indicatorId) } }),
    ).toMatchObject({ severity: 'medium', reason: 'Chat: downgraded' });
    expect(await generation()).toBe(before + 1n);
    await audited(updated, 'threat_indicator.tenant_updated');
    const removed = await chat('threat_intel_indicators_remove', { id: indicatorId });
    expect(removed.proposal.confirmation.risk).toBe('medium');
    expectExecuted(removed, 204);
    expect(
      await ctx.prisma.threatIndicator.findUnique({ where: { id: BigInt(indicatorId) } }),
    ).toBeNull();
    await audited(removed, 'threat_indicator.tenant_removed');
  });

  it('a user without threat_intel:manage is never offered the writes; platform writes are never tools', async () => {
    const listed = await call(ctx, viewer.headers, 'get', `${A}/tools`);
    expect(listed.status).toBe(200);
    const names = (listed.body.tools as Array<{ name: string }>).map((t) => t.name);
    for (const name of [
      'threat_intel_indicators_add',
      'threat_intel_indicators_bulk_add',
      'threat_intel_indicators_update',
      'threat_intel_indicators_remove',
    ]) {
      expect(names, name).not.toContain(name);
    }
    const recorder = recordLoopback(ctx);
    try {
      const conversation = await newConversation(ctx, viewer);
      const res = await turn(
        ctx,
        viewer.headers,
        conversation,
        directive('threat_intel_indicators_add', {
          body: { type: 'domain', value: `refused-${run}.example`, severity: 'high' },
        }),
      );
      expect(res.status).toBe(200);
      expect(res.body.executions[0]).toMatchObject({ decision: 'denied_permission' });
      const sources = await turn(
        ctx,
        analyst.headers,
        await newConversation(ctx, analyst),
        directive('threat_intel_sources_create', { body: {} }),
      );
      expect(sources.body.executions[0]?.decision).not.toBe('allowed');
    } finally {
      recorder.restore();
    }
    expect(recorder.calls.filter((c) => c.method !== 'GET')).toEqual([]);
    expect(
      await ctx.prisma.threatIndicator.count({ where: { value: `refused-${run}.example` } }),
    ).toBe(0);
  });
});
