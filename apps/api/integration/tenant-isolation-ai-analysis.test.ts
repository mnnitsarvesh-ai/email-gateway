/**
 * Step ATP-8 cross-tenant assertions (docs/plan/steps/47-atp-ai-assisted-analysis.md A10, §5;
 * contracts §48) against the real writer, replica and Redis: another organization's message,
 * incident, campaign or authorization answers exactly like an unknown id (404) on every route,
 * authorizations are never listed or revoked across organizations, the status shows only the
 * caller's own authorization, and no model request ever carries the other organization's data.
 * Under a platform override into B: the analyses answer the template with `platform_override`
 * (never the model), authorization writes `403 assistant_own_organization_only`, the list stays
 * readable and shows B's rows only. Synthetic organizations; removed afterwards.
 */
// @covers get /api/v1/ai-analysis/status
// @covers post /api/v1/ai-analysis/messages/:messageId
// @covers post /api/v1/ai-analysis/incidents/:incidentId
// @covers post /api/v1/ai-analysis/campaigns/:campaignId
// @covers get /api/v1/ai-analysis/authorizations
// @covers post /api/v1/ai-analysis/authorizations
// @covers post /api/v1/ai-analysis/authorizations/:authorizationId/revoke
import { createHash, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { IntegrationApp } from './support/app';
import {
  AA,
  analyze,
  type CapturingFakeProvider,
  createAnalysisApp,
  grant,
  grantBody,
} from './support/ai-analysis';
import {
  allFeatures,
  call,
  clearAssistantCounters,
  member,
  type Member,
  platformMember,
} from './support/assistant';
import { deleteCampaignFixtures, seedCampaign, type SeededCampaign } from './support/campaigns';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { bearer, uniqueIp } from './support/http';
import { deleteMessagesData, seedMessage, type SeededMessage } from './support/messages-data';

const FEATURES = { ...allFeatures(), ato_detection: false, ai_assistant: true };
const B_MARKER = 'MRK-ORG-B-9Z';

let ctx: IntegrationApp;
let provider: CapturingFakeProvider;
let fx: Fixtures;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let adminA: Member;
let adminB: Member;
let messageB: SeededMessage;
let campaignB: SeededCampaign;
let authorizationB: string;

beforeAll(async () => {
  ({ ctx, provider } = await createAnalysisApp());
  fx = createFixtures(ctx);
  orgA = await fx.createOrganization({ features: FEATURES });
  orgB = await fx.createOrganization({ features: FEATURES });
  adminA = await member(ctx, fx, orgA, ['organization_admin']);
  adminB = await member(ctx, fx, orgB, ['organization_admin']);
  messageB = await seedMessage(ctx, orgB, {
    headerFrom: `"${B_MARKER}" <ceo@mrk-org-b-9z.example>`,
    attachments: [{ sha256: createHash('sha256').update('b').digest('hex'), verdict: 'malicious' }],
    verdict: 'phishing',
    action: 'quarantine',
    atpSeverity: 'high',
  });
  campaignB = await seedCampaign(ctx, orgB, { incident: true });
  authorizationB = await grant(ctx, adminB, { reference: 'DPA-B-ONLY' });
  await grant(ctx, adminB, { feature: 'incident_analysis' });
  await grant(ctx, adminB, { feature: 'campaign_analysis' });
  await grant(ctx, adminA);
  await grant(ctx, adminA, { feature: 'incident_analysis' });
  await grant(ctx, adminA, { feature: 'campaign_analysis' });
}, 180_000);

afterAll(async () => {
  if (ctx && orgA && orgB) {
    await deleteCampaignFixtures(ctx, [orgA.id, orgB.id]);
    await deleteMessagesData(ctx, [orgA.id, orgB.id]);
    await clearAssistantCounters(ctx, [orgA.id, orgB.id]);
  }
  await fx?.cleanup();
  await ctx?.close();
}, 120_000);

beforeEach(() => {
  provider.requests.length = 0;
});

describe('another organization’s targets and authorizations answer like unknown ids', () => {
  it.each([
    ['messages', 'message_not_found', () => messageB.publicId],
    ['incidents', 'incident_not_found', () => campaignB.incidentPublicId!],
    ['campaigns', 'campaign_not_found', () => campaignB.publicId],
  ] as const)('%s of B → 404 %s for A (and for an unknown id)', async (type, code, idOf) => {
    for (const mode of ['auto', 'template'] as const) {
      const foreign = await analyze(ctx, adminA, type, idOf(), { mode });
      const unknown = await analyze(ctx, adminA, type, randomUUID(), { mode });
      expect(foreign.status, JSON.stringify(foreign.body)).toBe(404);
      expect(foreign.body.code).toBe(code);
      expect(unknown.status).toBe(404);
      expect(unknown.body.code).toBe(code);
    }
    expect(provider.requests).toHaveLength(0);
  });

  it('B’s own analysis works for B; A’s requests never carry B’s data', async () => {
    const own = await analyze(ctx, adminB, 'messages', messageB.publicId);
    expect(own.status).toBe(200);
    expect(own.body.generatedBy).toBe('ai');
    provider.requests.length = 0;
    const seededA = await seedMessage(ctx, orgA, { verdict: 'phishing', atpSeverity: 'high' });
    const a = await analyze(ctx, adminA, 'messages', seededA.publicId);
    expect(a.body.generatedBy).toBe('ai');
    const text = JSON.stringify(provider.requests);
    expect(text).not.toContain(B_MARKER);
    expect(text).not.toContain(messageB.publicId);
    expect(text).not.toContain(orgB.publicId);
  });

  it('authorizations are never listed, shown or revoked across organizations', async () => {
    const list = await call(ctx, adminA.headers, 'get', `${AA}/authorizations`);
    expect(list.status).toBe(200);
    const ids = [...list.body.active, ...list.body.history].map((r: { id: string }) => r.id);
    expect(ids).not.toContain(authorizationB);
    expect(JSON.stringify(list.body)).not.toContain('DPA-B-ONLY');
    const status = await call(ctx, adminA.headers, 'get', `${AA}/status`);
    expect(JSON.stringify(status.body)).not.toContain(authorizationB);
    const revoke = await call(
      ctx,
      adminA.headers,
      'post',
      `${AA}/authorizations/${authorizationB}/revoke`,
      { reason: 'cross-tenant attempt' },
    );
    expect(revoke.status).toBe(404);
    expect(revoke.body.code).toBe('ai_authorization_not_found');
    const row = await ctx.prisma.aiFeatureAuthorization.findUniqueOrThrow({
      where: { publicId: authorizationB },
      select: { status: true, organizationId: true },
    });
    expect(row).toEqual({ status: 'active', organizationId: orgB.id });
  });
});

describe('under a platform override into B (AI-7a, A3, A10)', () => {
  let overrideId: string;
  let override: Record<string, string>;
  let operator: Member;

  beforeAll(async () => {
    operator = await platformMember(ctx, fx, ['super_admin']);
    const started = await ctx.http
      .post('/api/v1/platform/overrides')
      .set(operator.headers)
      .set('X-Forwarded-For', uniqueIp())
      .send({ organizationId: orgB.publicId, reason: 'AI analysis isolation check' });
    expect(started.status, JSON.stringify(started.body)).toBe(201);
    overrideId = started.body.overrideId as string;
    override = bearer(started.body.accessToken as string);
  });

  afterAll(async () => {
    if (overrideId) {
      await ctx.http
        .delete(`/api/v1/platform/overrides/${overrideId}`)
        .set(operator.headers)
        .set('X-Forwarded-For', uniqueIp());
    }
  });

  it('analyses answer the template with platform_override and never call the model', async () => {
    const res = await call(ctx, override, 'post', `${AA}/messages/${messageB.publicId}`, {});
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body).toMatchObject({
      generatedBy: 'template',
      fallbackReason: 'platform_override',
      ai: null,
    });
    const status = await call(ctx, override, 'get', `${AA}/status`);
    expect(status.status).toBe(200);
    for (const feature of status.body.features as Array<{ reason: string; aiAvailable: boolean }>)
      expect(feature).toMatchObject({ aiAvailable: false, reason: 'platform_override' });
    expect(provider.requests).toHaveLength(0);
  });

  it('authorization writes are refused; the list is readable and shows B’s rows only', async () => {
    const grantRes = await call(ctx, override, 'post', `${AA}/authorizations`, grantBody());
    expect(grantRes.status).toBe(403);
    expect(grantRes.body.code).toBe('assistant_own_organization_only');
    const revoke = await call(
      ctx,
      override,
      'post',
      `${AA}/authorizations/${authorizationB}/revoke`,
      { reason: 'override attempt' },
    );
    expect(revoke.status).toBe(403);
    expect(revoke.body.code).toBe('assistant_own_organization_only');
    const list = await call(ctx, override, 'get', `${AA}/authorizations`);
    expect(list.status).toBe(200);
    const ids = (list.body.active as Array<{ id: string }>).map((r) => r.id);
    expect(ids).toContain(authorizationB);
    const own = await call(ctx, adminA.headers, 'get', `${AA}/authorizations`);
    const aIds = (own.body.active as Array<{ id: string }>).map((r) => r.id);
    expect(ids.some((id) => aIds.includes(id))).toBe(false);
    expect(
      (
        await ctx.prisma.aiFeatureAuthorization.findUniqueOrThrow({
          where: { publicId: authorizationB },
          select: { status: true },
        })
      ).status,
    ).toBe('active');
  });
});
