/**
 * Tenant isolation of the step ATP-5 campaign routes against the real writer and replica
 * (docs/plan/steps/45-atp-campaign-correlation.md C11, §6; ADR-0117 §1): organization A's users
 * and API keys calling every campaign route with organization B's campaign id get 404
 * `campaign_not_found` (like an unknown id), A's lists never include B's campaigns, the list's
 * `messageId` filter with B's message matches nothing, the Email Explorer `campaign` filter with
 * B's campaign id returns nothing (never B's messages), and nothing of B changes. Principals
 * without `threat_campaigns:read` are refused (403); members also need `message:read`.
 */
// @covers get /api/v1/campaigns
// @covers get /api/v1/campaigns/:campaignId
// @covers get /api/v1/campaigns/:campaignId/members
// @covers get /api/v1/campaigns/:campaignId/indicators
// @covers get /api/v1/campaigns/:campaignId/timeline
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import { deleteCampaignFixtures, seedCampaign, type SeededCampaign } from './support/campaigns';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { apiKeyHeader, bearer, loginWithMfa } from './support/http';
import { waitFor } from './support/insights';

const BASE = '/api/v1/campaigns';
const PATHS = ['', '/members', '/indicators', '/timeline'];
let ctx: IntegrationApp;
let fx: Fixtures;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let a: SeededCampaign;
let b: SeededCampaign;
let keyA: string;
let analystA: Record<string, string>;
let keyB: string;

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  orgA = await fx.createOrganization();
  orgB = await fx.createOrganization();
  fx.registerCleanup(() => deleteCampaignFixtures(ctx, [orgA.id, orgB.id]));
  keyA = await fx.createApiKey(orgA, ['threat_campaigns:read', 'message:read']);
  keyB = await fx.createApiKey(orgB, ['threat_campaigns:read', 'message:read']);
  const analyst = await fx.createUser(orgA, { roles: ['security_analyst'], mfa: true });
  analystA = bearer((await loginWithMfa(ctx, fx, analyst)).accessToken);
  a = await seedCampaign(ctx, orgA, { members: 2, incident: true });
  b = await seedCampaign(ctx, orgB, { members: 2, incident: true });
  // B's campaign is visible to B on the replica (so A's 404 is not replica lag).
  await waitFor(
    async () => (await ctx.http.get(`${BASE}/${b.publicId}`).set(apiKeyHeader(keyB))).status,
    200,
  );
  await waitFor(
    async () => (await ctx.http.get(`${BASE}/${a.publicId}`).set(apiKeyHeader(keyA))).status,
    200,
  );
}, 120_000);

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
}, 120_000);

const snapshotB = async () =>
  JSON.stringify(
    {
      campaigns: await ctx.prisma.threatCampaign.findMany({
        where: { organizationId: orgB.id },
        orderBy: { id: 'asc' },
      }),
      members: await ctx.prisma.campaignMember.count({ where: { organizationId: orgB.id } }),
      indicators: await ctx.prisma.campaignIndicator.count({ where: { organizationId: orgB.id } }),
    },
    (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v),
  );

describe('organization A never reaches organization B’s campaigns', () => {
  it('every route with B’s campaign id answers 404 campaign_not_found; nothing of B changes', async () => {
    const before = await snapshotB();
    for (const auth of [apiKeyHeader(keyA), analystA]) {
      for (const path of PATHS) {
        const res = await ctx.http.get(`${BASE}/${b.publicId}${path}`).set(auth);
        expect(res.status, path).toBe(404);
        expect(res.body.code).toBe('campaign_not_found');
        // A's own campaign answers on the same route.
        expect((await ctx.http.get(`${BASE}/${a.publicId}${path}`).set(auth)).status).toBe(200);
      }
    }
    expect(await snapshotB()).toBe(before);
  });

  it('A’s lists never include B’s campaigns, by any filter', async () => {
    for (const auth of [apiKeyHeader(keyA), analystA]) {
      const list = await ctx.http.get(`${BASE}?limit=100`).set(auth).expect(200);
      const ids = (list.body.data as { id: string }[]).map((c) => c.id);
      expect(ids).toContain(a.publicId);
      expect(ids).not.toContain(b.publicId);
      const byForeignMessage = await ctx.http
        .get(`${BASE}?messageId=${b.messages[0]!.publicId}`)
        .set(auth)
        .expect(200);
      expect(byForeignMessage.body.data).toEqual([]);
      // The incident link of A's own campaign never names B's incident.
      expect(JSON.stringify(list.body)).not.toContain(b.incidentPublicId!);
    }
  });

  it('the Email Explorer campaign filter with B’s campaign id returns nothing', async () => {
    const from = encodeURIComponent(new Date(Date.now() - 2 * 3_600_000).toISOString());
    for (const auth of [apiKeyHeader(keyA), analystA]) {
      const res = await ctx.http
        .get(`/api/v1/messages?campaign=${b.publicId}&from=${from}`)
        .set(auth)
        .expect(200);
      expect(res.body.data).toEqual([]);
      const own = await ctx.http
        .get(`/api/v1/messages?campaign=${a.publicId}&from=${from}`)
        .set(auth)
        .expect(200);
      expect((own.body.data as { id: string }[]).map((m) => m.id).sort()).toEqual(
        a.messages.map((m) => m.publicId).sort(),
      );
    }
  });

  it('refuses principals without the campaign permission (403)', async () => {
    const noCampaigns = await fx.createApiKey(orgA, ['message:read', 'threat_incidents:read']);
    for (const path of PATHS) {
      expect(
        (await ctx.http.get(`${BASE}/${a.publicId}${path}`).set(apiKeyHeader(noCampaigns))).status,
      ).toBe(403);
    }
    expect((await ctx.http.get(BASE).set(apiKeyHeader(noCampaigns))).status).toBe(403);
    const readOnly = await fx.createUser(orgA, { roles: ['read_only_user'], mfa: true });
    const readOnlyAuth = bearer((await loginWithMfa(ctx, fx, readOnly)).accessToken);
    expect((await ctx.http.get(BASE).set(readOnlyAuth)).status).toBe(403);
  });
});
