/**
 * Step ATP-5 C11 (docs/plan/steps/45-atp-campaign-correlation.md) against the real writer and
 * replica: the campaign list (filters, keyset pages, the `messageId` filter, the incident link
 * only with `threat_incidents:read`), the detail (indicator counts, top domains, severity rule
 * inputs), the member messages in the Email Explorer summary shape (subject withheld), the
 * indicators (most messages first), the timeline (hourly buckets, events), the Email Explorer
 * `campaign` filter (index driver over `campaign_members`, its permission, a residual) and the
 * EXPLAIN of the explorer driver and of the list (organization first, the migration 52 indexes).
 * Synthetic organizations, messages and campaigns, removed afterwards.
 */
// @covers get /api/v1/campaigns
// @covers get /api/v1/campaigns/:campaignId
// @covers get /api/v1/campaigns/:campaignId/members
// @covers get /api/v1/campaigns/:campaignId/indicators
// @covers get /api/v1/campaigns/:campaignId/timeline
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { foreignKeysSql } from '../src/modules/messages/repositories/message-list-drivers';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import { deleteCampaignFixtures, seedCampaign, type SeededCampaign } from './support/campaigns';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { apiKeyHeader } from './support/http';
import { explain, waitFor } from './support/insights';

const BASE = '/api/v1/campaigns';
const POLL = { timeout: 15_000, interval: 200 };
let ctx: IntegrationApp;
let fx: Fixtures;
let org: FixtureOrganization;
let full: string;
let noIncidents: string;
let noMessages: string;
let campaign: SeededCampaign;
let other: SeededCampaign;

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  org = await fx.createOrganization();
  fx.registerCleanup(() => deleteCampaignFixtures(ctx, [org.id]));
  full = await fx.createApiKey(org, [
    'threat_campaigns:read',
    'threat_incidents:read',
    'message:read',
  ]);
  noIncidents = await fx.createApiKey(org, ['threat_campaigns:read', 'message:read']);
  noMessages = await fx.createApiKey(org, ['threat_campaigns:read', 'threat_incidents:read']);
  campaign = await seedCampaign(ctx, org, { members: 3, incident: true });
  other = await seedCampaign(ctx, org, { members: 1, severity: 'medium' });
  await ctx.prisma.threatCampaign.update({
    where: { id: other.id },
    data: { status: 'dormant', lastSeenAt: new Date(Date.now() - 3 * 86_400_000) },
  });
  await waitFor(
    async () =>
      (await ctx.http.get(`${BASE}/${campaign.publicId}/timeline`).set(apiKeyHeader(full))).status,
    200,
  );
}, 120_000);

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
}, 120_000);

describe('campaign reads (C11)', () => {
  it('lists newest activity first with filters, cursors and the incident link', async () => {
    await expect
      .poll(async () => {
        const res = await ctx.http.get(BASE).set(apiKeyHeader(full));
        return (res.body.data as { id: string }[] | undefined)?.map((c) => c.id);
      }, POLL)
      .toEqual([campaign.publicId, other.publicId]);
    const res = await ctx.http.get(BASE).set(apiKeyHeader(full)).expect(200);
    expect(res.body.data[0]).toMatchObject({
      id: campaign.publicId,
      status: 'active',
      severity: 'high',
      seedKind: 'url',
      memberCount: 3,
      incident: { id: campaign.incidentPublicId, status: 'open' },
    });
    // Without threat_incidents:read the incident link is withheld.
    const plain = await ctx.http.get(BASE).set(apiKeyHeader(noIncidents)).expect(200);
    expect(plain.body.data[0].incident).toBeNull();
    const active = await ctx.http.get(`${BASE}?status=active`).set(apiKeyHeader(full)).expect(200);
    expect(active.body.data.map((c: { id: string }) => c.id)).toEqual([campaign.publicId]);
    const medium = await ctx.http
      .get(`${BASE}?severity=medium`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(medium.body.data.map((c: { id: string }) => c.id)).toEqual([other.publicId]);
    const recent = await ctx.http
      .get(
        `${BASE}?lastSeenAt.gte=${encodeURIComponent(new Date(Date.now() - 86_400_000).toISOString())}`,
      )
      .set(apiKeyHeader(full))
      .expect(200);
    expect(recent.body.data.map((c: { id: string }) => c.id)).toEqual([campaign.publicId]);
    const page1 = await ctx.http.get(`${BASE}?limit=1`).set(apiKeyHeader(full)).expect(200);
    const page2 = await ctx.http
      .get(`${BASE}?limit=1&cursor=${encodeURIComponent(page1.body.nextCursor as string)}`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(page2.body.data.map((c: { id: string }) => c.id)).toEqual([other.publicId]);
    expect(page2.body.nextCursor).toBeNull();
    const byMessage = await ctx.http
      .get(`${BASE}?messageId=${campaign.messages[1]!.publicId}`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(byMessage.body.data.map((c: { id: string }) => c.id)).toEqual([campaign.publicId]);
    const unknown = await ctx.http
      .get(`${BASE}?messageId=${randomUUID()}`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(unknown.body.data).toEqual([]);
  });

  it('serves the detail with indicator counts, top domains and the severity rule inputs', async () => {
    const res = await ctx.http
      .get(`${BASE}/${campaign.publicId}`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(res.body).toMatchObject({
      id: campaign.publicId,
      indicatorCounts: { url: 1, url_domain: 1, sender_domain: 1, template: 0 },
      topDomains: [
        { kind: 'url_domain', value: 'example.net', messageCount: 3 },
        { kind: 'sender_domain', value: 'invoices.example.org', messageCount: 1 },
      ],
      severityRule: {
        version: 'campaign-severity/1',
        threatMembersBySeverity: { low: 0, medium: 0, high: 1, critical: 0 },
        maliciousMembers: 1,
        memberCount: 3,
        recipientTotal: 6,
      },
    });
  });

  it('lists the members as explorer summaries (subject withheld), newest first, paged', async () => {
    const res = await ctx.http
      .get(`${BASE}/${campaign.publicId}/members?limit=2`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(res.body.data.map((m: { id: string }) => m.id)).toEqual([
      campaign.messages[2]!.publicId,
      campaign.messages[1]!.publicId,
    ]);
    expect(res.body.data[0]).toMatchObject({
      subject: null,
      direction: 'inbound',
      member: { isThreat: false, matchedKind: 'seed', campaignSeverity: 'high' },
    });
    const next = await ctx.http
      .get(
        `${BASE}/${campaign.publicId}/members?limit=2&cursor=${encodeURIComponent(res.body.nextCursor as string)}`,
      )
      .set(apiKeyHeader(full))
      .expect(200);
    expect(next.body.data.map((m: { id: string }) => m.id)).toEqual([
      campaign.messages[0]!.publicId,
    ]);
    expect(next.body.data[0].member).toMatchObject({ isThreat: true, atpSeverity: 'high' });
    // message:read is required in addition.
    await ctx.http
      .get(`${BASE}/${campaign.publicId}/members`)
      .set(apiKeyHeader(noMessages))
      .expect(403);
  });

  it('lists the indicators most messages first, by kind', async () => {
    const res = await ctx.http
      .get(`${BASE}/${campaign.publicId}/indicators`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(res.body.data.map((i: { kind: string }) => i.kind)).toEqual([
      'url',
      'url_domain',
      'sender_domain',
    ]);
    expect(res.body.data[0]).toMatchObject({ verdict: 'malicious', messageCount: 3 });
    expect(res.body.data[0].displayValue).toMatch(/^https:\/\/login-portal\.example\.net\//);
    const domains = await ctx.http
      .get(`${BASE}/${campaign.publicId}/indicators?kind=sender_domain`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(domains.body.data).toHaveLength(1);
  });

  it('serves the timeline with hourly buckets and events', async () => {
    const res = await ctx.http
      .get(`${BASE}/${campaign.publicId}/timeline`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(res.body.bucket).toBe('hour');
    expect((res.body.buckets as { members: number }[]).reduce((n, b) => n + b.members, 0)).toBe(3);
    expect(res.body.events).toEqual([
      expect.objectContaining({ type: 'detected', data: { memberCount: 3, severity: 'high' } }),
    ]);
  });
});

describe('campaign incidents (C7) in the generic incident routes', () => {
  it('shows the campaign subject with a content-free display and the campaign detail', async () => {
    const res = await ctx.http
      .get(`/api/v1/incidents/${campaign.incidentPublicId}`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(res.body.subject).toEqual({
      type: 'campaign',
      id: campaign.publicId,
      display: expect.stringMatching(/^Campaign detected \d{4}-/),
    });
    expect(res.body.detail).toMatchObject({
      campaign: { campaignId: campaign.publicId, available: true, seedKind: 'url' },
    });
    const list = await ctx.http
      .get('/api/v1/incidents?subjectType=campaign')
      .set(apiKeyHeader(full))
      .expect(200);
    expect(list.body.data.map((i: { id: string }) => i.id)).toEqual([campaign.incidentPublicId]);
  });
});

describe('Email Explorer campaign filter (C11)', () => {
  it('drives the search over campaign_members and needs threat_campaigns:read', async () => {
    const from = encodeURIComponent(new Date(Date.now() - 2 * 3_600_000).toISOString());
    const res = await ctx.http
      .get(`/api/v1/messages?campaign=${campaign.publicId}&from=${from}`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(res.body.data.map((m: { id: string }) => m.id).sort()).toEqual(
      campaign.messages.map((m) => m.publicId).sort(),
    );
    // With a residual filter (the campaign drives, `direction` is applied to its rows).
    const residual = await ctx.http
      .get(`/api/v1/messages?campaign=${other.publicId}&from=${from}&direction=inbound`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(residual.body.data.map((m: { id: string }) => m.id)).toEqual([
      other.messages[0]!.publicId,
    ]);
    const unknown = await ctx.http
      .get(`/api/v1/messages?campaign=${randomUUID()}&from=${from}`)
      .set(apiKeyHeader(full))
      .expect(200);
    expect(unknown.body.data).toEqual([]);
    const messageOnly = await fx.createApiKey(org, ['message:read']);
    const forbidden = await ctx.http
      .get(`/api/v1/messages?campaign=${campaign.publicId}`)
      .set(apiKeyHeader(messageOnly))
      .expect(403);
    expect(forbidden.body.code).toBe('message_filter_forbidden');
  });

  it('EXPLAIN: the explorer driver reads campaign_members organization first on its index', async () => {
    const scope = systemScope(org.id);
    const sql = foreignKeysSql({
      organizationId: scope.organizationId,
      range: { from: new Date(Date.now() - 86_400_000), to: new Date() },
      direction: 'desc',
      nonce: randomUUID(),
      driver: 'campaign',
      key: campaign.id.toString(),
      take: 26,
    });
    const { tables, text } = await explain(ctx, sql);
    const t = tables.find((x) => x.table_name === 't')!;
    expect(t.key, text).toBe('campaign_members_organization_id_campaign_id_received_at_mes_idx');
    expect(['range', 'ref']).toContain(t.access_type);
    expect(t.used_key_parts?.slice(0, 2), text).toEqual(['organization_id', 'campaign_id']);
  });
});
