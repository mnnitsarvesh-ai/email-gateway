/**
 * The tenant campaign routes of step ATP-5 (docs/plan/steps/45-atp-campaign-correlation.md C11)
 * over HTTP with the dependencies stubbed (an in-memory campaigns read repository that keeps
 * the organization boundary, and an in-memory message repository). For every operation: success
 * with a body that parses with its schema, 401, 403 without `threat_campaigns:read` (members:
 * also `message:read`), 404 for another organization's and unknown ids, 400 for a malformed id;
 * the list filters, the signed cursors, the incident link only with `threat_incidents:read`.
 */
// @covers get /api/v1/campaigns
// @covers get /api/v1/campaigns/:campaignId
// @covers get /api/v1/campaigns/:campaignId/members
// @covers get /api/v1/campaigns/:campaignId/indicators
// @covers get /api/v1/campaigns/:campaignId/timeline
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { z } from 'zod';
import type { TenantScope } from '../src/auth-contracts/tenant-scope';
import type * as CampaignSchemaModule from '../src/modules/campaigns/dto/campaigns.schemas';
import type {
  CampaignRow,
  IndicatorRow,
  MemberRow,
} from '../src/modules/campaigns/repositories/campaigns-read.repository';
import type { MessageListRow } from '../src/modules/messages/repositories/message-data.repository';
import type { StubbedApiApp } from './support/api-test-app';

const OTHER_ORG = 2n;
const BASE = '/api/v1/campaigns';
const READ = 'threat_campaigns:read';

/** In-memory campaigns (organization-checked like the replica queries). */
class CampaignWorld {
  campaigns: CampaignRow[] = [];
  members: MemberRow[] = [];
  indicators: IndicatorRow[] = [];
  incidents = new Map<bigint, { id: string; status: string }>();
  messages: (MessageListRow & { publicId: string })[] = [];
  memberships = new Map<string, bigint[]>();

  reset(): void {
    this.campaigns = [];
    this.members = [];
    this.indicators = [];
    this.incidents.clear();
    this.messages = [];
    this.memberships.clear();
  }

  addCampaign(organizationId: bigint, patch: Partial<CampaignRow> = {}): CampaignRow {
    const id = BigInt(this.campaigns.length + 1);
    const at = new Date(Date.UTC(2026, 11, 1, 8) + Number(id) * 60_000);
    const row: CampaignRow = {
      id,
      publicId: randomUUID(),
      organizationId,
      status: 'active',
      severity: 'high',
      seedKind: 'url',
      memberCount: 3,
      threatMemberCount: 1,
      maliciousMemberCount: 0,
      recipientTotal: 3,
      indicatorCount: 2,
      firstSeenAt: at,
      lastSeenAt: at,
      detectedAt: at,
      ...patch,
    };
    this.campaigns.push(row);
    return row;
  }
}

const repository = (w: CampaignWorld) => ({
  list: (
    scope: TenantScope,
    input: {
      filters: { statuses?: string[]; severities?: string[]; ids?: bigint[] };
      after?: { at: Date; id: bigint };
      take: number;
    },
  ) =>
    Promise.resolve(
      w.campaigns
        .filter((c) => c.organizationId === scope.organizationId)
        .filter((c) => !input.filters.statuses || input.filters.statuses.includes(c.status))
        .filter((c) => !input.filters.severities || input.filters.severities.includes(c.severity))
        .filter((c) => !input.filters.ids || input.filters.ids.includes(c.id))
        .sort((a, b) => b.lastSeenAt.getTime() - a.lastSeenAt.getTime() || Number(b.id - a.id))
        .filter(
          (c) =>
            !input.after ||
            c.lastSeenAt < input.after.at ||
            (c.lastSeenAt.getTime() === input.after.at.getTime() && c.id < input.after.id),
        )
        .slice(0, input.take),
    ),
  get: (scope: TenantScope, publicId: string) =>
    Promise.resolve(
      w.campaigns.find(
        (c) => c.organizationId === scope.organizationId && c.publicId === publicId,
      ) ?? null,
    ),
  campaignIdsOfMessage: (scope: TenantScope, messagePublicId: string) =>
    Promise.resolve(
      (w.memberships.get(messagePublicId) ?? []).filter(
        (id) => w.campaigns.find((c) => c.id === id)?.organizationId === scope.organizationId,
      ),
    ),
  incidents: (_scope: TenantScope, ids: bigint[]) =>
    Promise.resolve(new Map([...w.incidents].filter(([k]) => ids.includes(k)))),
  indicatorCounts: (_scope: TenantScope, campaignId: bigint) => {
    const out = new Map<string, number>();
    for (const i of w.indicators.filter((x) => x.campaignId === campaignId)) {
      out.set(i.kind, (out.get(i.kind) ?? 0) + 1);
    }
    return Promise.resolve(out);
  },
  topDomains: (_scope: TenantScope, campaignId: bigint) =>
    Promise.resolve(
      w.indicators
        .filter((i) => i.campaignId === campaignId && i.kind === 'url_domain')
        .map((i) => ({ kind: i.kind, value: i.displayValue!, messageCount: i.messageCount })),
    ),
  threatMemberSeverities: () => Promise.resolve({ low: 0, medium: 1, high: 0, critical: 0 }),
  members: (
    scope: TenantScope,
    input: { campaignId: bigint; after?: { at: Date; id: bigint }; take: number },
  ) =>
    Promise.resolve(
      w.members
        .filter(
          (m) => m.organizationId === scope.organizationId && m.campaignId === input.campaignId,
        )
        .sort((a, b) => b.receivedAt.getTime() - a.receivedAt.getTime())
        .filter((m) => !input.after || m.receivedAt < input.after.at)
        .slice(0, input.take),
    ),
  indicators: (scope: TenantScope, input: { campaignId: bigint; kinds?: string[]; take: number }) =>
    Promise.resolve(
      w.indicators
        .filter(
          (i) => i.organizationId === scope.organizationId && i.campaignId === input.campaignId,
        )
        .filter((i) => !input.kinds || input.kinds.includes(i.kind))
        .slice(0, input.take),
    ),
  events: () =>
    Promise.resolve([
      {
        organizationId: 1n,
        campaignId: 1n,
        eventType: 'detected',
        occurredAt: new Date('2026-12-01T08:30:00.000Z'),
        data: { memberCount: 3, severity: 'high' },
      },
    ]),
  buckets: () => Promise.resolve([{ at: new Date('2026-12-01T08:00:00.000Z'), members: 3 }]),
});

const messageRepository = (w: CampaignWorld) => ({
  messagesByKeys: (scope: TenantScope, _range: unknown, keys: { id: bigint; receivedAt: Date }[]) =>
    Promise.resolve(
      w.messages.filter(
        (m) => m.organizationId === scope.organizationId && keys.some((k) => k.id === m.id),
      ),
    ),
  publicIds: (_scope: TenantScope, ids: bigint[]) =>
    Promise.resolve(
      new Map(w.messages.filter((m) => ids.includes(m.id)).map((m) => [m.id, m.publicId])),
    ),
  domainPublicIds: () => Promise.resolve(new Map()),
});

describe('campaign routes (e2e, dependencies stubbed)', () => {
  let api: StubbedApiApp;
  const world = new CampaignWorld();
  let S: typeof CampaignSchemaModule;
  let org: bigint;
  let own: CampaignRow;
  let foreign: CampaignRow;

  beforeAll(async () => {
    const support = await import('./support/api-test-app');
    const { CampaignsReadRepository } =
      await import('../src/modules/campaigns/repositories/campaigns-read.repository');
    const { MessageDataRepository } =
      await import('../src/modules/messages/repositories/message-data.repository');
    S = await import('../src/modules/campaigns/dto/campaigns.schemas');
    api = await support.createStubbedApiApp(
      {},
      {
        override: (b) =>
          b
            .overrideProvider(CampaignsReadRepository)
            .useValue(repository(world))
            .overrideProvider(MessageDataRepository)
            .useValue(messageRepository(world)),
      },
    );
    org = api.principals.organizationId;
  }, 60_000);

  afterAll(async () => {
    await api?.close();
  });

  beforeEach(() => {
    world.reset();
    own = world.addCampaign(org);
    world.addCampaign(org, { status: 'dormant', severity: 'medium' });
    foreign = world.addCampaign(OTHER_ORG);
    world.incidents.set(own.id, { id: randomUUID(), status: 'open' });
    const receivedAt = new Date('2026-12-01T08:05:00.000Z');
    world.messages.push({
      id: 501n,
      receivedAt,
      organizationId: org,
      domainId: null,
      direction: 'inbound',
      status: 'quarantined',
      statusChangedAt: receivedAt,
      subject: 'withheld',
      envelopeFrom: 'billing@invoices.example.org',
      headerFrom: 'billing@invoices.example.org',
      recipientCount: 1,
      attachmentCount: 0,
      sizeBytes: 1000,
      finalVerdict: 'phishing',
      finalAction: 'quarantine',
      riskScore: 640,
      atpSeverity: 'high',
      publicId: randomUUID(),
    });
    world.members.push({
      organizationId: org,
      campaignId: own.id,
      messageId: 501n,
      receivedAt,
      isThreat: true,
      atpSeverity: 'high',
      riskScore: 640,
      matchedKind: 'seed',
      joinedAt: receivedAt,
      campaignSeverity: 'high',
    });
    world.indicators.push({
      id: 1n,
      organizationId: org,
      campaignId: own.id,
      kind: 'url',
      displayValue: 'https://login-portal.example.net/verify',
      verdict: 'malicious',
      messageCount: 3,
      firstSeenAt: receivedAt,
      lastSeenAt: receivedAt,
    });
    world.memberships.set(world.messages[0]!.publicId, [own.id, foreign.id]);
  });

  const asUser = (permissions: string[]) =>
    api.principals.user(permissions, { mfaAuthenticated: true }).bearer();

  const ROUTES: { path: (id: string) => string; schema: () => z.ZodType; extra?: string[] }[] = [
    { path: (id) => `${BASE}/${id}`, schema: () => S.CampaignDetailSchema },
    {
      path: (id) => `${BASE}/${id}/members`,
      schema: () => S.CampaignMemberPageSchema,
      extra: ['message:read'],
    },
    { path: (id) => `${BASE}/${id}/indicators`, schema: () => S.CampaignIndicatorPageSchema },
    { path: (id) => `${BASE}/${id}/timeline`, schema: () => S.CampaignTimelineSchema },
  ];

  it('lists the organization’s campaigns only, with filters and the incident link', async () => {
    const auth = await asUser([READ, 'threat_incidents:read']);
    const res = await api.http().get(BASE).set(auth).expect(200);
    expect(S.CampaignPageSchema.safeParse(res.body).success).toBe(true);
    const ids = (res.body.data as { id: string }[]).map((c) => c.id);
    expect(ids).toContain(own.publicId);
    expect(ids).not.toContain(foreign.publicId);
    const first = (res.body.data as { id: string; incident: unknown }[]).find(
      (c) => c.id === own.publicId,
    )!;
    expect(first.incident).toEqual(world.incidents.get(own.id));
    // Without threat_incidents:read the incident stays hidden.
    const plain = await api
      .http()
      .get(BASE)
      .set(await asUser([READ]))
      .expect(200);
    expect(
      (plain.body.data as { id: string; incident: unknown }[]).find((c) => c.id === own.publicId)!
        .incident,
    ).toBeNull();
    const dormant = await api.http().get(`${BASE}?status=dormant`).set(auth).expect(200);
    expect(dormant.body.data).toHaveLength(1);
    // The messageId filter: memberships of the message, the foreign campaign never.
    const byMessage = await api
      .http()
      .get(`${BASE}?messageId=${world.messages[0]!.publicId}`)
      .set(auth)
      .expect(200);
    expect((byMessage.body.data as { id: string }[]).map((c) => c.id)).toEqual([own.publicId]);
    // Paging with a signed cursor.
    const page1 = await api.http().get(`${BASE}?limit=1`).set(auth).expect(200);
    expect(page1.body.nextCursor).toEqual(expect.any(String));
    const page2 = await api
      .http()
      .get(`${BASE}?limit=1&cursor=${encodeURIComponent(page1.body.nextCursor as string)}`)
      .set(auth)
      .expect(200);
    expect(page2.body.data[0].id).not.toBe(page1.body.data[0].id);
    await api.http().get(`${BASE}?cursor=garbage`).set(auth).expect(400);
    await api.http().get(`${BASE}?unknown=1`).set(auth).expect(400);
  });

  it('serves every campaign route with its schema, 404 for foreign and unknown ids, 400 for a bad id', async () => {
    for (const route of ROUTES) {
      const auth = await asUser([READ, ...(route.extra ?? [])]);
      const res = await api.http().get(route.path(own.publicId)).set(auth);
      expect(res.status, route.path('x')).toBe(200);
      const parsed = route.schema().safeParse(res.body);
      expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
      for (const id of [foreign.publicId, randomUUID()]) {
        const missing = await api.http().get(route.path(id)).set(auth).expect(404);
        expect(missing.body.code).toBe('campaign_not_found');
      }
      await api.http().get(route.path('not-a-uuid')).set(auth).expect(400);
    }
  });

  it('answers the members in the explorer summary shape with the subject withheld', async () => {
    const auth = await asUser([READ, 'message:read']);
    const res = await api.http().get(`${BASE}/${own.publicId}/members`).set(auth).expect(200);
    expect(res.body.data).toHaveLength(1);
    expect(res.body.data[0]).toMatchObject({
      id: world.messages[0]!.publicId,
      subject: null,
      subjectMasked: true,
      member: { isThreat: true, matchedKind: 'seed', campaignSeverity: 'high' },
    });
  });

  it('refuses without the permissions and without authentication', async () => {
    const none = await asUser(['message:read']);
    await api.http().get(BASE).set(none).expect(403);
    for (const route of ROUTES) {
      await api.http().get(route.path(own.publicId)).set(none).expect(403);
      await api.http().get(route.path(own.publicId)).expect(401);
    }
    // Members also need message:read.
    await api
      .http()
      .get(`${BASE}/${own.publicId}/members`)
      .set(await asUser([READ]))
      .expect(403);
  });
});
