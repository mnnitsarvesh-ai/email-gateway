import { createHash, randomUUID } from 'node:crypto';
import {
  AmqpConnection,
  ConfirmPublisher,
  MetricsService,
  RedisService,
} from '@email-gateway/common';
import {
  EventTypes,
  mailCampaignDetectedV1,
  mailCampaignUpdatedV1,
} from '@email-gateway/event-contracts';
import {
  emailThreatIncidentHandler,
  IncidentCategoryRegistry,
  IncidentStore,
} from '@email-gateway/security-incidents';
import { templateBands } from '@email-gateway/security-contracts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { CampaignsConsumer, createCampaignsFeed } from '../src/campaigns/campaigns.consumer';
import { CampaignCorrelator } from '../src/campaigns/correlator';
import { CampaignFactsReader } from '../src/campaigns/facts';
import { campaignKeyHash } from '../src/campaigns/keys';
import { CampaignPersistence } from '../src/campaigns/persistence';
import { CampaignRetention } from '../src/campaigns/retention';
import { campaignWindowKey, CampaignWindowStore } from '../src/campaigns/window-store';
import { CampaignMetrics } from '../src/metrics/campaign-metrics';
import { createTestVhost, eventually, type TestVhost } from './support/broker';
import {
  alwaysLeader,
  Fixtures,
  type MessageFixture,
  requireEnv,
  type RiskSpec,
  silentLogger,
  TX_TIMEOUT_MS,
} from './support/fixtures';

/**
 * Step ATP-5 (docs/plan/steps/45-atp-campaign-correlation.md §8) on the real MySQL writer, Redis
 * and (one case) a throwaway RabbitMQ vhost: seeding, joins by template band and URL identity,
 * the benign-lure join, idempotent redelivery, tenant isolation (database rows and Redis keys),
 * severity raises with outbox events, the incident hand-off and the lifecycle job. Synthetic
 * `it-pe-*` organizations and messages (example domains only), removed afterwards with their
 * Redis keys.
 */
const fx = new Fixtures();
const redis = new RedisService({ url: requireEnv('REDIS_URL') });
const registry = new MetricsService({ service: 'policy-engine-it' });
const metrics = new CampaignMetrics(registry);
const incidents = new IncidentStore({
  registry: new IncidentCategoryRegistry([emailThreatIncidentHandler()]),
});
const consumerName = fx.consumer('campaigns');
let orgA: bigint;
let orgB: bigint;
let orgC: bigint;

function correlator(overrides: { enabled?: boolean; consumer?: string } = {}) {
  return new CampaignCorrelator({
    prisma: fx.prisma,
    facts: new CampaignFactsReader(),
    windows: new CampaignWindowStore(redis.client, {
      windowMs: 72 * 3_600_000,
      maxMembers: 500,
      campaignTtlMs: 7 * 86_400_000,
    }),
    persistence: new CampaignPersistence({
      incidents,
      maxIndicators: 1000,
      incidentMinSeverity: 'medium',
    }),
    metrics,
    logger: silentLogger,
    enabled: overrides.enabled ?? true,
    minMessages: 3,
    minThreatMessages: 1,
    backfillMax: 200,
    txTimeoutMs: TX_TIMEOUT_MS,
    consumer: overrides.consumer ?? consumerName,
  });
}

const sha = (value: string) => createHash('sha256').update(value).digest('hex');
const THREAT: RiskSpec = {
  score: 600,
  level: 'high',
  verdict: 'phishing',
  recommendedAction: 'quarantine',
  reasonCodes: [],
};
const MEDIUM: RiskSpec = { ...THREAT, score: 320, level: 'medium' };
const CRITICAL: RiskSpec = { ...THREAT, score: 900, level: 'critical' };

/** A scanned inbound message with optional template fingerprint and URLs (synthetic). */
async function mail(
  organizationId: bigint,
  options: {
    risk?: RiskSpec | true;
    template?: bigint;
    urls?: { url: string; verdict: 'clean' | 'suspicious' | 'malicious' }[];
    recipients?: string[];
  } = {},
): Promise<MessageFixture> {
  const m = await fx.message(organizationId, {
    risk: options.risk ?? true,
    recipients: options.recipients ?? ['bob@corp.example'],
  });
  const base = { receivedAt: m.receivedAt, messageId: m.messageId, organizationId };
  if (options.template !== undefined) {
    const hex = options.template.toString(16).padStart(16, '0');
    await fx.prisma.messageFingerprint.create({
      data: {
        ...base,
        scanId: m.scanId!,
        lifecycleRound: m.round,
        kind: 'template',
        valueHash: sha(`fp/1|template|${hex}`),
        simhash: BigInt.asIntN(64, options.template),
        fingerprintVersion: 'fp/1',
      },
    });
    await fx.prisma.messageFingerprint.create({
      data: {
        ...base,
        scanId: m.scanId!,
        lifecycleRound: m.round,
        kind: 'sender_domain',
        valueHash: sha('fp/1|sender_domain|example.com'),
        displayValue: 'example.com',
        fingerprintVersion: 'fp/1',
      },
    });
  }
  for (const [urlSeq, u] of (options.urls ?? []).entries()) {
    const host = new URL(u.url).hostname;
    const urlSha256 = sha(u.url);
    await fx.prisma.messageUrl.create({
      data: {
        ...base,
        urlSeq,
        url: u.url,
        urlSha256,
        scheme: 'https',
        host,
        registrableDomain: host.split('.').slice(-2).join('.'),
        hostKind: 'domain',
        sources: { text: 1 },
        occurrences: 1,
        firstLifecycleRound: 0,
        extractorVersion: 'it/1',
      },
    });
    await fx.prisma.urlScanResult.create({
      data: {
        ...base,
        scanId: m.scanId!,
        urlSeq,
        urlSha256,
        verdict: u.verdict,
        reasonCodes: [],
        reputation: [],
        fetchStatus: 'not_attempted',
        rewritten: false,
        dynamicRequested: false,
        fetchCache: 'none',
        durationMs: 1,
      },
    });
  }
  return m;
}

const run = (m: MessageFixture, c = correlator()) => c.handle(fx.scanned(m));
const campaignsOf = (organizationId: bigint) =>
  fx.prisma.threatCampaign.findMany({ where: { organizationId }, orderBy: { id: 'asc' } });

async function deleteRedisKeys(organizationId: bigint): Promise<void> {
  let cursor = '0';
  do {
    const [next, keys] = await redis.client.scan(
      cursor,
      'MATCH',
      `cmp:{${organizationId.toString()}}:*`,
      'COUNT',
      500,
    );
    cursor = next;
    if (keys.length > 0) await redis.client.del(...keys);
  } while (cursor !== '0');
}

beforeAll(async () => {
  orgA = await fx.organization('cmp-a');
  orgB = await fx.organization('cmp-b');
  orgC = await fx.organization('cmp-c');
});
afterAll(async () => {
  for (const org of [orgA, orgB, orgC]) await deleteRedisKeys(org).catch(() => undefined);
  await redis.onModuleDestroy().catch(() => undefined);
  await fx.cleanup();
});

const LURE = `https://login.example.net/${randomUUID()}`;
// Top bit set: exercises the signed (two's complement) storage of the SimHash.
const TEMPLATE = 0xbdef54dcc3bf5b87n;

describe('campaign correlation on the real writer and Redis (C4)', () => {
  it('seeds on the third message with one threat, with members, indicators, events, outbox and an incident', async () => {
    const urls = [{ url: LURE, verdict: 'suspicious' as const }];
    const m1 = await mail(orgA, { urls });
    const m2 = await mail(orgA, {
      urls,
      risk: THREAT,
      recipients: ['a@corp.example', 'b@corp.example'],
    });
    expect(await run(m1)).toBe('none');
    expect(await run(m2)).toBe('none');
    expect(await campaignsOf(orgA)).toEqual([]);
    const m3 = await mail(orgA, { urls });
    expect(await run(m3)).toBe('seeded');

    const [campaign, ...more] = await campaignsOf(orgA);
    expect(more).toEqual([]);
    expect(campaign).toMatchObject({
      status: 'active',
      severity: 'high',
      seedKind: 'url',
      seedHash: sha(LURE),
      memberCount: 3,
      threatMemberCount: 1,
      recipientTotal: 4,
      correlatorVersion: 'campaign-correlator/1',
    });
    const members = await fx.prisma.campaignMember.findMany({
      where: { organizationId: orgA, campaignId: campaign!.id },
    });
    expect(members).toHaveLength(3);
    expect(new Set(members.map((r) => r.matchedKind))).toEqual(new Set(['seed']));
    expect(members.every((r) => r.campaignSeverity === 'high')).toBe(true);
    expect(members.find((r) => r.messageId === m2.messageId)).toMatchObject({
      isThreat: true,
      atpSeverity: 'high',
      riskScore: 600,
    });
    const indicators = await fx.prisma.campaignIndicator.findMany({
      where: { campaignId: campaign!.id },
    });
    expect(indicators.map((i) => i.kind).sort()).toEqual(['url', 'url_domain']);
    expect(indicators.find((i) => i.kind === 'url')).toMatchObject({
      displayValue: LURE,
      messageCount: 3,
      verdict: 'suspicious',
    });
    const events = await fx.prisma.threatCampaignEvent.findMany({
      where: { campaignId: campaign!.id },
      orderBy: { id: 'asc' },
    });
    expect(events.map((e) => e.eventType)).toEqual(['detected', 'incident_opened']);
    const outbox = await fx.prisma.messageOutbox.findMany({
      where: { organizationId: orgA, eventType: EventTypes.CampaignDetected },
    });
    expect(outbox).toHaveLength(1);
    expect(outbox[0]).toMatchObject({
      aggregateType: 'campaign',
      aggregateId: String(campaign!.id),
    });
    const payload = mailCampaignDetectedV1.parse(outbox[0]!.payload);
    expect(payload).toMatchObject({
      campaignId: campaign!.publicId,
      memberCount: 3,
      seedKind: 'url',
    });
    // Content rule: no URL or address in the event.
    expect(JSON.stringify(outbox[0]!.payload)).not.toContain('example.net');
    const incident = await fx.prisma.securityIncident.findFirstOrThrow({
      where: { organizationId: orgA, subjectType: 'campaign', subjectRefId: campaign!.id },
    });
    expect(incident).toMatchObject({
      category: 'email_threat',
      origin: 'detection',
      titleCode: 'atp.campaign',
      severity: 'high',
      subjectPublicId: campaign!.publicId,
    });
    expect(await fx.prisma.securityIncidentLink.count({ where: { incidentId: incident.id } })).toBe(
      3,
    );
    // The Redis map points the URL key at the campaign (per organization).
    expect(await redis.client.get(campaignWindowKey(orgA, 'c', 'url', sha(LURE)))).toBe(
      campaign!.id.toString(),
    );
  });

  it('joins by URL identity (a benign lure joins), and a redelivery changes nothing', async () => {
    const [campaign] = await campaignsOf(orgA);
    // A benign-looking message (risk low, scan clean) carrying the flagged lure URL.
    const lure = await mail(orgA, { urls: [{ url: LURE, verdict: 'suspicious' }] });
    const event = fx.scanned(lure);
    const c = correlator();
    expect(await c.handle(event)).toBe('joined');
    expect(await c.handle(event)).toBe('duplicate');
    // The same round under another event id: the member exists, nothing is counted twice.
    expect(await run(lure)).toBe('joined');
    const after = await fx.prisma.threatCampaign.findUniqueOrThrow({ where: { id: campaign!.id } });
    expect(after.memberCount).toBe(4);
    expect(after.threatMemberCount).toBe(1);
    const member = await fx.prisma.campaignMember.findFirstOrThrow({
      where: { organizationId: orgA, campaignId: campaign!.id, messageId: lure.messageId },
    });
    expect(member).toMatchObject({ matchedKind: 'url', isThreat: false });
    expect(
      await fx.prisma.securityIncident.count({
        where: { organizationId: orgA, subjectType: 'campaign', subjectRefId: campaign!.id },
      }),
    ).toBe(1);
    const incident = await fx.prisma.securityIncident.findFirstOrThrow({
      where: { organizationId: orgA, subjectRefId: campaign!.id, subjectType: 'campaign' },
    });
    expect(await fx.prisma.securityIncidentLink.count({ where: { incidentId: incident.id } })).toBe(
      4,
    );
  });

  it('joins with the MySQL indicator fallback when the Redis map is gone', async () => {
    const [campaign] = await campaignsOf(orgA);
    await redis.client.del(campaignWindowKey(orgA, 'c', 'url', sha(LURE)));
    const late = await mail(orgA, { urls: [{ url: LURE, verdict: 'suspicious' }] });
    expect(await run(late)).toBe('joined');
    expect(
      (await fx.prisma.threatCampaign.findUniqueOrThrow({ where: { id: campaign!.id } }))
        .memberCount,
    ).toBe(5);
  });

  it('never seeds without a threat', async () => {
    const urls = [
      { url: `https://files.example.org/${randomUUID()}`, verdict: 'suspicious' as const },
    ];
    for (let i = 0; i < 4; i += 1) expect(await run(await mail(orgC, { urls }))).toBe('none');
    expect(await campaignsOf(orgC)).toEqual([]);
  });

  it('never seeds or joins on a clean URL (signature links), even with threat members', async () => {
    const urls = [{ url: `https://www.example.info/${randomUUID()}`, verdict: 'clean' as const }];
    for (let i = 0; i < 4; i += 1) {
      expect(await run(await mail(orgC, { urls, risk: THREAT }))).toBe('none');
    }
    expect(await campaignsOf(orgC)).toEqual([]);
  });

  it('does not count or join a template that shares only one band (distance > 3)', async () => {
    // Same top 16 bits (band 0), every other band different: a chance band collision.
    const base = 0x1234_5678_9abc_def0n;
    const far = (i: bigint) =>
      (base & 0xffff_0000_0000_0000n) | ((0x0f0f_0f0f_0f0fn * (i + 3n)) & 0xffff_ffff_ffffn);
    const msgs = [
      await mail(orgC, { template: base, risk: THREAT }),
      await mail(orgC, { template: far(1n) }),
      await mail(orgC, { template: far(2n) }),
      await mail(orgC, { template: far(3n) }),
    ];
    for (const m of msgs) expect(await run(m)).toBe('none');
    expect(await campaignsOf(orgC)).toEqual([]);
    // The raw band-0 window holds all four; only the near-duplicate rule decides.
    const band0 = campaignKeyHash(
      'template_band',
      templateBands(base.toString(16).padStart(16, '0'))[0]!,
    );
    expect(await redis.client.zcard(campaignWindowKey(orgC, 'w', 'template_band', band0))).toBe(4);
  });

  it('seeds by template band, joins a near-duplicate template (distance 2) and raises the severity', async () => {
    const t1 = await mail(orgA, { template: TEMPLATE, risk: MEDIUM });
    const t2 = await mail(orgA, { template: TEMPLATE });
    const t3 = await mail(orgA, { template: TEMPLATE });
    expect(await run(t1)).toBe('none');
    expect(await run(t2)).toBe('none');
    expect(await run(t3)).toBe('seeded');
    const campaign = (await campaignsOf(orgA)).find((c) => c.seedKind === 'template_band')!;
    // Five keys tie at three messages: template bands come first, then the smallest hash.
    const bandHashes = templateBands(TEMPLATE.toString(16).padStart(16, '0'))
      .map((b) => campaignKeyHash('template_band', b))
      .sort();
    expect(campaign).toMatchObject({ seedHash: bandHashes[0], severity: 'medium', memberCount: 3 });
    const near = TEMPLATE ^ (1n << 5n) ^ (1n << 9n);
    const t4 = await mail(orgA, { template: near, risk: CRITICAL });
    expect(await run(t4)).toBe('joined');
    const after = await fx.prisma.threatCampaign.findUniqueOrThrow({ where: { id: campaign.id } });
    expect(after).toMatchObject({ severity: 'critical', memberCount: 4, threatMemberCount: 2 });
    expect(
      await fx.prisma.campaignMember.findFirstOrThrow({
        where: { organizationId: orgA, campaignId: campaign.id, messageId: t4.messageId },
      }),
    ).toMatchObject({ matchedKind: 'template_band', campaignSeverity: 'critical' });
    const updated = await fx.prisma.messageOutbox.findMany({
      where: {
        organizationId: orgA,
        eventType: EventTypes.CampaignUpdated,
        aggregateId: String(campaign.id),
      },
    });
    expect(updated.map((o) => mailCampaignUpdatedV1.parse(o.payload))).toEqual([
      expect.objectContaining({
        change: 'severity_raised',
        previousSeverity: 'medium',
        severity: 'critical',
      }),
    ]);
    const events = await fx.prisma.threatCampaignEvent.findMany({
      where: { campaignId: campaign.id },
      orderBy: { id: 'asc' },
    });
    expect(events.map((e) => e.eventType)).toEqual([
      'detected',
      'incident_opened',
      'severity_raised',
      'incident_linked',
    ]);
    const incident = await fx.prisma.securityIncident.findFirstOrThrow({
      where: { organizationId: orgA, subjectType: 'campaign', subjectRefId: campaign.id },
    });
    expect(incident.severity).toBe('critical');
    // The template indicator holds the exact hex; bands are Redis-only.
    const kinds = (
      await fx.prisma.campaignIndicator.findMany({ where: { campaignId: campaign.id } })
    ).map((i) => i.kind);
    expect(kinds).toContain('template');
    expect(kinds).toContain('sender_domain');

    // A template sharing band 0 with the campaign but far away (distance > 3) does not join it
    // through the band map.
    const sharedBand = (TEMPLATE & 0xffff_0000_0000_0000n) | (~TEMPLATE & 0xffff_ffff_ffffn);
    const t5 = await mail(orgA, { template: sharedBand, risk: CRITICAL });
    expect(await run(t5)).toBe('none');
    expect(
      await fx.prisma.campaignMember.count({
        where: { organizationId: orgA, campaignId: campaign.id, messageId: t5.messageId },
      }),
    ).toBe(0);
  });

  it('never shares a campaign or a Redis key between organizations with identical fingerprints', async () => {
    const urls = [{ url: LURE, verdict: 'suspicious' as const }];
    const before = await campaignsOf(orgA);
    const b1 = await mail(orgB, { urls, risk: THREAT });
    const b2 = await mail(orgB, { urls });
    const b3 = await mail(orgB, { urls });
    expect(await run(b1)).toBe('none');
    expect(await run(b2)).toBe('none');
    expect(await run(b3)).toBe('seeded');
    const [campaignB] = await campaignsOf(orgB);
    expect(before.map((c) => c.id)).not.toContain(campaignB!.id);
    expect(campaignB!.memberCount).toBe(3);
    // Organization A is unchanged.
    expect((await campaignsOf(orgA)).map((c) => c.memberCount)).toEqual(
      before.map((c) => c.memberCount),
    );
    expect(await redis.client.get(campaignWindowKey(orgB, 'c', 'url', sha(LURE)))).toBe(
      campaignB!.id.toString(),
    );
    expect(await redis.client.get(campaignWindowKey(orgA, 'c', 'url', sha(LURE)))).not.toBe(
      campaignB!.id.toString(),
    );
    const membersB = await fx.prisma.campaignMember.findMany({
      where: { campaignId: campaignB!.id },
    });
    expect(membersB.every((m) => m.organizationId === orgB)).toBe(true);
  });

  it('acknowledges and counts without work when disabled', async () => {
    const m = await mail(orgC, { risk: THREAT });
    const event = fx.scanned(m);
    expect(await correlator({ enabled: false }).handle(event)).toBe('disabled');
    expect(
      await fx.prisma.messageIdempotency.count({
        where: { consumer: consumerName, eventId: event.eventId },
      }),
    ).toBe(0);
  });

  it('consumes scanned.v1 from email.campaigns on a throwaway vhost', async () => {
    let vhost: TestVhost | undefined;
    try {
      vhost = await createTestVhost();
      const connection = new AmqpConnection({
        urls: [vhost.adminUrl],
        connectionName: 'it-policy-engine-campaigns',
        logger: silentLogger,
        reconnect: { baseMs: 50, maxMs: 500 },
      });
      connection.start();
      await connection.waitUntilConnected(15_000);
      const publisher = new ConfirmPublisher({
        connection,
        logger: silentLogger,
        appId: 'event-relay',
        confirmTimeoutMs: 15_000,
        maxMessageBytes: 131_072,
      });
      const consumer = new CampaignsConsumer(
        createCampaignsFeed({
          connection,
          publisher,
          prefetch: 2,
          logger: silentLogger,
          consumer: consumerName,
        }),
        correlator(),
        [orgA],
      );
      const m = await mail(orgA, { urls: [{ url: LURE, verdict: 'suspicious' }] });
      consumer.start();
      try {
        const [result] = await publisher.publishBatch([{ envelope: fx.scanned(m) }]);
        expect(result!.outcome).toBe('confirmed');
        await eventually(
          async () =>
            (await fx.prisma.campaignMember.count({
              where: { organizationId: orgA, messageId: m.messageId },
            })) === 1,
          30_000,
          'the campaign member',
        );
      } finally {
        await consumer.stop();
        await publisher.close();
        await connection.close();
      }
    } finally {
      await vhost?.cleanup();
    }
  });
});

describe('campaign lifecycle job (C10)', () => {
  const DAY = 86_400_000;
  const now = new Date();
  const campaign = (organizationId: bigint, lastSeenDaysAgo: number) =>
    fx.prisma.threatCampaign.create({
      data: {
        organizationId,
        severity: 'medium',
        seedKind: 'url',
        seedHash: sha(randomUUID()),
        memberCount: 3,
        threatMemberCount: 1,
        recipientTotal: 3,
        firstSeenAt: new Date(now.getTime() - (lastSeenDaysAgo + 1) * DAY),
        lastSeenAt: new Date(now.getTime() - lastSeenDaysAgo * DAY),
        detectedAt: new Date(now.getTime() - (lastSeenDaysAgo + 1) * DAY),
        severityChangedAt: new Date(now.getTime() - lastSeenDaysAgo * DAY),
        correlatorVersion: 'campaign-correlator/1',
      },
    });
  const incident = (
    organizationId: bigint,
    c: { id: bigint; publicId: string },
    status: 'open' | 'resolved',
  ) =>
    fx.prisma.securityIncident.create({
      data: {
        organizationId,
        category: 'email_threat',
        subjectType: 'campaign',
        subjectRefId: c.id,
        subjectPublicId: c.publicId,
        origin: 'detection',
        status,
        severity: 'medium',
        reasonCodes: [],
        detectedAt: now,
        createdByType: 'system',
        ...(status === 'resolved' ? { resolvedAt: now } : {}),
      },
    });

  it('makes stale campaigns dormant and purges old ones unless an incident or a hold keeps them', async () => {
    const stale = await campaign(orgB, 10);
    const old = await campaign(orgB, 400);
    const withActive = await campaign(orgB, 400);
    await incident(orgB, withActive, 'open');
    const held = await campaign(orgC, 400);
    await incident(orgC, held, 'resolved');
    await fx.prisma.archiveLegalHold.create({
      data: {
        organizationId: orgC,
        name: `it-pe-${fx.suffix}`,
        reason: 'campaign retention test',
        criteria: { custodians: [] },
      },
    });
    const job = new CampaignRetention({
      prisma: fx.prisma,
      locks: alwaysLeader,
      metrics,
      logger: silentLogger,
      activeDays: 7,
      retentionDays: 365,
      intervalMs: 3_600_000,
      txTimeoutMs: TX_TIMEOUT_MS,
      organizationIds: [orgA, orgB, orgC],
      now: () => now,
    });
    const report = await job.runOnce();
    expect(report.outcome).toBe('ok');
    expect(report.deleted).toBe(1);
    expect(report.skipped).toBe(2);
    expect(await fx.prisma.threatCampaign.findUnique({ where: { id: old.id } })).toBeNull();
    expect(
      await fx.prisma.threatCampaign.findUnique({ where: { id: withActive.id } }),
    ).not.toBeNull();
    expect(await fx.prisma.threatCampaign.findUnique({ where: { id: held.id } })).not.toBeNull();
    expect(
      await fx.prisma.threatCampaign.findUniqueOrThrow({ where: { id: stale.id } }),
    ).toMatchObject({ status: 'dormant' });
    expect(
      await fx.prisma.threatCampaignEvent.count({
        where: { campaignId: stale.id, eventType: 'dormant' },
      }),
    ).toBe(1);
    // Indicators and events of the purged campaign went with it (cascade).
    expect(await fx.prisma.threatCampaignEvent.count({ where: { campaignId: old.id } })).toBe(0);
  });
});
