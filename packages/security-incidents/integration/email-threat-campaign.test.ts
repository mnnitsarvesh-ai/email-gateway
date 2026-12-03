import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PrismaClient } from '@email-gateway/database';
import {
  CAMPAIGN_INCIDENT_LINKED_EVENT,
  emailThreatIncidentHandler,
  IncidentCategoryRegistry,
  IncidentStore,
  openOrLinkCampaignIncident,
  type CampaignIncidentInput,
} from '../src';
import { Fixtures } from './support/fixtures';

/**
 * Step ATP-5 C7 on the real MySQL writer: the campaign subject of `email_threat` (open once,
 * link new members, raise severity only upward, threshold and `off`, tenant isolation of the
 * subject resolution). Synthetic organizations, campaigns and messages, removed afterwards.
 */
const fx = new Fixtures();
let prisma: PrismaClient;
const clock = new Date('2026-12-03T08:00:00.000Z');
const registry = new IncidentCategoryRegistry([emailThreatIncidentHandler()]);
const store = new IncidentStore({ registry, now: () => clock });
let orgA: bigint;
let orgB: bigint;

const tx = <T>(
  fn: (tx: Parameters<Parameters<PrismaClient['$transaction']>[0]>[0]) => Promise<T>,
) => prisma.$transaction(fn, { timeout: 120_000, maxWait: 30_000 });

const input = (
  organizationId: bigint,
  campaign: { id: bigint; publicId: string },
  overrides: Partial<CampaignIncidentInput> & {
    severity?: CampaignIncidentInput['campaign']['severity'];
  } = {},
): CampaignIncidentInput => ({
  organizationId,
  campaign: {
    id: campaign.id,
    publicId: campaign.publicId,
    severity: overrides.severity ?? 'medium',
    seedKind: 'url',
    memberCount: 3,
  },
  newMembers: [],
  minSeverity: 'medium',
  detectedAt: clock,
  ...overrides,
});

beforeAll(async () => {
  prisma = fx.prisma;
  orgA = await fx.organization('ca');
  orgB = await fx.organization('cb');
});

afterAll(async () => {
  await fx.cleanup();
});

describe('openOrLinkCampaignIncident (C7)', () => {
  it('opens once, links new members, raises the severity only upward and is idempotent', async () => {
    const campaign = await fx.campaign(orgA, 'medium');
    const m1 = await fx.message(orgA, new Date('2026-12-03T06:00:00.000Z'));
    const m2 = await fx.message(orgA, new Date('2026-12-03T06:10:00.000Z'));
    const m3 = await fx.message(orgA, new Date('2026-12-03T06:20:00.000Z'));
    const members = (ms: { id: bigint; receivedAt: Date }[]) =>
      ms.map((m) => ({ messageId: m.id, receivedAt: m.receivedAt }));

    const first = await tx((t) =>
      openOrLinkCampaignIncident(
        t,
        store,
        input(orgA, campaign, { newMembers: members([m1, m2]) }),
      ),
    );
    expect(first.result).toBe('opened');
    expect(first.added).toBe(2);
    expect(first.incident).toMatchObject({
      category: 'email_threat',
      subjectType: 'campaign',
      subjectRefId: campaign.id,
      subjectRefTime: null,
      subjectPublicId: campaign.publicId,
      origin: 'detection',
      severity: 'medium',
      titleCode: 'atp.campaign',
      reasonCodes: ['campaign.seed.url'],
      detectorVersion: 'campaign-correlator/1',
    });

    // Replay: nothing new, no event.
    const replay = await tx((t) =>
      openOrLinkCampaignIncident(
        t,
        store,
        input(orgA, campaign, { newMembers: members([m1, m2]) }),
      ),
    );
    expect(replay.result).toBe('unchanged');

    // A new member and a higher severity: linked and raised.
    const second = await tx((t) =>
      openOrLinkCampaignIncident(
        t,
        store,
        input(orgA, campaign, { newMembers: members([m3]), severity: 'high' }),
      ),
    );
    expect(second.result).toBe('linked');
    expect(second.added).toBe(1);
    expect(second.incident!.id).toBe(first.incident!.id);
    expect(second.incident!.severity).toBe('high');

    // Lower severity never lowers it.
    const lower = await tx((t) =>
      openOrLinkCampaignIncident(t, store, input(orgA, campaign, { severity: 'low' })),
    );
    expect(lower.result).toBe('unchanged');
    expect(lower.incident!.severity).toBe('high');

    const incidents = await prisma.securityIncident.findMany({
      where: { organizationId: orgA, subjectType: 'campaign', subjectRefId: campaign.id },
    });
    expect(incidents).toHaveLength(1);
    expect(
      await prisma.securityIncidentLink.count({ where: { incidentId: first.incident!.id } }),
    ).toBe(3);
    const events = await prisma.securityIncidentEvent.findMany({
      where: { incidentId: first.incident!.id, eventType: CAMPAIGN_INCIDENT_LINKED_EVENT },
      orderBy: { id: 'asc' },
    });
    expect(events.map((e) => e.details)).toEqual([
      { added: 2, memberCount: 3 },
      { added: 1, memberCount: 3 },
    ]);
    // Content rule: the outbox rows carry the campaign public id, never content.
    const outbox = await prisma.messageOutbox.findMany({
      where: { organizationId: orgA, eventType: 'security.incident.created.v1' },
    });
    expect(JSON.stringify(outbox.map((o) => o.payload))).toContain(campaign.publicId);

    // Detail through the handler (content-free).
    const detail = await tx((t) => registry.get('email_threat').loadDetail(t, second.incident!));
    expect(detail).toMatchObject({
      campaign: { campaignId: campaign.publicId, available: true, seedKind: 'url' },
    });
  });

  it('links the earlier members when a campaign seeded below the threshold is raised later', async () => {
    const campaign = await fx.campaign(orgA, 'low');
    const seed = [
      await fx.message(orgA, new Date('2026-12-03T05:00:00.000Z')),
      await fx.message(orgA, new Date('2026-12-03T05:10:00.000Z')),
      await fx.message(orgA, new Date('2026-12-03T05:20:00.000Z')),
    ];
    for (const m of seed) await fx.campaignMember(orgA, campaign.id, m);
    // The seed correlation was below the threshold: no incident.
    const atSeed = await tx((t) =>
      openOrLinkCampaignIncident(
        t,
        store,
        input(orgA, campaign, {
          severity: 'low',
          newMembers: seed.map((m) => ({ messageId: m.id, receivedAt: m.receivedAt })),
        }),
      ),
    );
    expect(atSeed.result).toBe('skipped');
    // A rescan raises the campaign to medium without any new member: the incident opens with
    // the three seed messages linked.
    const raised = await tx((t) =>
      openOrLinkCampaignIncident(t, store, input(orgA, campaign, { newMembers: [] })),
    );
    expect(raised.result).toBe('opened');
    expect(raised.added).toBe(3);
    const links = await prisma.securityIncidentLink.findMany({
      where: { incidentId: raised.incident!.id },
      select: { refId: true },
    });
    expect(links.map((l) => l.refId).sort()).toEqual(seed.map((m) => m.id).sort());
  });

  it('skips below the threshold and with off', async () => {
    const campaign = await fx.campaign(orgA, 'low');
    const low = await tx((t) =>
      openOrLinkCampaignIncident(t, store, input(orgA, campaign, { severity: 'low' })),
    );
    expect(low).toEqual({ result: 'skipped', incident: null, added: 0 });
    const off = await tx((t) =>
      openOrLinkCampaignIncident(
        t,
        store,
        input(orgA, campaign, { severity: 'critical', minSeverity: 'off' }),
      ),
    );
    expect(off.result).toBe('skipped');
  });

  it('resolves a campaign subject only inside its organization', async () => {
    const campaign = await fx.campaign(orgA, 'high');
    const handler = registry.get('email_threat');
    const own = await tx((t) =>
      handler.resolveSubject(t, orgA, { type: 'campaign', publicId: campaign.publicId }),
    );
    expect(own).toEqual({ refId: campaign.id, refTime: null, publicId: campaign.publicId });
    const foreign = await tx((t) =>
      handler.resolveSubject(t, orgB, { type: 'campaign', publicId: campaign.publicId }),
    );
    expect(foreign).toBeNull();
  });
});
