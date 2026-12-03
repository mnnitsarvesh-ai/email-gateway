import { createHash, randomUUID } from 'node:crypto';
import type { IntegrationApp } from './app';
import type { FixtureOrganization } from './fixtures';
import {
  deleteLifecycleFixtures,
  insertLifecycleMessage,
  type LifecycleMessage,
} from './lifecycle';

/**
 * Synthetic tenant campaigns for the step ATP-5 C11 api suites: messages (the lifecycle
 * fixtures), a `threat_campaigns` row as the policy-engine correlator writes it, its members,
 * indicators (example domains only), timeline events and (optionally) its `email_threat`
 * incident. Removed with `deleteCampaignFixtures`.
 */
export interface SeededCampaign {
  id: bigint;
  publicId: string;
  messages: LifecycleMessage[];
  incidentPublicId: string | null;
}

const sha = (value: string) => createHash('sha256').update(value).digest('hex');

export async function seedCampaign(
  ctx: IntegrationApp,
  org: FixtureOrganization,
  options: { members?: number; incident?: boolean; severity?: 'medium' | 'high' } = {},
): Promise<SeededCampaign> {
  const p = ctx.prisma;
  const count = options.members ?? 3;
  const base = Date.now() - 50 * 60_000;
  const messages: LifecycleMessage[] = [];
  for (let i = 0; i < count; i += 1) {
    messages.push(
      await insertLifecycleMessage(ctx, org, {
        state: 'quarantined',
        receivedAt: new Date(base + i * 60_000),
      }),
    );
  }
  const first = messages[0]!.receivedAt;
  const last = messages[messages.length - 1]!.receivedAt;
  const severity = options.severity ?? 'high';
  const campaign = await p.threatCampaign.create({
    data: {
      organizationId: org.id,
      severity,
      seedKind: 'url',
      seedHash: sha(`seed-${randomUUID()}`),
      memberCount: count,
      threatMemberCount: 1,
      maliciousMemberCount: 1,
      recipientTotal: count * 2,
      indicatorCount: 3,
      firstSeenAt: first,
      lastSeenAt: last,
      detectedAt: last,
      severityChangedAt: last,
      correlatorVersion: 'campaign-correlator/1',
    },
    select: { id: true, publicId: true },
  });
  await p.campaignMember.createMany({
    data: messages.map((m, i) => ({
      receivedAt: m.receivedAt,
      organizationId: org.id,
      campaignId: campaign.id,
      messageId: m.id,
      lifecycleRound: 0,
      joinedAt: last,
      matchedKind: 'seed' as const,
      isThreat: i === 0,
      atpSeverity: i === 0 ? ('high' as const) : ('low' as const),
      riskScore: i === 0 ? 640 : 120,
      scanVerdict: i === 0 ? 'malicious' : 'clean',
      recipientCount: 2,
      campaignSeverity: severity,
    })),
  });
  const url = `https://login-portal.example.net/verify/${randomUUID()}`;
  await p.campaignIndicator.createMany({
    data: [
      {
        campaignId: campaign.id,
        organizationId: org.id,
        kind: 'url',
        valueHash: sha(url),
        displayValue: url,
        verdict: 'malicious',
        messageCount: count,
        firstSeenAt: first,
        lastSeenAt: last,
      },
      {
        campaignId: campaign.id,
        organizationId: org.id,
        kind: 'url_domain',
        valueHash: sha(`d-${randomUUID()}`),
        displayValue: 'example.net',
        verdict: 'malicious',
        messageCount: count,
        firstSeenAt: first,
        lastSeenAt: last,
      },
      {
        campaignId: campaign.id,
        organizationId: org.id,
        kind: 'sender_domain',
        valueHash: sha(`s-${randomUUID()}`),
        displayValue: 'invoices.example.org',
        messageCount: 1,
        firstSeenAt: first,
        lastSeenAt: first,
      },
    ],
  });
  await p.threatCampaignEvent.create({
    data: {
      campaignId: campaign.id,
      organizationId: org.id,
      eventType: 'detected',
      occurredAt: last,
      data: { memberCount: count, severity },
    },
  });
  let incidentPublicId: string | null = null;
  if (options.incident) {
    const incident = await p.securityIncident.create({
      data: {
        organizationId: org.id,
        category: 'email_threat',
        subjectType: 'campaign',
        subjectRefId: campaign.id,
        subjectRefTime: null,
        subjectPublicId: campaign.publicId,
        origin: 'detection',
        status: 'open',
        severity,
        titleCode: 'atp.campaign',
        reasonCodes: ['campaign.seed.url'],
        detectedAt: last,
        createdByType: 'system',
      },
      select: { publicId: true },
    });
    incidentPublicId = incident.publicId;
  }
  return { id: campaign.id, publicId: campaign.publicId, messages, incidentPublicId };
}

export async function deleteCampaignFixtures(
  ctx: IntegrationApp,
  organizationIds: readonly bigint[],
): Promise<void> {
  const where = { organizationId: { in: [...organizationIds] } };
  await ctx.prisma.securityIncident.deleteMany({ where });
  await ctx.prisma.campaignMember.deleteMany({ where });
  // Indicators and events cascade with the campaign.
  await ctx.prisma.threatCampaign.deleteMany({ where });
  await deleteLifecycleFixtures(ctx, organizationIds);
}
