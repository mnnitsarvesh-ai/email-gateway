import { createHash, randomUUID } from 'node:crypto';
import type { PrismaClient } from '@email-gateway/database';
import {
  emailThreatIncidentHandler,
  IncidentCategoryRegistry,
  IncidentStore,
  openOrLinkCampaignIncident,
} from '@email-gateway/security-incidents';

/**
 * Step ATP-5 (docs/plan/steps/45-atp-campaign-correlation.md C4, C7, C12): one tenant campaign
 * over seeded messages, written as the policy-engine correlator writes it (campaign row, member
 * snapshots, indicators with example-domain display values, timeline events) and its
 * `email_threat` incident opened through the library's campaign hand-off (subject `campaign`,
 * the members linked). Synthetic: example domains only, no message content.
 */
export interface CampaignSeed {
  campaignId: string;
  incidentId: string;
  memberIds: string[];
  url: string;
}

const sha = (value: string) => createHash('sha256').update(value).digest('hex');

export async function seedCampaign(
  p: PrismaClient,
  organizationId: bigint,
  messages: readonly { id: bigint; receivedAt: Date; publicId: string; threat: boolean }[],
): Promise<CampaignSeed> {
  const sorted = [...messages].sort((a, b) => a.receivedAt.getTime() - b.receivedAt.getTime());
  const first = sorted[0]!.receivedAt;
  const last = sorted[sorted.length - 1]!.receivedAt;
  const now = new Date();
  const url = 'https://login-portal.e2e-campaign.example.net/verify';
  const campaign = await p.threatCampaign.create({
    data: {
      organizationId,
      severity: 'high',
      seedKind: 'template_band',
      seedHash: sha(`e2e-campaign-${randomUUID()}`),
      memberCount: sorted.length,
      threatMemberCount: sorted.filter((m) => m.threat).length,
      maliciousMemberCount: 1,
      recipientTotal: sorted.length,
      indicatorCount: 4,
      firstSeenAt: first,
      lastSeenAt: last,
      detectedAt: now,
      severityChangedAt: now,
      correlatorVersion: 'campaign-correlator/1',
    },
    select: { id: true, publicId: true },
  });
  await p.campaignMember.createMany({
    data: sorted.map((m) => ({
      receivedAt: m.receivedAt,
      organizationId,
      campaignId: campaign.id,
      messageId: m.id,
      lifecycleRound: 0,
      joinedAt: now,
      matchedKind: 'seed' as const,
      isThreat: m.threat,
      atpSeverity: m.threat ? ('high' as const) : ('low' as const),
      riskScore: m.threat ? 640 : 100,
      scanVerdict: m.threat ? 'malicious' : 'clean',
      recipientCount: 1,
      campaignSeverity: 'high' as const,
    })),
  });
  const indicator = (
    kind: 'url' | 'url_domain' | 'sender_domain' | 'template',
    displayValue: string,
    verdict: 'malicious' | null,
  ) => ({
    campaignId: campaign.id,
    organizationId,
    kind,
    valueHash: sha(`${kind}|${displayValue}`),
    displayValue,
    verdict,
    messageCount: sorted.length,
    firstSeenAt: first,
    lastSeenAt: last,
  });
  await p.campaignIndicator.createMany({
    data: [
      indicator('url', url, 'malicious'),
      indicator('url_domain', 'example.net', 'malicious'),
      indicator('sender_domain', 'invoices.e2e-campaign.example.org', null),
      indicator('template', 'bdef54dcc3bf5b87', null),
    ],
  });
  await p.threatCampaignEvent.create({
    data: {
      campaignId: campaign.id,
      organizationId,
      eventType: 'detected',
      occurredAt: now,
      data: { memberCount: sorted.length, severity: 'high' },
    },
  });
  const store = new IncidentStore({
    registry: new IncidentCategoryRegistry([emailThreatIncidentHandler()]),
  });
  const handoff = await p.$transaction(
    (t) =>
      openOrLinkCampaignIncident(t, store, {
        organizationId,
        campaign: {
          id: campaign.id,
          publicId: campaign.publicId,
          severity: 'high',
          seedKind: 'template_band',
          memberCount: sorted.length,
        },
        newMembers: [],
        minSeverity: 'medium',
        // Dated at the first member (older than the other seeded incidents: list order).
        detectedAt: first,
      }),
    { timeout: 120_000, maxWait: 30_000 },
  );
  if (!handoff.incident) throw new Error('campaign seed: no incident opened');
  return {
    campaignId: campaign.publicId,
    incidentId: handoff.incident.publicId,
    memberIds: sorted.map((m) => m.publicId),
    url,
  };
}
