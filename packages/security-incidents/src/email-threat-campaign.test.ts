import { describe, expect, it } from 'vitest';
import {
  CAMPAIGN_INCIDENT_LINKED_EVENT,
  CAMPAIGN_INCIDENT_TITLE_CODE,
  campaignIncidentDue,
  campaignSeedReasonCode,
} from './email-threat-campaign';
import { EMAIL_THREAT_REPORT_SECTIONS, emailThreatIncidentHandler } from './email-threat';
import { INCIDENT_EVENT_TYPE_PATTERN, INCIDENT_REASON_CODE_PATTERN } from './vocabulary';

const CAMPAIGN = '01890a5d-ac96-774b-bcce-b302099a8110';

/** Step ATP-5 C7: the campaign subject of `email_threat` and the hand-off helpers. */
describe('campaign incident hand-off (C7)', () => {
  it('uses codes of the incident vocabulary', () => {
    for (const kind of [
      'template_band',
      'template',
      'url',
      'url_domain',
      'attachment_sha256',
    ] as const) {
      expect(campaignSeedReasonCode(kind)).toMatch(INCIDENT_REASON_CODE_PATTERN);
    }
    expect(CAMPAIGN_INCIDENT_TITLE_CODE).toMatch(INCIDENT_REASON_CODE_PATTERN);
    expect(CAMPAIGN_INCIDENT_LINKED_EVENT).toMatch(INCIDENT_EVENT_TYPE_PATTERN);
    expect(EMAIL_THREAT_REPORT_SECTIONS).toContain('atp.campaign');
  });

  it('opens only at or above the minimum severity; off never', () => {
    expect(campaignIncidentDue('medium', 'medium')).toBe(true);
    expect(campaignIncidentDue('low', 'medium')).toBe(false);
    expect(campaignIncidentDue('critical', 'high')).toBe(true);
    expect(campaignIncidentDue('critical', 'off')).toBe(false);
    expect(campaignIncidentDue('low', 'low')).toBe(true);
  });

  it('resolves a campaign subject inside the organization only', async () => {
    const handler = emailThreatIncidentHandler();
    const row = { id: 7n, organizationId: 1n, publicId: CAMPAIGN };
    const tx = {
      threatCampaign: { findUnique: () => Promise.resolve(row) },
    } as never;
    expect(await handler.resolveSubject(tx, 1n, { type: 'campaign', publicId: CAMPAIGN })).toEqual({
      refId: 7n,
      refTime: null,
      publicId: CAMPAIGN,
    });
    expect(
      await handler.resolveSubject(tx, 2n, { type: 'campaign', publicId: CAMPAIGN }),
    ).toBeNull();
    expect(await handler.resolveSubject(tx, 1n, { type: 'campaign', publicId: 'x' })).toBeNull();
  });

  it('loads a content-free campaign detail and report section', async () => {
    const handler = emailThreatIncidentHandler();
    const at = new Date('2026-11-01T10:00:00.000Z');
    const tx = {
      threatCampaign: {
        findFirst: () =>
          Promise.resolve({
            id: 7n,
            status: 'active',
            severity: 'high',
            seedKind: 'url',
            memberCount: 12,
            threatMemberCount: 4,
            maliciousMemberCount: 1,
            recipientTotal: 30,
            firstSeenAt: at,
            lastSeenAt: at,
            detectedAt: at,
          }),
      },
      campaignIndicator: {
        groupBy: () =>
          Promise.resolve([
            { kind: 'url', _count: { _all: 3 } },
            { kind: 'sender_domain', _count: { _all: 2 } },
          ]),
      },
    } as never;
    const incident = {
      organizationId: 1n,
      subjectType: 'campaign',
      subjectRefId: 7n,
      subjectPublicId: CAMPAIGN,
    } as never;
    const detail = await handler.loadDetail(tx, incident);
    expect(detail).toEqual({
      campaign: {
        campaignId: CAMPAIGN,
        available: true,
        status: 'active',
        severity: 'high',
        seedKind: 'url',
        memberCount: 12,
        threatMemberCount: 4,
        maliciousMemberCount: 1,
        recipientTotal: 30,
        firstSeenAt: at.toISOString(),
        lastSeenAt: at.toISOString(),
        detectedAt: at.toISOString(),
        indicatorCounts: { sender_domain: 2, url: 3 },
      },
    });
    const sections = await handler.reportSections(tx, incident);
    expect(sections.map((s) => s.id)).toEqual(['atp.campaign']);
  });
});
