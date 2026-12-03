import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  CAMPAIGN_CORRELATOR_VERSION,
  CAMPAIGN_EVENT_TYPES,
  CAMPAIGN_INDICATOR_KINDS,
  CAMPAIGN_MEMBER_MATCH_KINDS,
  CAMPAIGN_SEVERITY_VERSION,
  CAMPAIGN_STATUSES,
  CAMPAIGN_STRONG_KEY_KINDS,
  CAMPAIGN_UPDATE_CHANGES,
  CAMPAIGN_WEAK_KEY_KINDS,
  campaignMilestoneCrossed,
  campaignSeverity,
  type CampaignSeverityInput,
  FINGERPRINT_KINDS,
  templateBands,
} from './index';

describe('campaign vocabulary (step ATP-5 C2–C6)', () => {
  it('lists strong kinds in tie-break order and weak kinds', () => {
    expect([...CAMPAIGN_STRONG_KEY_KINDS]).toEqual([
      'template_band',
      'template',
      'url',
      'url_domain',
      'attachment_sha256',
    ]);
    expect([...CAMPAIGN_WEAK_KEY_KINDS]).toEqual([
      'sender_network',
      'sender_domain',
      'from_domain',
      'reply_to_domain',
      'dkim_domain',
      'impersonation_target',
    ]);
    expect([...FINGERPRINT_KINDS]).toEqual(['template', ...CAMPAIGN_WEAK_KEY_KINDS]);
    expect(CAMPAIGN_INDICATOR_KINDS).not.toContain('template_band');
    expect(CAMPAIGN_INDICATOR_KINDS).toHaveLength(10);
    expect([...CAMPAIGN_MEMBER_MATCH_KINDS]).toEqual([...CAMPAIGN_STRONG_KEY_KINDS, 'seed']);
    expect([...CAMPAIGN_STATUSES]).toEqual(['active', 'dormant']);
    expect([...CAMPAIGN_UPDATE_CHANGES]).toEqual([
      'severity_raised',
      'member_milestone',
      'reactivated',
    ]);
    for (const change of CAMPAIGN_UPDATE_CHANGES) expect(CAMPAIGN_EVENT_TYPES).toContain(change);
    expect(CAMPAIGN_SEVERITY_VERSION).toBe('campaign-severity/1');
    expect(CAMPAIGN_CORRELATOR_VERSION).toBe('campaign-correlator/1');
  });
});

describe('campaignSeverity (campaign-severity/1, C5)', () => {
  const base: CampaignSeverityInput = {
    maxMemberSeverity: null,
    maliciousMembers: 0,
    memberCount: 3,
    recipientTotal: 3,
  };
  it.each([
    [{}, 'low'],
    [{ maxMemberSeverity: 'medium' }, 'medium'],
    [{ maxMemberSeverity: 'critical' }, 'critical'],
    [{ maliciousMembers: 1 }, 'high'],
    [{ maxMemberSeverity: 'critical', maliciousMembers: 2 }, 'critical'],
    [{ memberCount: 24 }, 'low'],
    [{ memberCount: 25 }, 'medium'],
    [{ recipientTotal: 99 }, 'low'],
    [{ recipientTotal: 100 }, 'medium'],
    [{ memberCount: 25, recipientTotal: 500 }, 'medium'],
    [{ memberCount: 100 }, 'high'],
    [{ maxMemberSeverity: 'medium', memberCount: 100 }, 'critical'],
    [{ maliciousMembers: 1, recipientTotal: 100 }, 'critical'],
    [{ maliciousMembers: 1, memberCount: 1000 }, 'critical'],
  ] as const)('%j → %s', (overrides, expected) => {
    expect(campaignSeverity({ ...base, ...overrides })).toBe(expected);
  });
});

describe('campaignMilestoneCrossed (C6)', () => {
  it.each([
    [0, 3, null],
    [9, 10, 10],
    [10, 11, null],
    [9, 30, 25],
    [24, 25, 25],
    [99, 100, 100],
    [999, 1000, 1000],
    [1000, 1999, null],
    [1999, 2000, 2000],
    [2500, 3100, 3000],
    [998, 2100, 2000],
    [5, 5, null],
    [20, 10, null],
  ] as const)('%d → %d crosses %s', (prev, next, expected) => {
    expect(campaignMilestoneCrossed(prev, next)).toBe(expected);
  });
});

describe('templateBands (C3)', () => {
  it('splits a 16-hex SimHash into four 16-bit bands (same golden vector as @email-gateway/bec)', () => {
    expect(templateBands('3def54dcc3bf5b87')).toEqual(['0:3def', '1:54dc', '2:c3bf', '3:5b87']);
    expect(() => templateBands('3DEF54DCC3BF5B87')).toThrow(RangeError);
    expect(() => templateBands('abc')).toThrow(RangeError);
  });
});

/** Every list equals its MySQL/Prisma enum (migration 52). */
describe('Prisma enums equal the campaign vocabulary', () => {
  const schema = readFileSync(resolve(__dirname, '../../database/prisma/schema.prisma'), 'utf8');
  const prismaEnum = (name: string): string[] => {
    const match = new RegExp(`^enum ${name} \\{\\n([\\s\\S]*?)^\\}`, 'm').exec(schema);
    if (!match?.[1]) throw new Error(`enum ${name} not found`);
    return match[1]
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('//'));
  };
  it.each([
    ['MessageFingerprintKind', FINGERPRINT_KINDS],
    ['CampaignSeedKind', CAMPAIGN_STRONG_KEY_KINDS],
    ['CampaignMemberMatchKind', CAMPAIGN_MEMBER_MATCH_KINDS],
    ['CampaignIndicatorKind', CAMPAIGN_INDICATOR_KINDS],
    ['ThreatCampaignStatus', CAMPAIGN_STATUSES],
    ['ThreatCampaignEventType', CAMPAIGN_EVENT_TYPES],
  ] as const)('%s', (name, values) => {
    expect(prismaEnum(name)).toEqual([...values]);
  });
});
