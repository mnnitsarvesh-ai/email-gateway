import {
  ATP_SEVERITIES,
  CAMPAIGN_EVENT_TYPES,
  CAMPAIGN_INDICATOR_KINDS,
  CAMPAIGN_INDICATOR_VERDICTS,
  CAMPAIGN_MEMBER_MATCH_KINDS,
  CAMPAIGN_SEVERITY_VERSION,
  CAMPAIGN_STATUSES,
  CAMPAIGN_STRONG_KEY_KINDS,
  SECURITY_INCIDENT_STATUSES,
} from '@email-gateway/security-contracts';
import { z } from 'zod';
import { defineListQuery } from '../../../http/listing';
import { MessageListItemSchema } from '../../messages/dto/message-data.schemas';

/**
 * Request and response schemas of the tenant campaign routes (step ATP-5 C11,
 * docs/plan/steps/45-atp-campaign-correlation.md; ADR-0117). Public ids, enums, counts, times
 * and indicator display values only: never a subject, body or address local part (a URL
 * indicator repeats the URL the message already stores; it is never fetched).
 */

/** Permission of every campaign route (migration 52; holders of `threat_incidents:read`). */
export const CAMPAIGN_READ = 'threat_campaigns:read';

export const CampaignIdSchema = z.uuid();
const isoInstant = z.iso.datetime({ offset: true });
const count = z.number().int().min(0);
const severity = z.enum(ATP_SEVERITIES);

export const CampaignSummarySchema = z.object({
  id: CampaignIdSchema.describe('Campaign public id'),
  status: z
    .enum(CAMPAIGN_STATUSES)
    .describe('`active`, or `dormant` after CAMPAIGN_ACTIVE_DAYS without a new member'),
  severity: severity.describe('`campaign-severity/1`; never decreases'),
  seedKind: z
    .enum(CAMPAIGN_STRONG_KEY_KINDS)
    .describe('The correlation key that seeded the campaign'),
  memberCount: count,
  threatMemberCount: count,
  maliciousMemberCount: count,
  recipientTotal: count,
  indicatorCount: count,
  firstSeenAt: isoInstant.describe('Receive time of the oldest member'),
  lastSeenAt: isoInstant.describe('Receive time of the newest member'),
  detectedAt: isoInstant,
  incident: z
    .object({ id: z.uuid(), status: z.enum(SECURITY_INCIDENT_STATUSES) })
    .nullable()
    .describe(
      'The campaign’s `email_threat` incident (the active one, else the latest); null without ' +
        'one or without `threat_incidents:read`',
    ),
});
export type CampaignSummaryView = z.infer<typeof CampaignSummarySchema>;

const kindCounts = Object.fromEntries(CAMPAIGN_INDICATOR_KINDS.map((k) => [k, count])) as Record<
  (typeof CAMPAIGN_INDICATOR_KINDS)[number],
  typeof count
>;
const severityCounts = Object.fromEntries(ATP_SEVERITIES.map((s) => [s, count])) as Record<
  (typeof ATP_SEVERITIES)[number],
  typeof count
>;

export const CampaignDetailSchema = CampaignSummarySchema.extend({
  indicatorCounts: z.object(kindCounts).describe('Stored indicators per kind'),
  topDomains: z
    .array(
      z.object({
        kind: z.enum(['url_domain', 'sender_domain', 'from_domain', 'reply_to_domain']),
        value: z.string(),
        messageCount: count,
      }),
    )
    .describe('Up to 5 flagged URL domains and 5 sender domains, most messages first'),
  severityRule: z
    .object({
      version: z.literal(CAMPAIGN_SEVERITY_VERSION),
      threatMembersBySeverity: z.object(severityCounts),
      maliciousMembers: count,
      memberCount: count,
      recipientTotal: count,
    })
    .describe(
      'The inputs of `campaign-severity/1`: base = the highest threat member severity; a ' +
        'malicious member makes it at least high; 25 members or 100 recipients raise it one ' +
        'level, 100 members one more',
    ),
});
export type CampaignDetailView = z.infer<typeof CampaignDetailSchema>;

export const CampaignMemberSchema = MessageListItemSchema.extend({
  member: z.object({
    isThreat: z.boolean(),
    atpSeverity: severity.nullable(),
    riskScore: count.nullable(),
    matchedKind: z
      .enum(CAMPAIGN_MEMBER_MATCH_KINDS)
      .describe('`seed` for the members that seeded the campaign'),
    joinedAt: isoInstant,
    campaignSeverity: severity.describe('The campaign severity when the message joined'),
  }),
});
export type CampaignMemberView = z.infer<typeof CampaignMemberSchema>;

export const CampaignIndicatorSchema = z.object({
  kind: z.enum(CAMPAIGN_INDICATOR_KINDS),
  displayValue: z
    .string()
    .nullable()
    .describe(
      'Domain, network (CIDR), URL (at most 512 characters, never fetched; show it defanged), ' +
        'SHA-256, template fingerprint (16 hex) or impersonation target reference',
    ),
  messageCount: count,
  firstSeenAt: isoInstant,
  lastSeenAt: isoInstant,
  verdict: z
    .enum(CAMPAIGN_INDICATOR_VERDICTS)
    .nullable()
    .describe('URL and attachment kinds: the worst verdict seen'),
});
export type CampaignIndicatorView = z.infer<typeof CampaignIndicatorSchema>;

export const CampaignTimelineSchema = z.object({
  bucket: z.enum(['hour', 'day']).describe('Hourly when the campaign spans at most 14 days'),
  buckets: z.array(z.object({ at: isoInstant, members: count })).max(400),
  events: z
    .array(
      z.object({
        type: z.enum(CAMPAIGN_EVENT_TYPES),
        occurredAt: isoInstant,
        data: z.record(z.string(), z.union([z.string(), z.number(), z.null()])),
      }),
    )
    .describe('Newest first, at most 200'),
});
export type CampaignTimelineView = z.infer<typeof CampaignTimelineSchema>;

const pageOf = <T extends z.ZodType>(item: T) =>
  z.object({ data: z.array(item), nextCursor: z.string().nullable() });
export const CampaignPageSchema = pageOf(CampaignSummarySchema);
export const CampaignMemberPageSchema = pageOf(CampaignMemberSchema);
export const CampaignIndicatorPageSchema = pageOf(CampaignIndicatorSchema);
export type CampaignPage = z.infer<typeof CampaignPageSchema>;
export type CampaignMemberPage = z.infer<typeof CampaignMemberPageSchema>;
export type CampaignIndicatorPage = z.infer<typeof CampaignIndicatorPageSchema>;

export const CampaignListQuerySchema = defineListQuery({
  filters: {
    status: { type: 'enum', values: CAMPAIGN_STATUSES, maxValues: 2 },
    severity: { type: 'enum', values: ATP_SEVERITIES, maxValues: 4 },
    lastSeenAt: { type: 'datetime', range: true },
    messageId: { type: 'publicId' },
  },
  sorts: ['-lastSeenAt'],
  defaultSort: '-lastSeenAt',
});
export type CampaignListQuery = z.output<typeof CampaignListQuerySchema>;

export const CampaignMembersQuerySchema = defineListQuery({
  filters: {},
  sorts: ['-receivedAt'],
  defaultSort: '-receivedAt',
});
export type CampaignMembersQuery = z.output<typeof CampaignMembersQuerySchema>;

export const CampaignIndicatorsQuerySchema = defineListQuery({
  filters: {
    kind: { type: 'enum', values: CAMPAIGN_INDICATOR_KINDS, maxValues: 8 },
  },
  sorts: ['-messageCount'],
  defaultSort: '-messageCount',
});
export type CampaignIndicatorsQuery = z.output<typeof CampaignIndicatorsQuerySchema>;

export const CAMPAIGN_LIST_PARAMETERS: Record<string, string> = {
  limit: 'Page size, 1-100 (default 25)',
  cursor: '`nextCursor` of the previous page',
  sort: '`-lastSeenAt` (newest activity first)',
  status: '`active`, `dormant`; comma list',
  severity: '`low`, `medium`, `high`, `critical`; comma list',
  'lastSeenAt.gte': 'Last member received at or after (ISO 8601)',
  'lastSeenAt.gt': 'Last member received after (ISO 8601)',
  'lastSeenAt.lte': 'Last member received at or before (ISO 8601)',
  'lastSeenAt.lt': 'Last member received before (ISO 8601)',
  messageId:
    'Public id of one of your messages: only the campaigns it is a member of (Email Details ' +
    'campaign chips); an unknown id matches nothing',
};

export const CAMPAIGN_PAGE_PARAMETERS: Record<string, string> = {
  limit: 'Page size, 1-100 (default 25)',
  cursor: '`nextCursor` of the previous page',
};

export const CAMPAIGN_INDICATOR_PARAMETERS: Record<string, string> = {
  ...CAMPAIGN_PAGE_PARAMETERS,
  sort: '`-messageCount` (most messages first)',
  kind:
    'Indicator kinds (comma list): `template`, `url`, `url_domain`, `attachment_sha256`, ' +
    '`sender_network`, `sender_domain`, `from_domain`, `reply_to_domain`, `dkim_domain`, ' +
    '`impersonation_target`',
};

const ID = '0193b0a0-1c2d-7e3f-8a4b-5c6d7e8f9a01';
const summary: CampaignSummaryView = {
  id: ID,
  status: 'active',
  severity: 'high',
  seedKind: 'template_band',
  memberCount: 14,
  threatMemberCount: 6,
  maliciousMemberCount: 1,
  recipientTotal: 41,
  indicatorCount: 9,
  firstSeenAt: '2026-12-01T08:12:00.000Z',
  lastSeenAt: '2026-12-02T16:40:00.000Z',
  detectedAt: '2026-12-01T08:30:05.000Z',
  incident: { id: '0193b0a0-2222-7e3f-8a4b-5c6d7e8f9a02', status: 'investigating' },
};

/** OpenAPI examples (synthetic, example domains only). */
export const CAMPAIGN_EXAMPLES = {
  page: { data: [summary], nextCursor: null } satisfies CampaignPage,
  detail: {
    ...summary,
    indicatorCounts: {
      template: 1,
      url: 3,
      url_domain: 1,
      attachment_sha256: 0,
      sender_network: 2,
      sender_domain: 1,
      from_domain: 0,
      reply_to_domain: 1,
      dkim_domain: 0,
      impersonation_target: 0,
    },
    topDomains: [
      { kind: 'url_domain', value: 'login-portal.example.net', messageCount: 12 },
      { kind: 'sender_domain', value: 'invoices.example.org', messageCount: 14 },
    ],
    severityRule: {
      version: CAMPAIGN_SEVERITY_VERSION,
      threatMembersBySeverity: { low: 0, medium: 4, high: 2, critical: 0 },
      maliciousMembers: 1,
      memberCount: 14,
      recipientTotal: 41,
    },
  } satisfies CampaignDetailView,
  members: {
    data: [
      {
        id: '0193b0a0-3333-7e3f-8a4b-5c6d7e8f9a03',
        receivedAt: '2026-12-02T16:40:00.000Z',
        direction: 'inbound',
        status: 'quarantined',
        statusChangedAt: '2026-12-02T16:40:03.000Z',
        subject: null,
        subjectMasked: true,
        envelopeFrom: 'billing@invoices.example.org',
        headerFrom: 'billing@invoices.example.org',
        recipientCount: 3,
        attachmentCount: 0,
        sizeBytes: 18_204,
        finalVerdict: 'phishing',
        finalAction: 'quarantine',
        riskScore: 640,
        atp: { score: 64, severity: 'high' },
        domainId: null,
        member: {
          isThreat: true,
          atpSeverity: 'high',
          riskScore: 640,
          matchedKind: 'template_band',
          joinedAt: '2026-12-02T16:40:04.000Z',
          campaignSeverity: 'high',
        },
      },
    ],
    nextCursor: null,
  } satisfies CampaignMemberPage,
  indicators: {
    data: [
      {
        kind: 'url',
        displayValue: 'https://login-portal.example.net/verify',
        messageCount: 12,
        firstSeenAt: '2026-12-01T08:12:00.000Z',
        lastSeenAt: '2026-12-02T16:40:00.000Z',
        verdict: 'malicious',
      },
    ],
    nextCursor: null,
  } satisfies CampaignIndicatorPage,
  timeline: {
    bucket: 'hour',
    buckets: [
      { at: '2026-12-01T08:00:00.000Z', members: 3 },
      { at: '2026-12-02T16:00:00.000Z', members: 1 },
    ],
    events: [
      {
        type: 'incident_opened',
        occurredAt: '2026-12-01T08:30:05.000Z',
        data: { incidentId: '0193b0a0-2222-7e3f-8a4b-5c6d7e8f9a02', added: 3 },
      },
      { type: 'detected', occurredAt: '2026-12-01T08:30:05.000Z', data: { memberCount: 3 } },
    ],
  } satisfies CampaignTimelineView,
};
