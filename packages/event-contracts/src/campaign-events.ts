import { z } from 'zod';

/**
 * Campaign events of tenant-level cross-email campaign correlation (step ATP-5,
 * docs/plan/steps/45-atp-campaign-correlation.md C6; ADR-0117; contracts §46).
 *
 * Producer: the policy-engine `campaigns` role, through `message_outbox` in the correlation
 * transaction (`aggregate_type = 'campaign'`, `aggregate_id` = `threat_campaigns.id`), published
 * to `email.security`. Bound to no work queue in ATP-5 (analytics firehose only); SOC
 * notification goes through the campaign incident.
 *
 * Metadata only: the campaign public id, enums, counts and times. Never an indicator value,
 * address, subject, URL, hash or organization name (strict schemas).
 *
 * The vocabularies mirror `@email-gateway/security-contracts` (`CAMPAIGN_*`, `ATP_SEVERITIES`);
 * event-contracts depends on neither it nor Prisma, and the policy-engine asserts the lists are
 * equal. Append-only: consumers must ignore values they do not know.
 */

const iso = z.iso.datetime();
const counter = z.number().int().min(0).max(4_294_967_295);

/** ATP severities (security-contracts `ATP_SEVERITIES`), least severe first. */
export const CAMPAIGN_SEVERITY_VALUES = ['low', 'medium', 'high', 'critical'] as const;
/** `threat_campaigns.status` (security-contracts `CAMPAIGN_STATUSES`). */
export const CAMPAIGN_STATUS_VALUES = ['active', 'dormant'] as const;
/** `threat_campaigns.seed_kind` (security-contracts `CAMPAIGN_STRONG_KEY_KINDS`). */
export const CAMPAIGN_SEED_KIND_VALUES = [
  'template_band',
  'template',
  'url',
  'url_domain',
  'attachment_sha256',
] as const;
/** `change` of `mail.campaign.updated.v1` (security-contracts `CAMPAIGN_UPDATE_CHANGES`). */
export const CAMPAIGN_UPDATE_CHANGE_VALUES = [
  'severity_raised',
  'member_milestone',
  'reactivated',
] as const;
/** `correlatorVersion` of ATP-5 (security-contracts `CAMPAIGN_CORRELATOR_VERSION`). */
export const CAMPAIGN_CORRELATOR_VERSION_VALUE = 'campaign-correlator/1';

const severity = z.enum(CAMPAIGN_SEVERITY_VALUES);
const rank = (s: (typeof CAMPAIGN_SEVERITY_VALUES)[number]) => CAMPAIGN_SEVERITY_VALUES.indexOf(s);

const campaignFields = {
  campaignId: z.uuid(),
  severity,
  status: z.enum(CAMPAIGN_STATUS_VALUES),
  seedKind: z.enum(CAMPAIGN_SEED_KIND_VALUES),
  memberCount: counter.min(1),
  threatMemberCount: counter,
  recipientTotal: counter,
  firstSeenAt: iso,
  lastSeenAt: iso,
  detectedAt: iso,
  correlatorVersion: z.literal(CAMPAIGN_CORRELATOR_VERSION_VALUE),
};

const checkCounts = (
  p: { memberCount: number; threatMemberCount: number; firstSeenAt: string; lastSeenAt: string },
  ctx: z.RefinementCtx,
) => {
  if (p.threatMemberCount > p.memberCount) {
    ctx.addIssue({
      code: 'custom',
      path: ['threatMemberCount'],
      message: 'threatMemberCount cannot exceed memberCount',
    });
  }
  if (Date.parse(p.firstSeenAt) > Date.parse(p.lastSeenAt)) {
    ctx.addIssue({
      code: 'custom',
      path: ['lastSeenAt'],
      message: 'lastSeenAt cannot be before firstSeenAt',
    });
  }
};

/**
 * A campaign was seeded (C4 step 4b): written once per campaign in the transaction that created
 * it; the members of the seed are counted.
 */
export const mailCampaignDetectedV1 = z.strictObject(campaignFields).superRefine(checkCounts);
export type MailCampaignDetectedV1 = z.infer<typeof mailCampaignDetectedV1>;

/**
 * A campaign changed (C6): severity raised (`previousSeverity` = the lower stored one), a member
 * milestone crossed (10, 25, 50, 100, 250, 500, 1 000, then every 1 000) or a dormant campaign
 * reactivated by a new member (`previousSeverity` null for both). One event per change.
 */
export const mailCampaignUpdatedV1 = z
  .strictObject({
    ...campaignFields,
    change: z.enum(CAMPAIGN_UPDATE_CHANGE_VALUES),
    previousSeverity: severity.nullable(),
  })
  .superRefine((p, ctx) => {
    checkCounts(p, ctx);
    if (p.change === 'severity_raised') {
      if (p.previousSeverity === null || rank(p.previousSeverity) >= rank(p.severity)) {
        ctx.addIssue({
          code: 'custom',
          path: ['previousSeverity'],
          message: 'severity_raised needs a lower previousSeverity',
        });
      }
    } else if (p.previousSeverity !== null) {
      ctx.addIssue({
        code: 'custom',
        path: ['previousSeverity'],
        message: 'previousSeverity is set only for severity_raised',
      });
    }
    if (p.change === 'reactivated' && p.status !== 'active') {
      ctx.addIssue({
        code: 'custom',
        path: ['status'],
        message: 'a reactivated campaign is active',
      });
    }
  });
export type MailCampaignUpdatedV1 = z.infer<typeof mailCampaignUpdatedV1>;
