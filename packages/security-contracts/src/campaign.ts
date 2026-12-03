import { z } from 'zod';
import { ATP_SEVERITIES, type AtpSeverity, atpSeverityRank, maxAtpSeverity } from './atp';

/**
 * Vocabulary of tenant-level cross-email campaign correlation (step ATP-5,
 * docs/plan/steps/45-atp-campaign-correlation.md C2–C6; ADR-0117). Every list equals the matching
 * MySQL/Prisma enum of migration 52 (`message_fingerprints.kind`, `threat_campaigns.seed_kind`,
 * `campaign_members.matched_kind`, `campaign_indicators.kind`, `threat_campaigns.status`,
 * `threat_campaign_events.event_type`) and is append-only. Pure, no I/O.
 */

/**
 * Strong correlation keys (C3): they seed and join campaigns. The order is the tie-break order of
 * the correlator's seed decision (C4 step 4b: highest window count, then this order, then hash).
 */
export const CAMPAIGN_STRONG_KEY_KINDS = [
  'template_band',
  'template',
  'url',
  'url_domain',
  'attachment_sha256',
] as const;
export type CampaignStrongKeyKind = (typeof CAMPAIGN_STRONG_KEY_KINDS)[number];
export const campaignStrongKeyKindSchema = z.enum(CAMPAIGN_STRONG_KEY_KINDS);

/** Weak keys (C3): recorded as campaign indicators only, never seed or join. */
export const CAMPAIGN_WEAK_KEY_KINDS = [
  'sender_network',
  'sender_domain',
  'from_domain',
  'reply_to_domain',
  'dkim_domain',
  'impersonation_target',
] as const;
export type CampaignWeakKeyKind = (typeof CAMPAIGN_WEAK_KEY_KINDS)[number];

/** Kinds of `message_fingerprints` rows written by the BEC engine (C2, `fp/1`). */
export const FINGERPRINT_KINDS = ['template', ...CAMPAIGN_WEAK_KEY_KINDS] as const;
export type FingerprintKind = (typeof FINGERPRINT_KINDS)[number];
export const fingerprintKindSchema = z.enum(FINGERPRINT_KINDS);

/** Version of a stored fingerprint row (`message_fingerprints.fingerprint_version`). */
export const FINGERPRINT_VERSION = 'fp/1';

/**
 * Kinds of `campaign_indicators` (every C3 kind except `template_band`: bands are Redis-only, the
 * `template` indicator holds the exact 16-hex SimHash).
 */
export const CAMPAIGN_INDICATOR_KINDS = [
  'template',
  'url',
  'url_domain',
  'attachment_sha256',
  ...CAMPAIGN_WEAK_KEY_KINDS,
] as const;
export type CampaignIndicatorKind = (typeof CAMPAIGN_INDICATOR_KINDS)[number];
export const campaignIndicatorKindSchema = z.enum(CAMPAIGN_INDICATOR_KINDS);

/** How a member joined (`campaign_members.matched_kind`): a strong key or the seed backfill. */
export const CAMPAIGN_MEMBER_MATCH_KINDS = [...CAMPAIGN_STRONG_KEY_KINDS, 'seed'] as const;
export type CampaignMemberMatchKind = (typeof CAMPAIGN_MEMBER_MATCH_KINDS)[number];

/** Indicator verdicts (`campaign_indicators.verdict`; url and attachment kinds only). */
export const CAMPAIGN_INDICATOR_VERDICTS = ['clean', 'suspicious', 'malicious', 'unknown'] as const;
export type CampaignIndicatorVerdict = (typeof CAMPAIGN_INDICATOR_VERDICTS)[number];

/** Campaign lifecycle (`threat_campaigns.status`; C10: dormant 7 days after the last member). */
export const CAMPAIGN_STATUSES = ['active', 'dormant'] as const;
export type CampaignStatus = (typeof CAMPAIGN_STATUSES)[number];
export const campaignStatusSchema = z.enum(CAMPAIGN_STATUSES);

/** Timeline events (`threat_campaign_events.event_type`). */
export const CAMPAIGN_EVENT_TYPES = [
  'detected',
  'severity_raised',
  'member_milestone',
  'reactivated',
  'dormant',
  'incident_opened',
  'incident_linked',
] as const;
export type CampaignEventType = (typeof CAMPAIGN_EVENT_TYPES)[number];
export const campaignEventTypeSchema = z.enum(CAMPAIGN_EVENT_TYPES);

/** `change` of `mail.campaign.updated.v1` (C6). */
export const CAMPAIGN_UPDATE_CHANGES = [
  'severity_raised',
  'member_milestone',
  'reactivated',
] as const;
export type CampaignUpdateChange = (typeof CAMPAIGN_UPDATE_CHANGES)[number];
export const campaignUpdateChangeSchema = z.enum(CAMPAIGN_UPDATE_CHANGES);

/** Version of the severity rule (C5). */
export const CAMPAIGN_SEVERITY_VERSION = 'campaign-severity/1';
/** Version of the correlator (`threat_campaigns.correlator_version`, events, incidents). */
export const CAMPAIGN_CORRELATOR_VERSION = 'campaign-correlator/1';

/** Thresholds of `campaign-severity/1` (C5). */
export const CAMPAIGN_SEVERITY_MEMBER_STEP_1 = 25;
export const CAMPAIGN_SEVERITY_RECIPIENT_STEP_1 = 100;
export const CAMPAIGN_SEVERITY_MEMBER_STEP_2 = 100;

export interface CampaignSeverityInput {
  /** Highest ATP severity over the threat members (`null`/absent → `low`). */
  readonly maxMemberSeverity: AtpSeverity | null;
  /** Members whose scan verdict is malicious or whose risk verdict is malicious / hard block. */
  readonly maliciousMembers: number;
  readonly memberCount: number;
  readonly recipientTotal: number;
}

const raise = (severity: AtpSeverity, levels: number): AtpSeverity =>
  ATP_SEVERITIES[Math.min(ATP_SEVERITIES.length - 1, atpSeverityRank(severity) + levels)]!;

/**
 * `campaign-severity/1` (C5): base = highest member severity (`low` when none); at least one
 * malicious member ⇒ at least `high`; 25+ members or 100+ recipients ⇒ one level up; 100+
 * members ⇒ one more level (cap `critical`). The stored severity is `max(stored, computed)`.
 */
export function campaignSeverity(input: CampaignSeverityInput): AtpSeverity {
  let severity: AtpSeverity = input.maxMemberSeverity ?? 'low';
  if (input.maliciousMembers > 0) severity = maxAtpSeverity(severity, 'high');
  let levels = 0;
  if (
    input.memberCount >= CAMPAIGN_SEVERITY_MEMBER_STEP_1 ||
    input.recipientTotal >= CAMPAIGN_SEVERITY_RECIPIENT_STEP_1
  ) {
    levels += 1;
  }
  if (input.memberCount >= CAMPAIGN_SEVERITY_MEMBER_STEP_2) levels += 1;
  return raise(severity, levels);
}

/** Fixed member milestones of `mail.campaign.updated.v1`; after 1 000, every 1 000 (C6). */
export const CAMPAIGN_MEMBER_MILESTONES = [10, 25, 50, 100, 250, 500, 1000] as const;

/**
 * The highest member milestone crossed when the member count goes from `prev` to `next`
 * (`prev < milestone ≤ next`), or `null` when none is crossed. Bounded event volume: one event
 * per correlated message at most, whatever the jump.
 */
export function campaignMilestoneCrossed(prev: number, next: number): number | null {
  if (!(next > prev)) return null;
  let crossed: number | null = null;
  for (const milestone of CAMPAIGN_MEMBER_MILESTONES) {
    if (prev < milestone && milestone <= next) crossed = milestone;
  }
  const last = CAMPAIGN_MEMBER_MILESTONES[CAMPAIGN_MEMBER_MILESTONES.length - 1]!;
  if (next >= last + 1000) {
    const top = Math.floor(next / 1000) * 1000;
    if (top > prev && top > last) crossed = top;
  }
  return crossed;
}

/** Number of 16-bit bands of a 64-bit template SimHash (`tpl-simhash/1`, C3). */
export const CAMPAIGN_TEMPLATE_BANDS = 4;

/**
 * The four band values `<band 0..3>:<4 hex>` of a 16-hex template SimHash (band 0 = the most
 * significant 16 bits). Two hashes within Hamming distance 3 share at least one band (pigeonhole:
 * three differing bits touch at most three of the four bands). The correlator's `template_band`
 * keys (C3).
 */
export function templateBands(hex: string): string[] {
  if (!/^[0-9a-f]{16}$/.test(hex)) throw new RangeError('expected 16 lower-case hex digits');
  return Array.from(
    { length: CAMPAIGN_TEMPLATE_BANDS },
    (_, i) => `${i}:${hex.slice(i * 4, i * 4 + 4)}`,
  );
}
