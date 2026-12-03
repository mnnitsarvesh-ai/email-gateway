import type { Tone } from '@/lib/design/tokens';
import type { SuccessBody } from '@/lib/api/types';

/**
 * The threat campaign pages (step ATP-5 C12, docs/plan/steps/45-atp-campaign-correlation.md):
 * types from the generated API, labels and tones. Counts, enums, times and indicator display
 * values only; URLs are always shown defanged and never as links.
 */
export type CampaignPage = SuccessBody<'CampaignsController_list_v1'>;
export type CampaignSummary = CampaignPage['data'][number];
export type CampaignDetail = SuccessBody<'CampaignsController_get_v1'>;
export type CampaignMember = SuccessBody<'CampaignsController_members_v1'>['data'][number];
export type CampaignIndicator = SuccessBody<'CampaignsController_indicators_v1'>['data'][number];
export type CampaignTimeline = SuccessBody<'CampaignsController_timeline_v1'>;

export const CAMPAIGN_STATUSES = ['active', 'dormant'] as const;
export const CAMPAIGN_SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export const CAMPAIGN_TABS = [
  'overview',
  'emails',
  'domains',
  'urls',
  'hashes',
  'timeline',
] as const;
export type CampaignTab = (typeof CAMPAIGN_TABS)[number];

export const CAMPAIGN_TAB_LABELS: Readonly<Record<CampaignTab, string>> = {
  overview: 'Overview',
  emails: 'Related emails',
  domains: 'Domains',
  urls: 'URLs',
  hashes: 'Hashes',
  timeline: 'Timeline',
};

export const STATUS_LABELS: Readonly<Record<string, string>> = {
  active: 'Active',
  dormant: 'Dormant',
};

export const STATUS_TONE: Readonly<Record<string, Tone>> = {
  active: 'danger',
  dormant: 'neutral',
};

export const SEVERITY_TONE: Readonly<Record<string, Tone>> = {
  low: 'info',
  medium: 'warning',
  high: 'orange',
  critical: 'danger',
};

/** How a campaign was seeded or a message matched it. */
export const KIND_LABELS: Readonly<Record<string, string>> = {
  seed: 'Seed',
  template_band: 'Similar email template',
  template: 'Same email template',
  url: 'Same link',
  url_domain: 'Flagged link domain',
  attachment_sha256: 'Same attachment',
  sender_network: 'Sender network',
  sender_domain: 'Sender domain',
  from_domain: 'From domain',
  reply_to_domain: 'Reply-To domain',
  dkim_domain: 'DKIM signing domain',
  impersonation_target: 'Impersonation target',
};

export const kindLabel = (kind: string): string => KIND_LABELS[kind] ?? kind;

/** Indicator kinds of each tab. */
export const TAB_KINDS = {
  domains: [
    'url_domain',
    'sender_domain',
    'from_domain',
    'reply_to_domain',
    'dkim_domain',
    'sender_network',
    'impersonation_target',
  ],
  urls: ['url'],
  hashes: ['attachment_sha256', 'template'],
} as const;

/**
 * A URL shown as text only: `hxxp(s)://` and `[.]` so it is never clickable or auto-linked by
 * a mail client or chat it is pasted into.
 */
export function defangUrl(url: string): string {
  return url.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}
