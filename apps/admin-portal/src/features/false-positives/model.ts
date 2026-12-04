import type { Tone } from '@/lib/design/tokens';
import type { SuccessBody } from '@/lib/api/types';

/**
 * The false-positive page (step ATP-9 M8, docs/plan/steps/48-atp-monitoring-acceptance.md):
 * types from the generated API, labels, tones and the tuning links. Content-free like the API:
 * enums, reason codes, counts, times and public ids only (never an address, subject, URL or file
 * name).
 */
export type FalsePositivePage = SuccessBody<'FalsePositivesController_list_v1'>;
export type FalsePositiveCandidate = FalsePositivePage['data'][number];
export type FalsePositivesReport = SuccessBody<'ReportsController_falsePositives_v1'>;

export const FP_SOURCES = ['bec_feedback', 'quarantine_release', 'url_warn_continue'] as const;
export type FpSource = (typeof FP_SOURCES)[number];
export const FP_REVIEW_FILTERS = ['pending', 'reviewed', 'all'] as const;
export const FP_VERDICTS = [
  'confirmed_false_positive',
  'not_false_positive',
  'inconclusive',
] as const;
export type FpVerdict = (typeof FP_VERDICTS)[number];
export const FP_NOTE_MAX = 500;

export const SOURCE_LABELS: Readonly<Record<FpSource, string>> = {
  bec_feedback: 'BEC feedback',
  quarantine_release: 'Policy quarantine release',
  url_warn_continue: 'URL warning continued',
};

/** What each source's signal and base mean (rate card definitions). */
export const SOURCE_DEFINITIONS: Readonly<Record<FpSource, string>> = {
  bec_feedback:
    'False-positive feedback on BEC detections ÷ BEC results flagged suspicious or malicious in the range (GET /reports/false-positives).',
  quarantine_release:
    'First releases (dispatched or delivered) of entries quarantined by a policy ÷ policy quarantine entries created in the range (GET /reports/false-positives).',
  url_warn_continue:
    'Clicks that continued past a URL warning ÷ warned plus continued clicks in the range (GET /reports/false-positives).',
};

export const REVIEW_FILTER_LABELS: Readonly<Record<(typeof FP_REVIEW_FILTERS)[number], string>> = {
  pending: 'Pending review',
  reviewed: 'Reviewed',
  all: 'All',
};

export const VERDICT_LABELS: Readonly<Record<FpVerdict, string>> = {
  confirmed_false_positive: 'Confirmed false positive',
  not_false_positive: 'Not a false positive',
  inconclusive: 'Inconclusive',
};

export const VERDICT_DESCRIPTIONS: Readonly<Record<FpVerdict, string>> = {
  confirmed_false_positive: 'The detection was wrong: the message was legitimate.',
  not_false_positive: 'The detection was right: the release or click was a mistake.',
  inconclusive: 'Not enough evidence to decide.',
};

export const VERDICT_TONE: Readonly<Record<FpVerdict, Tone>> = {
  confirmed_false_positive: 'warning',
  not_false_positive: 'success',
  inconclusive: 'neutral',
};

/** A rate in percent with one decimal, or a dash for `null` (no base). */
export function formatRate(rate: number | null): string {
  return rate === null ? '—' : `${(rate * 100).toFixed(1)} %`;
}

/** Where a detection of this candidate is tuned (the review itself never tunes anything). */
export function tuningLinks(
  candidate: Pick<FalsePositiveCandidate, 'source' | 'detector'>,
): { href: string; label: string }[] {
  const links: { href: string; label: string }[] = [];
  if (candidate.source === 'bec_feedback' || candidate.detector === 'bec') {
    links.push({ href: '/policies?tab=bec', label: 'BEC feedback and suppressions' });
  }
  if (candidate.source === 'url_warn_continue' || candidate.detector === 'url') {
    links.push({ href: '/url-protection', label: 'URL protection' });
  }
  if (candidate.source === 'quarantine_release') {
    links.push({ href: '/policies', label: 'Policy management' });
  }
  return links;
}
