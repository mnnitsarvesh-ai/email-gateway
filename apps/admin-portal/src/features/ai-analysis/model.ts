import type { SuccessBody } from '@/lib/api/types';

/**
 * AI-assisted analysis in the portal (step ATP-8 A13, docs/plan/steps/47-atp-ai-assisted-analysis.md;
 * contracts §48): types from the generated API, labels, fallback reason texts and the evidence
 * links. Every analysis is advisory and shown as plain text; recommendations are manual (nothing
 * is executed); the answer is kept in memory only (never in the query cache or a URL).
 */
export type AnalysisView = SuccessBody<'AiAnalysisController_message_v1'>;
export type AnalysisSentence = AnalysisView['summary'][number];
export type AnalysisRecommendation = AnalysisView['recommendations'][number];
export type AnalysisEvidence = AnalysisView['evidence'][number];
export type AnalysisStatus = SuccessBody<'AiAnalysisController_status_v1'>;
export type AuthorizationList = SuccessBody<'AiAuthorizationsController_list_v1'>;
export type Authorization = AuthorizationList['history'][number];
export type PlatformOffer = AnalysisStatus['offer'][number];

export type AnalysisTargetType = 'message' | 'incident' | 'campaign';
export type AnalysisFeature = Authorization['feature'];

export const FEATURES: readonly AnalysisFeature[] = [
  'message_analysis',
  'incident_analysis',
  'campaign_analysis',
];

export const FEATURE_OF: Readonly<Record<AnalysisTargetType, AnalysisFeature>> = {
  message: 'message_analysis',
  incident: 'incident_analysis',
  campaign: 'campaign_analysis',
};

export const FEATURE_LABELS: Readonly<Record<AnalysisFeature, string>> = {
  message_analysis: 'Message analysis',
  incident_analysis: 'Incident analysis',
  campaign_analysis: 'Campaign analysis',
};

/** Why the template answered (A3, A7). */
export const FALLBACK_REASON_TEXT: Readonly<Record<string, string>> = {
  ai_disabled: 'AI-assisted analysis is turned off for the platform or your organization.',
  no_permission: 'You do not have permission to request AI analysis.',
  not_authorized: 'Your organization has not authorized AI processing for this feature.',
  authorization_expired: 'The authorization is past its review date and must be renewed.',
  provider_not_authorized:
    'The AI provider or region the platform offers now is not the authorized one.',
  provider_unavailable: 'The AI provider is temporarily unavailable.',
  budget_exhausted: 'The daily AI token budget is used up.',
  platform_override: 'AI analysis is not available during a platform override.',
  provider_error: 'The AI provider did not answer; the template is shown instead.',
  output_rejected: 'The AI answer failed validation; the template is shown instead.',
  template_requested: 'Template summary requested.',
};

export const ACTION_LABELS: Readonly<Record<string, string>> = {
  review_evidence: 'Review the evidence',
  keep_quarantined: 'Keep quarantined',
  release_message: 'Release the message',
  rescan_message: 'Rescan the message',
  add_threat_indicator: 'Add a threat indicator',
  block_sender: 'Block the sender',
  report_false_positive: 'Report a false positive',
  notify_recipients: 'Notify the recipients',
  reset_account_credentials: 'Reset account credentials',
  review_campaign_members: 'Review the campaign members',
  escalate_incident: 'Escalate the incident',
  resolve_incident: 'Resolve the incident',
  no_action: 'No action',
};

export const BASIS_LABELS: Readonly<Record<Authorization['basis'], string>> = {
  contract: 'Contract (e.g. a data processing agreement)',
  legitimate_interest: 'Legitimate interest',
  consent: 'Consent',
  legal_obligation: 'Legal obligation',
  other: 'Other',
};

export const RETENTION_LABELS: Readonly<Record<Authorization['providerRetention'], string>> = {
  zero_retention: 'Zero retention',
  limited_30_days: 'Up to 30 days',
  provider_default: 'Provider default',
};

export const CATEGORY_LABELS: Readonly<Record<string, string>> = {
  security_facts: 'Security facts (codes, scores, verdicts, counts)',
  message_metadata: 'Message metadata (sender name and address, domains, file names)',
};

export const PROVIDER_LABELS: Readonly<Record<string, string>> = {
  anthropic: 'Anthropic',
  openai: 'OpenAI',
  azure_openai: 'Azure OpenAI',
  fake: 'Test provider',
};

/** Email Details section of a message evidence anchor. */
const MESSAGE_SECTION: Readonly<Record<string, string>> = {
  overview: 'summary',
  risk: 'risk',
  authentication: 'authentication',
};

/** Campaign tab of a campaign evidence anchor. */
const CAMPAIGN_TAB: Readonly<Record<string, string>> = {
  timeline: 'timeline',
  indicators: 'domains',
};

/** The portal page of an evidence item (server-built ids only), or null. */
export function evidenceHref(link: AnalysisEvidence['link']): string | null {
  if (!link) return null;
  const id = encodeURIComponent(link.id);
  switch (link.type) {
    case 'message': {
      const section = link.anchor ? MESSAGE_SECTION[link.anchor] : undefined;
      return section ? `/messages/${id}?section=${section}` : `/messages/${id}`;
    }
    case 'message_scans':
      return `/messages/${id}/scans`;
    case 'incident':
      return `/incidents/${id}`;
    case 'campaign': {
      const tab = link.anchor ? CAMPAIGN_TAB[link.anchor] : undefined;
      return tab ? `/campaigns/${id}?tab=${tab}` : `/campaigns/${id}`;
    }
  }
}

/** Texts of the feature's own error codes. */
export function analysisErrorText(code: string, retryAfterSeconds?: number | null): string | null {
  switch (code) {
    case 'ai_analysis_rate_limited':
      return `Too many AI analyses this minute${retryAfterSeconds ? `; try again in ${retryAfterSeconds} s` : ''}.`;
    case 'ai_analysis_target_not_supported':
      return 'Only email threat incidents can be analysed.';
    case 'assistant_busy':
      return 'The AI service is busy. Try again in a moment.';
    case 'ai_authorization_exists':
      return 'An active authorization exists for this feature. Revoke it first.';
    case 'ai_authorization_not_active':
      return 'This authorization is no longer active.';
    case 'ai_authorization_not_found':
      return 'The authorization was not found.';
    case 'ai_provider_not_offered':
      return 'The platform does not offer this provider and region now.';
    case 'ai_data_category_not_allowed':
      return 'The data categories must include security facts and be allowed by the platform.';
    case 'ai_authorization_attestation_required':
      return 'Confirm the attestation to continue.';
    case 'ai_authorization_review_date_invalid':
      return 'The review date must be in the future and within one year.';
    case 'assistant_own_organization_only':
      return 'Not available during a platform override.';
    case 'mfa_required':
      return 'Confirm your identity with multi-factor authentication, then try again.';
    default:
      return null;
  }
}

/** `YYYY-MM-DD` (local date input) → end of that UTC day as an ISO instant. */
export function reviewDueInstant(date: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const at = new Date(`${date}T23:59:59.000Z`);
  return Number.isNaN(at.getTime()) ? null : at.toISOString();
}

/** A default review date: 180 days from now (`YYYY-MM-DD`). */
export function defaultReviewDate(now: Date = new Date()): string {
  return new Date(now.getTime() + 180 * 86_400_000).toISOString().slice(0, 10);
}
