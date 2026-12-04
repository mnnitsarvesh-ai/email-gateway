import type { UntrustedText } from '../results/types';

/**
 * Vocabulary of the AI-assisted analysis (step ATP-8, docs/plan/steps/47-atp-ai-assisted-analysis.md
 * A1–A14, ADR-0119). Pure types and constants: no Nest, no Prisma, no workspace package (the
 * assistant package's dependency boundary). The api's facts collectors map their service views
 * field by field into the fact shapes of `facts.ts`; this module never sees an api DTO.
 */

/** Analysis features (A3); one authorization per organization and feature (A4). */
export const ANALYSIS_FEATURES = [
  'message_analysis',
  'incident_analysis',
  'campaign_analysis',
] as const;
export type AnalysisFeature = (typeof ANALYSIS_FEATURES)[number];

/** What an analysis is about (A14). */
export const ANALYSIS_TARGET_TYPES = ['message', 'incident', 'campaign'] as const;
export type AnalysisTargetType = (typeof ANALYSIS_TARGET_TYPES)[number];

/**
 * A14 extension point for ATP-6 (sandbox, D1 open): a sandbox report summary would be a fourth
 * target with its own feature value, facts shape and `AnalysisFactsSource`. Typed but **not
 * implemented**: no route, no feature value, no table change in ATP-8.
 */
export type ReservedAnalysisTargetType = 'sandbox_report';

/** The feature that covers a target type. */
export const FEATURE_OF_TARGET: Readonly<Record<AnalysisTargetType, AnalysisFeature>> = {
  message: 'message_analysis',
  incident: 'incident_analysis',
  campaign: 'campaign_analysis',
};

/**
 * Data categories a grant may allow (A5). `security_facts` is mandatory in every grant;
 * `message_metadata` adds the attacker-controlled metadata strings, always as `untrusted_text`.
 * `redacted_excerpt` is deliberately absent (ATP-8F).
 */
export const DATA_CATEGORIES = ['security_facts', 'message_metadata'] as const;
export type DataCategory = (typeof DATA_CATEGORIES)[number];

/** Providers an authorization may name (A4; `fake` only where the fake runs, never production). */
export const AI_ANALYSIS_PROVIDERS = ['anthropic', 'openai', 'azure_openai', 'fake'] as const;
export type AiAnalysisProvider = (typeof AI_ANALYSIS_PROVIDERS)[number];

/** Legal basis of an authorization (A4). */
export const AI_AUTHORIZATION_BASES = [
  'contract',
  'legitimate_interest',
  'consent',
  'legal_obligation',
  'other',
] as const;
export type AiAuthorizationBasis = (typeof AI_AUTHORIZATION_BASES)[number];

/** Provider-side retention accepted by the organization (A4). */
export const AI_PROVIDER_RETENTIONS = [
  'zero_retention',
  'limited_30_days',
  'provider_default',
] as const;
export type AiProviderRetention = (typeof AI_PROVIDER_RETENTIONS)[number];

/** Region labels of the operator (`ASSISTANT_PROVIDER_REGION`; `unspecified` is never offered). */
export const REGION_PATTERN = /^[a-z0-9-]{1,64}$/;
export const UNSPECIFIED_REGION = 'unspecified';

/** Recommendation actions (A7): advice to a human; nothing is executed, no route is called. */
export const RECOMMENDATION_ACTIONS = [
  'review_evidence',
  'keep_quarantined',
  'release_message',
  'rescan_message',
  'add_threat_indicator',
  'block_sender',
  'report_false_positive',
  'notify_recipients',
  'reset_account_credentials',
  'review_campaign_members',
  'escalate_incident',
  'resolve_incident',
  'no_action',
] as const;
export type RecommendationAction = (typeof RECOMMENDATION_ACTIONS)[number];

/** Recommendations the contradiction filter drops for high/critical or malicious targets (A7.5). */
export const BENIGN_ACTIONS: ReadonlySet<RecommendationAction> = new Set([
  'release_message',
  'report_false_positive',
]);

/** Why the template answered instead of the model (A3, A7). */
export const FALLBACK_REASONS = [
  'ai_disabled',
  'no_permission',
  'not_authorized',
  'authorization_expired',
  'provider_not_authorized',
  'provider_unavailable',
  'budget_exhausted',
  'platform_override',
  'provider_error',
  'output_rejected',
  'template_requested',
] as const;
export type FallbackReason = (typeof FALLBACK_REASONS)[number];

/** Evidence kinds (A5): what one evidence item describes. */
export const EVIDENCE_KINDS = [
  'risk_score',
  'risk_signal',
  'verdict',
  'bec_rule',
  'url_finding',
  'attachment_finding',
  'qr_finding',
  'auth_result',
  'ti_match',
  'policy_action',
  'campaign_membership',
  'incident_state',
  'incident_message',
  'campaign_state',
  'campaign_member',
  'campaign_indicator',
  'timeline_event',
  'metadata',
] as const;
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];

/** Severity of one evidence item (ordering and the contradiction filter). */
export const EVIDENCE_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type EvidenceSeverity = (typeof EVIDENCE_SEVERITIES)[number];
export const SEVERITY_RANK: Readonly<Record<EvidenceSeverity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/** ATP severities of the deterministic score (four bands). */
export type AtpSeverityLevel = 'low' | 'medium' | 'high' | 'critical';
export type Confidence = 'low' | 'medium' | 'high';

/** A code string of the model input (A5): anything else is dropped. */
export const CODE_PATTERN = /^[a-z0-9][a-z0-9_.:-]{0,95}$/;

/** An attacker-controlled string is always wrapped (A5) as the results envelope's `UntrustedText`. */

/** Where an evidence item is shown in the portal (server-side only; never sent to the model). */
export interface EvidenceLink {
  type: 'message' | 'message_scans' | 'incident' | 'campaign';
  id: string;
  anchor?: string;
}

/** One evidence item: the model sees `id`, `kind`, `code` and the optional scalars only. */
export interface EvidenceItem {
  id: string;
  kind: EvidenceKind;
  code: string;
  severity?: EvidenceSeverity;
  confidence?: Confidence;
  count?: number;
  value?: number | string | UntrustedText;
  /** Fixed human label built from kind and code (view only). */
  label: string;
  link: EvidenceLink | null;
}

/**
 * The deterministic context the validator and the template need (never model-supplied): the
 * target's severity and final verdict, and the state flags of the recommendation map (A8).
 */
export interface AnalysisContext {
  targetType: AnalysisTargetType;
  severity: AtpSeverityLevel | null;
  verdict: string | null;
  /** Message held (quarantine / approval) — `keep_quarantined` applies. */
  held: boolean;
  /** Incident not resolved / closed. */
  incidentOpen: boolean;
  /** Message is a campaign member or the target is a campaign. */
  campaignRelated: boolean;
}

/** Verdicts treated as malicious by the contradiction filter (A7.5). */
export const MALICIOUS_VERDICTS: ReadonlySet<string> = new Set([
  'malicious',
  'phishing',
  'malware',
  'bec',
]);

/** Whether the deterministic facts forbid benign recommendations (A7.5). */
export function isDangerous(context: Pick<AnalysisContext, 'severity' | 'verdict'>): boolean {
  return (
    context.severity === 'high' ||
    context.severity === 'critical' ||
    (context.verdict !== null && MALICIOUS_VERDICTS.has(context.verdict))
  );
}

/**
 * The facts collector of one target type (A14): implemented by the api per target (message,
 * incident, campaign) with the caller's principal and scope, so the existing read services stay
 * the authority for permissions and tenancy. `collect` throws the service's own 404 for an
 * unknown or other-organization id.
 */
export interface AnalysisFactsSource<TFacts, TCaller = unknown> {
  readonly targetType: AnalysisTargetType;
  collect(caller: TCaller, targetId: string): Promise<TFacts>;
}
