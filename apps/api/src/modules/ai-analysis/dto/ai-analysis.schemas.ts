import {
  AI_ANALYSIS_LABEL,
  AI_ANALYSIS_PROVIDERS,
  AI_ANALYSIS_VIEW_VERSION,
  AI_AUTHORIZATION_BASES,
  AI_PROVIDER_RETENTIONS,
  aiAnalysisViewSchema,
  ANALYSIS_FEATURES,
  DATA_CATEGORIES,
  FALLBACK_REASONS,
  REGION_PATTERN,
  TEMPLATE_ANALYSIS_LABEL,
} from '@email-gateway/assistant';
import { z } from 'zod';

/**
 * Request and response schemas of the AI-assisted analysis routes (step ATP-8 A9, A10, contracts
 * §48, docs/plan/steps/47-atp-ai-assisted-analysis.md; ADR-0119). Request schemas are strict at
 * every node. The analysis view is the package's `ai-analysis/1` schema (sentences are plain
 * text; every recommendation is manual: nothing is executed). Authorizations carry public ids,
 * enums, times and the organization's own reference text (never shown in audit rows).
 */

export const AiAnalysisIdSchema = z.uuid();
const isoInstant = z.iso.datetime({ offset: true });

// ---- analysis ----------------------------------------------------------------------------------

export const AnalyzeBodySchema = z.strictObject({
  mode: z
    .enum(['auto', 'template'])
    .optional()
    .describe(
      '`auto` (default): the model when every gate holds, else the template with the reason; ' +
        '`template`: the deterministic template only (no model call, needs only the read permission)',
    ),
});
export type AnalyzeBody = z.infer<typeof AnalyzeBodySchema>;

export const AnalysisViewSchema = aiAnalysisViewSchema;

// ---- status ------------------------------------------------------------------------------------

const offerSchema = z.object({
  provider: z.enum(AI_ANALYSIS_PROVIDERS),
  region: z.string().regex(REGION_PATTERN).describe('Operator region label of the candidate'),
  model: z.string(),
  role: z.enum(['primary', 'fallback']),
});

export const AnalysisStatusSchema = z.object({
  features: z.array(
    z.object({
      feature: z.enum(ANALYSIS_FEATURES),
      aiAvailable: z.boolean().describe('Whether `mode: auto` would call the model for you now'),
      reason: z
        .enum(FALLBACK_REASONS)
        .nullable()
        .describe('Why the template would answer instead (null when the model is available)'),
      authorization: z
        .object({
          id: z.uuid(),
          provider: z.enum(AI_ANALYSIS_PROVIDERS),
          region: z.string(),
          dataCategories: z.array(z.enum(DATA_CATEGORIES)),
          reviewDueAt: isoInstant,
          expired: z.boolean().describe('Past its review date (AI is not used until renewed)'),
        })
        .nullable()
        .describe('The active authorization of the feature, if any'),
    }),
  ),
  offer: z
    .array(offerSchema)
    .describe('Provider and region pairs the platform offers now (an authorization must name one)'),
});

// ---- authorizations ----------------------------------------------------------------------------

export const AuthorizationViewSchema = z.object({
  id: z.uuid(),
  feature: z.enum(ANALYSIS_FEATURES),
  status: z.enum(['active', 'revoked']),
  expired: z.boolean().describe('Active but past its review date (nothing auto-revokes)'),
  basis: z.enum(AI_AUTHORIZATION_BASES),
  reference: z.string().describe('The organization’s own record reference (e.g. a DPA number)'),
  provider: z.enum(AI_ANALYSIS_PROVIDERS),
  region: z.string(),
  dataCategories: z.array(z.enum(DATA_CATEGORIES)),
  providerRetention: z.enum(AI_PROVIDER_RETENTIONS),
  attested: z.boolean(),
  grantedBy: z.uuid().nullable().describe('Public id of the granting user (null once deleted)'),
  grantedAt: isoInstant,
  reviewDueAt: isoInstant,
  revokedBy: z.uuid().nullable(),
  revokedAt: isoInstant.nullable(),
  revokeReason: z.string().nullable(),
});

export const AuthorizationListSchema = z.object({
  active: z.array(AuthorizationViewSchema).describe('At most one active row per feature'),
  history: z.array(AuthorizationViewSchema).describe('The newest 50 rows of any status'),
});

export const GrantAuthorizationBodySchema = z.strictObject({
  feature: z.enum(ANALYSIS_FEATURES),
  basis: z.enum(AI_AUTHORIZATION_BASES),
  reference: z.string().trim().min(1).max(256),
  provider: z.enum(AI_ANALYSIS_PROVIDERS),
  region: z.string().regex(REGION_PATTERN),
  dataCategories: z
    .array(z.enum(DATA_CATEGORIES))
    .min(1)
    .max(DATA_CATEGORIES.length)
    .describe('Must contain `security_facts`; `message_metadata` is optional'),
  providerRetention: z.enum(AI_PROVIDER_RETENTIONS),
  attested: z.boolean().describe('Must be true: you attest the basis and the provider terms'),
  reviewDueAt: isoInstant.describe(
    'In the future and at most AI_ANALYSIS_AUTHORIZATION_MAX_DAYS (365) days away',
  ),
});
export type GrantAuthorizationBody = z.infer<typeof GrantAuthorizationBodySchema>;

export const RevokeAuthorizationBodySchema = z.strictObject({
  reason: z.string().trim().min(1).max(500),
});
export type RevokeAuthorizationBody = z.infer<typeof RevokeAuthorizationBodySchema>;

// ---- examples (synthetic; no secret-shaped values) ---------------------------------------------

const MESSAGE = '0193b000-0000-7000-8000-00000000a001';
const AUTHORIZATION = '0193b000-0000-7000-8000-00000000b001';
const USER = '0193b000-0000-7000-8000-000000000501';

const authorizationExample = {
  id: AUTHORIZATION,
  feature: 'message_analysis',
  status: 'active',
  expired: false,
  basis: 'contract',
  reference: 'DPA-2026-17',
  provider: 'anthropic',
  region: 'eu-central',
  dataCategories: ['security_facts', 'message_metadata'],
  providerRetention: 'zero_retention',
  attested: true,
  grantedBy: USER,
  grantedAt: '2026-12-01T09:00:00.000Z',
  reviewDueAt: '2027-06-01T00:00:00.000Z',
  revokedBy: null,
  revokedAt: null,
  revokeReason: null,
};

export const AI_ANALYSIS_EXAMPLES = {
  analysis: {
    version: AI_ANALYSIS_VIEW_VERSION,
    feature: 'message_analysis',
    target: { type: 'message', id: MESSAGE },
    generatedAt: '2026-12-04T10:00:00.000Z',
    generatedBy: 'ai',
    advisory: true,
    label: AI_ANALYSIS_LABEL,
    ai: {
      provider: 'anthropic',
      model: 'claude-opus-5-5',
      promptVersion: 'atp-analysis/1',
      droppedSentences: 0,
      droppedRecommendations: 1,
    },
    fallbackReason: null,
    summary: [
      {
        text: 'The message scored critical because a link domain is listed for phishing.',
        citations: ['E1', 'E3'],
      },
    ],
    assessment: [{ text: 'SPF and DMARC failed for the From domain.', citations: ['E4'] }],
    recommendations: [
      {
        action: 'keep_quarantined',
        text: 'Keep the message in quarantine.',
        citations: ['E1'],
        manual: true,
      },
    ],
    evidence: [
      {
        id: 'E1',
        kind: 'risk_score',
        code: 'atp_score',
        label: 'ATP score',
        severity: 'critical',
        link: { type: 'message', id: MESSAGE, anchor: 'risk' },
      },
      {
        id: 'E3',
        kind: 'url_finding',
        code: 'reputation.listed',
        label: 'URL finding: reputation.listed',
        severity: 'high',
        link: { type: 'message_scans', id: MESSAGE },
      },
      {
        id: 'E4',
        kind: 'auth_result',
        code: 'dmarc.fail',
        label: 'Authentication: dmarc.fail',
        severity: 'medium',
        link: { type: 'message', id: MESSAGE, anchor: 'authentication' },
      },
    ],
  },
  template: {
    version: AI_ANALYSIS_VIEW_VERSION,
    feature: 'message_analysis',
    target: { type: 'message', id: MESSAGE },
    generatedAt: '2026-12-04T10:00:00.000Z',
    generatedBy: 'template',
    advisory: true,
    label: TEMPLATE_ANALYSIS_LABEL,
    ai: null,
    fallbackReason: 'not_authorized',
    summary: [{ text: 'The ATP score is critical.', citations: ['E1'] }],
    assessment: [],
    recommendations: [
      {
        action: 'review_evidence',
        text: 'Review the cited evidence.',
        citations: ['E1'],
        manual: true,
      },
    ],
    evidence: [
      {
        id: 'E1',
        kind: 'risk_score',
        code: 'atp_score',
        label: 'ATP score',
        severity: 'critical',
        link: { type: 'message', id: MESSAGE, anchor: 'risk' },
      },
    ],
  },
  status: {
    features: [
      {
        feature: 'message_analysis',
        aiAvailable: true,
        reason: null,
        authorization: {
          id: AUTHORIZATION,
          provider: 'anthropic',
          region: 'eu-central',
          dataCategories: ['security_facts', 'message_metadata'],
          reviewDueAt: '2027-06-01T00:00:00.000Z',
          expired: false,
        },
      },
      {
        feature: 'incident_analysis',
        aiAvailable: false,
        reason: 'not_authorized',
        authorization: null,
      },
      {
        feature: 'campaign_analysis',
        aiAvailable: false,
        reason: 'not_authorized',
        authorization: null,
      },
    ],
    offer: [
      { provider: 'anthropic', region: 'eu-central', model: 'claude-opus-5-5', role: 'primary' },
    ],
  },
  authorization: authorizationExample,
  list: { active: [authorizationExample], history: [authorizationExample] },
  grant: {
    feature: 'message_analysis',
    basis: 'contract',
    reference: 'DPA-2026-17',
    provider: 'anthropic',
    region: 'eu-central',
    dataCategories: ['security_facts', 'message_metadata'],
    providerRetention: 'zero_retention',
    attested: true,
    reviewDueAt: '2027-06-01T00:00:00.000Z',
  },
  revoke: { reason: 'Provider contract ended' },
  analyzeBody: { mode: 'auto' },
} as const;
