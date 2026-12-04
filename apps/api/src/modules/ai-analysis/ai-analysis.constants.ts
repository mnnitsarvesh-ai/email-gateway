import type { ApiConfig } from '../../config';

/** The config keys the analysis reads (step ATP-8 §3) plus the assistant keys it shares. */
export type AiAnalysisConfig = Pick<
  ApiConfig,
  | 'NODE_ENV'
  | 'ASSISTANT_ENABLED'
  | 'ASSISTANT_PROVIDER'
  | 'ASSISTANT_FALLBACK_PROVIDER'
  | 'AI_ANALYSIS_ENABLED'
  | 'AI_ANALYSIS_FEATURES'
  | 'AI_ANALYSIS_DATA_CATEGORIES'
  | 'AI_ANALYSIS_MAX_OUTPUT_TOKENS'
  | 'AI_ANALYSIS_TIMEOUT_MS'
  | 'AI_ANALYSIS_PER_USER_PER_MINUTE'
  | 'AI_ANALYSIS_MAX_EVIDENCE'
  | 'AI_ANALYSIS_AUTHORIZATION_MAX_DAYS'
  | 'ASSISTANT_PROVIDER_REGION'
  | 'ASSISTANT_FALLBACK_PROVIDER_REGION'
>;

/** Redis key of the per-user analysis window (A3). */
export const analysisUserWindowKey = (userPublicId: string, minute: number): string =>
  `aa:rl:u:${userPublicId}:${minute}`;

/** Audit actions (A4, A9). */
export const AI_ANALYSIS_AUDIT = {
  granted: 'ai_analysis.authorization_granted',
  revoked: 'ai_analysis.authorization_revoked',
  generated: 'ai_analysis.generated',
} as const;

export const AI_ANALYSIS_RESOURCE = {
  authorization: 'ai_feature_authorization',
  analysis: 'ai_analysis',
} as const;

/** Permissions (A11). */
export const AI_ANALYSIS_USE = 'ai_analysis:use';
export const AI_ANALYSIS_AUTHORIZE = 'ai_analysis:authorize';
