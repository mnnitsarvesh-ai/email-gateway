/**
 * `@email-gateway/risk-scoring` (step 5.1 R1, docs/plan/steps/15-risk-scoring.md; ADR-0041): the
 * pure, deterministic risk scorer (signal map `risk-signals/2` since step ATP-4, ADR-0115: a
 * confidence per contribution and the derived ATP view of a stored score). No I/O, no clock, no randomness, integer arithmetic only.
 * The default weights and thresholds are engineering defaults calibrated on a synthetic dataset;
 * they are not validated detection accuracy.
 */
export {
  RISK_SCORER_VERSION,
  RISK_SIGNAL_MAP_VERSION,
  RISK_SIGNAL_MAP_VERSIONS,
  RISK_INPUT_VERSION,
  RISK_LEVELS,
  RISK_ACTIONS,
  RISK_VERDICTS,
  riskLevelSchema,
  riskActionSchema,
  riskVerdictSchema,
  levelRank,
  actionRank,
  maxLevel,
  strictestAction,
  type RiskLevel,
  type RiskAction,
  type RiskVerdict,
  type RiskSignalMapVersion,
} from './vocabulary';
export {
  RISK_SIGNAL_GROUPS,
  RISK_GROUP_DEFINITIONS,
  RISK_LOCKED_GROUPS,
  RISK_SIGNALS,
  RISK_SIGNAL_IDS,
  RISK_INFORMATIONAL_CODES,
  RISK_RESERVED_SIGNAL_IDS,
  ROUND_ENGINES,
  riskSignal,
  signalForAssertion,
  isInformationalAssertion,
  engineFailedSignal,
  engineUnknownSignal,
  type RiskSignalGroup,
  type RiskGroupDefinition,
  type RiskSignalDefinition,
  type GroupRule,
  type MessageDirection,
  type SignalWeightSource,
} from './signals';
export {
  RISK_SIGNAL_CONFIDENCE,
  RISK_ASSERTION_CONFIDENCE,
  signalConfidence,
  contributionConfidence,
} from './confidence';
export {
  RISK_HARD_BLOCKS,
  RISK_HARD_BLOCK_IDS,
  HARD_BLOCK_VERDICT_PRIORITY,
  riskHardBlock,
  hardBlockReasonCode,
  type RiskHardBlockId,
  type RiskHardBlockDefinition,
  type HardBlockControl,
} from './hard-blocks';
export {
  RISK_REASON_CODES,
  RISK_INPUT_CODES,
  RISK_PROFILE_CODES,
  RISK_TRUST_CODES,
  RISK_FLOOR_CODES,
  isRiskReasonCode,
} from './reason-codes';
export { canonicalJson, sha256Hex } from './canonical';
export {
  scoringInputSchema,
  engineInputSchema,
  buildScoringInput,
  RiskInputError,
  ENGINE_INPUT_STATUSES,
  TRUSTED_SENDER_STATES,
  SANDBOX_INPUT_OUTCOMES,
  MAX_INPUT_REASON_CODES,
  CAMPAIGN_INPUT_SEVERITIES,
  campaignMembershipForRound,
  campaignInputSeverity,
  type CampaignInputSeverity,
  type CampaignMemberSnapshot,
  type ScoringInput,
  type EngineInput,
  type EngineInputStatus,
  type RoundRows,
} from './input';
export {
  effectiveProfileSchema,
  riskProfileOverridesSchema,
  violationSchema,
  RISK_PLATFORM_PROFILE_IDS,
  RISK_TUNABLE_GROUPS,
  TRUST_MODES,
  type EffectiveProfile,
  type RiskProfileOverrides,
  type RiskPlatformProfileId,
  type Violation,
} from './profile-schema';
export {
  RISK_PLATFORM_PROFILES,
  RISK_DEFAULT_PLATFORM_PROFILE_ID,
  RISK_OVERRIDE_BOUNDS,
  isPlatformProfileId,
  resolveProfile,
  platformProfile,
  validateOverrides,
  validateEffectiveProfile,
  mergeOverrides,
  RiskProfileError,
  type ResolvedProfile,
  type ProfileFallback,
} from './profile';
export {
  riskResultSchema,
  riskResultStrictSchema,
  riskResultConsistencyIssues,
  atpViewSchema,
  atpViewOf,
  riskScoreViewSchema,
  riskResultViewSchema,
  explanationLineSchema,
  riskResultToRowJson,
  rowJsonToRiskView,
  EXPLANATION_LINE_CODES,
  TRUST_STATUSES,
  FAILURE_STATUSES,
  FLOOR_SOURCES,
  type RiskResult,
  type RiskScoreView,
  type RiskScoreRowJson,
  type RiskScoreRowRead,
  type AtpView,
  type ExplanationLine,
  type ExplanationLineCode,
  type TrustStatus,
} from './result';
export { renderExplanation, renderLine } from './explanation';
// The ATP view helpers of the risk score (step ATP-4 A1; defined in security-contracts).
export {
  ATP_SEVERITIES,
  atpScoreOf,
  atpSeverityOfLevel,
  atpSeverityRank,
  atpSeveritySchema,
  RISK_CONFIDENCES,
  riskConfidenceSchema,
  type AtpSeverity,
  type RiskConfidence,
} from '@email-gateway/security-contracts';
export {
  scoreRisk,
  scoringErrorResult,
  levelForScore,
  SCORING_ERROR_REASONS,
  type ScoringErrorReason,
} from './score';
