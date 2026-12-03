import { z } from 'zod';

/**
 * The advanced threat protection (ATP) view of the risk score (step ATP-4 A1,
 * docs/plan/steps/44-atp-score-response-incidents.md; ADR-0115; product-owner decision D6): no
 * second score. The 0–100 ATP score is the 0–1000 risk score divided by ten (floored) and the ATP
 * severity is the risk level folded onto four bands (`none` and `low` → `low`), so it always
 * follows the tenant's effective thresholds. Pure helpers, no I/O.
 *
 * Also the confidence vocabulary of a `risk-signals/2` contribution (A2.1): how sure the
 * evidence behind a contribution is, never how many points it adds.
 */

/** ATP severities in ascending order (Prisma `AtpSeverity`, `email_messages.atp_severity`). */
export const ATP_SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type AtpSeverity = (typeof ATP_SEVERITIES)[number];
export const atpSeveritySchema = z.enum(ATP_SEVERITIES);

/** Rank of an ATP severity (0 = `low`). */
export const atpSeverityRank = (severity: AtpSeverity): number => ATP_SEVERITIES.indexOf(severity);

/** The more severe of two ATP severities. */
export const maxAtpSeverity = (a: AtpSeverity, b: AtpSeverity): AtpSeverity =>
  atpSeverityRank(b) > atpSeverityRank(a) ? b : a;

/** Bounds of the ATP score (0–100). */
export const ATP_SCORE_MAX = 100;

/**
 * `floor(score / 10)` of a 0–1000 risk score (A1). Throws a `RangeError` for anything that is
 * not an integer in 0..1000 (a stored score is always one).
 */
export function atpScoreOf(score: number): number {
  if (!Number.isInteger(score) || score < 0 || score > 1000) {
    throw new RangeError('risk score must be an integer in 0..1000');
  }
  return Math.floor(score / 10);
}

/** The risk levels the view folds (risk-scoring `RISK_LEVELS`, least severe first). */
export const ATP_RISK_LEVELS = ['none', 'low', 'medium', 'high', 'critical'] as const;
export type AtpRiskLevel = (typeof ATP_RISK_LEVELS)[number];

/** `none`/`low` → `low`; `medium`, `high`, `critical` unchanged (A1). */
export function atpSeverityOfLevel(level: AtpRiskLevel): AtpSeverity {
  switch (level) {
    case 'none':
    case 'low':
      return 'low';
    case 'medium':
      return 'medium';
    case 'high':
      return 'high';
    case 'critical':
      return 'critical';
    default: {
      const unknown: never = level;
      throw new RangeError(`unknown risk level ${String(unknown)}`);
    }
  }
}

/**
 * Confidence of a `risk-signals/2` contribution (ADR-0115), least sure first: `high` for exact
 * deterministic matches (hashes, ClamAV/YARA high, feed `malicious` gate, tenant indicators,
 * DMARC reject, …), `medium` for heuristics and the feed `suspicious` gate, `low` for failures,
 * unknowns and coverage.
 */
export const RISK_CONFIDENCES = ['low', 'medium', 'high'] as const;
export type RiskConfidence = (typeof RISK_CONFIDENCES)[number];
export const riskConfidenceSchema = z.enum(RISK_CONFIDENCES);

/** Rank of a confidence (0 = `low`). */
export const riskConfidenceRank = (confidence: RiskConfidence): number =>
  RISK_CONFIDENCES.indexOf(confidence);

/** The surer of two confidences. */
export const maxRiskConfidence = (a: RiskConfidence, b: RiskConfidence): RiskConfidence =>
  riskConfidenceRank(b) > riskConfidenceRank(a) ? b : a;
