import {
  BEC_CLEAN_CODE,
  BEC_MAX_EVIDENCE_PER_RULE,
  BEC_RULE_BY_ID,
  BEC_RULES_VERSION,
  BEC_SCORE_CAP,
  SEVERITY_RANK,
  type BecRuleId,
  type BecVerdict,
} from './codes';
import type { OutboundObservationCategory, OutboundObservations } from './outbound-observations';
import type { BecRulesResult, BecSignal, FiredRule, RuleEvidence } from './types';

/**
 * Outbound/internal BEC rules of the `evaluate` mode (step ATP-7 G6, `bec-map/3`). Pure: the
 * verdict of an outbound or internal message from the shared outbound observations
 * (`bec-outbound-obs/1`) and the envelope sender's ATO account snapshot (G7):
 *
 * - O1 `bec.outbound.account_at_risk` (identity, high, 40): account level `high` / `critical`;
 * - O2 `bec.outbound.compromised_financial_request` (intent, critical, 45): account level ≥
 *   `medium` and any financial / credential intent category observed;
 * - O3 `bec.outbound.phishing_link` (link, high, 40): a credential-harvesting or malicious link.
 *
 * Score = the sum of the weights (cap 100); `maliciousScore` / `suspiciousScore` of the tenant
 * decide; below the threshold the verdict is `clean` only for complete observations, otherwise
 * `unknown` with `bec.content_incomplete`. No AI, no history, no trust, no suppression: O-rules
 * are neither suppressible nor trust-neutralized. Evidence: the account level and score, and the
 * observed category names (never counts, text or spans).
 */

export type OutboundAccountRiskLevel = 'low' | 'medium' | 'high' | 'critical';

/** The account snapshot (`bec-account-risk/1`, G7) as the rules use it. */
export interface OutboundAccountRisk {
  accountKnown: boolean;
  riskScore: number;
  riskLevel: OutboundAccountRiskLevel;
  incidentActive: boolean;
}

export interface OutboundRuleSettings {
  suspiciousScore: number;
  maliciousScore: number;
}

/** The categories that make an at-risk account's message a compromised financial request (O2). */
export const OUTBOUND_FINANCIAL_CATEGORIES = [
  'payment_request',
  'bank_change',
  'gift_card',
  'wire_transfer',
  'invoice_change',
  'payroll_change',
  'credential_request',
] as const satisfies readonly OutboundObservationCategory[];

const LEVEL_RANK: Readonly<Record<OutboundAccountRiskLevel, number>> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

export type OutboundBecRulesResult = Pick<
  BecRulesResult,
  | 'rulesVersion'
  | 'verdict'
  | 'score'
  | 'codes'
  | 'signals'
  | 'firedRules'
  | 'engineCodes'
  | 'identityEvidence'
  | 'intentEvidence'
  | 'anyRuleFired'
>;

const fired = (id: BecRuleId, evidence: RuleEvidence[]): FiredRule => {
  const definition = BEC_RULE_BY_ID.get(id)!;
  return {
    id,
    code: definition.code,
    category: definition.category,
    severity: definition.severity,
    weight: definition.weight,
    suppressed: null,
    evidence: evidence.slice(0, BEC_MAX_EVIDENCE_PER_RULE),
  };
};

export function evaluateOutboundBecRules(
  observations: OutboundObservations,
  account: OutboundAccountRisk | null,
  settings: OutboundRuleSettings,
): OutboundBecRulesResult {
  const rules: FiredRule[] = [];
  const accountEvidence = account
    ? { riskLevel: account.riskLevel, riskScore: account.riskScore }
    : null;
  if (account && accountEvidence && LEVEL_RANK[account.riskLevel] >= LEVEL_RANK.high) {
    rules.push(fired('O1', [{ account: accountEvidence }]));
  }
  const categories = OUTBOUND_FINANCIAL_CATEGORIES.filter(
    (c) => (observations.categories[c] ?? 0) > 0,
  );
  if (
    account &&
    accountEvidence &&
    LEVEL_RANK[account.riskLevel] >= LEVEL_RANK.medium &&
    categories.length > 0
  ) {
    rules.push(fired('O2', [{ account: accountEvidence, observations: { categories } }]));
  }
  if (observations.links.credentialHarvesting || observations.links.malicious) {
    rules.push(fired('O3', []));
  }

  const score = Math.min(
    BEC_SCORE_CAP,
    rules.reduce((sum, r) => sum + r.weight, 0),
  );
  const engineCodes = observations.status === 'complete' ? [] : ['bec.content_incomplete'];
  let verdict: BecVerdict;
  if (score >= settings.maliciousScore) verdict = 'malicious';
  else if (score >= settings.suspiciousScore) verdict = 'suspicious';
  else if (engineCodes.length > 0) verdict = 'unknown';
  else verdict = 'clean';

  const ruleCodes = rules
    .slice()
    .sort(
      (a, b) =>
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
        b.weight - a.weight ||
        (a.code < b.code ? -1 : a.code > b.code ? 1 : 0),
    )
    .map((r) => r.code);
  const codes = [...ruleCodes, ...engineCodes, ...(verdict === 'clean' ? [BEC_CLEAN_CODE] : [])];
  const signals: BecSignal[] = rules.map((r) => ({
    name: `bec:${r.id}`,
    score: r.weight,
    options: [r.category],
  }));
  return {
    rulesVersion: BEC_RULES_VERSION,
    verdict,
    score,
    codes,
    signals,
    firedRules: rules,
    engineCodes,
    identityEvidence: rules.some((r) => r.id === 'O1'),
    intentEvidence: rules.some((r) => r.id === 'O2'),
    anyRuleFired: rules.length > 0,
  };
}
