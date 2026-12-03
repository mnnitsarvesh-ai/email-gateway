import type { Prisma } from '@email-gateway/database';
import {
  mergeEscalations,
  type PerRecipientEvaluation,
  type PolicyInput,
  RULE_REF_PATTERN,
} from '@email-gateway/policy-dsl';
import { RISK_LEVELS } from '@email-gateway/risk-scoring';
import { type AtpSeverity, atpSeverityOfLevel } from '@email-gateway/security-contracts';
import {
  type EmailThreatEscalationResult,
  type IncidentStore,
  openOrLinkEmailThreatIncident,
} from '@email-gateway/security-incidents';

/**
 * The execution of a policy `ESCALATE` (step ATP-4 A5, A7; ADR-0116), shared by the
 * policy-engine (inline rounds) and API-mode detect evaluations (`escalateCopyRound`): the
 * merged request of the evaluation, the message's ATP severity of the deciding risk revision and
 * `openOrLinkEmailThreatIncident` in the caller's transaction.
 */

type RiskFacts = NonNullable<PolicyInput['risk']['rev0']>;

/**
 * The deciding risk revision of an input (P10): revision 1 when its level is strictly higher,
 * else revision 0 (null without a risk row).
 */
export function decidingRiskRevision(input: Pick<PolicyInput, 'risk'>): RiskFacts | null {
  const { rev0, rev1 } = input.risk;
  if (rev0 === null) return rev1;
  if (rev1 === null) return rev0;
  return RISK_LEVELS.indexOf(rev1.level) > RISK_LEVELS.indexOf(rev0.level) ? rev1 : rev0;
}

/** `email_messages.atp_severity` of an evaluation (A7): null without risk. */
export function atpSeverityOfInput(input: Pick<PolicyInput, 'risk'>): AtpSeverity | null {
  const deciding = decidingRiskRevision(input);
  return deciding === null ? null : atpSeverityOfLevel(deciding.level);
}

/** The merged ESCALATE request of an evaluation (message and every recipient), or null. */
export function escalationRequestOf(
  evaluation: Pick<PerRecipientEvaluation, 'message' | 'recipients'>,
): { severity: AtpSeverity | null; ruleRefs: string[] } | null {
  return mergeEscalations([
    evaluation.message,
    ...(evaluation.recipients ?? []).map((r) => r.result),
  ]);
}

/** `<policyPublicId>#<versionNo>/<ruleId>` → its public id and rule id. */
export function ruleRefParts(ref: string | undefined): { policyId: string; ruleId: string } | null {
  if (ref === undefined || !RULE_REF_PATTERN.test(ref)) return null;
  const hash = ref.indexOf('#');
  const slash = ref.indexOf('/', hash);
  return { policyId: ref.slice(0, hash), ruleId: ref.slice(slash + 1) };
}

export interface EscalateMessageInput {
  organizationId: bigint;
  messageId: bigint;
  receivedAt: Date;
  evaluation: Pick<PerRecipientEvaluation, 'message' | 'recipients'>;
  input: Pick<PolicyInput, 'risk'>;
  evaluationSeq: number;
  now: Date;
}

/**
 * Executes the ESCALATE of one evaluation for an `email_messages` row in the caller's
 * transaction. `none` when the evaluation has no ESCALATE; `not_applicable` when the message row
 * (or its public id) is not there for the organization; else the incident result.
 */
export async function escalateMessage(
  store: IncidentStore,
  tx: Prisma.TransactionClient,
  input: EscalateMessageInput,
): Promise<'none' | 'not_applicable' | EmailThreatEscalationResult> {
  const request = escalationRequestOf(input.evaluation);
  if (request === null) return 'none';
  const message = await tx.emailMessage.findFirst({
    where: {
      id: input.messageId,
      receivedAt: input.receivedAt,
      organizationId: input.organizationId,
    },
    select: { id: true },
  });
  const identity = await tx.messageIdentity.findUnique({
    where: { id: input.messageId },
    select: { organizationId: true, publicId: true },
  });
  if (message === null || identity === null || identity.organizationId !== input.organizationId) {
    return 'not_applicable';
  }
  const deciding = decidingRiskRevision(input.input);
  const rule = ruleRefParts(request.ruleRefs[0]);
  return openOrLinkEmailThreatIncident(store, tx, {
    organizationId: input.organizationId,
    message: { id: input.messageId, receivedAt: input.receivedAt, publicId: identity.publicId },
    requestedSeverity: request.severity,
    atpSeverity: deciding === null ? null : atpSeverityOfLevel(deciding.level),
    riskVerdict: deciding?.verdict ?? null,
    riskReasonCodes: deciding?.reasonCodes ?? [],
    policyPublicId: rule?.policyId ?? null,
    ruleId: rule?.ruleId ?? null,
    evaluationSeq: input.evaluationSeq,
    detectedAt: input.now,
  });
}
