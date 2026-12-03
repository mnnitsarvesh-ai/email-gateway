/**
 * The `email_threat` incident category (step ATP-4 A5, A6, A10;
 * docs/plan/steps/44-atp-score-response-incidents.md; ADR-0116, ADR-0075): an advanced threat
 * protection incident about one message (`subject_type = message`, `subject_ref_id` =
 * `email_messages.id`, `subject_ref_time` = `received_at`, `subject_public_id` = the message's
 * public id from `message_identities`), opened by a policy `ESCALATE` action (origin `policy`,
 * `openOrLinkEmailThreatIncident`, executed by the policy-engine in its evaluation transaction) or
 * by an analyst (origin `manual`, the generic `POST /incidents`).
 *
 * Step ATP-5 C7 (docs/plan/steps/45-atp-campaign-correlation.md; ADR-0117) adds the subject type
 * `campaign`: one `threat_campaigns` row (`subject_ref_id` = campaign id, `subject_ref_time` NULL,
 * `subject_public_id` = campaign public id), opened by the policy-engine campaign correlator
 * (origin `detection`, `openOrLinkCampaignIncident` in `./email-threat-campaign`) or an analyst.
 *
 * Content rule: ids, public ids, enums, integers and codes only — never a subject, address, body,
 * attachment name, indicator value or feed source name (incident rows, events, webhooks, alerts).
 */
import { rowJsonToRiskView, type RiskScoreView } from '@email-gateway/risk-scoring';
import {
  atpSeverityOfLevel,
  atpSeveritySchema,
  maxAtpSeverity,
  type AtpSeverity,
} from '@email-gateway/security-contracts';
import { IncidentActiveConflictError } from './errors';
import type {
  IncidentCategoryHandler,
  IncidentReportSection,
  IncidentTx,
  ResolvedSubject,
} from './registry';
import type { IncidentRow } from './rows';
import type { IncidentStore } from './store';
import {
  INCIDENT_MAX_REASON_CODES,
  INCIDENT_REASON_CODE_PATTERN,
  SYSTEM_INCIDENT_ACTOR,
} from './vocabulary';

export const EMAIL_THREAT_INCIDENT_CATEGORY = 'email_threat' as const;
export const EMAIL_THREAT_SUBJECT_TYPE = 'message' as const;
/** Permissions of the category (migration `atp_score_response_incidents`, seed catalogue). */
export const EMAIL_THREAT_PERMISSIONS = Object.freeze({
  read: 'threat_incidents:read',
  manage: 'threat_incidents:manage',
});
/** `detector_version` of policy-opened incidents. */
export const EMAIL_THREAT_DETECTOR_VERSION = 'policy-escalate/1';
/** Category timeline event of every executed ESCALATE (opened or linked). */
export const EMAIL_THREAT_ESCALATED_EVENT = 'atp.escalated';
/** Report section ids of the category (`atp.campaign` for campaign subjects, step ATP-5 C7). */
export const EMAIL_THREAT_REPORT_SECTIONS = ['atp.message', 'atp.risk', 'atp.campaign'] as const;
/** Step ATP-5 C7: the campaign subject type of `email_threat`. */
export const EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE = 'campaign' as const;
/** At most this many risk contributions in the detail and the report. */
export const EMAIL_THREAT_MAX_CONTRIBUTIONS = 10;
/** Severity of an ESCALATE without an explicit severity on a message without a risk row. */
export const EMAIL_THREAT_DEFAULT_SEVERITY: AtpSeverity = 'medium';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

interface MessageFacts {
  id: bigint;
  receivedAt: Date;
  direction: string;
  finalVerdict: string | null;
  finalAction: string | null;
  riskScore: number | null;
  atpSeverity: string | null;
}

async function messageOf(
  tx: IncidentTx,
  organizationId: bigint,
  id: bigint,
  receivedAt: Date | null,
): Promise<MessageFacts | null> {
  const row = await tx.emailMessage.findFirst({
    where: { organizationId, id, ...(receivedAt !== null ? { receivedAt } : {}) },
    select: {
      id: true,
      receivedAt: true,
      direction: true,
      finalVerdict: true,
      finalAction: true,
      riskScore: true,
      atpSeverity: true,
    },
  });
  return row;
}

/** The latest stored risk score of the message (highest round, then revision), as a view. */
async function latestRisk(
  tx: IncidentTx,
  organizationId: bigint,
  messageId: bigint,
  receivedAt: Date,
): Promise<RiskScoreView | null> {
  const row = await tx.messageRiskScore.findFirst({
    where: { organizationId, messageId, receivedAt },
    orderBy: [{ lifecycleRound: 'desc' }, { revision: 'desc' }, { id: 'desc' }],
  });
  if (!row) return null;
  try {
    return rowJsonToRiskView(row);
  } catch {
    // A malformed stored row is shown as absent, never passed through raw.
    return null;
  }
}

function riskDetail(view: RiskScoreView | null): Record<string, unknown> | null {
  if (view === null) return null;
  return {
    status: view.status,
    score: view.score,
    level: view.level,
    verdict: view.verdict,
    recommendedAction: view.recommendedAction,
    signalMap: view.versions.signalMap,
    revision: view.revision,
    atp: view.atp,
    hardBlocks: view.hardBlocks.map((h) => h.id),
    contributions: view.contributions
      .filter((c) => c.applied > 0)
      .slice(0, EMAIL_THREAT_MAX_CONTRIBUTIONS)
      .map((c) => ({
        signal: c.signal,
        group: c.group,
        applied: c.applied,
        confidence: c.confidence ?? null,
      })),
  };
}

function messageDetail(
  incident: Pick<IncidentRow, 'subjectPublicId'>,
  message: MessageFacts | null,
): Record<string, unknown> {
  return {
    messageId: incident.subjectPublicId,
    available: message !== null,
    receivedAt: message?.receivedAt.toISOString() ?? null,
    direction: message?.direction ?? null,
    finalVerdict: message?.finalVerdict ?? null,
    finalAction: message?.finalAction ?? null,
    riskScore: message?.riskScore ?? null,
    atpSeverity: message?.atpSeverity ?? null,
  };
}

async function loadAll(tx: IncidentTx, incident: IncidentRow) {
  const message = await messageOf(
    tx,
    incident.organizationId,
    incident.subjectRefId,
    incident.subjectRefTime,
  );
  const risk = message
    ? await latestRisk(tx, incident.organizationId, message.id, message.receivedAt)
    : null;
  return { message, risk };
}

/**
 * Bounded, content-free facts of a campaign subject (step ATP-5 C7): status, severity, seed kind,
 * counts, first/last seen and the indicator count per kind — never an indicator value.
 */
async function campaignDetail(
  tx: IncidentTx,
  incident: Pick<IncidentRow, 'organizationId' | 'subjectRefId' | 'subjectPublicId'>,
): Promise<Record<string, unknown>> {
  const campaign = await tx.threatCampaign.findFirst({
    where: { id: incident.subjectRefId, organizationId: incident.organizationId },
    select: {
      id: true,
      status: true,
      severity: true,
      seedKind: true,
      memberCount: true,
      threatMemberCount: true,
      maliciousMemberCount: true,
      recipientTotal: true,
      firstSeenAt: true,
      lastSeenAt: true,
      detectedAt: true,
    },
  });
  const indicators = campaign
    ? await tx.campaignIndicator.groupBy({
        by: ['kind'],
        where: { campaignId: campaign.id, organizationId: incident.organizationId },
        _count: { _all: true },
      })
    : [];
  return {
    campaignId: incident.subjectPublicId,
    available: campaign !== null,
    status: campaign?.status ?? null,
    severity: campaign?.severity ?? null,
    seedKind: campaign?.seedKind ?? null,
    memberCount: campaign?.memberCount ?? null,
    threatMemberCount: campaign?.threatMemberCount ?? null,
    maliciousMemberCount: campaign?.maliciousMemberCount ?? null,
    recipientTotal: campaign?.recipientTotal ?? null,
    firstSeenAt: campaign?.firstSeenAt.toISOString() ?? null,
    lastSeenAt: campaign?.lastSeenAt.toISOString() ?? null,
    detectedAt: campaign?.detectedAt.toISOString() ?? null,
    indicatorCounts: Object.fromEntries(
      [...indicators]
        .sort((a, b) => (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0))
        .map((g) => [g.kind, g._count._all]),
    ),
  };
}

/** The `IncidentCategoryHandler` of `email_threat` (register it wherever these incidents are opened or read). */
export function emailThreatIncidentHandler(): IncidentCategoryHandler {
  return {
    category: EMAIL_THREAT_INCIDENT_CATEGORY,
    subjectTypes: [EMAIL_THREAT_SUBJECT_TYPE, EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE],
    permissions: { ...EMAIL_THREAT_PERMISSIONS },
    async resolveSubject(tx, organizationId, ref): Promise<ResolvedSubject | null> {
      if (!UUID.test(ref.publicId)) return null;
      if (ref.type === EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE) {
        // Step ATP-5 C7: a campaign by public id inside the organization (another tenant's = null).
        const campaign = await tx.threatCampaign.findUnique({
          where: { publicId: ref.publicId },
          select: { id: true, organizationId: true, publicId: true },
        });
        if (!campaign || campaign.organizationId !== organizationId) return null;
        return { refId: campaign.id, refTime: null, publicId: campaign.publicId };
      }
      if (ref.type !== EMAIL_THREAT_SUBJECT_TYPE) return null;
      const identity = await tx.messageIdentity.findUnique({
        where: { publicId: ref.publicId },
        select: { id: true, organizationId: true, receivedAt: true, publicId: true },
      });
      if (!identity || identity.organizationId !== organizationId) return null;
      const message = await messageOf(tx, organizationId, identity.id, identity.receivedAt);
      if (!message) return null;
      return { refId: message.id, refTime: message.receivedAt, publicId: identity.publicId };
    },
    async lockSubject(tx, incident) {
      // Step ATP-5 C7: campaign row before the incident row (the correlator's order).
      if (incident.subjectType !== EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE) return;
      await tx.$queryRaw`
        SELECT id FROM threat_campaigns
        WHERE id = ${incident.subjectRefId} AND organization_id = ${incident.organizationId}
        FOR UPDATE`;
    },
    async loadDetail(tx, incident) {
      if (incident.subjectType === EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE) {
        return { campaign: await campaignDetail(tx, incident) };
      }
      const { message, risk } = await loadAll(tx, incident);
      return { message: messageDetail(incident, message), risk: riskDetail(risk) };
    },
    feedbackSchema: null,
    async reportSections(tx, incident): Promise<IncidentReportSection[]> {
      if (incident.subjectType === EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE) {
        return [
          { id: 'atp.campaign', title: 'Campaign', data: await campaignDetail(tx, incident) },
        ];
      }
      const { message, risk } = await loadAll(tx, incident);
      return [
        { id: 'atp.message', title: 'Message', data: messageDetail(incident, message) },
        { id: 'atp.risk', title: 'Risk and ATP score', data: riskDetail(risk) },
      ];
    },
  };
}

// ---------------------------------------------------------------------------------------------
// Policy ESCALATE (A5)
// ---------------------------------------------------------------------------------------------

export interface EmailThreatEscalationInput {
  organizationId: bigint;
  /** The message (`email_messages` id and partition key) and its public id. */
  message: { id: bigint; receivedAt: Date; publicId: string };
  /**
   * The merged ESCALATE severity (`null` = none explicit) and the message's ATP severity of the
   * deciding risk revision (`null` without risk): explicit ?? ATP ?? `medium`.
   */
  requestedSeverity: AtpSeverity | null;
  atpSeverity: AtpSeverity | null;
  /** The deciding risk revision's verdict (`atp.<verdict>` title) and reason codes; null without risk. */
  riskVerdict: string | null;
  riskReasonCodes: readonly string[];
  /** Public ids of the decisive escalating rule (`atp.escalated` event details). */
  policyPublicId: string | null;
  ruleId: string | null;
  evaluationSeq: number;
  detectedAt: Date;
}

export interface EmailThreatEscalationResult {
  result: 'opened' | 'linked';
  incident: IncidentRow;
  severity: AtpSeverity;
}

/** The effective severity of an escalation (A5). */
export function escalationSeverity(
  requested: AtpSeverity | null,
  atpSeverity: AtpSeverity | null,
): AtpSeverity {
  return requested ?? atpSeverity ?? EMAIL_THREAT_DEFAULT_SEVERITY;
}

/** The risk reason codes an incident may carry (`INCIDENT_REASON_CODE_PATTERN`, ≤ 16, ≤ 64 chars). */
export function incidentReasonCodesOf(codes: readonly string[]): string[] {
  return [...new Set(codes)]
    .filter((c) => c.length <= 64 && INCIDENT_REASON_CODE_PATTERN.test(c))
    .slice(0, INCIDENT_MAX_REASON_CODES);
}

/** `atp.<verdict>` (a risk verdict) or `atp.escalated`. */
export function emailThreatTitleCode(riskVerdict: string | null): string {
  const code = riskVerdict !== null ? `atp.${riskVerdict}` : 'atp.escalated';
  return INCIDENT_REASON_CODE_PATTERN.test(code) && code.length <= 64 ? code : 'atp.escalated';
}

/**
 * Opens the message's `email_threat` incident (origin `policy`, created by the system) or, when
 * one is active, links the evaluation to it: a `message` link (idempotent), an `evidence_linked`
 * entry with the risk codes and the throttled `security.incident.updated.v1`, and the severity
 * raised only upward. Every execution adds the category event `atp.escalated` with the policy
 * public id, rule id and evaluation sequence. Idempotent per message through the one-active-
 * incident unique key (a concurrent open that loses the race links instead). Runs in the
 * caller's transaction: the incident, its events and outbox rows commit with the evaluation.
 */
export async function openOrLinkEmailThreatIncident(
  store: IncidentStore,
  tx: IncidentTx,
  input: EmailThreatEscalationInput,
): Promise<EmailThreatEscalationResult> {
  const severity = escalationSeverity(input.requestedSeverity, input.atpSeverity);
  const reasonCodes = incidentReasonCodesOf(input.riskReasonCodes);
  const subject = {
    type: EMAIL_THREAT_SUBJECT_TYPE,
    refId: input.message.id,
    refTime: input.message.receivedAt,
    publicId: input.message.publicId,
  };
  const event = {
    policyId: input.policyPublicId,
    ruleId: input.ruleId,
    evaluationSeq: input.evaluationSeq,
  };
  const active = await store.findActive(tx, input.organizationId, EMAIL_THREAT_INCIDENT_CATEGORY, {
    type: EMAIL_THREAT_SUBJECT_TYPE,
    refId: input.message.id,
  });
  if (active === null) {
    try {
      const incident = await store.open(tx, {
        organizationId: input.organizationId,
        category: EMAIL_THREAT_INCIDENT_CATEGORY,
        subject,
        origin: 'policy',
        severity,
        titleCode: emailThreatTitleCode(input.riskVerdict),
        reasonCodes,
        detectorVersion: EMAIL_THREAT_DETECTOR_VERSION,
        detectedAt: input.detectedAt,
        actor: SYSTEM_INCIDENT_ACTOR,
        details: { escalation: event },
      });
      await store.link(tx, {
        organizationId: input.organizationId,
        incidentId: incident.id,
        links: [{ type: 'message', refId: input.message.id, refTime: input.message.receivedAt }],
      });
      await store.recordEvent(tx, {
        organizationId: input.organizationId,
        incidentId: incident.id,
        eventType: EMAIL_THREAT_ESCALATED_EVENT,
        actor: SYSTEM_INCIDENT_ACTOR,
        details: { ...event, result: 'opened', severity },
      });
      return { result: 'opened', incident, severity };
    } catch (error) {
      if (!(error instanceof IncidentActiveConflictError)) throw error;
      // Lost a race with a concurrent evaluation of the same message: link instead.
    }
  }
  return linkExisting(store, tx, input, severity, reasonCodes, event);
}

async function linkExisting(
  store: IncidentStore,
  tx: IncidentTx,
  input: EmailThreatEscalationInput,
  severity: AtpSeverity,
  reasonCodes: string[],
  event: Record<string, unknown>,
): Promise<EmailThreatEscalationResult> {
  const found = await store.findActive(tx, input.organizationId, EMAIL_THREAT_INCIDENT_CATEGORY, {
    type: EMAIL_THREAT_SUBJECT_TYPE,
    refId: input.message.id,
  });
  if (found === null) throw new Error('email_threat incident vanished during escalation');
  let row = await store.lockForUpdate(tx, input.organizationId, found.id);
  if (row === null) throw new Error('email_threat incident not lockable');
  await store.link(tx, {
    organizationId: input.organizationId,
    incidentId: row.id,
    links: [{ type: 'message', refId: input.message.id, refTime: input.message.receivedAt }],
  });
  row = await store.recordEvidence(tx, row, {
    codes: reasonCodes,
    counts: { message: 1 },
  });
  // A system actor only raises the severity (D12): lower or equal is a no-op.
  const current = atpSeveritySchema.parse(row.severity);
  if (maxAtpSeverity(current, severity) !== current) {
    row = await store.setSeverity(tx, {
      organizationId: input.organizationId,
      incidentId: row.id,
      severity,
      actor: SYSTEM_INCIDENT_ACTOR,
      locked: row,
    });
  }
  await store.recordEvent(tx, {
    organizationId: input.organizationId,
    incidentId: row.id,
    eventType: EMAIL_THREAT_ESCALATED_EVENT,
    actor: SYSTEM_INCIDENT_ACTOR,
    details: { ...event, result: 'linked', severity },
  });
  return { result: 'linked', incident: row, severity };
}

/** The ATP severity of a risk level (re-exported for callers building the input). */
export const atpSeverityOfRiskLevel = atpSeverityOfLevel;
