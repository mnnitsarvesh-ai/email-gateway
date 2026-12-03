/**
 * Campaign incident hand-off (step ATP-5 C7, docs/plan/steps/45-atp-campaign-correlation.md;
 * ADR-0117 §4, extends ADR-0116): one active `email_threat` incident per tenant campaign (subject
 * type `campaign`), opened by the policy-engine campaign correlator in its correlation transaction
 * once the campaign severity reaches `CAMPAIGN_INCIDENT_MIN_SEVERITY` — linked on opening to the
 * campaign's existing members (newest first, so a campaign seeded below the threshold and raised
 * later carries its seed messages) — then linked to the newly correlated member messages (link
 * type `message`, the store's 500-link cap) with the severity raised only upward.
 *
 * Content rule: ids, public ids, enums, counts and codes only (never an indicator value, subject,
 * address or URL).
 */
import {
  type AtpSeverity,
  atpSeverityRank,
  atpSeveritySchema,
  CAMPAIGN_CORRELATOR_VERSION,
  type CampaignStrongKeyKind,
  maxAtpSeverity,
} from '@email-gateway/security-contracts';
import { EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE, EMAIL_THREAT_INCIDENT_CATEGORY } from './email-threat';
import { IncidentActiveConflictError } from './errors';
import type { IncidentTx } from './registry';
import type { IncidentRow } from './rows';
import type { IncidentStore } from './store';
import {
  INCIDENT_LINK_CAPS,
  INCIDENT_REASON_CODE_PATTERN,
  SYSTEM_INCIDENT_ACTOR,
} from './vocabulary';

/** `title_code` of a campaign incident. */
export const CAMPAIGN_INCIDENT_TITLE_CODE = 'atp.campaign';
/** Category timeline event of every hand-off that opened, linked or raised. */
export const CAMPAIGN_INCIDENT_LINKED_EVENT = 'atp.campaign_linked';
/** `CAMPAIGN_INCIDENT_MIN_SEVERITY` values (`off` disables the hand-off). */
export const CAMPAIGN_INCIDENT_MIN_SEVERITIES = [
  'off',
  'low',
  'medium',
  'high',
  'critical',
] as const;
export type CampaignIncidentMinSeverity = (typeof CAMPAIGN_INCIDENT_MIN_SEVERITIES)[number];

export interface CampaignIncidentInput {
  organizationId: bigint;
  campaign: {
    id: bigint;
    publicId: string;
    /** The campaign severity after this correlation (`campaign-severity/1`, never decreasing). */
    severity: AtpSeverity;
    seedKind: CampaignStrongKeyKind;
    memberCount: number;
  };
  /** Member messages inserted by this correlation (already-linked or duplicate ones are ignored). */
  newMembers: readonly { messageId: bigint; receivedAt: Date }[];
  /** `CAMPAIGN_INCIDENT_MIN_SEVERITY`. */
  minSeverity: CampaignIncidentMinSeverity;
  detectedAt: Date;
}

export interface CampaignIncidentResult {
  /**
   * `skipped`: below the threshold (or `off`) and no active incident; `opened`; `linked`: new
   * members linked and/or severity raised; `unchanged`: an active incident, nothing new (replay).
   */
  result: 'skipped' | 'opened' | 'linked' | 'unchanged';
  incident: IncidentRow | null;
  /** Message links inserted by this call. */
  added: number;
}

/** `campaign.seed.<kind>` (matches `INCIDENT_REASON_CODE_PATTERN`). */
export function campaignSeedReasonCode(kind: CampaignStrongKeyKind): string {
  const code = `campaign.seed.${kind}`;
  if (!INCIDENT_REASON_CODE_PATTERN.test(code)) throw new Error('malformed campaign seed code');
  return code;
}

/** Whether `severity` reaches the configured minimum (`off` never does). */
export function campaignIncidentDue(
  severity: AtpSeverity,
  minSeverity: CampaignIncidentMinSeverity,
): boolean {
  if (minSeverity === 'off') return false;
  return atpSeverityRank(severity) >= atpSeverityRank(minSeverity);
}

/**
 * Opens the campaign's `email_threat` incident (origin `detection`, `detector_version`
 * `campaign-correlator/1`, title `atp.campaign`, reason code `campaign.seed.<kind>`) when the
 * campaign severity reaches `minSeverity`, or links the new member messages to the active one and
 * raises its severity only upward. An active incident is always kept up to date, whatever the
 * threshold (it may have been opened by an analyst). Idempotent: the one-active-incident unique
 * key, duplicate-free links and no event when nothing changed. Runs in the caller's transaction
 * after the campaign row was locked `FOR UPDATE` (lock order campaign → incident).
 */
export async function openOrLinkCampaignIncident(
  tx: IncidentTx,
  store: IncidentStore,
  input: CampaignIncidentInput,
): Promise<CampaignIncidentResult> {
  const subjectRef = { type: EMAIL_THREAT_CAMPAIGN_SUBJECT_TYPE, refId: input.campaign.id };
  const links = input.newMembers.map((m) => ({
    type: 'message' as const,
    refId: m.messageId,
    refTime: m.receivedAt,
  }));
  const reasonCode = campaignSeedReasonCode(input.campaign.seedKind);
  const active = await store.findActive(
    tx,
    input.organizationId,
    EMAIL_THREAT_INCIDENT_CATEGORY,
    subjectRef,
  );
  if (active === null) {
    if (!campaignIncidentDue(input.campaign.severity, input.minSeverity)) {
      return { result: 'skipped', incident: null, added: 0 };
    }
    try {
      const incident = await store.open(tx, {
        organizationId: input.organizationId,
        category: EMAIL_THREAT_INCIDENT_CATEGORY,
        subject: { ...subjectRef, refTime: null, publicId: input.campaign.publicId },
        origin: 'detection',
        severity: input.campaign.severity,
        titleCode: CAMPAIGN_INCIDENT_TITLE_CODE,
        reasonCodes: [reasonCode],
        detectorVersion: CAMPAIGN_CORRELATOR_VERSION,
        detectedAt: input.detectedAt,
        actor: SYSTEM_INCIDENT_ACTOR,
        details: { campaign: { memberCount: input.campaign.memberCount } },
      });
      // Every member so far (newest first, up to the message link cap), not only this
      // correlation's: the campaign may have been seeded below the threshold and raised later.
      const members = await tx.campaignMember.findMany({
        where: { organizationId: input.organizationId, campaignId: input.campaign.id },
        select: { messageId: true, receivedAt: true },
        orderBy: [{ receivedAt: 'desc' }, { messageId: 'desc' }],
        take: INCIDENT_LINK_CAPS.message,
      });
      const linked = await store.link(tx, {
        organizationId: input.organizationId,
        incidentId: incident.id,
        links: [
          ...links,
          ...members.map((m) => ({
            type: 'message' as const,
            refId: m.messageId,
            refTime: m.receivedAt,
          })),
        ],
      });
      await store.recordEvent(tx, {
        organizationId: input.organizationId,
        incidentId: incident.id,
        eventType: CAMPAIGN_INCIDENT_LINKED_EVENT,
        actor: SYSTEM_INCIDENT_ACTOR,
        details: { added: linked.linked.message, memberCount: input.campaign.memberCount },
      });
      return { result: 'opened', incident, added: linked.linked.message };
    } catch (error) {
      if (!(error instanceof IncidentActiveConflictError)) throw error;
      // A concurrent open of the same campaign won: link instead.
    }
  }

  const found =
    active ??
    (await store.findActive(tx, input.organizationId, EMAIL_THREAT_INCIDENT_CATEGORY, subjectRef));
  if (found === null) throw new Error('campaign incident vanished during the hand-off');
  let row = await store.lockForUpdate(tx, input.organizationId, found.id);
  if (row === null) throw new Error('campaign incident not lockable');
  const linked = await store.link(tx, {
    organizationId: input.organizationId,
    incidentId: row.id,
    links,
  });
  const added = linked.linked.message;
  if (added > 0) {
    row = await store.recordEvidence(tx, row, {
      codes: [reasonCode],
      counts: { message: added },
    });
  }
  const current = atpSeveritySchema.parse(row.severity);
  const raised = maxAtpSeverity(current, input.campaign.severity) !== current;
  if (raised) {
    row = await store.setSeverity(tx, {
      organizationId: input.organizationId,
      incidentId: row.id,
      severity: input.campaign.severity,
      actor: SYSTEM_INCIDENT_ACTOR,
      locked: row,
    });
  }
  if (added === 0 && !raised) return { result: 'unchanged', incident: row, added: 0 };
  await store.recordEvent(tx, {
    organizationId: input.organizationId,
    incidentId: row.id,
    eventType: CAMPAIGN_INCIDENT_LINKED_EVENT,
    actor: SYSTEM_INCIDENT_ACTOR,
    details: { added, memberCount: input.campaign.memberCount },
  });
  return { result: 'linked', incident: row, added };
}
