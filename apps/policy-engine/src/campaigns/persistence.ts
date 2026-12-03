import { uuidv7 } from '@email-gateway/common';
import { Prisma } from '@email-gateway/database';
import {
  EventTypes,
  type MailCampaignDetectedV1,
  mailCampaignDetectedV1,
  type MailCampaignUpdatedV1,
  mailCampaignUpdatedV1,
} from '@email-gateway/event-contracts';
import {
  type AtpSeverity,
  atpSeveritySchema,
  CAMPAIGN_CORRELATOR_VERSION,
  type CampaignEventType,
  campaignMilestoneCrossed,
  campaignSeverity,
  type CampaignStrongKeyKind,
  type CampaignUpdateChange,
  maxAtpSeverity,
} from '@email-gateway/security-contracts';
import {
  type CampaignIncidentMinSeverity,
  type IncidentStore,
  openOrLinkCampaignIncident,
} from '@email-gateway/security-incidents';
import {
  type IndicatorKey,
  indicatorKeys,
  isMalicious,
  isThreat,
  memberAtpSeverity,
  type MessageFacts,
  worseVerdict,
} from './keys';

type Tx = Prisma.TransactionClient;

const UINT32_MAX = 4_294_967_295;
const UINT16_MAX = 65_535;

export type PersistDecision =
  | { action: 'seed'; kind: CampaignStrongKeyKind; hash: string }
  | { action: 'join'; campaignId: bigint; matchedKind: CampaignStrongKeyKind };

export interface PersistInput {
  organizationId: bigint;
  decision: PersistDecision;
  /** The correlated message (round facts). */
  message: MessageFacts;
  /** Seed only: the window members' facts (the message excluded). */
  backfill: readonly MessageFacts[];
  tenantDomains: readonly string[];
  now: Date;
  correlationId: string;
}

export interface PersistResult {
  /** `stale`: the joined campaign no longer exists (purged); nothing was written. */
  status: 'stale' | 'committed';
  campaignId: bigint | null;
  campaignPublicId: string | null;
  created: boolean;
  /** Members inserted by this correlation (their strong keys map to the campaign afterwards). */
  inserted: readonly MessageFacts[];
  severity: AtpSeverity | null;
  incident: 'opened' | 'linked' | 'unchanged' | 'skipped' | null;
}

export interface CampaignPersistenceOptions {
  incidents: IncidentStore;
  /** CAMPAIGN_MAX_INDICATORS. */
  maxIndicators: number;
  /** CAMPAIGN_INCIDENT_MIN_SEVERITY. */
  incidentMinSeverity: CampaignIncidentMinSeverity;
}

interface CampaignRow {
  id: bigint;
  publicId: string;
  organizationId: bigint;
  status: 'active' | 'dormant';
  severity: string;
  seedKind: CampaignStrongKeyKind;
  memberCount: number;
  threatMemberCount: number;
  maliciousMemberCount: number;
  recipientTotal: number;
  indicatorCount: number;
  firstSeenAt: Date;
  lastSeenAt: Date;
  detectedAt: Date;
}

const memberId = (m: { messageId: bigint; receivedAt: Date }): string =>
  `${m.messageId.toString()}@${m.receivedAt.getTime()}`;

const minDate = (a: Date, b: Date): Date => (b.getTime() < a.getTime() ? b : a);
const maxDate = (a: Date, b: Date): Date => (b.getTime() > a.getTime() ? b : a);

/**
 * The correlation writer transaction (step ATP-5 C4 step 5, C5–C7;
 * docs/plan/steps/45-atp-campaign-correlation.md), run inside the consumer's ledger transaction
 * under the organization's Redis lock:
 *
 * 1. insert-or-load the campaign (seed: unique `(organization_id, seed_kind, seed_hash)`, public
 *    id UUIDv7) and lock it `FOR UPDATE` (join: a missing campaign is `stale`);
 * 2. insert the members that are not members yet (immutable snapshots incl. the campaign severity
 *    after this correlation), counters increased by inserted rows only;
 * 3. upsert the indicators of the inserted members (strong and weak keys, ≤ CAMPAIGN_MAX_INDICATORS);
 * 4. severity `campaign-severity/1`, never decreasing; `last_seen_at`; a dormant campaign is
 *    reactivated by a new member;
 * 5. timeline events and the outbox events `mail.campaign.detected.v1` / `.updated.v1`;
 * 6. the incident hand-off (`openOrLinkCampaignIncident`).
 *
 * A redelivered event (the ledger already absorbs it) or a rescan of an existing member inserts
 * nothing and may only raise the severity. Content-free throughout.
 */
export class CampaignPersistence {
  constructor(private readonly options: CampaignPersistenceOptions) {}

  async persist(tx: Tx, input: PersistInput): Promise<PersistResult> {
    const { organizationId, decision, message, now } = input;
    let created = false;
    let campaignId: bigint;
    if (decision.action === 'seed') {
      const found = await this.campaignId(tx, organizationId, decision.kind, decision.hash);
      if (found !== null) campaignId = found;
      else {
        try {
          const row = await tx.threatCampaign.create({
            data: {
              organizationId,
              severity: 'low',
              seedKind: decision.kind,
              seedHash: decision.hash,
              firstSeenAt: message.receivedAt,
              lastSeenAt: message.receivedAt,
              detectedAt: now,
              severityChangedAt: now,
              correlatorVersion: CAMPAIGN_CORRELATOR_VERSION,
            },
            select: { id: true },
          });
          campaignId = row.id;
          created = true;
        } catch (error) {
          if (!(error instanceof Prisma.PrismaClientKnownRequestError) || error.code !== 'P2002') {
            throw error;
          }
          const again = await this.campaignId(tx, organizationId, decision.kind, decision.hash);
          if (again === null) throw error;
          campaignId = again;
        }
      }
    } else {
      campaignId = decision.campaignId;
    }
    const campaign = await this.lock(tx, organizationId, campaignId);
    if (campaign === null) {
      return {
        status: 'stale',
        campaignId: null,
        campaignPublicId: null,
        created: false,
        inserted: [],
        severity: null,
        incident: null,
      };
    }

    // 2. Members not yet in the campaign.
    const byId = new Map<string, MessageFacts>();
    for (const m of [message, ...(decision.action === 'seed' ? input.backfill : [])]) {
      byId.set(memberId(m), m);
    }
    const candidates = [...byId.values()];
    const existing = await tx.campaignMember.findMany({
      where: {
        campaignId: campaign.id,
        organizationId,
        messageId: { in: candidates.map((c) => c.messageId) },
      },
      select: { messageId: true, receivedAt: true },
    });
    const existingIds = new Set(existing.map(memberId));
    const fresh = candidates.filter((c) => !existingIds.has(memberId(c)));

    // 4. Severity (C5): stored severity is the floor; candidates (fresh members and a rescanned
    // existing member) contribute their current facts.
    const stored = atpSeveritySchema.parse(campaign.severity);
    const threatSeverities = candidates
      .filter(isThreat)
      .map(memberAtpSeverity)
      .filter((s): s is AtpSeverity => s !== null);
    const maxMember =
      threatSeverities.length > 0 ? threatSeverities.reduce((a, b) => maxAtpSeverity(a, b)) : null;
    const freshMalicious = fresh.filter(isMalicious).length;
    const maliciousTotal = Math.min(UINT32_MAX, campaign.maliciousMemberCount + freshMalicious);
    const memberCount = Math.min(UINT32_MAX, campaign.memberCount + fresh.length);
    const threatCount = Math.min(
      UINT32_MAX,
      campaign.threatMemberCount + fresh.filter(isThreat).length,
    );
    const recipientTotal = Math.min(
      UINT32_MAX,
      campaign.recipientTotal + fresh.reduce((n, m) => n + m.recipientCount, 0),
    );
    const computed = campaignSeverity({
      maxMemberSeverity: maxMember,
      maliciousMembers: Math.max(maliciousTotal, candidates.some(isMalicious) ? 1 : 0),
      memberCount,
      recipientTotal,
    });
    const severity = maxAtpSeverity(stored, computed);
    const raised = !created && severity !== stored;
    const reactivated = !created && campaign.status === 'dormant' && fresh.length > 0;

    if (fresh.length === 0 && !raised && !created) {
      return {
        status: 'committed',
        campaignId: campaign.id,
        campaignPublicId: campaign.publicId,
        created,
        inserted: [],
        severity,
        incident: null,
      };
    }

    if (fresh.length > 0) {
      const matchedKind = decision.action === 'seed' ? 'seed' : decision.matchedKind;
      await tx.campaignMember.createMany({
        data: fresh.map((m) => ({
          receivedAt: m.receivedAt,
          organizationId,
          campaignId: campaign.id,
          messageId: m.messageId,
          lifecycleRound: m.lifecycleRound,
          joinedAt: now,
          matchedKind,
          isThreat: isThreat(m),
          atpSeverity: memberAtpSeverity(m),
          riskScore: m.risk ? Math.min(UINT16_MAX, m.risk.score) : null,
          scanVerdict: (m.scanVerdict ?? 'unknown').slice(0, 16),
          recipientCount: Math.min(UINT16_MAX, m.recipientCount),
          campaignSeverity: severity,
        })),
        skipDuplicates: true,
      });
    }

    // 3. Indicators of the inserted members.
    const indicatorCount = await this.upsertIndicators(
      tx,
      campaign,
      fresh,
      input.tenantDomains,
      now,
    );

    // 4. The campaign row.
    let firstSeenAt = campaign.firstSeenAt;
    let lastSeenAt = campaign.lastSeenAt;
    for (const m of fresh) {
      firstSeenAt = minDate(firstSeenAt, m.receivedAt);
      lastSeenAt = maxDate(lastSeenAt, m.receivedAt);
    }
    await tx.threatCampaign.update({
      where: { id: campaign.id },
      data: {
        memberCount,
        threatMemberCount: threatCount,
        maliciousMemberCount: maliciousTotal,
        recipientTotal,
        indicatorCount,
        severity,
        ...(raised || created ? { severityChangedAt: now } : {}),
        firstSeenAt,
        lastSeenAt,
        ...(reactivated ? { status: 'active', dormantAt: null } : {}),
        rowVersion: { increment: 1 },
      },
    });
    const view = {
      ...campaign,
      status: 'active' as const,
      severity,
      memberCount,
      threatMemberCount: threatCount,
      recipientTotal,
      firstSeenAt,
      lastSeenAt,
    };

    // 5. Timeline and outbox (one event per change; milestones bounded by C6).
    if (created) {
      await this.event(tx, view, 'detected', now, { memberCount, severity });
      await this.outbox(tx, view, input.correlationId, now, null);
    } else {
      if (raised) {
        await this.event(tx, view, 'severity_raised', now, { from: stored, to: severity });
        await this.outbox(tx, view, input.correlationId, now, {
          change: 'severity_raised',
          previousSeverity: stored,
        });
      }
      if (reactivated) {
        await this.event(tx, view, 'reactivated', now, { memberCount });
        await this.outbox(tx, view, input.correlationId, now, {
          change: 'reactivated',
          previousSeverity: null,
        });
      }
      const milestone = campaignMilestoneCrossed(campaign.memberCount, memberCount);
      if (milestone !== null) {
        await this.event(tx, view, 'member_milestone', now, { milestone, memberCount });
        await this.outbox(tx, view, input.correlationId, now, {
          change: 'member_milestone',
          previousSeverity: null,
        });
      }
    }

    // 6. Incident hand-off (C7).
    const handoff = await openOrLinkCampaignIncident(tx, this.options.incidents, {
      organizationId,
      campaign: {
        id: campaign.id,
        publicId: campaign.publicId,
        severity,
        seedKind: campaign.seedKind,
        memberCount,
      },
      newMembers: fresh.map((m) => ({ messageId: m.messageId, receivedAt: m.receivedAt })),
      minSeverity: this.options.incidentMinSeverity,
      detectedAt: now,
    });
    if (handoff.result === 'opened' || handoff.result === 'linked') {
      await this.event(
        tx,
        view,
        handoff.result === 'opened' ? 'incident_opened' : 'incident_linked',
        now,
        { incidentId: handoff.incident!.publicId, added: handoff.added },
      );
    }
    return {
      status: 'committed',
      campaignId: campaign.id,
      campaignPublicId: campaign.publicId,
      created,
      inserted: fresh,
      severity,
      incident: handoff.result,
    };
  }

  private async campaignId(
    tx: Tx,
    organizationId: bigint,
    kind: CampaignStrongKeyKind,
    hash: string,
  ): Promise<bigint | null> {
    const row = await tx.threatCampaign.findUnique({
      where: {
        organizationId_seedKind_seedHash: { organizationId, seedKind: kind, seedHash: hash },
      },
      select: { id: true },
    });
    return row?.id ?? null;
  }

  private async lock(tx: Tx, organizationId: bigint, id: bigint): Promise<CampaignRow | null> {
    const locked = await tx.$queryRaw<{ id: bigint }[]>`
      SELECT id FROM threat_campaigns WHERE id = ${id} AND organization_id = ${organizationId}
      FOR UPDATE`;
    if (locked.length === 0) return null;
    const row = await tx.threatCampaign.findFirst({
      where: { id, organizationId },
      select: {
        id: true,
        publicId: true,
        organizationId: true,
        status: true,
        severity: true,
        seedKind: true,
        memberCount: true,
        threatMemberCount: true,
        maliciousMemberCount: true,
        recipientTotal: true,
        indicatorCount: true,
        firstSeenAt: true,
        lastSeenAt: true,
        detectedAt: true,
      },
    });
    return row;
  }

  /** Upserts the indicators of `members`; returns the campaign's indicator count. */
  private async upsertIndicators(
    tx: Tx,
    campaign: CampaignRow,
    members: readonly MessageFacts[],
    tenantDomains: readonly string[],
    now: Date,
  ): Promise<number> {
    if (members.length === 0) return campaign.indicatorCount;
    interface Agg extends IndicatorKey {
      messages: number;
      first: Date;
      last: Date;
    }
    const agg = new Map<string, Agg>();
    for (const m of members) {
      for (const key of indicatorKeys(m, tenantDomains)) {
        const id = `${key.kind}|${key.hash}`;
        const current = agg.get(id);
        if (current) {
          current.messages += 1;
          current.first = minDate(current.first, m.receivedAt);
          current.last = maxDate(current.last, m.receivedAt);
          current.verdict = worseVerdict(current.verdict, key.verdict);
        } else {
          agg.set(id, { ...key, messages: 1, first: m.receivedAt, last: m.receivedAt });
        }
      }
    }
    if (agg.size === 0) return campaign.indicatorCount;
    const hashes = [...new Set([...agg.values()].map((a) => a.hash))];
    const existing = await tx.campaignIndicator.findMany({
      where: {
        campaignId: campaign.id,
        organizationId: campaign.organizationId,
        valueHash: { in: hashes },
      },
      select: { id: true, kind: true, valueHash: true, verdict: true },
    });
    const existingById = new Map(existing.map((e) => [`${e.kind}|${e.valueHash}`, e]));
    const fresh: Agg[] = [];
    for (const [id, a] of agg) {
      const row = existingById.get(id);
      if (!row) {
        fresh.push(a);
        continue;
      }
      const verdict = worseVerdict(row.verdict, a.verdict);
      await tx.$executeRaw`
        UPDATE campaign_indicators
        SET message_count = LEAST(message_count + ${a.messages}, ${UINT32_MAX}),
            first_seen_at = LEAST(first_seen_at, ${a.first}),
            last_seen_at = GREATEST(last_seen_at, ${a.last}),
            verdict = ${verdict},
            updated_at = ${now}
        WHERE id = ${row.id} AND campaign_id = ${campaign.id}`;
    }
    const room = Math.max(0, this.options.maxIndicators - campaign.indicatorCount);
    const take = fresh.slice(0, room);
    if (take.length === 0) return campaign.indicatorCount;
    const created = await tx.campaignIndicator.createMany({
      data: take.map((a) => ({
        campaignId: campaign.id,
        organizationId: campaign.organizationId,
        kind: a.kind,
        valueHash: a.hash,
        displayValue: a.displayValue?.slice(0, 512) ?? null,
        verdict: a.verdict,
        messageCount: a.messages,
        firstSeenAt: a.first,
        lastSeenAt: a.last,
      })),
      skipDuplicates: true,
    });
    return Math.min(UINT16_MAX, campaign.indicatorCount + created.count);
  }

  private async event(
    tx: Tx,
    campaign: Pick<CampaignRow, 'id' | 'organizationId'>,
    eventType: CampaignEventType,
    at: Date,
    data: Record<string, string | number | null>,
  ): Promise<void> {
    await tx.threatCampaignEvent.create({
      data: {
        campaignId: campaign.id,
        organizationId: campaign.organizationId,
        eventType,
        occurredAt: at,
        data,
      },
      select: { id: true },
    });
  }

  /** `mail.campaign.detected.v1` (change null) or `mail.campaign.updated.v1`, strict payloads. */
  private async outbox(
    tx: Tx,
    campaign: CampaignRow & { severity: AtpSeverity },
    correlationId: string,
    at: Date,
    change: { change: CampaignUpdateChange; previousSeverity: AtpSeverity | null } | null,
  ): Promise<void> {
    const base: MailCampaignDetectedV1 = {
      campaignId: campaign.publicId,
      severity: campaign.severity,
      status: campaign.status,
      seedKind: campaign.seedKind,
      memberCount: campaign.memberCount,
      threatMemberCount: campaign.threatMemberCount,
      recipientTotal: campaign.recipientTotal,
      firstSeenAt: campaign.firstSeenAt.toISOString(),
      lastSeenAt: campaign.lastSeenAt.toISOString(),
      detectedAt: campaign.detectedAt.toISOString(),
      correlatorVersion: 'campaign-correlator/1',
    };
    const [eventType, payload] =
      change === null
        ? [EventTypes.CampaignDetected, mailCampaignDetectedV1.parse(base)]
        : [
            EventTypes.CampaignUpdated,
            mailCampaignUpdatedV1.parse({ ...base, ...change } satisfies MailCampaignUpdatedV1),
          ];
    await tx.messageOutbox.create({
      data: {
        eventId: uuidv7(at.getTime()),
        organizationId: campaign.organizationId,
        eventType,
        aggregateType: 'campaign',
        aggregateId: campaign.id.toString(),
        correlationId,
        payload,
      },
      select: { id: true },
    });
  }
}
