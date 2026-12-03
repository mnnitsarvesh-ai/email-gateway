import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import { Prisma } from '@email-gateway/database';
import {
  ATP_SEVERITIES,
  type AtpSeverity,
  CAMPAIGN_STATUSES,
  type CampaignIndicatorKind,
  type CampaignStatus,
} from '@email-gateway/security-contracts';
import { tenantWhere, type TenantScope } from '../../../auth-contracts/tenant-scope';
import { assertEcho, InconsistentReadError } from '../../../http/listing/echo-check';

/** `threat_campaigns` columns of the summaries (no seed hash: it is a correlation key). */
const campaignSelect = {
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
} satisfies Prisma.ThreatCampaignSelect;

export type CampaignRow = Prisma.ThreatCampaignGetPayload<{ select: typeof campaignSelect }>;

export interface CampaignListFilters {
  statuses?: readonly CampaignStatus[] | undefined;
  severities?: readonly AtpSeverity[] | undefined;
  lastSeenAt?: { gte?: Date; gt?: Date; lte?: Date; lt?: Date } | undefined;
  /** Restrict to these campaign ids (the `messageId` filter); empty = nothing. */
  ids?: readonly bigint[] | undefined;
}

export interface TimeIdKey {
  at: Date;
  id: bigint;
}

export interface MemberRow {
  organizationId: bigint;
  campaignId: bigint;
  messageId: bigint;
  receivedAt: Date;
  isThreat: boolean;
  atpSeverity: AtpSeverity | null;
  riskScore: number | null;
  matchedKind: string;
  joinedAt: Date;
  campaignSeverity: AtpSeverity;
}

export interface IndicatorRow {
  id: bigint;
  organizationId: bigint;
  campaignId: bigint;
  kind: CampaignIndicatorKind;
  displayValue: string | null;
  verdict: 'clean' | 'suspicious' | 'malicious' | 'unknown' | null;
  messageCount: number;
  firstSeenAt: Date;
  lastSeenAt: Date;
}

/** Keyset position of the indicator list: `(message_count desc, id asc)`. */
export interface IndicatorKey {
  messageCount: number;
  id: bigint;
}

/** `campaign_members (organization_id, campaign_id, received_at, message_id)` (migration 52). */
export const CAMPAIGN_MEMBERS_INDEX =
  'campaign_members_organization_id_campaign_id_received_at_mes_idx';

/**
 * The replica reads of the campaign routes (step ATP-5 C11): every query starts with the scope's
 * organization (`tenantWhere` or `organization_id = ?` first), is echo-checked on the
 * organization (and the campaign), and pages by keyset on the migration 52 indexes:
 * `threat_campaigns (organization_id, last_seen_at, id)`, `campaign_members (organization_id,
 * campaign_id, received_at, message_id)`, `campaign_indicators (campaign_id, kind, value_hash)`
 * (at most CAMPAIGN_MAX_INDICATORS rows per campaign, sorted), `threat_campaign_events
 * (campaign_id, occurred_at, id)`. No write method.
 */
@Injectable()
export class CampaignsReadRepository {
  constructor(private readonly replica: PrismaReadService) {}

  private get db() {
    return this.replica.client;
  }

  async list(
    scope: TenantScope,
    input: { filters: CampaignListFilters; after?: TimeIdKey | undefined; take: number },
  ): Promise<CampaignRow[]> {
    const f = input.filters;
    if (f.ids !== undefined && f.ids.length === 0) return [];
    const after = input.after;
    const rows = await this.db.threatCampaign.findMany({
      where: {
        AND: [
          tenantWhere(scope, {
            ...(f.statuses && { status: { in: [...f.statuses] } }),
            ...(f.severities && { severity: { in: [...f.severities] } }),
            ...(f.lastSeenAt && { lastSeenAt: f.lastSeenAt }),
            ...(f.ids && { id: { in: [...f.ids] } }),
          }),
          after
            ? {
                OR: [
                  { lastSeenAt: { lt: after.at } },
                  { lastSeenAt: after.at, id: { lt: after.id } },
                ],
              }
            : {},
        ],
      },
      select: campaignSelect,
      orderBy: [{ lastSeenAt: 'desc' }, { id: 'desc' }],
      take: input.take,
    });
    assertEcho('campaigns.list', rows, { organizationId: scope.organizationId });
    return rows;
  }

  /** The scope's campaign by public id, or null (unknown or another organization's). */
  async get(scope: TenantScope, publicId: string): Promise<CampaignRow | null> {
    const row = await this.db.threatCampaign.findFirst({
      where: tenantWhere(scope, { publicId }),
      select: campaignSelect,
    });
    if (row) assertEcho('campaigns.get', [row], { organizationId: scope.organizationId, publicId });
    return row;
  }

  /** The campaigns a message of the scope belongs to (`messageId` filter), at most 50. */
  async campaignIdsOfMessage(scope: TenantScope, messagePublicId: string): Promise<bigint[]> {
    const identity = await this.db.messageIdentity.findFirst({
      where: tenantWhere(scope, { publicId: messagePublicId }),
      select: { id: true, receivedAt: true, organizationId: true },
    });
    if (!identity) return [];
    assertEcho('campaigns.message', [identity], { organizationId: scope.organizationId });
    const rows = await this.db.campaignMember.findMany({
      where: tenantWhere(scope, { messageId: identity.id, receivedAt: identity.receivedAt }),
      select: { campaignId: true, organizationId: true, messageId: true },
      take: 50,
    });
    assertEcho('campaigns.memberships', rows, {
      organizationId: scope.organizationId,
      messageId: identity.id,
    });
    return [...new Set(rows.map((r) => r.campaignId))];
  }

  /**
   * The incidents of the campaigns (subject type `campaign`): per campaign the active one, else
   * the latest. Public ids and statuses only.
   */
  async incidents(
    scope: TenantScope,
    campaignIds: readonly bigint[],
  ): Promise<Map<bigint, { id: string; status: string }>> {
    const out = new Map<bigint, { id: string; status: string; active: boolean; at: Date }>();
    if (campaignIds.length === 0) return new Map();
    const rows = await this.db.securityIncident.findMany({
      where: tenantWhere(scope, {
        category: 'email_threat' as const,
        subjectType: 'campaign' as const,
        subjectRefId: { in: [...campaignIds] },
      }),
      select: {
        organizationId: true,
        subjectRefId: true,
        publicId: true,
        status: true,
        detectedAt: true,
      },
      orderBy: { id: 'desc' },
      take: 500,
    });
    assertEcho('campaigns.incidents', rows, { organizationId: scope.organizationId });
    const ACTIVE = new Set(['open', 'investigating', 'confirmed', 'mitigated']);
    for (const r of rows) {
      const active = ACTIVE.has(r.status);
      const current = out.get(r.subjectRefId);
      if (
        !current ||
        (active && !current.active) ||
        (active === current.active && r.detectedAt > current.at)
      ) {
        out.set(r.subjectRefId, { id: r.publicId, status: r.status, active, at: r.detectedAt });
      }
    }
    return new Map([...out].map(([k, v]) => [k, { id: v.id, status: v.status }]));
  }

  /** Stored indicators per kind of one campaign. */
  async indicatorCounts(
    scope: TenantScope,
    campaignId: bigint,
  ): Promise<Map<CampaignIndicatorKind, number>> {
    const rows = await this.db.campaignIndicator.groupBy({
      by: ['kind'],
      where: tenantWhere(scope, { campaignId }),
      _count: { _all: true },
    });
    return new Map(rows.map((r) => [r.kind, r._count._all]));
  }

  /** Top flagged URL domains and sender domains of one campaign (display values). */
  async topDomains(
    scope: TenantScope,
    campaignId: bigint,
  ): Promise<{ kind: CampaignIndicatorKind; value: string; messageCount: number }[]> {
    const out: { kind: CampaignIndicatorKind; value: string; messageCount: number }[] = [];
    for (const kinds of [
      ['url_domain'],
      ['sender_domain', 'from_domain', 'reply_to_domain'],
    ] as CampaignIndicatorKind[][]) {
      const rows = await this.db.campaignIndicator.findMany({
        where: tenantWhere(scope, { campaignId, kind: { in: kinds } }),
        select: {
          organizationId: true,
          campaignId: true,
          kind: true,
          displayValue: true,
          messageCount: true,
        },
        orderBy: [{ messageCount: 'desc' }, { id: 'asc' }],
        take: 5,
      });
      assertEcho('campaigns.domains', rows, { organizationId: scope.organizationId, campaignId });
      for (const r of rows) {
        if (r.displayValue !== null) {
          out.push({ kind: r.kind, value: r.displayValue, messageCount: r.messageCount });
        }
      }
    }
    return out;
  }

  /** Threat members by ATP severity (the severity rule's base input). */
  async threatMemberSeverities(
    scope: TenantScope,
    campaignId: bigint,
  ): Promise<Record<AtpSeverity, number>> {
    const rows = await this.db.campaignMember.groupBy({
      by: ['atpSeverity'],
      where: tenantWhere(scope, { campaignId, isThreat: true }),
      _count: { _all: true },
    });
    const out = Object.fromEntries(ATP_SEVERITIES.map((s) => [s, 0])) as Record<
      AtpSeverity,
      number
    >;
    for (const r of rows) if (r.atpSeverity !== null) out[r.atpSeverity] += r._count._all;
    return out;
  }

  /** A page of members, newest first (keyset `(received_at, message_id)` desc). */
  async members(
    scope: TenantScope,
    input: { campaignId: bigint; after?: TimeIdKey | undefined; take: number },
  ): Promise<MemberRow[]> {
    const after = input.after;
    const rows = await this.db.campaignMember.findMany({
      where: {
        AND: [
          tenantWhere(scope, { campaignId: input.campaignId }),
          after
            ? {
                OR: [
                  { receivedAt: { lt: after.at } },
                  { receivedAt: after.at, messageId: { lt: after.id } },
                ],
              }
            : {},
        ],
      },
      select: {
        organizationId: true,
        campaignId: true,
        messageId: true,
        receivedAt: true,
        isThreat: true,
        atpSeverity: true,
        riskScore: true,
        matchedKind: true,
        joinedAt: true,
        campaignSeverity: true,
      },
      orderBy: [{ receivedAt: 'desc' }, { messageId: 'desc' }],
      take: input.take,
    });
    assertEcho('campaigns.members', rows, {
      organizationId: scope.organizationId,
      campaignId: input.campaignId,
    });
    return rows;
  }

  /** A page of indicators (keyset `(message_count desc, id asc)`), optionally of some kinds. */
  async indicators(
    scope: TenantScope,
    input: {
      campaignId: bigint;
      kinds?: readonly CampaignIndicatorKind[] | undefined;
      after?: IndicatorKey | undefined;
      take: number;
    },
  ): Promise<IndicatorRow[]> {
    const after = input.after;
    const rows = await this.db.campaignIndicator.findMany({
      where: {
        AND: [
          tenantWhere(scope, {
            campaignId: input.campaignId,
            ...(input.kinds && { kind: { in: [...input.kinds] } }),
          }),
          after
            ? {
                OR: [
                  { messageCount: { lt: after.messageCount } },
                  { messageCount: after.messageCount, id: { gt: after.id } },
                ],
              }
            : {},
        ],
      },
      select: {
        id: true,
        organizationId: true,
        campaignId: true,
        kind: true,
        displayValue: true,
        verdict: true,
        messageCount: true,
        firstSeenAt: true,
        lastSeenAt: true,
      },
      orderBy: [{ messageCount: 'desc' }, { id: 'asc' }],
      take: input.take,
    });
    assertEcho('campaigns.indicators', rows, {
      organizationId: scope.organizationId,
      campaignId: input.campaignId,
    });
    return rows;
  }

  /** The newest timeline events (≤ `take`). */
  async events(scope: TenantScope, campaignId: bigint, take: number) {
    const rows = await this.db.threatCampaignEvent.findMany({
      where: tenantWhere(scope, { campaignId }),
      select: {
        organizationId: true,
        campaignId: true,
        eventType: true,
        occurredAt: true,
        data: true,
      },
      orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
      take,
    });
    assertEcho('campaigns.events', rows, { organizationId: scope.organizationId, campaignId });
    return rows;
  }

  /**
   * Member counts per hour or day of `received_at` (UTC), oldest first, at most `take` buckets;
   * organization first on the members index.
   */
  async buckets(
    scope: TenantScope,
    campaignId: bigint,
    bucket: 'hour' | 'day',
    take: number,
  ): Promise<{ at: Date; members: number }[]> {
    const format = bucket === 'hour' ? '%Y-%m-%d %H:00:00' : '%Y-%m-%d 00:00:00';
    const raw = await this.db.$queryRaw<
      { organization_id: unknown; bucket_at: unknown; n: unknown }[]
    >(Prisma.sql`SELECT c.organization_id, DATE_FORMAT(c.received_at, ${format}) AS bucket_at,
        COUNT(*) AS n
      FROM campaign_members c ${Prisma.raw(`FORCE INDEX (${CAMPAIGN_MEMBERS_INDEX})`)}
      WHERE c.organization_id = ${scope.organizationId} AND c.campaign_id = ${campaignId}
      GROUP BY c.organization_id, bucket_at
      ORDER BY bucket_at
      LIMIT ${take}`);
    return raw.map((r) => {
      if (BigInt(String(r.organization_id)) !== scope.organizationId) {
        throw new InconsistentReadError('campaigns.buckets');
      }
      const at = new Date(`${String(r.bucket_at).replace(' ', 'T')}Z`);
      const n = Number(String(r.n));
      if (Number.isNaN(at.getTime()) || !Number.isSafeInteger(n)) {
        throw new InconsistentReadError('campaigns.buckets');
      }
      return { at, members: n };
    });
  }
}

/** Narrows a stored status (the ENUM) for the views. */
export const campaignStatusOf = (value: string): CampaignStatus =>
  (CAMPAIGN_STATUSES as readonly string[]).includes(value) ? (value as CampaignStatus) : 'active';
