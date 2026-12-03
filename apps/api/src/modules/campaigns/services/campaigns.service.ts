import { BadRequestException, Injectable } from '@nestjs/common';
import {
  ATP_SEVERITIES,
  CAMPAIGN_EVENT_TYPES,
  CAMPAIGN_INDICATOR_KINDS,
  CAMPAIGN_MEMBER_MATCH_KINDS,
  CAMPAIGN_SEVERITY_VERSION,
  type CampaignMemberMatchKind,
  SECURITY_INCIDENT_STATUSES,
  type SecurityIncidentStatus,
} from '@email-gateway/security-contracts';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { CursorCodec } from '../../../http/cursor/cursor-codec';
import { decideKeysetPage } from '../../../http/listing/scan-budget';
import {
  decimalKey,
  decodeListCursor,
  encodeListCursor,
  intKey,
  listBinding,
  timeIdKeyOf,
  timeIdKeys,
} from '../../messages/domain/v1-list';
import { MessageDataRepository } from '../../messages/repositories/message-data.repository';
import { toMessageItem } from '../../messages/services/message-data.service';
import {
  type CampaignDetailView,
  CampaignIdSchema,
  type CampaignIndicatorPage,
  type CampaignIndicatorsQuery,
  type CampaignListQuery,
  type CampaignMemberPage,
  type CampaignMembersQuery,
  type CampaignPage,
  type CampaignSummaryView,
  type CampaignTimelineView,
} from '../dto/campaigns.schemas';
import { campaignNotFound } from '../campaigns.errors';
import {
  type CampaignRow,
  campaignStatusOf,
  CampaignsReadRepository,
} from '../repositories/campaigns-read.repository';

/** Cursor resources of the campaign lists (ADR-0051). */
export const CAMPAIGN_CURSOR_RESOURCES = {
  campaigns: 'threat_campaigns',
  members: 'threat_campaign_members',
  indicators: 'threat_campaign_indicators',
} as const;

/** The incident of a campaign is shown only to holders of the incident read permission. */
export const INCIDENT_READ = 'threat_incidents:read';
/** Hourly buckets up to this span; daily above (C11). */
const HOURLY_SPAN_MS = 14 * 86_400_000;
const MAX_BUCKETS = 400;
const MAX_EVENTS = 200;
const MAX_MESSAGE_COUNT = 4_294_967_295;

export function parseCampaignId(raw: unknown): string {
  const parsed = CampaignIdSchema.safeParse(raw);
  if (!parsed.success) throw new BadRequestException(['campaignId: must be a UUID']);
  return parsed.data.toLowerCase();
}

const severityOf = (value: string) =>
  (ATP_SEVERITIES as readonly string[]).includes(value)
    ? (value as (typeof ATP_SEVERITIES)[number])
    : 'low';

/**
 * The tenant campaign routes (step ATP-5 C11, docs/plan/steps/45-atp-campaign-correlation.md;
 * ADR-0117): replica reads of the caller's organization only — a campaign id of another
 * organization answers `404 campaign_not_found` exactly like an unknown one. Members are shown
 * in the explorer's message summary shape and masking (subject withheld; the route also requires
 * `message:read`); indicators carry their stored display values; the incident link only for
 * holders of `threat_incidents:read`. Not audited (metadata reads, like the incident detail).
 */
@Injectable()
export class CampaignsService {
  constructor(
    private readonly reads: CampaignsReadRepository,
    private readonly messages: MessageDataRepository,
    private readonly codec: CursorCodec,
  ) {}

  private async summaries(
    principal: Principal,
    scope: TenantScope,
    rows: readonly CampaignRow[],
  ): Promise<CampaignSummaryView[]> {
    const incidents = principal.permissions.has(INCIDENT_READ)
      ? await this.reads.incidents(
          scope,
          rows.map((r) => r.id),
        )
      : new Map<bigint, { id: string; status: string }>();
    return rows.map((r) => {
      const incident = incidents.get(r.id);
      return {
        id: r.publicId,
        status: campaignStatusOf(r.status),
        severity: severityOf(r.severity),
        seedKind: r.seedKind,
        memberCount: r.memberCount,
        threatMemberCount: r.threatMemberCount,
        maliciousMemberCount: r.maliciousMemberCount,
        recipientTotal: r.recipientTotal,
        indicatorCount: r.indicatorCount,
        firstSeenAt: r.firstSeenAt.toISOString(),
        lastSeenAt: r.lastSeenAt.toISOString(),
        detectedAt: r.detectedAt.toISOString(),
        incident:
          incident && (SECURITY_INCIDENT_STATUSES as readonly string[]).includes(incident.status)
            ? { id: incident.id, status: incident.status as SecurityIncidentStatus }
            : null,
      };
    });
  }

  /** The scope's campaign or `404 campaign_not_found`. */
  private async campaign(scope: TenantScope, rawId: unknown): Promise<CampaignRow> {
    const row = await this.reads.get(scope, parseCampaignId(rawId));
    if (!row) throw campaignNotFound();
    return row;
  }

  async list(
    principal: Principal,
    scope: TenantScope,
    query: CampaignListQuery,
  ): Promise<CampaignPage> {
    const binding = listBinding({
      resource: CAMPAIGN_CURSOR_RESOURCES.campaigns,
      principal,
      filters: query.filters,
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 2);
    const f = query.filters;
    const messageId = f.messageId?.values?.[0];
    const ids =
      messageId === undefined
        ? undefined
        : await this.reads.campaignIdsOfMessage(scope, messageId.toLowerCase());
    const last = f.lastSeenAt;
    const rows = await this.reads.list(scope, {
      filters: {
        statuses: f.status?.values,
        severities: f.severity?.values,
        lastSeenAt:
          last === undefined
            ? undefined
            : {
                ...(last.gte !== undefined && { gte: last.gte }),
                ...(last.gt !== undefined && { gt: last.gt }),
                ...(last.lte !== undefined && { lte: last.lte }),
                ...(last.lt !== undefined && { lt: last.lt }),
              },
        ids,
      },
      after: timeIdKeyOf(decoded),
      take: query.limit + 1,
    });
    const decision = decideKeysetPage({
      fetched: rows,
      limit: query.limit,
      keyOf: (r) => ({ at: r.lastSeenAt, id: r.id }),
    });
    return {
      data: await this.summaries(principal, scope, rows.slice(0, decision.rows)),
      nextCursor:
        decision.next === null
          ? null
          : encodeListCursor(this.codec, binding, timeIdKeys(decision.next)),
    };
  }

  async get(principal: Principal, scope: TenantScope, rawId: unknown): Promise<CampaignDetailView> {
    const row = await this.campaign(scope, rawId);
    const [[summary], counts, topDomains, threatMembersBySeverity] = await Promise.all([
      this.summaries(principal, scope, [row]),
      this.reads.indicatorCounts(scope, row.id),
      this.reads.topDomains(scope, row.id),
      this.reads.threatMemberSeverities(scope, row.id),
    ]);
    return {
      ...summary!,
      indicatorCounts: Object.fromEntries(
        CAMPAIGN_INDICATOR_KINDS.map((k) => [k, counts.get(k) ?? 0]),
      ) as CampaignDetailView['indicatorCounts'],
      topDomains: topDomains.flatMap((d) =>
        d.kind === 'url_domain' ||
        d.kind === 'sender_domain' ||
        d.kind === 'from_domain' ||
        d.kind === 'reply_to_domain'
          ? [{ kind: d.kind, value: d.value, messageCount: d.messageCount }]
          : [],
      ),
      severityRule: {
        version: CAMPAIGN_SEVERITY_VERSION,
        threatMembersBySeverity,
        maliciousMembers: row.maliciousMemberCount,
        memberCount: row.memberCount,
        recipientTotal: row.recipientTotal,
      },
    };
  }

  async members(
    principal: Principal,
    scope: TenantScope,
    rawId: unknown,
    query: CampaignMembersQuery,
  ): Promise<CampaignMemberPage> {
    const id = parseCampaignId(rawId);
    const binding = listBinding({
      resource: CAMPAIGN_CURSOR_RESOURCES.members,
      principal,
      filters: { campaign: { values: [id] } },
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 2);
    const campaign = await this.campaign(scope, id);
    const rows = await this.reads.members(scope, {
      campaignId: campaign.id,
      after: timeIdKeyOf(decoded),
      take: query.limit + 1,
    });
    const decision = decideKeysetPage({
      fetched: rows,
      limit: query.limit,
      keyOf: (m) => ({ at: m.receivedAt, id: m.messageId }),
    });
    const page = rows.slice(0, decision.rows);
    const keys = page.map((m) => ({ id: m.messageId, receivedAt: m.receivedAt }));
    const times = page.map((m) => m.receivedAt.getTime());
    const messages =
      keys.length === 0
        ? []
        : await this.messages.messagesByKeys(
            scope,
            { from: new Date(Math.min(...times)), to: new Date(Math.max(...times) + 1) },
            keys,
          );
    const [publicIds, domainIds] = await Promise.all([
      this.messages.publicIds(
        scope,
        messages.map((m) => m.id),
      ),
      this.messages.domainPublicIds(
        scope,
        messages.flatMap((m) => (m.domainId === null ? [] : [m.domainId])),
      ),
    ]);
    const byKey = new Map(messages.map((m) => [`${m.id}@${m.receivedAt.getTime()}`, m]));
    return {
      // A purged (or journal) message is left out; the page keeps its keyset position.
      data: page.flatMap((member) => {
        const message = byKey.get(`${member.messageId}@${member.receivedAt.getTime()}`);
        const publicId = message ? publicIds.get(message.id) : undefined;
        if (!message || !publicId) return [];
        return [
          {
            ...toMessageItem(
              message,
              publicId,
              message.domainId === null ? null : (domainIds.get(message.domainId) ?? null),
            ),
            member: {
              isThreat: member.isThreat,
              atpSeverity: member.atpSeverity,
              riskScore: member.riskScore,
              matchedKind: (CAMPAIGN_MEMBER_MATCH_KINDS as readonly string[]).includes(
                member.matchedKind,
              )
                ? (member.matchedKind as CampaignMemberMatchKind)
                : 'seed',
              joinedAt: member.joinedAt.toISOString(),
              campaignSeverity: member.campaignSeverity,
            },
          },
        ];
      }),
      nextCursor:
        decision.next === null
          ? null
          : encodeListCursor(this.codec, binding, timeIdKeys(decision.next)),
    };
  }

  async indicators(
    principal: Principal,
    scope: TenantScope,
    rawId: unknown,
    query: CampaignIndicatorsQuery,
  ): Promise<CampaignIndicatorPage> {
    const id = parseCampaignId(rawId);
    const binding = listBinding({
      resource: CAMPAIGN_CURSOR_RESOURCES.indicators,
      principal,
      filters: { ...query.filters, campaign: { values: [id] } },
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 2);
    const after = decoded
      ? {
          messageCount: intKey(decoded.keys[0], MAX_MESSAGE_COUNT),
          id: decimalKey(decoded.keys[1]),
        }
      : undefined;
    const campaign = await this.campaign(scope, id);
    const rows = await this.reads.indicators(scope, {
      campaignId: campaign.id,
      kinds: query.filters.kind?.values,
      after,
      take: query.limit + 1,
    });
    const decision = decideKeysetPage({
      fetched: rows,
      limit: query.limit,
      keyOf: (r) => ({ messageCount: r.messageCount, id: r.id }),
    });
    return {
      data: rows.slice(0, decision.rows).map((r) => ({
        kind: r.kind,
        displayValue: r.displayValue,
        messageCount: r.messageCount,
        firstSeenAt: r.firstSeenAt.toISOString(),
        lastSeenAt: r.lastSeenAt.toISOString(),
        verdict: r.verdict,
      })),
      nextCursor:
        decision.next === null
          ? null
          : encodeListCursor(this.codec, binding, [
              String(decision.next.messageCount),
              decision.next.id.toString(),
            ]),
    };
  }

  async timeline(scope: TenantScope, rawId: unknown): Promise<CampaignTimelineView> {
    const campaign = await this.campaign(scope, rawId);
    const span = campaign.lastSeenAt.getTime() - campaign.firstSeenAt.getTime();
    const bucket = span <= HOURLY_SPAN_MS ? 'hour' : 'day';
    const [buckets, events] = await Promise.all([
      this.reads.buckets(scope, campaign.id, bucket, MAX_BUCKETS),
      this.reads.events(scope, campaign.id, MAX_EVENTS),
    ]);
    return {
      bucket,
      buckets: buckets.map((b) => ({ at: b.at.toISOString(), members: b.members })),
      events: events.flatMap((e) => {
        if (!(CAMPAIGN_EVENT_TYPES as readonly string[]).includes(e.eventType)) return [];
        const data: Record<string, string | number | null> = {};
        if (e.data && typeof e.data === 'object' && !Array.isArray(e.data)) {
          for (const [k, v] of Object.entries(e.data as Record<string, unknown>)) {
            if (typeof v === 'string' || typeof v === 'number' || v === null) data[k] = v;
          }
        }
        return [{ type: e.eventType, occurredAt: e.occurredAt.toISOString(), data }];
      }),
    };
  }
}
