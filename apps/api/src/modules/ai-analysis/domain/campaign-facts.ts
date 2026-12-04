import { Injectable } from '@nestjs/common';
import type { AnalysisFactsSource, CampaignFacts } from '@email-gateway/assistant';
import {
  type CampaignDetailView,
  type CampaignIndicatorView,
  CampaignIndicatorsQuerySchema,
  type CampaignMemberView,
  CampaignMembersQuerySchema,
  type CampaignTimelineView,
} from '../../campaigns/dto/campaigns.schemas';
import { CampaignsService } from '../../campaigns/services/campaigns.service';
import { type AnalysisCaller, severityOrNull } from './message-facts';

/** Members are listed only for holders of this permission (A10; else counts only). */
export const MEMBER_READ_PERMISSION = 'message:read';
const PAGE = '100';
/** Indicator kinds whose display value is a domain (sent as metadata); URLs and hashes never. */
const DOMAIN_KINDS: ReadonlySet<string> = new Set([
  'url_domain',
  'sender_domain',
  'from_domain',
  'reply_to_domain',
]);

/**
 * The campaign facts (step ATP-8 A5) mapped field by field: status, severity, seed kind, member,
 * threat, malicious, recipient and indicator counts, the flagged indicators (kind, verdict,
 * message count; a domain value only for domain kinds), the top domains, the event types and,
 * for holders of `message:read`, the members' severities and verdicts. Never a URL, a hash, a
 * template fingerprint or a recipient.
 */
export function campaignFactsFromViews(
  detail: CampaignDetailView,
  indicators: readonly CampaignIndicatorView[],
  timeline: CampaignTimelineView,
  members: readonly CampaignMemberView[] | null,
): CampaignFacts {
  return {
    targetType: 'campaign',
    link: { type: 'campaign', id: detail.id },
    status: detail.status,
    severity: severityOrNull(detail.severity) ?? 'low',
    seedKind: detail.seedKind,
    memberCount: detail.memberCount,
    threatMemberCount: detail.threatMemberCount,
    maliciousMemberCount: detail.maliciousMemberCount,
    recipientTotal: detail.recipientTotal,
    indicatorCount: detail.indicatorCount,
    indicatorCounts: { ...detail.indicatorCounts },
    topDomains: detail.topDomains.map((d) => ({
      kind: d.kind,
      domain: d.value,
      messageCount: d.messageCount,
    })),
    indicators: indicators.map((i) => ({
      kind: i.kind,
      verdict: i.verdict,
      messageCount: i.messageCount,
      domain: DOMAIN_KINDS.has(i.kind) ? i.displayValue : null,
    })),
    events: timeline.events.map((e) => ({ type: e.type })),
    members:
      members === null
        ? null
        : members.map((m) => ({
            link: { type: 'message', id: m.id },
            isThreat: m.member.isThreat,
            atpSeverity: severityOrNull(m.member.atpSeverity),
            matchedKind: m.member.matchedKind,
            finalVerdict: m.finalVerdict,
          })),
    incident: detail.incident
      ? { link: { type: 'incident', id: detail.incident.id }, status: detail.incident.status }
      : null,
  };
}

/**
 * Campaign facts source (A14): `CampaignsService.get/indicators/timeline` with the caller's scope
 * (`404 campaign_not_found` stays theirs) and the members only for holders of `message:read`.
 */
@Injectable()
export class CampaignFactsSource implements AnalysisFactsSource<CampaignFacts, AnalysisCaller> {
  readonly targetType = 'campaign' as const;

  constructor(private readonly campaigns: CampaignsService) {}

  async collect(caller: AnalysisCaller, campaignId: string): Promise<CampaignFacts> {
    const { principal, scope } = caller;
    const detail = await this.campaigns.get(principal, scope, campaignId);
    const [indicators, timeline, members] = await Promise.all([
      this.campaigns.indicators(
        principal,
        scope,
        campaignId,
        CampaignIndicatorsQuerySchema.parse({ limit: PAGE }),
      ),
      this.campaigns.timeline(scope, campaignId),
      principal.permissions.has(MEMBER_READ_PERMISSION)
        ? this.campaigns.members(
            principal,
            scope,
            campaignId,
            CampaignMembersQuerySchema.parse({ limit: PAGE }),
          )
        : Promise.resolve(null),
    ]);
    return campaignFactsFromViews(detail, indicators.data, timeline, members?.data ?? null);
  }
}
