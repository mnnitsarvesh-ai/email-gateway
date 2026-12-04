'use client';

import { SearchIcon } from 'lucide-react';
import Link from 'next/link';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/data-table';
import { DateTime } from '@/components/domain';
import { NotFoundView } from '@/components/not-found-view';
import { PageHeader } from '@/components/page-header';
import { EmptyState } from '@/components/states/empty-state';
import { ErrorState } from '@/components/states/error-state';
import { LoadingState } from '@/components/states/loading-state';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useUrlState } from '@/hooks/use-url-state';
import { ApiError } from '@/lib/api/errors';
import { useApiQuery, useCursorList } from '@/lib/api/hooks';
import { useCan } from '@/lib/auth/me';
import { RouteGate } from '@/lib/auth/route-gate';
import { formatNumber, humanize } from '@/lib/format';
import { AtpSeverityBadge } from '@/features/messages/atp';
import { DetailList, EnumBadge, Section } from '@/features/messages/controls';
import { campaignMessagesHref, messageHref } from '@/features/messages/links';
import { AnalysisPanel } from '@/features/ai-analysis/analysis-panel';
import { CampaignIncidentLink } from './campaigns-page';
import {
  CAMPAIGN_TAB_LABELS,
  CAMPAIGN_TABS,
  type CampaignDetail,
  type CampaignIndicator,
  type CampaignMember,
  type CampaignTab,
  defangUrl,
  kindLabel,
  SEVERITY_TONE,
  STATUS_TONE,
  TAB_KINDS,
} from './model';

const TAB_URL_SHAPE = { tab: z.enum(CAMPAIGN_TABS).optional().catch(undefined) };

/** `/campaigns/[campaignId]`: one threat campaign with its tabs (step ATP-5 C12). */
export function CampaignPageView({ campaignId }: { campaignId: string }) {
  return (
    <RouteGate gate={['CampaignsController_get_v1']}>
      <CampaignContent campaignId={campaignId} />
    </RouteGate>
  );
}

function CampaignContent({ campaignId }: { campaignId: string }) {
  const query = useApiQuery(
    'CampaignsController_get_v1',
    { path: { campaignId } },
    { retry: false },
  );
  if (query.isLoading) return <LoadingState label="Loading the campaign" />;
  if (query.error instanceof ApiError && (query.error.status === 404 || query.error.status === 400))
    return <NotFoundView />;
  if (query.error) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  if (!query.data) return null;
  return <CampaignView campaign={query.data} />;
}

function CampaignView({ campaign }: { campaign: CampaignDetail }) {
  const [state, setState] = useUrlState(TAB_URL_SHAPE);
  const canMembers = useCan('CampaignsController_members_v1');
  const canExplore = useCan('MessagesController_list_v1');
  const tabs = CAMPAIGN_TABS.filter((t) => t !== 'emails' || canMembers);
  const tab: CampaignTab = state.tab && tabs.includes(state.tab) ? state.tab : 'overview';
  const title = `${kindLabel(campaign.seedKind)} campaign`;
  return (
    <div className="grid min-w-0 gap-4">
      <PageHeader
        title={title}
        breadcrumbs={[{ label: 'Campaigns', href: '/campaigns' }, { label: campaign.id }]}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <EnumBadge value={campaign.severity} tones={SEVERITY_TONE} />
            <EnumBadge value={campaign.status} tones={STATUS_TONE} />
            <span>
              Last seen <DateTime value={campaign.lastSeenAt} mode="absolute" />
            </span>
          </span>
        }
        actions={
          canExplore ? (
            <Button asChild variant="outline" size="sm">
              <Link href={campaignMessagesHref(campaign.id)}>
                <SearchIcon aria-hidden />
                Open in Email Explorer
              </Link>
            </Button>
          ) : null
        }
      />
      <Tabs value={tab} onValueChange={(value) => setState({ tab: value as CampaignTab })}>
        <TabsList aria-label="Campaign sections">
          {tabs.map((t) => (
            <TabsTrigger key={t} value={t}>
              {CAMPAIGN_TAB_LABELS[t]}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="overview">
          <div className="grid min-w-0 gap-4">
            <OverviewTab campaign={campaign} />
            {/* Step ATP-8 A13: advisory analysis of the campaign. */}
            <AnalysisPanel targetType="campaign" targetId={campaign.id} />
          </div>
        </TabsContent>
        {canMembers ? (
          <TabsContent value="emails">
            <MembersTab campaign={campaign} />
          </TabsContent>
        ) : null}
        <TabsContent value="domains">
          <IndicatorsTab
            campaign={campaign}
            kinds={TAB_KINDS.domains}
            title="Domains"
            description="Flagged link domains, sender, From, Reply-To and DKIM domains, sender networks and impersonation targets seen in the campaign’s messages."
          />
        </TabsContent>
        <TabsContent value="urls">
          <IndicatorsTab
            campaign={campaign}
            kinds={TAB_KINDS.urls}
            title="URLs"
            description="Links found in the campaign’s messages, shown defanged (never clickable), with the worst verdict seen."
          />
        </TabsContent>
        <TabsContent value="hashes">
          <IndicatorsTab
            campaign={campaign}
            kinds={TAB_KINDS.hashes}
            title="Hashes"
            description="Attachment SHA-256 hashes and the email template fingerprint (SimHash) of the campaign."
          />
        </TabsContent>
        <TabsContent value="timeline">
          <TimelineTab campaign={campaign} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function OverviewTab({ campaign }: { campaign: CampaignDetail }) {
  const rule = campaign.severityRule;
  return (
    <div className="grid min-w-0 gap-4 xl:grid-cols-2">
      <Section title="Summary">
        <DetailList
          items={[
            {
              label: 'Severity',
              value: <EnumBadge value={campaign.severity} tones={SEVERITY_TONE} />,
            },
            { label: 'Status', value: <EnumBadge value={campaign.status} tones={STATUS_TONE} /> },
            { label: 'Seeded by', value: kindLabel(campaign.seedKind) },
            { label: 'Messages', value: formatNumber(campaign.memberCount) },
            { label: 'Threat messages', value: formatNumber(campaign.threatMemberCount) },
            { label: 'Malicious messages', value: formatNumber(campaign.maliciousMemberCount) },
            { label: 'Recipients', value: formatNumber(campaign.recipientTotal) },
            {
              label: 'First seen',
              value: <DateTime value={campaign.firstSeenAt} mode="absolute" />,
            },
            { label: 'Last seen', value: <DateTime value={campaign.lastSeenAt} mode="absolute" /> },
            { label: 'Detected', value: <DateTime value={campaign.detectedAt} mode="absolute" /> },
            { label: 'Incident', value: <CampaignIncidentLink incident={campaign.incident} /> },
          ]}
        />
      </Section>
      <Section
        title="Why this severity"
        description="Severity is the highest severity of its threat messages, at least high with a malicious message, one level higher from 25 messages or 100 recipients and another from 100 messages. It never decreases."
      >
        <DetailList
          items={[
            {
              label: 'Threat messages by severity',
              value: (['critical', 'high', 'medium', 'low'] as const)
                .map((s) => `${humanize(s)} ${formatNumber(rule.threatMembersBySeverity[s])}`)
                .join(' · '),
            },
            { label: 'Malicious messages', value: formatNumber(rule.maliciousMembers) },
            { label: 'Messages', value: formatNumber(rule.memberCount) },
            { label: 'Recipients', value: formatNumber(rule.recipientTotal) },
            { label: 'Rule', value: <code className="text-xs">{rule.version}</code> },
          ]}
        />
      </Section>
      <Section title="Indicators" className="xl:col-span-2">
        <ul className="flex flex-wrap gap-2" aria-label="Indicators by kind">
          {Object.entries(campaign.indicatorCounts)
            .filter(([, n]) => n > 0)
            .map(([kind, n]) => (
              <li key={kind} className="rounded border px-2 py-1 text-xs">
                {kindLabel(kind)}: {formatNumber(n)}
              </li>
            ))}
        </ul>
        {campaign.topDomains.length > 0 ? (
          <DetailList
            className="mt-3"
            items={campaign.topDomains.map((d) => ({
              label: `${kindLabel(d.kind)} (${formatNumber(d.messageCount)} messages)`,
              value: <span className="font-mono text-xs">{d.value}</span>,
            }))}
          />
        ) : null}
      </Section>
    </div>
  );
}

function MembersTab({ campaign }: { campaign: CampaignDetail }) {
  const list = useCursorList(
    'CampaignsController_members_v1',
    { sort: '-receivedAt' },
    { path: { campaignId: campaign.id }, limit: 25 },
  );
  const columns: DataTableColumn<CampaignMember>[] = [
    {
      id: 'message',
      header: 'Message',
      meta: { label: 'Message', hideable: false },
      cell: ({ row }) => (
        <Link
          href={messageHref(row.original.id)}
          className="font-mono text-xs text-primary underline-offset-2 hover:underline"
        >
          {`${row.original.id.slice(0, 8)}…`}
          <span className="sr-only">{` Open message ${row.original.id}`}</span>
        </Link>
      ),
    },
    {
      id: 'received',
      header: 'Received',
      meta: { label: 'Received' },
      cell: ({ row }) => <DateTime value={row.original.receivedAt} />,
    },
    {
      id: 'sender',
      header: 'Sender',
      meta: { label: 'Sender' },
      cell: ({ row }) => <span className="text-xs">{row.original.envelopeFrom}</span>,
    },
    {
      id: 'verdict',
      header: 'Verdict and action',
      meta: { label: 'Verdict and action' },
      cell: ({ row }) =>
        `${row.original.finalVerdict ? humanize(row.original.finalVerdict) : '—'} · ${row.original.finalAction ? humanize(row.original.finalAction) : '—'}`,
    },
    {
      id: 'atp',
      header: 'ATP severity',
      meta: { label: 'ATP severity' },
      cell: ({ row }) => <AtpSeverityBadge severity={row.original.member.atpSeverity} />,
    },
    {
      id: 'matched',
      header: 'Matched by',
      meta: { label: 'Matched by' },
      cell: ({ row }) => (
        <span className="grid gap-0.5 text-xs">
          <span>{kindLabel(row.original.member.matchedKind)}</span>
          {row.original.member.isThreat ? (
            <span className="font-medium text-destructive">Threat</span>
          ) : null}
        </span>
      ),
    },
  ];
  return (
    <Section
      title="Related emails"
      description="The campaign’s messages, newest first. Subjects and recipient addresses are not shown; open a message for its details (masked per your permissions)."
    >
      <DataTable
        tableId="campaign-members"
        caption="Messages of the campaign"
        columns={columns}
        list={list}
        getRowId={(row) => row.id}
        emptyState={<EmptyState title="No messages available" />}
      />
    </Section>
  );
}

function IndicatorsTab({
  campaign,
  kinds,
  title,
  description,
}: {
  campaign: CampaignDetail;
  kinds: readonly string[];
  title: string;
  description: string;
}) {
  const list = useCursorList(
    'CampaignsController_indicators_v1',
    { sort: '-messageCount', kind: kinds.join(',') },
    { path: { campaignId: campaign.id }, limit: 25 },
  );
  const columns: DataTableColumn<CampaignIndicator>[] = [
    {
      id: 'value',
      header: 'Indicator',
      meta: { label: 'Indicator', hideable: false },
      cell: ({ row }) => (
        <span className="break-all font-mono text-xs">
          {row.original.displayValue === null
            ? '—'
            : row.original.kind === 'url'
              ? defangUrl(row.original.displayValue)
              : row.original.displayValue}
        </span>
      ),
    },
    {
      id: 'kind',
      header: 'Kind',
      meta: { label: 'Kind' },
      cell: ({ row }) => kindLabel(row.original.kind),
    },
    {
      id: 'verdict',
      header: 'Verdict',
      meta: { label: 'Verdict' },
      cell: ({ row }) =>
        row.original.verdict ? <EnumBadge value={row.original.verdict} /> : <span>—</span>,
    },
    {
      id: 'messages',
      header: 'Messages',
      meta: { label: 'Messages' },
      cell: ({ row }) => formatNumber(row.original.messageCount),
    },
    {
      id: 'seen',
      header: 'Last seen',
      meta: { label: 'Last seen' },
      cell: ({ row }) => <DateTime value={row.original.lastSeenAt} />,
    },
  ];
  return (
    <Section title={title} description={description}>
      <DataTable
        tableId={`campaign-indicators-${title.toLowerCase()}`}
        caption={`${title} of the campaign`}
        columns={columns}
        list={list}
        getRowId={(row) => `${row.kind}-${row.displayValue ?? ''}-${row.firstSeenAt}`}
        emptyState={<EmptyState title={`No ${title.toLowerCase()} recorded`} />}
      />
    </Section>
  );
}

const EVENT_LABELS: Readonly<Record<string, string>> = {
  detected: 'Campaign detected',
  severity_raised: 'Severity raised',
  member_milestone: 'Message milestone reached',
  reactivated: 'Reactivated by a new message',
  dormant: 'Became dormant',
  incident_opened: 'Incident opened',
  incident_linked: 'Messages linked to the incident',
};

function TimelineTab({ campaign }: { campaign: CampaignDetail }) {
  const query = useApiQuery('CampaignsController_timeline_v1', {
    path: { campaignId: campaign.id },
  });
  if (query.isLoading) return <LoadingState label="Loading the timeline" />;
  if (query.error) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  const timeline = query.data;
  if (!timeline) return null;
  const max = Math.max(1, ...timeline.buckets.map((b) => b.members));
  const total = timeline.buckets.reduce((n, b) => n + b.members, 0);
  return (
    <div className="grid min-w-0 gap-4">
      <Section
        title="Messages over time"
        description={`Messages per ${timeline.bucket} by receive time (UTC).`}
      >
        <div
          role="img"
          aria-label={`Campaign messages per ${timeline.bucket}. Total ${total}`}
          className="flex h-32 items-end gap-1 overflow-x-auto"
        >
          {timeline.buckets.map((b) => (
            <div
              key={b.at}
              title={`${new Date(b.at).toISOString()}: ${b.members}`}
              className="w-3 shrink-0 rounded-t bg-primary"
              style={{ height: `${Math.max(4, (b.members / max) * 100)}%` }}
            />
          ))}
        </div>
        <table className="sr-only">
          <caption>Messages per {timeline.bucket}</caption>
          <tbody>
            {timeline.buckets.map((b) => (
              <tr key={b.at}>
                <th scope="row">{b.at}</th>
                <td>{b.members}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <Section title="Events" description="The newest campaign events.">
        {timeline.events.length === 0 ? (
          <p className="text-sm text-muted-foreground">No events.</p>
        ) : (
          <ol className="grid gap-2" aria-label="Campaign events">
            {timeline.events.map((e, i) => (
              <li key={`${e.type}-${e.occurredAt}-${i}`} className="grid gap-0.5 text-sm">
                <span className="font-medium">{EVENT_LABELS[e.type] ?? humanize(e.type)}</span>
                <span className="text-xs text-muted-foreground">
                  <DateTime value={e.occurredAt} mode="absolute" />
                  {Object.entries(e.data)
                    .filter(([k]) => k !== 'incidentId')
                    .map(([k, v]) => ` · ${humanize(k)} ${String(v)}`)
                    .join('')}
                </span>
              </li>
            ))}
          </ol>
        )}
      </Section>
    </div>
  );
}
