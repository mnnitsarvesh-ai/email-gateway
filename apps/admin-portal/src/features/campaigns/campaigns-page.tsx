'use client';

import Link from 'next/link';
import { useMemo } from 'react';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/data-table';
import { DateTime } from '@/components/domain';
import { PageHeader } from '@/components/page-header';
import { EmptyState } from '@/components/states/empty-state';
import { useUrlState } from '@/hooks/use-url-state';
import { useCursorList } from '@/lib/api/hooks';
import { useCan } from '@/lib/auth/me';
import { RouteGate } from '@/lib/auth/route-gate';
import { formatNumber } from '@/lib/format';
import { EnumBadge, FilterMultiSelect } from '@/features/messages/controls';
import { campaignHref } from '@/features/messages/links';
import {
  CAMPAIGN_SEVERITIES,
  CAMPAIGN_STATUSES,
  type CampaignSummary,
  kindLabel,
  SEVERITY_TONE,
  STATUS_LABELS,
  STATUS_TONE,
} from './model';

export const CAMPAIGNS_URL_SHAPE = {
  status: z.array(z.enum(CAMPAIGN_STATUSES)).max(2).default([]),
  severity: z.array(z.enum(CAMPAIGN_SEVERITIES)).max(4).default([]),
};

/** `/campaigns`: the organization's threat campaigns (step ATP-5 C12). */
export function CampaignsPage() {
  return (
    <RouteGate gate={['CampaignsController_list_v1']}>
      <CampaignsContent />
    </RouteGate>
  );
}

/** The campaign's incident (a link when the user may open incidents). */
export function CampaignIncidentLink({ incident }: { incident: CampaignSummary['incident'] }) {
  const canOpen = useCan('IncidentsController_get_v1');
  if (!incident) return <span className="text-muted-foreground">No incident</span>;
  return canOpen ? (
    <Link
      href={`/incidents/${incident.id}`}
      className="text-primary underline-offset-2 hover:underline"
    >
      Incident ({STATUS_INCIDENT_LABELS[incident.status] ?? incident.status})
    </Link>
  ) : (
    <span>Incident ({STATUS_INCIDENT_LABELS[incident.status] ?? incident.status})</span>
  );
}

const STATUS_INCIDENT_LABELS: Readonly<Record<string, string>> = {
  open: 'open',
  investigating: 'investigating',
  confirmed: 'confirmed',
  mitigated: 'mitigated',
  false_positive: 'false positive',
  resolved: 'resolved',
};

function CampaignsContent() {
  const [state, setState] = useUrlState(CAMPAIGNS_URL_SHAPE);
  const filters = useMemo(
    () => ({
      sort: '-lastSeenAt' as const,
      ...(state.status.length ? { status: state.status.join(',') } : {}),
      ...(state.severity.length ? { severity: state.severity.join(',') } : {}),
    }),
    [state.status, state.severity],
  );
  const list = useCursorList('CampaignsController_list_v1', filters, { limit: 25 });
  const columns: DataTableColumn<CampaignSummary>[] = [
    {
      id: 'campaign',
      header: 'Campaign',
      meta: { label: 'Campaign', hideable: false },
      cell: ({ row }) => (
        <div className="grid gap-0.5">
          <Link
            href={campaignHref(row.original.id)}
            className="font-medium text-primary underline-offset-2 hover:underline"
          >
            {kindLabel(row.original.seedKind)}
            <span className="sr-only">{`, campaign ${row.original.id}`}</span>
          </Link>
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.id.slice(0, 8)}…
          </span>
        </div>
      ),
    },
    {
      id: 'severity',
      header: 'Severity',
      meta: { label: 'Severity' },
      cell: ({ row }) => <EnumBadge value={row.original.severity} tones={SEVERITY_TONE} />,
    },
    {
      id: 'status',
      header: 'Status',
      meta: { label: 'Status' },
      cell: ({ row }) => <EnumBadge value={row.original.status} tones={STATUS_TONE} />,
    },
    {
      id: 'messages',
      header: 'Messages',
      meta: { label: 'Messages' },
      cell: ({ row }) => (
        <span className="grid gap-0.5 text-xs">
          <span>
            {formatNumber(row.original.memberCount)}{' '}
            {row.original.memberCount === 1 ? 'message' : 'messages'}
          </span>
          <span className="text-muted-foreground">
            {formatNumber(row.original.threatMemberCount)} threats ·{' '}
            {formatNumber(row.original.recipientTotal)} recipients
          </span>
        </span>
      ),
    },
    {
      id: 'seen',
      header: 'First and last seen',
      meta: { label: 'First and last seen' },
      cell: ({ row }) => (
        <span className="grid gap-0.5 text-xs">
          <DateTime value={row.original.firstSeenAt} />
          <DateTime value={row.original.lastSeenAt} />
        </span>
      ),
    },
    {
      id: 'incident',
      header: 'Incident',
      meta: { label: 'Incident' },
      cell: ({ row }) => <CampaignIncidentLink incident={row.original.incident} />,
    },
  ];
  const filtered = state.status.length > 0 || state.severity.length > 0;
  return (
    <div className="grid min-w-0 gap-4">
      <PageHeader
        title="Campaigns"
        description="Related inbound messages your gateway grouped into threat campaigns: the same email template, a flagged link or attachment. Only your organization’s mail is correlated."
      />
      <DataTable
        tableId="campaigns"
        caption="Threat campaigns"
        columns={columns}
        list={list}
        getRowId={(row) => row.id}
        getRowLabel={(row) => `${kindLabel(row.seedKind)} campaign ${row.id}`}
        isFiltered={filtered}
        onClearFilters={() => setState({ status: [], severity: [] })}
        emptyState={
          <EmptyState
            title="No campaigns"
            description="Campaigns appear when several related messages arrive and at least one is a threat."
          />
        }
        filters={
          <div className="flex flex-wrap items-end gap-3">
            <FilterMultiSelect
              label="Status"
              values={state.status}
              options={CAMPAIGN_STATUSES.map((s) => ({ value: s, label: STATUS_LABELS[s] ?? s }))}
              onChange={(status) => setState({ status: status as typeof state.status })}
            />
            <FilterMultiSelect
              label="Severity"
              values={state.severity}
              options={CAMPAIGN_SEVERITIES.map((s) => ({
                value: s,
                label: s.charAt(0).toUpperCase() + s.slice(1),
              }))}
              onChange={(severity) => setState({ severity: severity as typeof state.severity })}
            />
          </div>
        }
      />
    </div>
  );
}
