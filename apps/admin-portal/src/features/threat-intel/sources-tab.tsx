'use client';

import { PlusIcon } from 'lucide-react';
import { useMemo, useState } from 'react';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/data-table';
import { DateTime } from '@/components/domain/date-time';
import { UntrustedText } from '@/components/domain/untrusted-text';
import { EmptyState } from '@/components/states/empty-state';
import { Button } from '@/components/ui/button';
import { useUrlState } from '@/hooks/use-url-state';
import { useCursorList } from '@/lib/api/hooks';
import type { ListItem, QueryParams } from '@/lib/api/types';
import { Can } from '@/lib/auth/can';
import { formatNumber } from '@/lib/format';
import { SelectFilter } from '@/features/reports/filters';
import { FORMAT_LABEL, RunStatusBadge, SourceHealth, TrustBadge } from './intel-ui';
import { SourceDetail } from './source-detail';
import { SourceEditor } from './source-editor';
import { SOURCE_FORMATS } from './source-form';

type Row = ListItem<'ThreatIntelSourcesController_list_v1'>;

export const SOURCES_URL_SHAPE = {
  enabled: z.enum(['true', 'false']).optional().catch(undefined),
  format: z.enum(SOURCE_FORMATS).optional().catch(undefined),
  source: z.string().uuid().optional().catch(undefined),
  run: z
    .string()
    .regex(/^\d{1,20}$/)
    .optional()
    .catch(undefined),
};

/**
 * Platform — Feeds (step ATP-1 §6.2, TI3, TI5, TI17): the sources with their health (enabled,
 * trust, last success, consecutive failures, stale, active indicators, last run). A row opens
 * the source page (`?source=`): licence, credential, actions and sync history.
 */
export function SourcesTab() {
  const [state, setState] = useUrlState(SOURCES_URL_SHAPE);
  const [creating, setCreating] = useState(false);
  const filters: QueryParams<'ThreatIntelSourcesController_list_v1'> = {
    ...(state.enabled ? { enabled: state.enabled } : {}),
    ...(state.format ? { format: state.format } : {}),
  };
  const list = useCursorList('ThreatIntelSourcesController_list_v1', filters);
  const columns = useMemo<DataTableColumn<Row>[]>(
    () => [
      {
        id: 'name',
        header: 'Source',
        meta: { label: 'Source' },
        cell: ({ row }) => (
          <span className="grid gap-0.5">
            <button
              type="button"
              className="text-left font-medium text-primary underline-offset-2 hover:underline"
              onClick={() => setState({ source: row.original.id, run: undefined })}
            >
              <UntrustedText value={row.original.displayName} maxLength={48} />
            </button>
            <span className="font-mono text-xs text-muted-foreground">
              {row.original.sourceKey}
            </span>
          </span>
        ),
      },
      {
        id: 'format',
        header: 'Format',
        meta: { label: 'Format' },
        cell: ({ row }) => FORMAT_LABEL[row.original.format] ?? row.original.format,
      },
      {
        id: 'trust',
        header: 'Trust',
        meta: { label: 'Trust' },
        cell: ({ row }) => <TrustBadge trust={row.original.trust} />,
      },
      {
        id: 'health',
        header: 'Health',
        meta: { label: 'Health' },
        cell: ({ row }) => <SourceHealth source={row.original} />,
      },
      {
        id: 'lastSuccessAt',
        header: 'Last success',
        meta: { label: 'Last success' },
        cell: ({ row }) => <DateTime value={row.original.lastSuccessAt} emptyLabel="Never" />,
      },
      {
        id: 'lastRun',
        header: 'Last run',
        meta: { label: 'Last run', hideable: true },
        cell: ({ row }) =>
          row.original.lastRun ? (
            <span className="flex flex-wrap items-center gap-1">
              <RunStatusBadge status={row.original.lastRun.status} />
              {row.original.lastRun.errorCode ? (
                <span className="font-mono text-xs">{row.original.lastRun.errorCode}</span>
              ) : null}
            </span>
          ) : (
            <span className="text-muted-foreground">None</span>
          ),
      },
      {
        id: 'active',
        header: 'Active indicators',
        meta: { label: 'Active indicators' },
        cell: ({ row }) => (
          <span className="tabular-nums">{formatNumber(row.original.activeIndicatorCount)}</span>
        ),
      },
    ],
    [setState],
  );
  return (
    <div className="grid gap-3">
      <p className="text-sm text-muted-foreground">
        No third-party feed is enabled by default. Add a source, check its licence, then enable it.
      </p>
      <div className="flex justify-end">
        <Can op="ThreatIntelSourcesController_create_v1">
          <Button onClick={() => setCreating(true)}>
            <PlusIcon aria-hidden />
            Add source
          </Button>
        </Can>
      </div>
      <DataTable<Row>
        tableId="threat-intel-sources"
        caption="Threat-intelligence sources"
        columns={columns}
        list={list}
        getRowId={(row) => row.id}
        getRowLabel={(row) => `source ${row.sourceKey}`}
        rowActions={(row) => [
          { label: 'Open', onSelect: () => setState({ source: row.id, run: undefined }) },
        ]}
        isFiltered={Boolean(state.enabled || state.format)}
        onClearFilters={() => setState({ enabled: undefined, format: undefined })}
        emptyState={
          <EmptyState
            title="No sources yet"
            description="Analyst indicators and sandbox hashes apply without any source."
          />
        }
        filters={
          <>
            <SelectFilter
              label="State"
              value={state.enabled}
              onChange={(enabled) => setState({ enabled })}
              options={[
                { value: 'true', label: 'Enabled' },
                { value: 'false', label: 'Disabled' },
              ]}
            />
            <SelectFilter
              label="Format"
              value={state.format}
              onChange={(format) => setState({ format })}
              options={SOURCE_FORMATS.map((value) => ({ value, label: FORMAT_LABEL[value]! }))}
            />
          </>
        }
        mobileCard={(row) => (
          <div className="grid gap-1 text-sm">
            <UntrustedText value={row.displayName} maxLength={48} />
            <span className="font-mono text-xs">{row.sourceKey}</span>
            <SourceHealth source={row} />
          </div>
        )}
      />
      <SourceEditor
        open={creating}
        source={null}
        onClose={() => setCreating(false)}
        onSaved={(source) => setState({ source: source.id, run: undefined })}
      />
      <SourceDetail
        sourceId={state.source}
        runId={state.run}
        onClose={() => setState({ source: undefined, run: undefined })}
        onRun={(run) => setState({ run })}
      />
    </div>
  );
}
