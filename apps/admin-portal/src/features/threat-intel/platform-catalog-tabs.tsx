'use client';

import { PlusIcon } from 'lucide-react';
import { useMemo, useState } from 'react';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/data-table';
import { CopyableId } from '@/components/domain/copyable-id';
import { DateTime } from '@/components/domain/date-time';
import { SeverityBadge } from '@/components/domain/badges';
import { UntrustedText } from '@/components/domain/untrusted-text';
import { FormErrorSummary, applyApiErrors, useZodForm } from '@/components/form';
import { EmptyState } from '@/components/states/empty-state';
import { ErrorState } from '@/components/states/error-state';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Form } from '@/components/ui/form';
import { useUrlState } from '@/hooks/use-url-state';
import { useApiMutation, useApiQuery, useCursorList } from '@/lib/api/hooks';
import type { ListItem, QueryParams } from '@/lib/api/types';
import { Can } from '@/lib/auth/can';
import { useCan } from '@/lib/auth/me';
import { formatNumber, humanize } from '@/lib/format';
import { ReasonConfirmDialog } from '@/features/organizations/reason-confirm-dialog';
import { SelectFilter, TextFilter, UUID_PATTERN } from '@/features/reports/filters';
import { SelectField, TextField } from './form-fields';
import {
  Confidence,
  GateBadge,
  IndicatorStatusBadge,
  SOURCE_KIND_LABEL,
  TagList,
  TrustBadge,
  typeLabel,
} from './intel-ui';
import {
  CATEGORIES,
  INDICATOR_TYPES,
  SEVERITIES,
  addHashBody,
  addHashSchema,
  addIndicatorBody,
  addIndicatorSchema,
} from './schemas';

type HashRow = ListItem<'ThreatHashesController_list_v1'>;
type IndicatorRow = ListItem<'ThreatIndicatorsController_list_v1'>;

const SOURCE = /^(analyst|sandbox|feed:[a-z0-9][a-z0-9_.-]{0,58})$/;
export const CATALOG_URL_SHAPE = {
  source: z.string().regex(SOURCE).optional().catch(undefined),
  sourceId: z.string().regex(UUID_PATTERN).optional().catch(undefined),
  status: z.enum(['active', 'suppressed']).optional().catch(undefined),
  minConfidence: z.enum(['40', '50', '70', '80', '90']).optional().catch(undefined),
  sha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional()
    .catch(undefined),
  type: z.enum(INDICATOR_TYPES).optional().catch(undefined),
  value: z.string().min(1).max(4096).optional().catch(undefined),
};
/** Kept for links written before step ATP-1. */
export const HASHES_URL_SHAPE = CATALOG_URL_SHAPE;

const STATUS_OPTIONS = [
  { value: 'active' as const, label: 'Active' },
  { value: 'suppressed' as const, label: 'Suppressed' },
];

/** The first 100 sources, for the source filter (platform users only). */
function useSourceOptions() {
  const sources = useApiQuery('ThreatIntelSourcesController_list_v1', {
    query: { limit: '100' },
  });
  return useMemo(
    () =>
      (sources.data?.data ?? []).map((s) => ({
        value: s.id,
        label: `${s.displayName} (${s.sourceKey})`,
      })),
    [sources.data],
  );
}

type Suppression =
  | { kind: 'indicator'; action: 'suppress' | 'unsuppress'; row: IndicatorRow }
  | { kind: 'hash'; action: 'suppress' | 'unsuppress'; row: HashRow };

/** Suppress / unsuppress dialog of an indicator or a hash row (TI13). */
function SuppressionDialog({
  target,
  onClose,
}: {
  target: Suppression | null;
  onClose: () => void;
}) {
  const indicatorSuppress = useApiMutation('ThreatIndicatorsController_suppress_v1', {
    successMessage: 'Indicator suppressed: it no longer matches, even while its feed lists it.',
    invalidates: ['ThreatIndicatorsController_list_v1'],
  });
  const indicatorUnsuppress = useApiMutation('ThreatIndicatorsController_unsuppress_v1', {
    successMessage: 'Indicator active again.',
    invalidates: ['ThreatIndicatorsController_list_v1'],
  });
  const hashSuppress = useApiMutation('ThreatHashesController_suppress_v1', {
    successMessage: 'Hash suppressed for this source.',
    invalidates: ['ThreatHashesController_list_v1'],
  });
  const hashUnsuppress = useApiMutation('ThreatHashesController_unsuppress_v1', {
    successMessage: 'Hash active again for this source.',
    invalidates: ['ThreatHashesController_list_v1'],
  });
  const error =
    indicatorSuppress.error ??
    indicatorUnsuppress.error ??
    hashSuppress.error ??
    hashUnsuppress.error;
  const reset = () => {
    indicatorSuppress.reset();
    indicatorUnsuppress.reset();
    hashSuppress.reset();
    hashUnsuppress.reset();
  };
  const suppress = target?.action === 'suppress';
  return (
    <ReasonConfirmDialog
      open={target !== null}
      onOpenChange={(open) => {
        if (!open) {
          reset();
          onClose();
        }
      }}
      title={suppress ? 'Suppress this entry?' : 'Make this entry active again?'}
      description={
        target ? (
          <span className="grid gap-1">
            {target.kind === 'indicator' ? (
              <UntrustedText value={target.row.value} maxLength={80} mono />
            ) : (
              <span className="break-all font-mono text-xs">{target.row.sha256}</span>
            )}
            <span>
              {suppress
                ? 'A false positive: the entry stops matching at once for every organization. Syncs never undo a suppression.'
                : 'The entry matches again (it counts as newly listed).'}
            </span>
          </span>
        ) : null
      }
      confirmLabel={suppress ? 'Suppress' : 'Unsuppress'}
      destructive={suppress}
      onConfirm={async (reason) => {
        if (!target) return false;
        const body = { reason };
        if (target.kind === 'indicator') {
          const m = suppress ? indicatorSuppress : indicatorUnsuppress;
          return (await m.submit({ path: { id: target.row.id }, body })).ok;
        }
        const m = suppress ? hashSuppress : hashUnsuppress;
        return (
          await m.submit({ path: { sha256: target.row.sha256, source: target.row.source }, body })
        ).ok;
      }}
      error={error ? <ErrorState error={error} compact /> : null}
    />
  );
}

/* ------------------------------------------------------------------------------------------ */

export function PlatformHashesTab() {
  const [state, setState] = useUrlState(CATALOG_URL_SHAPE);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<HashRow | null>(null);
  const [suppression, setSuppression] = useState<Suppression | null>(null);
  const canRemove = useCan('ThreatHashesController_remove_v1');
  const canSuppress = useCan('ThreatHashesController_suppress_v1');
  const sources = useSourceOptions();
  const list = useCursorList('ThreatHashesController_list_v1', {
    ...(state.source ? { source: state.source } : {}),
    ...(state.sha256 ? { sha256: state.sha256 } : {}),
    ...(state.sourceId ? { sourceId: state.sourceId } : {}),
    ...(state.status ? { status: state.status } : {}),
  });
  const remove = useApiMutation('ThreatHashesController_remove_v1', {
    successMessage: 'Hash removed from the catalogue.',
    invalidates: ['ThreatHashesController_list_v1'],
  });
  const columns = useMemo<DataTableColumn<HashRow>[]>(
    () => [
      {
        id: 'sha256',
        header: 'SHA-256',
        meta: { label: 'SHA-256' },
        cell: ({ row }) => <CopyableId value={row.original.sha256} label="SHA-256" max={24} />,
      },
      {
        id: 'source',
        header: 'Source',
        meta: { label: 'Source' },
        cell: ({ row }) => (
          <span className="grid gap-0.5">
            <span className="font-mono text-xs">{row.original.source}</span>
            {row.original.sourceKind ? (
              <span className="text-xs text-muted-foreground">
                {SOURCE_KIND_LABEL[row.original.sourceKind] ?? row.original.sourceKind}
              </span>
            ) : null}
          </span>
        ),
      },
      {
        id: 'severity',
        header: 'Severity',
        meta: { label: 'Severity' },
        cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
      },
      {
        id: 'confidence',
        header: 'Confidence',
        meta: { label: 'Confidence' },
        cell: ({ row }) => (
          <Confidence
            confidence={row.original.confidence}
            effective={row.original.effectiveConfidence}
          />
        ),
      },
      {
        id: 'trust',
        header: 'Trust',
        meta: { label: 'Trust', hideable: true },
        cell: ({ row }) => <TrustBadge trust={row.original.trust} />,
      },
      {
        id: 'gate',
        header: 'Gate',
        meta: { label: 'Gate' },
        cell: ({ row }) => <GateBadge gate={row.original.gate} />,
      },
      {
        id: 'status',
        header: 'Status',
        meta: { label: 'Status' },
        cell: ({ row }) => <IndicatorStatusBadge status={row.original.status} />,
      },
      {
        id: 'family',
        header: 'Family',
        meta: { label: 'Family', hideable: true },
        cell: ({ row }) => (
          <UntrustedText value={row.original.family} emptyLabel="None" maxLength={40} />
        ),
      },
      {
        id: 'reason',
        header: 'Reason',
        meta: { label: 'Reason', hideable: true },
        cell: ({ row }) => (
          <UntrustedText
            value={row.original.suppressionReason ?? row.original.reason}
            emptyLabel="None"
            maxLength={60}
          />
        ),
      },
      {
        id: 'lastSeenAt',
        header: 'Last seen',
        meta: { label: 'Last seen', hideable: true },
        cell: ({ row }) => <DateTime value={row.original.lastSeenAt} />,
      },
      {
        id: 'expiresAt',
        header: 'Expires',
        meta: { label: 'Expires', hideable: true },
        cell: ({ row }) => <DateTime value={row.original.expiresAt} emptyLabel="Never" />,
      },
    ],
    [],
  );
  return (
    <div className="grid gap-3">
      <div className="flex justify-end">
        <Can op="ThreatHashesController_add_v1">
          <Button onClick={() => setAdding(true)}>
            <PlusIcon aria-hidden />
            Add hash
          </Button>
        </Can>
      </div>
      <DataTable<HashRow>
        tableId="threat-hashes"
        caption="Known-threat hash catalogue"
        columns={columns}
        list={list}
        getRowId={(row) => `${row.sha256}:${row.source}`}
        getRowLabel={(row) => `hash ${row.sha256.slice(0, 12)} from ${row.source}`}
        rowActions={
          canRemove || canSuppress
            ? (row) => [
                ...(canSuppress
                  ? [
                      row.status === 'suppressed'
                        ? {
                            label: 'Unsuppress',
                            onSelect: () =>
                              setSuppression({ kind: 'hash', action: 'unsuppress', row }),
                          }
                        : {
                            label: 'Suppress',
                            onSelect: () =>
                              setSuppression({ kind: 'hash', action: 'suppress', row }),
                          },
                    ]
                  : []),
                ...(canRemove && row.source === 'analyst'
                  ? [{ label: 'Remove', destructive: true, onSelect: () => setRemoving(row) }]
                  : []),
              ]
            : undefined
        }
        isFiltered={Boolean(state.source || state.sha256 || state.sourceId || state.status)}
        onClearFilters={() =>
          setState({ source: undefined, sha256: undefined, sourceId: undefined, status: undefined })
        }
        emptyState={<EmptyState title="The catalogue is empty" />}
        filters={
          <>
            <TextFilter
              label="SHA-256"
              value={state.sha256}
              onChange={(sha256) => setState({ sha256 })}
              normalize={(v) => v.trim().toLowerCase()}
              validate={(v) => (/^[0-9a-f]{64}$/.test(v) ? null : '64 hexadecimal characters')}
              mono
            />
            <TextFilter
              label="Source"
              value={state.source}
              onChange={(source) => setState({ source })}
              placeholder="analyst, sandbox, feed:name"
              validate={(v) => (SOURCE.test(v) ? null : 'analyst, sandbox or feed:<name>')}
              mono
            />
            {sources.length > 0 ? (
              <SelectFilter
                label="Feed"
                value={state.sourceId}
                onChange={(sourceId) => setState({ sourceId })}
                options={sources}
              />
            ) : null}
            <SelectFilter
              label="Status"
              value={state.status}
              onChange={(status) => setState({ status })}
              options={STATUS_OPTIONS}
            />
          </>
        }
        mobileCard={(row) => (
          <div className="grid gap-1 text-sm">
            <CopyableId value={row.sha256} label="SHA-256" />
            <span className="flex items-center gap-2">
              <SeverityBadge severity={row.severity} /> <GateBadge gate={row.gate} /> {row.source}
            </span>
          </div>
        )}
      />
      <AddHashDialog open={adding} onOpenChange={setAdding} />
      <SuppressionDialog target={suppression} onClose={() => setSuppression(null)} />
      <ReasonConfirmDialog
        open={removing !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRemoving(null);
            remove.reset();
          }
        }}
        title="Remove this hash from the catalogue?"
        description={
          removing ? <span className="break-all font-mono text-xs">{removing.sha256}</span> : null
        }
        confirmLabel="Remove hash"
        destructive
        onConfirm={async (reason) => {
          if (!removing) return false;
          const outcome = await remove.submit({
            path: { sha256: removing.sha256 },
            query: { reason },
          });
          return outcome.ok;
        }}
        error={remove.error ? <ErrorState error={remove.error} compact /> : null}
      />
    </div>
  );
}

function AddHashDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [messages, setMessages] = useState<string[]>([]);
  const form = useZodForm(addHashSchema, {
    defaultValues: { sha256: '', md5: '', severity: 'high', family: '', reason: '', expiresOn: '' },
  });
  const mutation = useApiMutation('ThreatHashesController_add_v1', {
    successMessage: 'Hash added to the catalogue.',
    invalidates: ['ThreatHashesController_list_v1'],
  });
  const submit = form.handleSubmit(async (values) => {
    setMessages([]);
    const outcome = await mutation.submit({ body: addHashBody(values) });
    if (outcome.ok) {
      form.reset();
      onOpenChange(false);
    } else setMessages(applyApiErrors(form, outcome.error));
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Add a known-threat hash</DialogTitle>
          <DialogDescription>
            The attachment engine treats matching attachments as malicious for every organization
            (analyst entries are authoritative).
          </DialogDescription>
        </DialogHeader>
        <Form {...form}>
          <form
            onSubmit={(event) => void submit(event)}
            className="grid gap-4"
            noValidate
            aria-label="Add hash"
          >
            <FormErrorSummary messages={messages} requestId={mutation.error?.requestId} />
            <TextField control={form.control} name="sha256" label="SHA-256" required mono />
            <TextField control={form.control} name="md5" label="MD5" mono hint="Optional." />
            <div className="grid gap-4 sm:grid-cols-2">
              <SelectField
                control={form.control}
                name="severity"
                label="Severity"
                options={SEVERITIES}
                required
              />
              <TextField
                control={form.control}
                name="family"
                label="Family"
                hint="Optional, e.g. a malware family."
              />
            </div>
            <TextField
              control={form.control}
              name="reason"
              label="Reason"
              required
              multiline
              hint="Recorded with the entry and in the audit log."
            />
            <TextField
              control={form.control}
              name="expiresOn"
              label="Expires on (UTC)"
              type="date"
              hint="Optional; never expires when empty."
            />
            <DialogFooter>
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={mutation.isPending || mutation.retryAfterSeconds > 0}>
                {mutation.isPending ? 'Adding …' : 'Add hash'}
              </Button>
            </DialogFooter>
          </form>
        </Form>
      </DialogContent>
    </Dialog>
  );
}

/* ------------------------------------------------------------------------------------------ */

export function PlatformIndicatorsTab() {
  const [state, setState] = useUrlState(CATALOG_URL_SHAPE);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<IndicatorRow | null>(null);
  const [suppression, setSuppression] = useState<Suppression | null>(null);
  const canRemove = useCan('ThreatIndicatorsController_remove_v1');
  const canSuppress = useCan('ThreatIndicatorsController_suppress_v1');
  const sources = useSourceOptions();
  const filters: QueryParams<'ThreatIndicatorsController_list_v1'> = {
    ...(state.type ? { type: state.type } : {}),
    ...(state.source && !state.source.startsWith('sandbox') ? { source: state.source } : {}),
    ...(state.value && state.type ? { value: state.value } : {}),
    ...(state.sourceId ? { sourceId: state.sourceId } : {}),
    ...(state.status ? { status: state.status } : {}),
    ...(state.minConfidence ? { minConfidence: Number(state.minConfidence) } : {}),
  };
  const list = useCursorList('ThreatIndicatorsController_list_v1', filters);
  const remove = useApiMutation('ThreatIndicatorsController_remove_v1', {
    successMessage: 'Indicator removed.',
    invalidates: ['ThreatIndicatorsController_list_v1'],
  });
  const columns = useMemo<DataTableColumn<IndicatorRow>[]>(
    () => [
      {
        id: 'value',
        header: 'Value',
        meta: { label: 'Value' },
        cell: ({ row }) => (
          <UntrustedText
            value={row.original.value}
            maxLength={60}
            copy
            copyLabel="Copy indicator"
            mono
          />
        ),
      },
      {
        id: 'type',
        header: 'Type',
        meta: { label: 'Type' },
        cell: ({ row }) => typeLabel(row.original.type),
      },
      {
        id: 'severity',
        header: 'Severity',
        meta: { label: 'Severity' },
        cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
      },
      {
        id: 'source',
        header: 'Source',
        meta: { label: 'Source' },
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.source}</span>,
      },
      {
        id: 'confidence',
        header: 'Confidence',
        meta: { label: 'Confidence' },
        cell: ({ row }) => (
          <Confidence
            confidence={row.original.confidence}
            effective={row.original.effectiveConfidence}
          />
        ),
      },
      {
        id: 'trust',
        header: 'Trust',
        meta: { label: 'Trust', hideable: true },
        cell: ({ row }) => <TrustBadge trust={row.original.trust} />,
      },
      {
        id: 'gate',
        header: 'Gate',
        meta: { label: 'Gate' },
        cell: ({ row }) => <GateBadge gate={row.original.gate} />,
      },
      {
        id: 'status',
        header: 'Status',
        meta: { label: 'Status' },
        cell: ({ row }) => <IndicatorStatusBadge status={row.original.status} />,
      },
      {
        id: 'category',
        header: 'Category',
        meta: { label: 'Category', hideable: true },
        cell: ({ row }) => (row.original.category ? humanize(row.original.category) : 'None'),
      },
      {
        id: 'tags',
        header: 'Tags',
        meta: { label: 'Tags', hideable: true },
        cell: ({ row }) => <TagList tags={row.original.tags} />,
      },
      {
        id: 'hits',
        header: 'Hits',
        meta: { label: 'Hits', hideable: true },
        cell: ({ row }) => formatNumber(row.original.hitCount ?? null),
      },
      {
        id: 'reason',
        header: 'Reason',
        meta: { label: 'Reason', hideable: true },
        cell: ({ row }) => (
          <UntrustedText
            value={row.original.suppressionReason ?? row.original.reason}
            emptyLabel="None"
            maxLength={60}
          />
        ),
      },
      {
        id: 'expiresAt',
        header: 'Expires',
        meta: { label: 'Expires', hideable: true },
        cell: ({ row }) => <DateTime value={row.original.expiresAt} emptyLabel="Never" />,
      },
    ],
    [],
  );
  return (
    <div className="grid gap-3">
      <div className="flex justify-end">
        <Can op="ThreatIndicatorsController_add_v1">
          <Button onClick={() => setAdding(true)}>
            <PlusIcon aria-hidden />
            Add indicator
          </Button>
        </Can>
      </div>
      <DataTable<IndicatorRow>
        tableId="threat-indicators"
        caption="Platform threat indicators"
        columns={columns}
        list={list}
        getRowId={(row) => row.id}
        getRowLabel={(row) => `${row.type} indicator ${row.value.slice(0, 40)}`}
        rowActions={
          canRemove || canSuppress
            ? (row) => [
                ...(canSuppress
                  ? [
                      row.status === 'suppressed'
                        ? {
                            label: 'Unsuppress',
                            onSelect: () =>
                              setSuppression({ kind: 'indicator', action: 'unsuppress', row }),
                          }
                        : {
                            label: 'Suppress',
                            onSelect: () =>
                              setSuppression({ kind: 'indicator', action: 'suppress', row }),
                          },
                    ]
                  : []),
                ...(canRemove && (row.sourceKind ?? 'analyst') === 'analyst'
                  ? [{ label: 'Remove', destructive: true, onSelect: () => setRemoving(row) }]
                  : []),
              ]
            : undefined
        }
        isFiltered={Boolean(
          state.type ||
          state.source ||
          state.value ||
          state.sourceId ||
          state.status ||
          state.minConfidence,
        )}
        onClearFilters={() =>
          setState({
            type: undefined,
            source: undefined,
            value: undefined,
            sourceId: undefined,
            status: undefined,
            minConfidence: undefined,
          })
        }
        emptyState={<EmptyState title="No platform indicators" />}
        filters={
          <>
            <SelectFilter
              label="Type"
              value={state.type}
              onChange={(type) => setState({ type })}
              options={INDICATOR_TYPES.map((value) => ({ value, label: typeLabel(value) }))}
            />
            <TextFilter
              label="Value (needs a type)"
              value={state.value}
              onChange={(value) => setState({ value })}
              mono
            />
            <TextFilter
              label="Source"
              value={state.source}
              onChange={(source) => setState({ source })}
              placeholder="analyst, feed:name"
              validate={(v) =>
                /^(analyst|feed:[a-z0-9][a-z0-9_.-]{0,58})$/.test(v)
                  ? null
                  : 'analyst or feed:<name>'
              }
              mono
            />
            {sources.length > 0 ? (
              <SelectFilter
                label="Feed"
                value={state.sourceId}
                onChange={(sourceId) => setState({ sourceId })}
                options={sources}
              />
            ) : null}
            <SelectFilter
              label="Status"
              value={state.status}
              onChange={(status) => setState({ status })}
              options={STATUS_OPTIONS}
            />
            <SelectFilter
              label="Minimum confidence"
              value={state.minConfidence}
              onChange={(minConfidence) => setState({ minConfidence })}
              allLabel="Any"
              options={(['40', '50', '70', '80', '90'] as const).map((value) => ({
                value,
                label: `${value} or more`,
              }))}
            />
          </>
        }
        mobileCard={(row) => (
          <div className="grid gap-1 text-sm">
            <UntrustedText value={row.value} maxLength={48} mono />
            <span className="flex items-center gap-2">
              <SeverityBadge severity={row.severity} /> <GateBadge gate={row.gate} />{' '}
              {typeLabel(row.type)}
            </span>
          </div>
        )}
      />
      <AddIndicatorDialog open={adding} onOpenChange={setAdding} />
      <SuppressionDialog target={suppression} onClose={() => setSuppression(null)} />
      <ReasonConfirmDialog
        open={removing !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRemoving(null);
            remove.reset();
          }
        }}
        title="Remove this indicator?"
        description={removing ? <UntrustedText value={removing.value} maxLength={80} mono /> : null}
        confirmLabel="Remove indicator"
        destructive
        onConfirm={async (reason) => {
          if (!removing) return false;
          const outcome = await remove.submit({ path: { id: removing.id }, query: { reason } });
          return outcome.ok;
        }}
        error={remove.error ? <ErrorState error={remove.error} compact /> : null}
      />
    </div>
  );
}

function AddIndicatorDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [messages, setMessages] = useState<string[]>([]);
  const form = useZodForm(addIndicatorSchema, {
    defaultValues: {
      type: 'domain',
      value: '',
      severity: 'high',
      category: 'phishing',
      reason: '',
      tags: '',
      expiresOn: '',
    },
  });
  const mutation = useApiMutation('ThreatIndicatorsController_add_v1', {
    successMessage: 'Indicator added.',
    invalidates: ['ThreatIndicatorsController_list_v1'],
  });
  const submit = form.handleSubmit(async (values) => {
    setMessages([]);
    const outcome = await mutation.submit({ body: addIndicatorBody(values) });
    if (outcome.ok) {
      form.reset();
      onOpenChange(false);
    } else setMessages(applyApiErrors(form, outcome.error));
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Add a platform indicator</DialogTitle>
          <DialogDescription>
            Analyst indicators are authoritative: high and critical ones block matching mail for
            every organization.
          </DialogDescription>
        </DialogHeader>
        <Form {...form}>
          <form
            onSubmit={(event) => void submit(event)}
            className="grid gap-4"
            noValidate
            aria-label="Add indicator"
          >
            <FormErrorSummary messages={messages} requestId={mutation.error?.requestId} />
            <div className="grid gap-4 sm:grid-cols-3">
              <SelectField
                control={form.control}
                name="type"
                label="Type"
                options={INDICATOR_TYPES}
                labels={{ url: 'URL', ip: 'IP address', cidr: 'Network (CIDR)' }}
                required
              />
              <SelectField
                control={form.control}
                name="severity"
                label="Severity"
                options={SEVERITIES}
                required
              />
              <SelectField
                control={form.control}
                name="category"
                label="Category"
                options={CATEGORIES}
                required
                labels={{ c2: 'Command and control' }}
              />
            </div>
            <TextField control={form.control} name="value" label="Value" required mono />
            <TextField
              control={form.control}
              name="reason"
              label="Reason"
              required
              multiline
              hint="Recorded with the indicator and in the audit log."
            />
            <TextField
              control={form.control}
              name="tags"
              label="Tags"
              mono
              hint="Optional, separated by spaces or commas."
            />
            <TextField
              control={form.control}
              name="expiresOn"
              label="Expires on (UTC)"
              type="date"
              hint="Optional; never expires when empty."
            />
            <DialogFooter>
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={mutation.isPending || mutation.retryAfterSeconds > 0}>
                {mutation.isPending ? 'Adding …' : 'Add indicator'}
              </Button>
            </DialogFooter>
          </form>
        </Form>
      </DialogContent>
    </Dialog>
  );
}
