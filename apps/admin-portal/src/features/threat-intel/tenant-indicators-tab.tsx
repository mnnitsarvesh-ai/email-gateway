'use client';

import { PlusIcon, UploadIcon } from 'lucide-react';
import { useMemo, useState } from 'react';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/data-table';
import { DateTime } from '@/components/domain/date-time';
import { SeverityBadge } from '@/components/domain/badges';
import { ToneBadge } from '@/components/domain/tone-badge';
import { UntrustedText } from '@/components/domain/untrusted-text';
import { FormErrorSummary, applyApiErrors, useZodForm } from '@/components/form';
import { KpiTile } from '@/components/kpi-tile';
import { ConfirmDialog } from '@/components/confirm-dialog';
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
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { useUrlState } from '@/hooks/use-url-state';
import { useApiMutation, useApiQuery, useCursorList } from '@/lib/api/hooks';
import type { ListItem, QueryParams, SuccessBody } from '@/lib/api/types';
import { Can } from '@/lib/auth/can';
import { useCan, useMe } from '@/lib/auth/me';
import { formatNumber, humanize } from '@/lib/format';
import { MfaRequiredNotice } from '@/features/policies/dlp-bec/kit';
import { SelectFilter, TextFilter } from '@/features/reports/filters';
import {
  BULK_MAX,
  bulkResultLabel,
  parseBulkText,
  type BulkDefaults,
  type ParsedRow,
} from './bulk-parse';
import { SelectField, TextField } from './form-fields';
import { IndicatorStatusBadge, TagList, typeLabel } from './intel-ui';
import {
  CATEGORIES,
  SEVERITIES,
  TENANT_INDICATOR_TYPES,
  dayOf,
  tenantIndicatorBody,
  tenantIndicatorEditSchema,
  tenantIndicatorPatch,
  tenantIndicatorSchema,
} from './schemas';

type Row = ListItem<'ThreatIntelIndicatorsController_list_v1'>;

export const OURS_URL_SHAPE = {
  type: z.enum(TENANT_INDICATOR_TYPES).optional().catch(undefined),
  status: z.enum(['active', 'suppressed']).optional().catch(undefined),
  expired: z.enum(['true', 'false']).optional().catch(undefined),
  value: z.string().min(1).max(4096).optional().catch(undefined),
};

const SEVERITY_EFFECT =
  'High and critical make your mail with this value malicious; low and medium make it suspicious. Only your organization is affected.';

/**
 * "Our indicators" (step ATP-1 TI4, D9): the organization's own URL, domain, IP and CIDR
 * indicators. Reading needs `threat_intel:read`; adding, the bulk paste, editing and deleting
 * need `threat_intel:manage` and an MFA session (`403 mfa_required` raises the step-up dialog).
 */
export function TenantIndicatorsTab() {
  const [state, setState] = useUrlState(OURS_URL_SHAPE);
  const [adding, setAdding] = useState(false);
  const [bulk, setBulk] = useState(false);
  const [editing, setEditing] = useState<Row | null>(null);
  const [removing, setRemoving] = useState<Row | null>(null);
  const canUpdate = useCan('ThreatIntelIndicatorsController_update_v1');
  const canRemove = useCan('ThreatIntelIndicatorsController_remove_v1');
  const canAdd = useCan('ThreatIntelIndicatorsController_add_v1');
  const mfaSession = useMe().data?.session.mfaAuthenticated === true;
  const filters: QueryParams<'ThreatIntelIndicatorsController_list_v1'> = {
    ...(state.type ? { type: state.type } : {}),
    ...(state.status ? { status: state.status } : {}),
    ...(state.expired ? { expired: state.expired } : {}),
    ...(state.value ? { value: state.value } : {}),
  };
  const list = useCursorList('ThreatIntelIndicatorsController_list_v1', filters);
  const remove = useApiMutation('ThreatIntelIndicatorsController_remove_v1', {
    successMessage: 'Indicator deleted.',
    invalidates: [
      'ThreatIntelIndicatorsController_list_v1',
      'ThreatIntelIndicatorsController_summary_v1',
    ],
  });
  const columns = useMemo<DataTableColumn<Row>[]>(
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
        id: 'confidence',
        header: 'Confidence',
        meta: { label: 'Confidence' },
        cell: ({ row }) => <span className="tabular-nums">{row.original.confidence}</span>,
      },
      {
        id: 'status',
        header: 'Status',
        meta: { label: 'Status' },
        cell: ({ row }) =>
          row.original.expired ? (
            <ToneBadge tone="neutral">Expired</ToneBadge>
          ) : (
            <IndicatorStatusBadge status={row.original.status} />
          ),
      },
      {
        id: 'category',
        header: 'Category',
        meta: { label: 'Category', hideable: true },
        cell: ({ row }) => (row.original.category ? humanize(row.original.category) : 'None'),
      },
      {
        id: 'reason',
        header: 'Reason',
        meta: { label: 'Reason', hideable: true },
        cell: ({ row }) => (
          <UntrustedText value={row.original.reason} emptyLabel="None" maxLength={60} />
        ),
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
        cell: ({ row }) => (
          <span title="Matches in your organization's mail (hourly totals)">
            {formatNumber(row.original.hitCount)}
          </span>
        ),
      },
      {
        id: 'expiresAt',
        header: 'Expires',
        meta: { label: 'Expires' },
        cell: ({ row }) => <DateTime value={row.original.expiresAt} emptyLabel="Never" />,
      },
    ],
    [],
  );
  const filtered = Boolean(state.type || state.status || state.expired || state.value);
  return (
    <div className="grid gap-4">
      <SummaryTiles />
      {(canAdd || canUpdate || canRemove) && !mfaSession ? (
        <MfaRequiredNotice action="Adding, changing or deleting indicators" />
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Can op="ThreatIntelIndicatorsController_bulkAdd_v1">
          <Button variant="outline" onClick={() => setBulk(true)}>
            <UploadIcon aria-hidden />
            Bulk add
          </Button>
        </Can>
        <Can op="ThreatIntelIndicatorsController_add_v1">
          <Button onClick={() => setAdding(true)}>
            <PlusIcon aria-hidden />
            Add indicator
          </Button>
        </Can>
      </div>
      <DataTable<Row>
        tableId="tenant-threat-indicators"
        caption="Your organization's threat indicators"
        columns={columns}
        list={list}
        getRowId={(row) => row.id}
        getRowLabel={(row) => `${row.type} indicator ${row.value.slice(0, 40)}`}
        rowActions={
          canUpdate || canRemove
            ? (row) => [
                ...(canUpdate ? [{ label: 'Edit', onSelect: () => setEditing(row) }] : []),
                ...(canRemove
                  ? [{ label: 'Delete', destructive: true, onSelect: () => setRemoving(row) }]
                  : []),
              ]
            : undefined
        }
        isFiltered={filtered}
        onClearFilters={() =>
          setState({ type: undefined, status: undefined, expired: undefined, value: undefined })
        }
        emptyState={
          <EmptyState
            title="No indicators yet"
            description="Add URLs, domains, IP addresses or networks that should count as threats in your organization's mail."
          />
        }
        filters={
          <>
            <SelectFilter
              label="Type"
              value={state.type}
              onChange={(type) => setState({ type })}
              options={TENANT_INDICATOR_TYPES.map((value) => ({ value, label: typeLabel(value) }))}
            />
            <SelectFilter
              label="Status"
              value={state.status}
              onChange={(status) => setState({ status })}
              options={[
                { value: 'active', label: 'Active' },
                { value: 'suppressed', label: 'Suppressed' },
              ]}
            />
            <SelectFilter
              label="Expiry"
              value={state.expired}
              onChange={(expired) => setState({ expired })}
              options={[
                { value: 'false', label: 'Not expired' },
                { value: 'true', label: 'Expired' },
              ]}
            />
            <TextFilter
              label="Value"
              value={state.value}
              onChange={(value) => setState({ value })}
              mono
            />
          </>
        }
        mobileCard={(row) => (
          <div className="grid gap-1 text-sm">
            <UntrustedText value={row.value} maxLength={48} mono />
            <span className="flex items-center gap-2">
              <SeverityBadge severity={row.severity} /> {typeLabel(row.type)}
            </span>
          </div>
        )}
      />
      <AddIndicatorDialog open={adding} onOpenChange={setAdding} />
      <BulkAddDialog open={bulk} onOpenChange={setBulk} />
      <EditIndicatorDialog row={editing} onClose={() => setEditing(null)} />
      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRemoving(null);
            remove.reset();
          }
        }}
        title="Delete this indicator?"
        description={
          removing ? (
            <span className="grid gap-1">
              <UntrustedText value={removing.value} maxLength={80} mono />
              <span>Your mail is no longer matched against it.</span>
            </span>
          ) : null
        }
        confirmLabel="Delete indicator"
        destructive
        onConfirm={async () => {
          if (!removing) return false;
          const outcome = await remove.submit({ path: { id: removing.id } });
          return outcome.ok;
        }}
        error={remove.error ? <ErrorState error={remove.error} compact /> : null}
      />
    </div>
  );
}

/** Own counts and the freshness of platform intelligence (no source names, TI-I7). */
function SummaryTiles() {
  const summary = useApiQuery('ThreatIntelIndicatorsController_summary_v1');
  const s = summary.data;
  const common = {
    loading: summary.isLoading,
    error: summary.error ?? undefined,
    onRetry: () => void summary.refetch(),
  };
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <KpiTile
        label="Your indicators"
        value={s?.total}
        subtitle={s ? `Limit ${formatNumber(s.limit)}` : undefined}
        definition="Indicators your organization added (every status)."
        emptyText="No indicators"
        {...common}
      />
      <KpiTile
        label="Active"
        value={s?.byStatus.active}
        subtitle={
          s
            ? `URL ${s.byType.url} · domain ${s.byType.domain} · IP ${s.byType.ip} · CIDR ${s.byType.cidr}`
            : undefined
        }
        definition="Indicators that currently match your mail."
        emptyText="None"
        {...common}
      />
      <KpiTile
        label="Expired"
        value={s?.expired}
        definition="Indicators past their expiry; they no longer match."
        emptyText="None"
        {...common}
      />
      <KpiTile
        label="Platform intelligence"
        value={s?.platform.enabledSources}
        subtitle={
          s ? (
            s.platform.latestSuccessAt ? (
              <span>
                Latest update <DateTime value={s.platform.latestSuccessAt} />
              </span>
            ) : (
              'No feed update yet'
            )
          ) : undefined
        }
        definition="Number of enabled platform threat feeds and the time of the latest successful update. Analyst and sandbox intelligence always applies."
        emptyText="None"
        {...common}
      />
    </div>
  );
}

const DEFAULT_ADD = {
  type: 'domain' as const,
  value: '',
  severity: 'high' as const,
  confidence: '100',
  category: 'none' as const,
  reason: '',
  tags: '',
  expiresOn: '',
};

function AddIndicatorDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [messages, setMessages] = useState<string[]>([]);
  const form = useZodForm(tenantIndicatorSchema, { defaultValues: DEFAULT_ADD });
  const mutation = useApiMutation('ThreatIntelIndicatorsController_add_v1', {
    successMessage: 'Indicator added.',
    invalidates: [
      'ThreatIntelIndicatorsController_list_v1',
      'ThreatIntelIndicatorsController_summary_v1',
    ],
  });
  const submit = form.handleSubmit(async (values) => {
    setMessages([]);
    const outcome = await mutation.submit({ body: tenantIndicatorBody(values) });
    if (outcome.ok) {
      form.reset(DEFAULT_ADD);
      onOpenChange(false);
    } else setMessages(applyApiErrors(form, outcome.error));
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Add an indicator</DialogTitle>
          <DialogDescription>{SEVERITY_EFFECT}</DialogDescription>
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
                options={TENANT_INDICATOR_TYPES}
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
              <TextField
                control={form.control}
                name="confidence"
                label="Confidence"
                required
                hint="0–100"
              />
            </div>
            <TextField
              control={form.control}
              name="value"
              label="Value"
              required
              mono
              hint="A domain also matches its subdomains. Networks: IPv4 /16–/31, IPv6 /32–/120."
            />
            <div className="grid gap-4 sm:grid-cols-2">
              <SelectField
                control={form.control}
                name="category"
                label="Category"
                options={['none', ...CATEGORIES]}
                labels={{ none: 'None', c2: 'Command and control' }}
              />
              <TextField
                control={form.control}
                name="expiresOn"
                label="Expires on (UTC)"
                type="date"
                hint="Optional; at most 730 days ahead."
              />
            </div>
            <TextField
              control={form.control}
              name="reason"
              label="Reason"
              multiline
              hint="Optional; recorded in the audit log."
            />
            <TextField
              control={form.control}
              name="tags"
              label="Tags"
              mono
              hint="Optional, separated by spaces or commas, e.g. tlp:green family:kit."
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

function EditIndicatorDialog({ row, onClose }: { row: Row | null; onClose: () => void }) {
  return (
    <Dialog open={row !== null} onOpenChange={(open) => (!open ? onClose() : undefined)}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Edit indicator</DialogTitle>
          <DialogDescription>
            {row ? <UntrustedText value={row.value} maxLength={80} mono /> : null}
          </DialogDescription>
        </DialogHeader>
        {row ? <EditForm key={`${row.id}:${row.version}`} row={row} onDone={onClose} /> : null}
      </DialogContent>
    </Dialog>
  );
}

function EditForm({ row, onDone }: { row: Row; onDone: () => void }) {
  const [messages, setMessages] = useState<string[]>([]);
  const form = useZodForm(tenantIndicatorEditSchema, {
    defaultValues: {
      severity: row.severity,
      confidence: String(row.confidence),
      category: row.category ?? 'none',
      reason: row.reason ?? '',
      tags: row.tags.join(' '),
      expiresOn: dayOf(row.expiresAt),
    },
  });
  const mutation = useApiMutation('ThreatIntelIndicatorsController_update_v1', {
    successMessage: 'Indicator updated.',
    invalidates: [
      'ThreatIntelIndicatorsController_list_v1',
      'ThreatIntelIndicatorsController_summary_v1',
    ],
  });
  const submit = form.handleSubmit(async (values) => {
    setMessages([]);
    const outcome = await mutation.submit({
      path: { id: row.id },
      body: tenantIndicatorPatch(row.version, values),
    });
    if (outcome.ok) onDone();
    else if (outcome.error.code === 'ti_indicator_conflict')
      setMessages([
        'Someone else changed this indicator in the meantime. Close the dialog and edit it again to see the current values.',
      ]);
    else setMessages(applyApiErrors(form, outcome.error));
  });
  return (
    <Form {...form}>
      <form
        onSubmit={(event) => void submit(event)}
        className="grid gap-4"
        noValidate
        aria-label="Edit indicator"
      >
        <FormErrorSummary messages={messages} requestId={mutation.error?.requestId} />
        <div className="grid gap-4 sm:grid-cols-3">
          <SelectField
            control={form.control}
            name="severity"
            label="Severity"
            options={SEVERITIES}
            required
          />
          <TextField control={form.control} name="confidence" label="Confidence" required />
          <SelectField
            control={form.control}
            name="category"
            label="Category"
            options={['none', ...CATEGORIES]}
            labels={{ none: 'None', c2: 'Command and control' }}
          />
        </div>
        <TextField
          control={form.control}
          name="expiresOn"
          label="Expires on (UTC)"
          type="date"
          hint="Empty = never expires."
        />
        <TextField control={form.control} name="reason" label="Reason" multiline />
        <TextField control={form.control} name="tags" label="Tags" mono />
        <DialogFooter>
          <Button variant="outline" onClick={onDone}>
            Cancel
          </Button>
          <Button type="submit" disabled={mutation.isPending || mutation.retryAfterSeconds > 0}>
            {mutation.isPending ? 'Saving …' : 'Save changes'}
          </Button>
        </DialogFooter>
      </form>
    </Form>
  );
}

const BULK_DEFAULTS: BulkDefaults = { severity: 'high', confidence: 100, category: '', reason: '' };

/**
 * Bulk paste or CSV upload, parsed in the browser into the bulk route (≤ 500 entries). Rows the
 * browser refuses are listed and not sent; the api's answer is shown per row.
 */
function BulkAddDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [text, setText] = useState('');
  const [severity, setSeverity] = useState<BulkDefaults['severity']>('high');
  const [result, setResult] = useState<{
    rows: ParsedRow[];
    sent: ParsedRow[];
    body: SuccessBody<'ThreatIntelIndicatorsController_bulkAdd_v1'>;
  } | null>(null);
  const mutation = useApiMutation('ThreatIntelIndicatorsController_bulkAdd_v1', {
    invalidates: [
      'ThreatIntelIndicatorsController_list_v1',
      'ThreatIntelIndicatorsController_summary_v1',
    ],
  });
  const rows = useMemo(() => parseBulkText(text, { ...BULK_DEFAULTS, severity }), [text, severity]);
  const valid = rows.filter((r) => r.entry !== null);
  const problems = rows.filter((r) => r.problem !== null);
  const tooMany = valid.length > BULK_MAX;
  const close = (next: boolean) => {
    if (!next) {
      setText('');
      setResult(null);
      mutation.reset();
    }
    onOpenChange(next);
  };
  const send = async () => {
    const outcome = await mutation.submit({
      body: { entries: valid.map((r) => r.entry!) },
    });
    if (outcome.ok) setResult({ rows, sent: valid, body: outcome.data });
  };
  const readFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 1_000_000) {
      setText('');
      return;
    }
    setText(await file.text());
  };
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>Bulk add indicators</DialogTitle>
          <DialogDescription>
            Paste one value per line, or a CSV with a header row (type, value, severity, confidence,
            category, reason, tags, expires). The file is read in your browser; at most {BULK_MAX}{' '}
            entries per request.
          </DialogDescription>
        </DialogHeader>
        {result ? (
          <BulkResults result={result} />
        ) : (
          <div className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="ti-bulk-text">Indicators</Label>
              <Textarea
                id="ti-bulk-text"
                value={text}
                onChange={(event) => setText(event.target.value)}
                rows={8}
                spellCheck={false}
                className="font-mono text-xs"
                aria-describedby="ti-bulk-hint"
              />
              <p id="ti-bulk-hint" className="text-xs text-muted-foreground">
                Lines starting with # are ignored. Rows without a severity use the default below.
              </p>
            </div>
            <div className="flex flex-wrap items-end gap-4">
              <div className="grid gap-2">
                <Label htmlFor="ti-bulk-file">Or upload a CSV or text file</Label>
                <input
                  id="ti-bulk-file"
                  type="file"
                  accept=".csv,.txt,text/csv,text/plain"
                  className="text-sm"
                  onChange={(event) => void readFile(event.target.files?.[0])}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="ti-bulk-severity">Default severity</Label>
                <select
                  id="ti-bulk-severity"
                  className="h-9 rounded-md border bg-background px-2 text-sm"
                  value={severity}
                  onChange={(event) => setSeverity(event.target.value as BulkDefaults['severity'])}
                >
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {humanize(s)}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <p className="text-sm" aria-live="polite">
              {rows.length === 0
                ? 'Nothing to add yet.'
                : `${valid.length} ready to send, ${problems.length} refused in the browser.`}
              {tooMany ? ` At most ${BULK_MAX} entries per request: split the list.` : ''}
            </p>
            {problems.length > 0 ? (
              <ul className="grid gap-1 text-sm" aria-label="Rows refused in the browser">
                {problems.slice(0, 50).map((p) => (
                  <li key={p.line} className="flex flex-wrap gap-2">
                    <span className="text-muted-foreground">Line {p.line}:</span>
                    <UntrustedText value={p.value || '(empty)'} maxLength={60} mono />
                    <span className="text-destructive">{p.problem}</span>
                  </li>
                ))}
              </ul>
            ) : null}
            {mutation.error ? <ErrorState error={mutation.error} compact /> : null}
            <DialogFooter>
              <Button variant="outline" onClick={() => close(false)}>
                Cancel
              </Button>
              <Button
                onClick={() => void send()}
                disabled={
                  valid.length === 0 ||
                  tooMany ||
                  mutation.isPending ||
                  mutation.retryAfterSeconds > 0
                }
              >
                {mutation.isPending ? 'Adding …' : `Add ${valid.length} indicators`}
              </Button>
            </DialogFooter>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

function BulkResults({
  result,
}: {
  result: {
    rows: ParsedRow[];
    sent: ParsedRow[];
    body: SuccessBody<'ThreatIntelIndicatorsController_bulkAdd_v1'>;
  };
}) {
  const { body, sent, rows } = result;
  const refused = rows.filter((r) => r.problem !== null);
  return (
    <div className="grid gap-3 text-sm">
      <p role="status">
        {body.created} added, {body.exists} already listed, {body.invalid} refused by the server
        {refused.length > 0 ? `, ${refused.length} refused in the browser` : ''}.
      </p>
      <div
        className="max-h-96 overflow-auto"
        role="group"
        aria-label="Results"
        // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrollable region
        tabIndex={0}
      >
        <table className="w-full border-collapse text-sm">
          <caption className="sr-only">Result per row</caption>
          <thead>
            <tr className="border-b text-xs text-muted-foreground">
              <th scope="col" className="px-2 py-1.5 text-left font-semibold">
                Line
              </th>
              <th scope="col" className="px-2 py-1.5 text-left font-semibold">
                Value
              </th>
              <th scope="col" className="px-2 py-1.5 text-left font-semibold">
                Result
              </th>
            </tr>
          </thead>
          <tbody>
            {body.results.map((r) => {
              const row = sent[r.index];
              return (
                <tr key={r.index} className="border-b last:border-0">
                  <td className="px-2 py-1.5">{row?.line ?? r.index + 1}</td>
                  <td className="px-2 py-1.5">
                    <UntrustedText value={row?.value ?? ''} maxLength={60} mono />
                  </td>
                  <td className="px-2 py-1.5">{bulkResultLabel(r.result)}</td>
                </tr>
              );
            })}
            {refused.map((r) => (
              <tr key={`p-${r.line}`} className="border-b last:border-0">
                <td className="px-2 py-1.5">{r.line}</td>
                <td className="px-2 py-1.5">
                  <UntrustedText value={r.value || '(empty)'} maxLength={60} mono />
                </td>
                <td className="px-2 py-1.5">Not sent: {r.problem}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
