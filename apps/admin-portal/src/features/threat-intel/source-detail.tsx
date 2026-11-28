'use client';

import { useMemo, useState } from 'react';
import { DataTable, type DataTableColumn } from '@/components/data-table';
import { CopyableId } from '@/components/domain/copyable-id';
import { DateTime } from '@/components/domain/date-time';
import { SeverityBadge } from '@/components/domain/badges';
import { ToneBadge } from '@/components/domain/tone-badge';
import { UntrustedText } from '@/components/domain/untrusted-text';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { EmptyState } from '@/components/states/empty-state';
import { ErrorState } from '@/components/states/error-state';
import { LoadingState } from '@/components/states/loading-state';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { useApiMutation, useApiQuery, useCursorList } from '@/lib/api/hooks';
import type { ApiError } from '@/lib/api/errors';
import type { ListItem } from '@/lib/api/types';
import { useCan } from '@/lib/auth/me';
import { formatBytes, formatDuration, formatNumber, humanize } from '@/lib/format';
import { CodeList, DetailList } from '@/features/messages/controls';
import { FORMAT_LABEL, RunStatusBadge, SourceHealth, TrustBadge } from './intel-ui';
import { SourceEditor } from './source-editor';
import type { SourceView } from './source-form';

type Run = ListItem<'ThreatIntelSourcesController_listRuns_v1'>;

const INVALIDATE = [
  'ThreatIntelSourcesController_list_v1',
  'ThreatIntelSourcesController_get_v1',
  'ThreatIntelSourcesController_listRuns_v1',
] as const;

const SECTION = 'grid gap-3 border-t pt-4';

/** Text of the known 4xx codes of the source actions (the ErrorState shows code + request id). */
export function sourceActionHint(error: ApiError | null): string | null {
  if (!error) return null;
  const hints: Record<string, string> = {
    ti_source_licence_unconfirmed:
      'Confirm the licence of the current licence fields before enabling the source.',
    ti_source_config_invalid: 'The format settings are not valid: edit the source.',
    ti_source_credential_missing: 'The source authenticates: set its credential first.',
    ti_source_disabled: 'Enable the source before requesting a sync.',
    ti_source_enabled: 'Disable the source before deleting it.',
    ti_source_licence_changed: 'The licence fields changed meanwhile: review them again.',
    ti_source_licence_missing: 'Add a licence name or a terms note before confirming.',
    ti_source_deleting: 'The source is being deleted.',
  };
  return hints[error.code] ?? null;
}

/**
 * Source page in a drawer (`?source=<publicId>`): health, licence (confirmation dialog with the
 * current fields), write-only credential (set / replace / clear; never displayed), enable,
 * disable, sync now, delete (only when disabled) and the sync history with run details.
 */
export function SourceDetail({
  sourceId,
  runId,
  onClose,
  onRun,
}: {
  sourceId: string | undefined;
  runId: string | undefined;
  onClose: () => void;
  onRun: (runId: string | undefined) => void;
}) {
  const detail = useApiQuery(
    'ThreatIntelSourcesController_get_v1',
    { path: { publicId: sourceId ?? '' } },
    { enabled: Boolean(sourceId) },
  );
  const s = detail.data;
  return (
    <Sheet open={Boolean(sourceId)} onOpenChange={(next) => (!next ? onClose() : undefined)}>
      <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-3xl">
        <SheetHeader>
          <SheetTitle>{s ? s.displayName : 'Threat-intelligence source'}</SheetTitle>
          <SheetDescription>
            {s ? (
              <span className="font-mono">{s.sourceKey}</span>
            ) : (
              'Health, licence, credential and sync history'
            )}
          </SheetDescription>
        </SheetHeader>
        <div className="grid gap-4 px-4 pb-6">
          {detail.isLoading ? (
            <LoadingState label="Loading the source" rows={6} />
          ) : detail.error ? (
            <ErrorState error={detail.error} onRetry={() => void detail.refetch()} compact />
          ) : s ? (
            <SourceBody source={s} onClose={onClose} runId={runId} onRun={onRun} />
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}

function SourceBody({
  source: s,
  onClose,
  runId,
  onRun,
}: {
  source: SourceView;
  onClose: () => void;
  runId: string | undefined;
  onRun: (runId: string | undefined) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [confirmLicence, setConfirmLicence] = useState(false);
  const [credential, setCredential] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const canUpdate = useCan('ThreatIntelSourcesController_update_v1');
  const canEnable = useCan('ThreatIntelSourcesController_enable_v1');
  const canDisable = useCan('ThreatIntelSourcesController_disable_v1');
  const canSync = useCan('ThreatIntelSourcesController_requestSync_v1');
  const canRemove = useCan('ThreatIntelSourcesController_remove_v1');
  const canCredential = useCan('ThreatIntelSourcesController_setCredential_v1');
  const canClear = useCan('ThreatIntelSourcesController_clearCredential_v1');
  const canConfirm = useCan('ThreatIntelSourcesController_confirmLicence_v1');
  const path = { path: { publicId: s.id } };
  const enable = useApiMutation('ThreatIntelSourcesController_enable_v1', {
    successMessage: 'Source enabled.',
    invalidates: INVALIDATE,
  });
  const disable = useApiMutation('ThreatIntelSourcesController_disable_v1', {
    successMessage: 'Source disabled: its entries stopped matching.',
    invalidates: INVALIDATE,
  });
  const sync = useApiMutation('ThreatIntelSourcesController_requestSync_v1', {
    successMessage: 'Sync requested: the intel-worker starts it within a few seconds.',
    invalidates: INVALIDATE,
  });
  const remove = useApiMutation('ThreatIntelSourcesController_remove_v1', {
    successMessage: 'Deletion requested: the intel-worker removes its entries, then the source.',
    invalidates: INVALIDATE,
  });
  const clear = useApiMutation('ThreatIntelSourcesController_clearCredential_v1', {
    successMessage: 'Credential cleared.',
    invalidates: INVALIDATE,
  });
  const actionError = enable.error ?? disable.error ?? sync.error ?? null;
  const deleting_ = s.status === 'deleting';
  return (
    <>
      <div className="flex flex-wrap gap-2" role="group" aria-label="Source actions">
        {canUpdate && !deleting_ ? (
          <Button size="sm" variant="outline" onClick={() => setEditing(true)}>
            Edit
          </Button>
        ) : null}
        {!s.enabled && canEnable && !deleting_ ? (
          <Button
            size="sm"
            disabled={enable.isPending || !s.licence.confirmed}
            title={s.licence.confirmed ? undefined : 'Confirm the licence first'}
            onClick={() => {
              disable.reset();
              sync.reset();
              void enable.submit(path);
            }}
          >
            Enable
          </Button>
        ) : null}
        {s.enabled && canDisable ? (
          <Button
            size="sm"
            variant="outline"
            disabled={disable.isPending}
            onClick={() => {
              enable.reset();
              sync.reset();
              void disable.submit(path);
            }}
          >
            Disable
          </Button>
        ) : null}
        {canSync && !deleting_ ? (
          <Button
            size="sm"
            variant="outline"
            disabled={!s.enabled || sync.isPending || sync.retryAfterSeconds > 0}
            title={s.enabled ? undefined : 'Enable the source first'}
            onClick={() => {
              enable.reset();
              disable.reset();
              void sync.submit(path);
            }}
          >
            {sync.retryAfterSeconds > 0 ? `Sync now (${sync.retryAfterSeconds} s)` : 'Sync now'}
          </Button>
        ) : null}
        {canRemove && !s.enabled && !deleting_ ? (
          <Button size="sm" variant="destructive" onClick={() => setDeleting(true)}>
            Delete…
          </Button>
        ) : null}
      </div>
      {!s.licence.confirmed && !deleting_ ? (
        <p className="text-sm text-muted-foreground">
          The licence is not confirmed: the source cannot be enabled yet.
        </p>
      ) : null}
      {actionError ? (
        <div className="grid gap-1">
          {sourceActionHint(actionError) ? (
            <p className="text-sm">{sourceActionHint(actionError)}</p>
          ) : null}
          <ErrorState error={actionError} compact />
        </div>
      ) : null}

      <DetailList
        items={[
          { label: 'State', value: <SourceHealth source={s} /> },
          { label: 'Trust', value: <TrustBadge trust={s.trust} /> },
          { label: 'Format', value: FORMAT_LABEL[s.format] ?? s.format },
          { label: 'URL', value: <UntrustedText value={s.url} mono maxLength={120} copy /> },
          {
            label: 'Description',
            value: <UntrustedText value={s.description} emptyLabel="None" maxLength={300} />,
          },
          { label: 'Schedule', value: `Every ${formatNumber(s.scheduleMinutes)} minutes` },
          {
            label: 'Last success',
            value: <DateTime value={s.lastSuccessAt} emptyLabel="Never" />,
          },
          {
            label: 'Last failure',
            value: (
              <span className="flex flex-wrap items-center gap-2">
                <DateTime value={s.lastFailureAt} emptyLabel="Never" />
                {s.lastErrorCode ? (
                  <span className="font-mono text-xs">{s.lastErrorCode}</span>
                ) : null}
              </span>
            ),
          },
          { label: 'Consecutive failures', value: formatNumber(s.consecutiveFailures) },
          { label: 'Active indicators', value: formatNumber(s.activeIndicatorCount) },
          { label: 'Next run', value: <DateTime value={s.nextRunAt} emptyLabel="Not scheduled" /> },
          {
            label: 'Sync requested',
            value: <DateTime value={s.syncRequestedAt} emptyLabel="No" />,
          },
          {
            label: 'Defaults',
            value: (
              <span className="flex flex-wrap items-center gap-2">
                confidence {s.defaultConfidence} · <SeverityBadge severity={s.defaultSeverity} />
                {s.defaultCategory ? ` · ${humanize(s.defaultCategory)}` : ''}
                {s.defaultTtlDays ? ` · expires after ${s.defaultTtlDays} days` : ''}
              </span>
            ),
          },
          {
            label: 'Missing entries',
            value:
              s.removalMode === 'expire_missing'
                ? 'Expire when no longer listed (guarded against mass removal)'
                : 'Kept until they expire or are revoked',
          },
          { label: 'Rspamd export', value: s.rspamdExport ? 'On' : 'Off' },
        ]}
      />

      <section className={SECTION} aria-labelledby="ti-licence-heading">
        <h3 id="ti-licence-heading" className="text-sm font-semibold">
          Licence
        </h3>
        <DetailList
          items={[
            {
              label: 'Licence',
              value: (
                <UntrustedText value={s.licenceName} emptyLabel="Not stated" maxLength={128} />
              ),
            },
            {
              label: 'Licence URL',
              value: <UntrustedText value={s.licenceUrl} emptyLabel="None" mono maxLength={120} />,
            },
            {
              label: 'Terms note',
              value: <UntrustedText value={s.termsNote} emptyLabel="None" maxLength={600} />,
            },
            {
              label: 'Confirmation',
              value: s.licence.confirmed ? (
                <span className="flex flex-wrap items-center gap-2">
                  <ToneBadge tone="success">Confirmed</ToneBadge>
                  <DateTime value={s.licence.confirmedAt} />
                </span>
              ) : (
                <ToneBadge tone="warning">Not confirmed</ToneBadge>
              ),
            },
          ]}
        />
        {canConfirm && !s.licence.confirmed && !deleting_ ? (
          <Button size="sm" className="justify-self-start" onClick={() => setConfirmLicence(true)}>
            Confirm licence…
          </Button>
        ) : null}
      </section>

      <section className={SECTION} aria-labelledby="ti-credential-heading">
        <h3 id="ti-credential-heading" className="text-sm font-semibold">
          Credential
        </h3>
        <DetailList
          items={[
            {
              label: 'Authentication',
              value:
                s.authKind === 'header'
                  ? `API key header ${s.authHeaderName ?? ''}`
                  : s.authKind === 'none'
                    ? 'None'
                    : humanize(s.authKind),
            },
            {
              label: 'Credential',
              value: s.hasCredential ? (
                <span>
                  Set <DateTime value={s.credentialSetAt} /> (write-only, never shown)
                </span>
              ) : (
                'Not set'
              ),
            },
          ]}
        />
        <div className="flex flex-wrap gap-2">
          {canCredential && !deleting_ ? (
            <Button size="sm" variant="outline" onClick={() => setCredential(true)}>
              {s.hasCredential ? 'Replace credential…' : 'Set credential…'}
            </Button>
          ) : null}
          {canClear && s.hasCredential && !deleting_ ? (
            <Button size="sm" variant="outline" onClick={() => setClearing(true)}>
              Clear credential
            </Button>
          ) : null}
        </div>
      </section>

      <section className={SECTION} aria-labelledby="ti-runs-heading">
        <h3 id="ti-runs-heading" className="text-sm font-semibold">
          Sync history
        </h3>
        <RunsTable sourceId={s.id} onRun={onRun} />
      </section>

      <SourceEditor open={editing} source={s} onClose={() => setEditing(false)} />
      <LicenceDialog open={confirmLicence} onOpenChange={setConfirmLicence} source={s} />
      <CredentialDialog open={credential} onOpenChange={setCredential} source={s} />
      <ConfirmDialog
        open={clearing}
        onOpenChange={(open) => {
          setClearing(open);
          if (!open) clear.reset();
        }}
        title="Clear the credential?"
        description="The stored credential is deleted. An authenticating source then fails its runs until a new credential is set."
        confirmLabel="Clear credential"
        destructive
        onConfirm={async () => (await clear.submit(path)).ok}
        error={clear.error ? <ErrorState error={clear.error} compact /> : null}
      />
      <ConfirmDialog
        open={deleting}
        onOpenChange={(open) => {
          setDeleting(open);
          if (!open) remove.reset();
        }}
        title="Delete this source?"
        description="Its indicators and hashes are removed by the intel-worker, then the source and its sync history. This cannot be undone."
        confirmLabel="Delete source"
        destructive
        typedConfirmation={s.sourceKey}
        onConfirm={async () => {
          const outcome = await remove.submit(path);
          if (outcome.ok) onClose();
          return outcome.ok;
        }}
        error={
          remove.error ? (
            <div className="grid gap-1">
              {sourceActionHint(remove.error) ? (
                <p className="text-sm">{sourceActionHint(remove.error)}</p>
              ) : null}
              <ErrorState error={remove.error} compact />
            </div>
          ) : null
        }
      />
      <RunDetail runId={runId} onClose={() => onRun(undefined)} />
    </>
  );
}

/** Licence confirmation (D2): shows the current fields; the api checks the terms hash. */
function LicenceDialog({
  open,
  onOpenChange,
  source: s,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  source: SourceView;
}) {
  const [checked, setChecked] = useState(false);
  const confirm = useApiMutation('ThreatIntelSourcesController_confirmLicence_v1', {
    successMessage: 'Licence confirmed.',
    invalidates: INVALIDATE,
  });
  const close = (next: boolean) => {
    if (!next) {
      setChecked(false);
      confirm.reset();
    }
    onOpenChange(next);
  };
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Confirm the licence</DialogTitle>
          <DialogDescription>
            Your confirmation is recorded with your name, the time and a hash of these fields and
            the feed URL. Changing any of them later revokes it and disables the source.
          </DialogDescription>
        </DialogHeader>
        <DetailList
          items={[
            {
              label: 'Licence',
              value: (
                <UntrustedText value={s.licenceName} emptyLabel="Not stated" maxLength={128} />
              ),
            },
            {
              label: 'Licence URL',
              value: <UntrustedText value={s.licenceUrl} emptyLabel="None" mono maxLength={200} />,
            },
            {
              label: 'Terms note',
              value: <UntrustedText value={s.termsNote} emptyLabel="None" maxLength={2000} />,
            },
            {
              label: 'Feed URL',
              value: <UntrustedText value={s.url} mono maxLength={200} />,
            },
            {
              label: 'Terms hash',
              value: <CopyableId value={s.licence.termsSha256} label="terms hash" max={24} />,
            },
          ]}
        />
        <div className="flex items-start gap-3">
          <Checkbox
            id="ti-licence-check"
            checked={checked}
            onCheckedChange={(value) => setChecked(value === true)}
          />
          <Label htmlFor="ti-licence-check" className="leading-snug">
            I checked that this licence allows the platform to use the feed for mail filtering.
          </Label>
        </div>
        {confirm.error ? (
          <div className="grid gap-1">
            {sourceActionHint(confirm.error) ? (
              <p className="text-sm">{sourceActionHint(confirm.error)}</p>
            ) : null}
            <ErrorState error={confirm.error} compact />
          </div>
        ) : null}
        <DialogFooter>
          <Button variant="outline" onClick={() => close(false)}>
            Cancel
          </Button>
          <Button
            disabled={!checked || confirm.isPending}
            onClick={() =>
              void confirm
                .submit({
                  path: { publicId: s.id },
                  body: { confirm: true, termsSha256: s.licence.termsSha256 },
                })
                .then((outcome) => {
                  if (outcome.ok) close(false);
                })
            }
          >
            {confirm.isPending ? 'Confirming …' : 'Confirm licence'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** Set or replace the credential (write-only: the fields are cleared and never prefilled). */
function CredentialDialog({
  open,
  onOpenChange,
  source: s,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  source: SourceView;
}) {
  const [value, setValue] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [headerName, setHeaderName] = useState(s.authHeaderName ?? '');
  const mutation = useApiMutation('ThreatIntelSourcesController_setCredential_v1', {
    successMessage: 'Credential stored.',
    invalidates: INVALIDATE,
  });
  const forget = () => {
    setValue('');
    setUsername('');
    setPassword('');
  };
  const close = (next: boolean) => {
    if (!next) {
      forget();
      mutation.reset();
    }
    onOpenChange(next);
  };
  const kind = s.authKind;
  const ready =
    kind === 'basic'
      ? username.length > 0 && password.length > 0
      : kind === 'header'
        ? value.length > 0 && /^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(headerName)
        : value.length > 0;
  const submit = async () => {
    const credential =
      kind === 'basic'
        ? { kind: 'basic' as const, username, password }
        : { kind: kind === 'header' ? ('header' as const) : ('bearer' as const), value };
    const outcome = await mutation.submit({
      path: { publicId: s.id },
      body: { credential, ...(kind === 'header' ? { authHeaderName: headerName } : {}) },
    });
    forget();
    if (outcome.ok) close(false);
  };
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {s.hasCredential ? 'Replace the credential' : 'Set the credential'}
          </DialogTitle>
          <DialogDescription>
            Stored encrypted and used only by the intel-worker. It is never shown again, not even to
            you.
          </DialogDescription>
        </DialogHeader>
        {kind === 'none' ? (
          <p className="text-sm">
            This source does not authenticate. Edit the source and choose an authentication first.
          </p>
        ) : (
          <form
            className="grid gap-4"
            aria-label="Credential"
            onSubmit={(event) => {
              event.preventDefault();
              if (ready) void submit();
            }}
          >
            {kind === 'header' ? (
              <div className="grid gap-2">
                <Label htmlFor="ti-cred-header">Header name (required)</Label>
                <Input
                  id="ti-cred-header"
                  value={headerName}
                  onChange={(e) => setHeaderName(e.target.value)}
                  className="font-mono text-xs"
                  autoComplete="off"
                />
              </div>
            ) : null}
            {kind === 'basic' ? (
              <>
                <div className="grid gap-2">
                  <Label htmlFor="ti-cred-user">User name (required)</Label>
                  <Input
                    id="ti-cred-user"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="off"
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="ti-cred-password">Password (required)</Label>
                  <Input
                    id="ti-cred-password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="new-password"
                  />
                </div>
              </>
            ) : (
              <div className="grid gap-2">
                <Label htmlFor="ti-cred-value">
                  {kind === 'bearer' ? 'Token (required)' : 'Header value (required)'}
                </Label>
                <Input
                  id="ti-cred-value"
                  type="password"
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  autoComplete="new-password"
                />
              </div>
            )}
            {mutation.error ? <ErrorState error={mutation.error} compact /> : null}
            <DialogFooter>
              <Button variant="outline" onClick={() => close(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={!ready || mutation.isPending}>
                {mutation.isPending ? 'Saving …' : 'Save credential'}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

function RunsTable({ sourceId, onRun }: { sourceId: string; onRun: (runId: string) => void }) {
  const list = useCursorList(
    'ThreatIntelSourcesController_listRuns_v1',
    {},
    { path: { publicId: sourceId }, limit: 10 },
  );
  const columns = useMemo<DataTableColumn<Run>[]>(
    () => [
      {
        id: 'startedAt',
        header: 'Started',
        meta: { label: 'Started' },
        cell: ({ row }) => (
          <button
            type="button"
            className="text-left text-primary underline-offset-2 hover:underline"
            onClick={() => onRun(row.original.id)}
          >
            <DateTime value={row.original.startedAt} />
            <span className="sr-only"> — open run details</span>
          </button>
        ),
      },
      {
        id: 'trigger',
        header: 'Trigger',
        meta: { label: 'Trigger' },
        cell: ({ row }) => humanize(row.original.trigger),
      },
      {
        id: 'status',
        header: 'Status',
        meta: { label: 'Status' },
        cell: ({ row }) => (
          <span className="flex flex-wrap items-center gap-1">
            <RunStatusBadge status={row.original.status} />
            {row.original.errorCode ? (
              <span className="font-mono text-xs">{row.original.errorCode}</span>
            ) : null}
          </span>
        ),
      },
      {
        id: 'entries',
        header: 'Entries',
        meta: { label: 'Entries' },
        cell: ({ row }) => (
          <span className="tabular-nums">
            {formatNumber(row.original.entriesAccepted)} / {formatNumber(row.original.entriesTotal)}
          </span>
        ),
      },
      {
        id: 'changes',
        header: 'Added · updated · removed',
        meta: { label: 'Changes' },
        cell: ({ row }) => (
          <span className="tabular-nums">
            {formatNumber(row.original.inserted)} · {formatNumber(row.original.updated)} ·{' '}
            {formatNumber(row.original.removed)}
          </span>
        ),
      },
      {
        id: 'duration',
        header: 'Duration',
        meta: { label: 'Duration', hideable: true },
        cell: ({ row }) => formatDuration(row.original.durationMs),
      },
    ],
    [onRun],
  );
  return (
    <DataTable<Run>
      tableId="threat-intel-runs"
      caption="Sync runs of this source"
      columns={columns}
      list={list}
      getRowId={(row) => row.id}
      getRowLabel={(row) => `run ${row.id}`}
      rowActions={(row) => [{ label: 'Details', onSelect: () => onRun(row.id) }]}
      emptyState={<EmptyState title="No sync has run yet" />}
      mobileCard={(row) => (
        <div className="grid gap-1 text-sm">
          <DateTime value={row.startedAt} />
          <RunStatusBadge status={row.status} />
        </div>
      )}
    />
  );
}

/** One run: counters, rejected reasons, warnings and the error code. */
function RunDetail({ runId, onClose }: { runId: string | undefined; onClose: () => void }) {
  const run = useApiQuery(
    'ThreatIntelSourcesController_getRun_v1',
    { path: { id: runId ?? '' } },
    { enabled: Boolean(runId) },
  );
  const r = run.data;
  const rejected = r ? Object.entries(r.rejectedByReason).filter(([, n]) => n > 0) : [];
  return (
    <Dialog open={Boolean(runId)} onOpenChange={(next) => (!next ? onClose() : undefined)}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>Sync run</DialogTitle>
          <DialogDescription>
            {r ? <DateTime value={r.startedAt} mode="absolute" /> : 'Counters and outcome'}
          </DialogDescription>
        </DialogHeader>
        {run.isLoading ? (
          <LoadingState label="Loading the run" rows={5} />
        ) : run.error ? (
          <ErrorState error={run.error} onRetry={() => void run.refetch()} compact />
        ) : r ? (
          <div className="grid gap-4 text-sm">
            <DetailList
              items={[
                { label: 'Status', value: <RunStatusBadge status={r.status} /> },
                { label: 'Trigger', value: humanize(r.trigger) },
                {
                  label: 'Error code',
                  value: r.errorCode ? <span className="font-mono">{r.errorCode}</span> : 'None',
                },
                {
                  label: 'Finished',
                  value: <DateTime value={r.finishedAt} emptyLabel="Running" />,
                },
                { label: 'Duration', value: formatDuration(r.durationMs) },
                { label: 'HTTP status', value: r.httpStatus === null ? '—' : String(r.httpStatus) },
                { label: 'Downloaded', value: formatBytes(r.bytesDownloaded) },
                { label: 'Pages', value: formatNumber(r.pages) },
                {
                  label: 'Entries',
                  value: `${formatNumber(r.entriesTotal)} read, ${formatNumber(r.entriesAccepted)} accepted, ${formatNumber(r.entriesRejected)} rejected`,
                },
                {
                  label: 'Changes',
                  value: `${formatNumber(r.inserted)} added, ${formatNumber(r.updated)} updated, ${formatNumber(r.unchanged)} unchanged, ${formatNumber(r.reactivated)} re-listed, ${formatNumber(r.removed)} removed`,
                },
                { label: 'Warnings', value: <CodeList codes={r.warnings} label="Warnings" /> },
              ]}
            />
            <div className="grid gap-2">
              <h3 className="text-sm font-semibold">Rejected entries by reason</h3>
              {rejected.length === 0 ? (
                <p className="text-muted-foreground">No entry was rejected.</p>
              ) : (
                <table className="w-full border-collapse text-sm">
                  <caption className="sr-only">Rejected entries by reason</caption>
                  <thead>
                    <tr className="border-b text-xs text-muted-foreground">
                      <th scope="col" className="px-2 py-1.5 text-left font-semibold">
                        Reason
                      </th>
                      <th scope="col" className="px-2 py-1.5 text-right font-semibold">
                        Entries
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {rejected.map(([reason, n]) => (
                      <tr key={reason} className="border-b last:border-0">
                        <td className="px-2 py-1.5 font-mono text-xs">{reason}</td>
                        <td className="px-2 py-1.5 text-right tabular-nums">{formatNumber(n)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}
