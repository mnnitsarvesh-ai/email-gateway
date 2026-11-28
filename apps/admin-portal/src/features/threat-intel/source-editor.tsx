'use client';

import { TriangleAlertIcon } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useWatch } from 'react-hook-form';
import { FormErrorSummary, applyApiErrors, useZodForm } from '@/components/form';
import { Button } from '@/components/ui/button';
import { Form } from '@/components/ui/form';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { useApiMutation } from '@/lib/api/hooks';
import type { ApiError } from '@/lib/api/errors';
import {
  CheckboxField,
  SelectField,
  SwitchField,
  TextField,
  type FieldControl,
} from './form-fields';
import { FORMAT_LABEL } from './intel-ui';
import { CATEGORIES, SEVERITIES } from './schemas';
import {
  AUTH_KINDS,
  FEED_TRUST,
  MAPPED_FIELDS,
  NEW_SOURCE,
  REMOVAL_MODES,
  SOURCE_FORMATS,
  TYPE_HINTS,
  createBody,
  defaultRemovalMode,
  formOf,
  sourceFormSchema,
  updateBody,
  type SourceFormValues,
  type SourceView,
} from './source-form';

export const HIGH_TRUST_WARNING =
  'High trust lets this source block mail on its own: its entries at or above the malicious confidence threshold become hard blocks for every organization. Low and medium sources can only mark mail suspicious.';
export const LICENCE_NOTE =
  'Only add feeds whose licence allows this use. A source stays disabled until you confirm its licence; changing the licence name, licence URL, terms note or feed URL later revokes the confirmation and disables the source.';

const TYPE_HINT_LABELS: Record<string, string> = {
  auto: 'Detect per entry',
  url: 'URL',
  domain: 'Domain',
  ip: 'IP address',
  cidr: 'Network (CIDR)',
  email: 'E-mail address',
  file_sha256: 'SHA-256 hash',
};
const FIELD_LABELS: Record<string, string> = {
  value: 'Value',
  type: 'Type',
  severity: 'Severity',
  confidence: 'Confidence',
  category: 'Category',
  firstSeen: 'First seen',
  expires: 'Expires',
  externalId: 'External id',
  tags: 'Tags',
};

function configError(error: ApiError): string[] {
  const issues = (error.details as { issues?: unknown } | undefined)?.issues;
  if (error.code === 'ti_source_config_invalid' && Array.isArray(issues))
    return [`The format settings were refused: ${issues.map(String).join('; ')}`];
  return [];
}

/**
 * Create or edit drawer of a source (step ATP-1 §6.2 POST / PATCH). Format-specific settings,
 * trust with the high-trust warning, defaults, authentication (the credential only on create:
 * write-only, never displayed) and the licence fields with the terms note.
 */
export function SourceEditor({
  open,
  source,
  onClose,
  onSaved,
}: {
  open: boolean;
  /** `null` = create. */
  source: SourceView | null;
  onClose: () => void;
  onSaved?: (source: SourceView) => void;
}) {
  return (
    <Sheet open={open} onOpenChange={(next) => (!next ? onClose() : undefined)}>
      <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{source ? 'Edit source' : 'Add a threat-intelligence source'}</SheetTitle>
          <SheetDescription>{LICENCE_NOTE}</SheetDescription>
        </SheetHeader>
        {open ? (
          <EditorForm
            key={source ? `${source.id}:${source.version}` : 'new'}
            source={source}
            onClose={onClose}
            onSaved={onSaved}
          />
        ) : null}
      </SheetContent>
    </Sheet>
  );
}

function EditorForm({
  source,
  onClose,
  onSaved,
}: {
  source: SourceView | null;
  onClose: () => void;
  onSaved?: (source: SourceView) => void;
}) {
  const [messages, setMessages] = useState<string[]>([]);
  const form = useZodForm(sourceFormSchema, {
    defaultValues: source ? formOf(source) : NEW_SOURCE,
  });
  const create = useApiMutation('ThreatIntelSourcesController_create_v1', {
    successMessage: 'Source added (disabled).',
    invalidates: ['ThreatIntelSourcesController_list_v1'],
  });
  const update = useApiMutation('ThreatIntelSourcesController_update_v1', {
    invalidates: ['ThreatIntelSourcesController_list_v1', 'ThreatIntelSourcesController_get_v1'],
  });
  const format = useWatch({ control: form.control, name: 'format' });
  const trust = useWatch({ control: form.control, name: 'trust' });
  const authKind = useWatch({ control: form.control, name: 'authKind' });
  const stixMode = useWatch({ control: form.control, name: 'stixMode' });
  const trustWasHigh = useWatch({ control: form.control, name: 'trustWasHigh' });

  useEffect(() => {
    if (!source) form.setValue('removalMode', defaultRemovalMode(format, stixMode));
  }, [form, format, source, stixMode]);

  const submit = form.handleSubmit(async (values) => {
    setMessages([]);
    if (!source) {
      const outcome = await create.submit({ body: createBody(values) });
      if (outcome.ok) {
        onSaved?.(outcome.data);
        onClose();
      } else setMessages([...configError(outcome.error), ...applyApiErrors(form, outcome.error)]);
      return;
    }
    const body = updateBody(source, values);
    if (Object.keys(body).length === 1) {
      onClose();
      return;
    }
    const outcome = await update.submit({ path: { publicId: source.id }, body });
    if (outcome.ok) {
      onSaved?.(outcome.data);
      onClose();
    } else if (outcome.error.code === 'ti_source_conflict')
      setMessages([
        'Someone else changed this source in the meantime. Close the drawer and open it again to edit the current version.',
      ]);
    else setMessages([...configError(outcome.error), ...applyApiErrors(form, outcome.error)]);
  });
  const pending = create.isPending || update.isPending;
  const error = create.error ?? update.error;
  const licence = useWatch({
    control: form.control,
    name: ['licenceName', 'licenceUrl', 'termsNote', 'url'],
  });
  const licenceChange =
    source !== null &&
    (licence[0].trim() !== (source.licenceName ?? '') ||
      licence[1].trim() !== (source.licenceUrl ?? '') ||
      licence[2].trim() !== (source.termsNote ?? '') ||
      licence[3].trim() !== source.url);
  return (
    <Form {...form}>
      <form
        onSubmit={(event) => void submit(event)}
        className="grid gap-6 px-4 pb-6"
        noValidate
        aria-label={source ? 'Edit source' : 'Add source'}
      >
        <FormErrorSummary messages={messages} requestId={error?.requestId} />
        <fieldset className="grid gap-4">
          <legend className="mb-2 text-sm font-semibold">Source</legend>
          {source ? (
            <p className="text-sm">
              Key <span className="font-mono">{source.sourceKey}</span> · format{' '}
              {FORMAT_LABEL[source.format] ?? source.format} (neither can change)
            </p>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField
                control={form.control}
                name="sourceKey"
                label="Source key"
                required
                mono
                hint="Immutable, e.g. acme-phish. Indicators carry feed:<key>."
              />
              <SelectField
                control={form.control}
                name="format"
                label="Format"
                options={SOURCE_FORMATS}
                labels={FORMAT_LABEL}
                required
              />
            </div>
          )}
          <TextField control={form.control} name="displayName" label="Display name" required />
          <TextField control={form.control} name="description" label="Description" multiline />
          <TextField
            control={form.control}
            name="url"
            label={
              format === 'stix_taxii' && stixMode === 'taxii'
                ? 'TAXII collection objects URL'
                : format === 'misp_feed'
                  ? 'MISP feed base URL (manifest.json is read from it)'
                  : 'Feed URL'
            }
            required
            mono
            hint="HTTPS only. Fetched by the intel-worker through the guarded client."
          />
        </fieldset>

        <fieldset className="grid gap-4">
          <legend className="mb-2 text-sm font-semibold">
            Format settings ({FORMAT_LABEL[format] ?? format})
          </legend>
          <FormatSettings control={form.control} format={format} />
        </fieldset>

        <fieldset className="grid gap-4">
          <legend className="mb-2 text-sm font-semibold">Trust and defaults</legend>
          <SelectField
            control={form.control}
            name="trust"
            label="Trust"
            options={FEED_TRUST}
            labels={{
              low: 'Low (at most suspicious)',
              medium: 'Medium (at most suspicious)',
              high: 'High (may block mail)',
            }}
            required
          />
          {trust === 'high' ? (
            <div
              role="alert"
              className="flex gap-2 rounded-md border border-amber-500/60 bg-amber-500/10 p-3 text-sm"
            >
              <TriangleAlertIcon aria-hidden className="mt-0.5 size-4 shrink-0" />
              <span>{HIGH_TRUST_WARNING}</span>
            </div>
          ) : null}
          {trust === 'high' && !trustWasHigh ? (
            <CheckboxField
              control={form.control}
              name="highTrustAck"
              label="I understand that this source may block mail for every organization."
            />
          ) : null}
          <div className="grid gap-4 sm:grid-cols-3">
            <TextField
              control={form.control}
              name="defaultConfidence"
              label="Default confidence"
              required
              hint="0–100, for entries without their own."
            />
            <SelectField
              control={form.control}
              name="defaultSeverity"
              label="Default severity"
              options={SEVERITIES}
              required
            />
            <SelectField
              control={form.control}
              name="defaultCategory"
              label="Default category"
              options={['none', ...CATEGORIES]}
              labels={{ none: 'None', c2: 'Command and control' }}
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-3">
            <TextField
              control={form.control}
              name="defaultTtlDays"
              label="Expiry (days)"
              hint="Entries without an expiry; empty = until removed."
            />
            <TextField
              control={form.control}
              name="scheduleMinutes"
              label="Sync every (minutes)"
              required
              hint="15–10 080."
            />
            <SelectField
              control={form.control}
              name="removalMode"
              label="Missing entries"
              options={REMOVAL_MODES}
              labels={{
                expire_missing: 'Expire when no longer listed',
                keep_until_expiry: 'Keep until they expire or are revoked',
              }}
              required
            />
          </div>
          <SwitchField
            control={form.control}
            name="rspamdExport"
            label="Export malicious domains to the Rspamd map"
            hint="Only when the platform serves the optional map; exact host matches."
          />
        </fieldset>

        <fieldset className="grid gap-4">
          <legend className="mb-2 text-sm font-semibold">Authentication</legend>
          <div className="grid gap-4 sm:grid-cols-2">
            <SelectField
              control={form.control}
              name="authKind"
              label="Authentication"
              options={AUTH_KINDS}
              labels={{
                none: 'None',
                header: 'API key header',
                bearer: 'Bearer token',
                basic: 'Basic (user name and password)',
              }}
              required
            />
            {authKind === 'header' ? (
              <TextField
                control={form.control}
                name="authHeaderName"
                label="Header name"
                required
                mono
                hint="e.g. X-Api-Key"
              />
            ) : null}
          </div>
          {source ? (
            <p className="text-sm text-muted-foreground">
              The credential is write-only: set, replace or clear it on the source page.
            </p>
          ) : authKind === 'basic' ? (
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField
                control={form.control}
                name="credentialUsername"
                label="User name"
                autoComplete="off"
              />
              <TextField
                control={form.control}
                name="credentialPassword"
                label="Password"
                type="password"
                autoComplete="new-password"
                hint="Write-only: stored encrypted, never shown again."
              />
            </div>
          ) : authKind !== 'none' ? (
            <TextField
              control={form.control}
              name="credentialValue"
              label={authKind === 'bearer' ? 'Token' : 'Header value'}
              type="password"
              autoComplete="new-password"
              hint="Optional now; write-only: stored encrypted, never shown again."
            />
          ) : null}
        </fieldset>

        <fieldset className="grid gap-4">
          <legend className="mb-2 text-sm font-semibold">Licence</legend>
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField control={form.control} name="licenceName" label="Licence name" />
            <TextField control={form.control} name="licenceUrl" label="Licence URL" mono />
          </div>
          <TextField
            control={form.control}
            name="termsNote"
            label="Terms note"
            multiline
            hint="Your notes on the licence check (who checked, which terms apply)."
          />
          {licenceChange ? (
            <p role="status" className="text-sm text-amber-700 dark:text-amber-400">
              Saving changes a licence field or the feed URL: the licence confirmation is revoked
              and the source is disabled.
            </p>
          ) : null}
        </fieldset>

        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            disabled={pending || create.retryAfterSeconds > 0 || update.retryAfterSeconds > 0}
          >
            {pending ? 'Saving …' : source ? 'Save changes' : 'Add source'}
          </Button>
        </div>
      </form>
    </Form>
  );
}

function FormatSettings({
  control,
  format,
}: {
  control: FieldControl<SourceFormValues>;
  format: SourceFormValues['format'];
}) {
  if (format === 'plain_list')
    return (
      <div className="grid gap-4 sm:grid-cols-2">
        <SelectField
          control={control}
          name="plainType"
          label="Entry type"
          options={TYPE_HINTS}
          labels={TYPE_HINT_LABELS}
          required
        />
        <TextField
          control={control}
          name="plainComments"
          label="Comment prefixes"
          mono
          hint="Separated by spaces; default # and ;"
        />
      </div>
    );
  if (format === 'csv')
    return (
      <div className="grid gap-4">
        <div className="grid gap-4 sm:grid-cols-3">
          <SelectField
            control={control}
            name="csvDelimiter"
            label="Delimiter"
            options={[',', ';', 'tab', '|']}
            labels={{ ',': 'Comma', ';': 'Semicolon', tab: 'Tab', '|': 'Pipe' }}
            required
          />
          <SelectField
            control={control}
            name="csvQuote"
            label="Quote"
            options={['"', "'"]}
            labels={{ '"': 'Double quote', "'": 'Single quote' }}
            required
          />
          <SelectField
            control={control}
            name="csvFixedType"
            label="Type without a type column"
            options={TYPE_HINTS}
            labels={TYPE_HINT_LABELS}
          />
        </div>
        <SwitchField control={control} name="csvHeader" label="The first row is a header row" />
        <p className="text-xs text-muted-foreground">
          Columns: header names with a header row, otherwise 0-based column numbers. Only the value
          column is required.
        </p>
        <div className="grid gap-3 sm:grid-cols-3">
          {MAPPED_FIELDS.map((field) => (
            <TextField
              key={field}
              control={control}
              name={`csvColumns.${field}`}
              label={`${FIELD_LABELS[field]} column`}
              required={field === 'value'}
              mono
            />
          ))}
        </div>
        <ValueMaps control={control} />
      </div>
    );
  if (format === 'json')
    return (
      <div className="grid gap-4">
        <SwitchField
          control={control}
          name="jsonNdjson"
          label="NDJSON (one JSON item per line, streamed)"
        />
        <div className="grid gap-4 sm:grid-cols-3">
          <TextField
            control={control}
            name="jsonItemsPointer"
            label="Items pointer"
            mono
            hint="JSON pointer to the array, e.g. /items"
          />
          <TextField
            control={control}
            name="jsonNextPointer"
            label="Next page pointer"
            mono
            hint="Optional, same origin only."
          />
          <SelectField
            control={control}
            name="jsonFixedType"
            label="Type without a type field"
            options={TYPE_HINTS}
            labels={TYPE_HINT_LABELS}
          />
        </div>
        <p className="text-xs text-muted-foreground">
          Field pointers are relative to each item (RFC 6901), e.g. /value or /meta/score.
        </p>
        <div className="grid gap-3 sm:grid-cols-3">
          {MAPPED_FIELDS.map((field) => (
            <TextField
              key={field}
              control={control}
              name={`jsonFields.${field}`}
              label={`${FIELD_LABELS[field]} pointer`}
              required={field === 'value'}
              mono
            />
          ))}
        </div>
        <ValueMaps control={control} />
      </div>
    );
  if (format === 'stix_taxii')
    return (
      <div className="grid gap-4 sm:grid-cols-2">
        <SelectField
          control={control}
          name="stixMode"
          label="Mode"
          options={['taxii', 'bundle']}
          labels={{ taxii: 'TAXII 2.1 collection (incremental)', bundle: 'One STIX 2.1 bundle' }}
          required
        />
        <TextField
          control={control}
          name="stixPageLimit"
          label="Page size"
          hint="TAXII limit per page, 1–1000 (default 500)."
        />
      </div>
    );
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <SwitchField
        control={control}
        name="mispIncludeNonIds"
        label="Also store attributes without the IDS flag"
        hint="Their confidence is capped at 30 (never more than suspicious)."
      />
      <TextField
        control={control}
        name="mispMaxEvents"
        label="Events per run"
        hint="Optional, 1–10 000."
      />
    </div>
  );
}

function ValueMaps({ control }: { control: FieldControl<SourceFormValues> }) {
  return (
    <TextField
      control={control}
      name="valueMaps"
      label="Value maps (advanced, JSON)"
      multiline
      mono
      hint='Optional, e.g. {"severityMap": {"5": "critical"}, "categoryMap": {"phish": "phishing"}}'
    />
  );
}
