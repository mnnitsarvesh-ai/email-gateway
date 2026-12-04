'use client';

import { PlusIcon } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useWatch } from 'react-hook-form';
import { toast } from 'sonner';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { CopyButton } from '@/components/copy-button';
import { DataTable, type DataTableColumn, type RowAction } from '@/components/data-table';
import { DateTime, UntrustedText } from '@/components/domain';
import { useZodForm } from '@/components/form';
import { EmptyState } from '@/components/states/empty-state';
import { Button } from '@/components/ui/button';
import { Form } from '@/components/ui/form';
import { useApiMutation, useCursorList } from '@/lib/api/hooks';
import type { OperationId } from '@/lib/api/types';
import { useCan } from '@/lib/auth/me';
import { humanize } from '@/lib/format';
import { CodeList, DetailList } from '@/features/messages/controls';
import {
  RELATIONSHIP_DEFAULTS,
  brandCreateBody,
  brandDefaults,
  brandSchema,
  brandUpdateBody,
  relationshipCreateBody,
  relationshipEditDefaults,
  relationshipEditSchema,
  relationshipSchema,
  relationshipUpdateBody,
  type BrandInput,
  type RelationshipEditInput,
  type RelationshipInput,
} from './bec-brand-schemas';
import { BEC_CACHE_NOTE } from './bec-profiles';
import { enabledBadge } from './dlp-policies';
import {
  applyServerError,
  confirmProblem,
  indexDetail,
  type Explain,
  type FieldRule,
  type Problem,
} from './errors';
import {
  EditorSheet,
  FormAlert,
  LinesField,
  SectionToolbar,
  SelectField,
  SubmitRow,
  SwitchField,
  TextField,
  TextareaField,
  useEntryEditor,
  useEntryTarget,
} from './kit';
import {
  TRUSTED_KINDS,
  TRUSTED_KIND_LABELS,
  lineOfEntry,
  type ProtectedBrand,
  type TrustedRelationship,
} from './model';

/**
 * Protected brands and trusted relationships of the BEC engine (step ATP-7 G1, G2, G12;
 * ADR-0118): views with `bec:read`, edits with `bec:manage` (the API stays authoritative). A
 * brand's `policyKey` is the value of the policy field `brand.targets`.
 */

const BRAND_QUERIES: readonly OperationId[] = [
  'BecProtectedBrandsController_list_v1',
  'BecProtectedBrandsController_get_v1',
];
const RELATIONSHIP_QUERIES: readonly OperationId[] = [
  'BecTrustedRelationshipsController_list_v1',
  'BecTrustedRelationshipsController_get_v1',
];

export const BRAND_NOTE =
  'Display names that use a protected brand from any other domain are flagged; with official domains, lookalikes of those domains are flagged too (URL lookalikes within the URL engine’s cache refresh). One-word names need at least 4 characters.';
export const RELATIONSHIP_NOTE =
  'A relationship applies only when every recipient of a message has one with its sender, and only when the message authenticates as the sender: it then neutralizes the same findings as a trusted sender. Relationships always expire (at most 365 days ahead).';

/** A policy key with its copy button. */
function PolicyKey({ value }: { value: string }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1">
      <span className="truncate font-mono text-xs">{value}</span>
      <CopyButton value={value} label={`Copy policy key ${value}`} />
    </span>
  );
}

const BRAND_COLUMNS: DataTableColumn<ProtectedBrand>[] = [
  {
    id: 'name',
    header: 'Brand',
    meta: { label: 'Brand' },
    cell: ({ row }) => <UntrustedText value={row.original.name} />,
  },
  {
    id: 'domains',
    header: 'Official domains',
    meta: { label: 'Official domains' },
    cell: ({ row }) => <CodeList codes={row.original.domains} />,
  },
  {
    id: 'aliases',
    header: 'Aliases',
    meta: { label: 'Aliases' },
    cell: ({ row }) => <CodeList codes={row.original.aliases} />,
  },
  {
    id: 'policyKey',
    header: 'Policy key',
    meta: { label: 'Policy key', className: 'max-w-72' },
    cell: ({ row }) => <PolicyKey value={row.original.policyKey} />,
  },
  {
    id: 'enabled',
    header: 'Status',
    meta: { label: 'Status' },
    cell: ({ row }) => enabledBadge(row.original.enabled),
  },
];

const RELATIONSHIP_COLUMNS: DataTableColumn<TrustedRelationship>[] = [
  {
    id: 'sender',
    header: 'Sender',
    meta: { label: 'Sender' },
    cell: ({ row }) => (
      <span className="inline-flex flex-wrap items-center gap-1">
        <span className="text-xs text-muted-foreground">{humanize(row.original.senderKind)}</span>
        <UntrustedText value={row.original.senderValue} mono />
      </span>
    ),
  },
  {
    id: 'recipient',
    header: 'Recipient',
    meta: { label: 'Recipient' },
    cell: ({ row }) => <UntrustedText value={row.original.recipientAddress} mono />,
  },
  {
    id: 'reason',
    header: 'Reason',
    meta: { label: 'Reason' },
    cell: ({ row }) => <UntrustedText value={row.original.reason} maxLength={80} />,
  },
  {
    id: 'expires',
    header: 'Expires',
    meta: { label: 'Expires' },
    cell: ({ row }) => (
      <span className="inline-flex flex-wrap items-center gap-1">
        <DateTime value={row.original.expiresAt} />
        {row.original.expired ? (
          <span className="text-xs text-muted-foreground">(expired)</span>
        ) : null}
      </span>
    ),
  },
];

// ---------------------------------------------------------------------------------------------
// Protected brands
// ---------------------------------------------------------------------------------------------

function brandFields(text: () => BrandInput): FieldRule<keyof BrandInput>[] {
  return [
    { path: 'name', field: 'name' },
    { path: 'aliases', field: 'aliases', line: (index) => lineOfEntry(text().aliases, index) },
    { path: 'domains', field: 'domains', line: (index) => lineOfEntry(text().domains, index) },
    { path: 'enabled', field: 'enabled' },
  ];
}

function brandExplain(text: () => BrandInput): Explain<keyof BrandInput> {
  return (error) => {
    if (error.code === 'protected_brand_exists') {
      return {
        field: 'name',
        message: 'A brand with this name exists (names are compared after normalization).',
      };
    }
    if (error.code === 'brand_domain_freemail') {
      const index = indexDetail(error);
      const line = index === null ? null : lineOfEntry(text().domains, index);
      return {
        field: 'domains',
        message: `${line !== null ? `Line ${line}: a` : 'A'} free-mail domain cannot be an official brand domain.`,
      };
    }
    return null;
  };
}

function BrandForm({
  brand,
  onDone,
  onReload,
}: {
  brand?: ProtectedBrand;
  onDone: () => void;
  onReload: () => void;
}) {
  const [problem, setProblem] = useState<Problem | null>(null);
  const create = useApiMutation('BecProtectedBrandsController_create_v1', {
    invalidates: BRAND_QUERIES,
    successMessage: 'Protected brand added.',
  });
  const update = useApiMutation('BecProtectedBrandsController_update_v1', {
    invalidates: BRAND_QUERIES,
    successMessage: 'Protected brand saved.',
  });
  const form = useZodForm(brandSchema, { defaultValues: brandDefaults(brand) });
  const submit = form.handleSubmit(async (values) => {
    setProblem(null);
    let outcome;
    if (brand) {
      const body = brandUpdateBody(brand, values);
      if (Object.keys(body).length === 1) {
        toast.info('Nothing changed.');
        return onDone();
      }
      outcome = await update.submit({ path: { id: brand.id }, body });
    } else {
      outcome = await create.submit({ body: brandCreateBody(values) });
    }
    if (outcome.ok) return onDone();
    const text = () => form.getValues();
    setProblem(applyServerError(form, outcome.error, brandFields(text), brandExplain(text)));
  });
  const mutation = brand ? update : create;
  return (
    <Form {...form}>
      <form
        className="grid min-w-0 gap-4 [&>*]:min-w-0"
        noValidate
        aria-label={brand ? `Edit brand ${brand.name}` : 'New protected brand'}
        onSubmit={(event) => void submit(event)}
      >
        <FormAlert problem={problem} onReload={onReload} />
        {brand ? (
          <DetailList
            items={[{ label: 'Policy key', value: <PolicyKey value={brand.policyKey} /> }]}
          />
        ) : null}
        <TextField
          control={form.control}
          name="name"
          label="Brand name"
          required
          maxLength={128}
          hint="One-word names need at least 4 characters."
        />
        <LinesField
          control={form.control}
          name="domains"
          label="Official domains (optional)"
          max={20}
          noun="domains"
          mono
          hint="Registrable domains the brand really sends from; public suffixes and free-mail domains are refused."
        />
        <LinesField
          control={form.control}
          name="aliases"
          label="Aliases (optional)"
          max={10}
          noun="aliases"
        />
        <SwitchField control={form.control} name="enabled" label="Enabled" />
        <SubmitRow
          label={brand ? 'Save brand' : 'Add brand'}
          pending={mutation.isPending}
          retryAfterSeconds={mutation.retryAfterSeconds}
          onCancel={onDone}
        />
      </form>
    </Form>
  );
}

/** The "Protected brands" section of the BEC tab. */
export function ProtectedBrandsSection() {
  const canCreate = useCan('BecProtectedBrandsController_create_v1');
  const canUpdate = useCan('BecProtectedBrandsController_update_v1');
  const canDelete = useCan('BecProtectedBrandsController_remove_v1');
  const list = useCursorList('BecProtectedBrandsController_list_v1', undefined, { limit: 25 });
  const { editor, setEditor, reload, close } = useEntryEditor<ProtectedBrand>(list.query.refetch);
  const {
    target: deleting,
    setTarget: setDeleting,
    refresh: refreshDeleting,
  } = useEntryTarget<ProtectedBrand>(list.query.refetch);
  const remove = useApiMutation('BecProtectedBrandsController_remove_v1', {
    invalidates: BRAND_QUERIES,
    successMessage: 'Protected brand removed.',
  });
  const rowActions =
    canUpdate || canDelete
      ? (row: ProtectedBrand): RowAction[] => [
          ...(canUpdate
            ? [{ label: 'Edit', onSelect: () => setEditor({ mode: 'edit', row }) }]
            : []),
          ...(canDelete
            ? [{ label: 'Delete', destructive: true, onSelect: () => setDeleting(row) }]
            : []),
        ]
      : undefined;
  return (
    <div className="grid min-w-0 gap-3 [&>*]:min-w-0">
      <SectionToolbar
        actions={
          canCreate ? (
            <Button size="sm" onClick={() => setEditor({ mode: 'create' })}>
              <PlusIcon aria-hidden />
              New protected brand
            </Button>
          ) : null
        }
      >
        {BRAND_NOTE}
      </SectionToolbar>
      <DataTable
        tableId="bec-brands"
        caption="Protected brands"
        columns={BRAND_COLUMNS}
        list={list}
        getRowId={(row) => row.id}
        getRowLabel={(row) => row.name}
        rowActions={rowActions}
        emptyState={<EmptyState title="No protected brands" />}
        mobileCard={(row) => <UntrustedText value={row.name} />}
      />
      <EditorSheet
        open={editor !== null}
        onOpenChange={(open) => !open && setEditor(null)}
        title={editor?.mode === 'edit' ? `Edit ${editor.row.name}` : 'New protected brand'}
        description={BEC_CACHE_NOTE}
      >
        {editor?.mode === 'create' ? (
          <BrandForm onDone={close} onReload={() => undefined} />
        ) : editor ? (
          <BrandForm
            key={`${editor.row.id}:${editor.row.version}`}
            brand={editor.row}
            onDone={close}
            onReload={() => void reload()}
          />
        ) : null}
      </EditorSheet>
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
            remove.reset();
          }
        }}
        title={`Remove ${deleting?.name ?? 'the brand'}?`}
        description="Mail imitating this brand is no longer checked against it. Policies naming its key stop matching."
        confirmLabel="Remove brand"
        destructive
        error={<FormAlert problem={remove.error ? confirmProblem(remove.error) : null} />}
        onConfirm={async () => {
          if (!deleting) return false;
          const outcome = await remove.submit({
            path: { id: deleting.id },
            query: { version: deleting.version },
          });
          if (!outcome.ok && outcome.error.code === 'version_conflict') {
            void refreshDeleting();
          }
          return outcome.ok;
        }}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Trusted relationships
// ---------------------------------------------------------------------------------------------

const CREATE_FIELDS: readonly FieldRule<keyof RelationshipInput>[] = [
  { path: 'senderKind', field: 'senderKind' },
  { path: 'senderValue', field: 'senderValue' },
  { path: 'recipientAddress', field: 'recipientAddress' },
  { path: 'reason', field: 'reason' },
  { path: 'expiresAt', field: 'expiresOn' },
];
const EDIT_FIELDS: readonly FieldRule<keyof RelationshipEditInput>[] = [
  { path: 'reason', field: 'reason' },
  { path: 'expiresAt', field: 'expiresOn' },
];

const explainRelationship: Explain<keyof RelationshipInput> = (error) => {
  if (error.code === 'trusted_relationship_exists') {
    return { field: 'senderValue', message: 'This sender is already trusted for this recipient.' };
  }
  if (error.code === 'trusted_domain_freemail') {
    return {
      field: 'senderValue',
      message: 'A free-mail domain cannot be trusted; trust the exact address instead.',
    };
  }
  if (error.code === 'recipient_not_tenant') {
    return {
      field: 'recipientAddress',
      message: 'The recipient must be an address on one of your active domains.',
    };
  }
  return null;
};

function NewRelationshipForm({ onDone }: { onDone: () => void }) {
  const [problem, setProblem] = useState<Problem | null>(null);
  const create = useApiMutation('BecTrustedRelationshipsController_create_v1', {
    invalidates: RELATIONSHIP_QUERIES,
    successMessage: 'Trusted relationship added.',
  });
  const form = useZodForm(relationshipSchema, { defaultValues: RELATIONSHIP_DEFAULTS });
  const kind = useWatch({ control: form.control, name: 'senderKind' });
  const submit = form.handleSubmit(async (values) => {
    setProblem(null);
    const outcome = await create.submit({ body: relationshipCreateBody(values) });
    if (outcome.ok) return onDone();
    setProblem(applyServerError(form, outcome.error, CREATE_FIELDS, explainRelationship));
  });
  return (
    <Form {...form}>
      <form
        className="grid min-w-0 gap-4 [&>*]:min-w-0"
        noValidate
        aria-label="New trusted relationship"
        onSubmit={(event) => void submit(event)}
      >
        <FormAlert problem={problem} />
        <p className="text-xs text-muted-foreground">{RELATIONSHIP_NOTE}</p>
        <div className="grid gap-4 sm:grid-cols-2">
          <SelectField
            control={form.control}
            name="senderKind"
            label="Sender kind"
            required
            options={TRUSTED_KINDS.map((value) => ({ value, label: TRUSTED_KIND_LABELS[value] }))}
          />
          <TextField
            control={form.control}
            name="senderValue"
            label={kind === 'address' ? 'Sender address' : 'Sender domain'}
            required
            mono
            maxLength={320}
          />
        </div>
        <TextField
          control={form.control}
          name="recipientAddress"
          label="Recipient address"
          required
          mono
          maxLength={320}
          hint="An address on one of your active domains."
        />
        <TextareaField control={form.control} name="reason" label="Reason" required />
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField
            control={form.control}
            name="expiresOn"
            label="Expires"
            type="date"
            required
            hint="At the end of this day (UTC), at most 365 days ahead."
          />
        </div>
        <SubmitRow
          label="Add trusted relationship"
          pending={create.isPending}
          retryAfterSeconds={create.retryAfterSeconds}
          onCancel={onDone}
        />
      </form>
    </Form>
  );
}

function EditRelationshipForm({
  relationship,
  onDone,
  onReload,
}: {
  relationship: TrustedRelationship;
  onDone: () => void;
  onReload: () => void;
}) {
  const [problem, setProblem] = useState<Problem | null>(null);
  const update = useApiMutation('BecTrustedRelationshipsController_update_v1', {
    invalidates: RELATIONSHIP_QUERIES,
    successMessage: 'Trusted relationship saved.',
  });
  const schema = useMemo(() => relationshipEditSchema(relationship), [relationship]);
  const form = useZodForm(schema, { defaultValues: relationshipEditDefaults(relationship) });
  const submit = form.handleSubmit(async (values) => {
    setProblem(null);
    const body = relationshipUpdateBody(relationship, values);
    if (Object.keys(body).length === 1) {
      toast.info('Nothing changed.');
      return onDone();
    }
    const outcome = await update.submit({ path: { id: relationship.id }, body });
    if (outcome.ok) return onDone();
    setProblem(applyServerError(form, outcome.error, EDIT_FIELDS));
  });
  return (
    <Form {...form}>
      <form
        className="grid min-w-0 gap-4 [&>*]:min-w-0"
        noValidate
        aria-label="Edit trusted relationship"
        onSubmit={(event) => void submit(event)}
      >
        <FormAlert problem={problem} onReload={onReload} />
        <DetailList
          items={[
            {
              label: 'Sender',
              value: <UntrustedText value={relationship.senderValue} mono />,
            },
            {
              label: 'Recipient',
              value: <UntrustedText value={relationship.recipientAddress} mono />,
            },
          ]}
        />
        <p className="text-xs text-muted-foreground">
          Sender and recipient are fixed: to change them, delete this entry and add a new one.
        </p>
        <TextareaField control={form.control} name="reason" label="Reason" required />
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField
            control={form.control}
            name="expiresOn"
            label="Expires"
            type="date"
            required
            hint="At the end of this day (UTC), at most 365 days ahead."
          />
        </div>
        <SubmitRow
          label="Save trusted relationship"
          pending={update.isPending}
          retryAfterSeconds={update.retryAfterSeconds}
          onCancel={onDone}
        />
      </form>
    </Form>
  );
}

/** The "Trusted relationships" section of the BEC tab. */
export function TrustedRelationshipsSection() {
  const canCreate = useCan('BecTrustedRelationshipsController_create_v1');
  const canUpdate = useCan('BecTrustedRelationshipsController_update_v1');
  const canDelete = useCan('BecTrustedRelationshipsController_remove_v1');
  const list = useCursorList('BecTrustedRelationshipsController_list_v1', undefined, {
    limit: 25,
  });
  const { editor, setEditor, reload, close } = useEntryEditor<TrustedRelationship>(
    list.query.refetch,
  );
  const {
    target: deleting,
    setTarget: setDeleting,
    refresh: refreshDeleting,
  } = useEntryTarget<TrustedRelationship>(list.query.refetch);
  const remove = useApiMutation('BecTrustedRelationshipsController_remove_v1', {
    invalidates: RELATIONSHIP_QUERIES,
    successMessage: 'Trusted relationship removed.',
  });
  const rowActions =
    canUpdate || canDelete
      ? (row: TrustedRelationship): RowAction[] => [
          ...(canUpdate
            ? [{ label: 'Edit', onSelect: () => setEditor({ mode: 'edit', row }) }]
            : []),
          ...(canDelete
            ? [{ label: 'Delete', destructive: true, onSelect: () => setDeleting(row) }]
            : []),
        ]
      : undefined;
  return (
    <div className="grid min-w-0 gap-3 [&>*]:min-w-0">
      <SectionToolbar
        actions={
          canCreate ? (
            <Button size="sm" onClick={() => setEditor({ mode: 'create' })}>
              <PlusIcon aria-hidden />
              New trusted relationship
            </Button>
          ) : null
        }
      >
        {RELATIONSHIP_NOTE}
      </SectionToolbar>
      <DataTable
        tableId="bec-relationships"
        caption="Trusted relationships"
        columns={RELATIONSHIP_COLUMNS}
        list={list}
        getRowId={(row) => row.id}
        getRowLabel={(row) => `${row.senderValue} to ${row.recipientAddress}`}
        rowActions={rowActions}
        emptyState={<EmptyState title="No trusted relationships" />}
        mobileCard={(row) => <UntrustedText value={row.senderValue} />}
      />
      <EditorSheet
        open={editor !== null}
        onOpenChange={(open) => !open && setEditor(null)}
        title={editor?.mode === 'edit' ? 'Edit trusted relationship' : 'New trusted relationship'}
        description={BEC_CACHE_NOTE}
      >
        {editor?.mode === 'create' ? (
          <NewRelationshipForm onDone={close} />
        ) : editor ? (
          <EditRelationshipForm
            key={`${editor.row.id}:${editor.row.version}`}
            relationship={editor.row}
            onDone={close}
            onReload={() => void reload()}
          />
        ) : null}
      </EditorSheet>
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
            remove.reset();
          }
        }}
        title="Remove this trusted relationship?"
        description={
          deleting ? (
            <p>
              <UntrustedText value={deleting.senderValue} mono /> is no longer trusted for{' '}
              <UntrustedText value={deleting.recipientAddress} mono /> for messages scanned after
              the BEC engine&apos;s cache refresh.
            </p>
          ) : null
        }
        confirmLabel="Remove trusted relationship"
        destructive
        error={<FormAlert problem={remove.error ? confirmProblem(remove.error) : null} />}
        onConfirm={async () => {
          if (!deleting) return false;
          const outcome = await remove.submit({
            path: { id: deleting.id },
            query: { version: deleting.version },
          });
          if (!outcome.ok && outcome.error.code === 'version_conflict') {
            void refreshDeleting();
          }
          return outcome.ok;
        }}
      />
    </div>
  );
}
