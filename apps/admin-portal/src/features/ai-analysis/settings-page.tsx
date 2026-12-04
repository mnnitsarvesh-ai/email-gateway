'use client';

import { ShieldCheckIcon } from 'lucide-react';
import { useId, useState } from 'react';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { DateTime } from '@/components/domain/date-time';
import { ToneBadge } from '@/components/domain/tone-badge';
import { FormErrorSummary } from '@/components/form';
import { PageHeader } from '@/components/page-header';
import { ErrorState } from '@/components/states/error-state';
import { LoadingState } from '@/components/states/loading-state';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Textarea } from '@/components/ui/textarea';
import { useApiMutation, useApiQuery } from '@/lib/api/hooks';
import { type ApiError } from '@/lib/api/errors';
import { useCan } from '@/lib/auth/me';
import { RouteGate } from '@/lib/auth/route-gate';
import { LabelledSelect } from '@/features/domains/kit';
import { Section } from '@/features/messages/controls';
import {
  type AnalysisFeature,
  type Authorization,
  analysisErrorText,
  BASIS_LABELS,
  CATEGORY_LABELS,
  defaultReviewDate,
  FALLBACK_REASON_TEXT,
  FEATURE_LABELS,
  FEATURES,
  type PlatformOffer,
  PROVIDER_LABELS,
  RETENTION_LABELS,
  reviewDueInstant,
} from './model';

const errorMessages = (error: ApiError | null): string[] => {
  if (!error) return [];
  const text = analysisErrorText(error.code, error.retryAfterSeconds);
  if (error.status === 400) return [...error.messages, `Code: ${error.code}`];
  return [text ?? error.message, `Code: ${error.code}`];
};

/**
 * `/settings/ai-analysis` (step ATP-8 A13): the organization's authorization of external AI
 * processing per analysis feature — status per feature, grant (basis, reference, provider and
 * region from the platform offer, data categories, provider retention, review date, attestation;
 * MFA step-up through the portal's existing dialog), revoke with a reason, and the history.
 * Needs `ai_analysis:authorize`; the api enforces every rule.
 */
export function AiAnalysisSettingsPage() {
  return (
    <RouteGate gate={['AiAuthorizationsController_list_v1']}>
      <SettingsContent />
    </RouteGate>
  );
}

function SettingsContent() {
  const list = useApiQuery('AiAuthorizationsController_list_v1');
  const canStatus = useCan('AiAnalysisController_status_v1');
  const status = useApiQuery('AiAnalysisController_status_v1', {}, { enabled: canStatus });
  const [granting, setGranting] = useState<AnalysisFeature | null>(null);
  const [revoking, setRevoking] = useState<Authorization | null>(null);

  if (list.isLoading) return <LoadingState label="Loading the AI analysis authorizations" />;
  if (list.error) return <ErrorState error={list.error} onRetry={() => void list.refetch()} />;
  if (!list.data) return null;
  const active = new Map(list.data.active.map((a) => [a.feature, a]));
  const offer = status.data?.offer ?? [];

  return (
    <div className="grid min-w-0 gap-4">
      <PageHeader
        title="AI-assisted analysis"
        breadcrumbs={[{ label: 'Settings', href: '/settings' }, { label: 'AI-assisted analysis' }]}
        description="Authorize external AI processing per analysis feature. Without an active authorization, analyses use the deterministic template (no AI). AI answers are advisory and never act."
      />
      <Section
        title="Features"
        description="One active authorization per feature. Granting and revoking need a multi-factor authenticated session and are audited."
      >
        <Table aria-label="Analysis features">
          <TableHeader>
            <TableRow>
              <TableHead>Feature</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Provider and region</TableHead>
              <TableHead>Review due</TableHead>
              <TableHead>
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {FEATURES.map((feature) => {
              const row = active.get(feature);
              const featureStatus = status.data?.features.find((f) => f.feature === feature);
              return (
                <TableRow key={feature}>
                  <TableCell className="font-medium">{FEATURE_LABELS[feature]}</TableCell>
                  <TableCell>
                    {row ? (
                      <ToneBadge tone={row.expired ? 'warning' : 'success'}>
                        {row.expired ? 'Review overdue' : 'Authorized'}
                      </ToneBadge>
                    ) : (
                      <ToneBadge tone="neutral">Not authorized</ToneBadge>
                    )}
                    {featureStatus && !featureStatus.aiAvailable && row && featureStatus.reason ? (
                      <p className="mt-1 text-xs text-muted-foreground">
                        {FALLBACK_REASON_TEXT[featureStatus.reason]}
                      </p>
                    ) : null}
                  </TableCell>
                  <TableCell>
                    {row ? `${PROVIDER_LABELS[row.provider] ?? row.provider} · ${row.region}` : '—'}
                  </TableCell>
                  <TableCell>
                    {row ? <DateTime value={row.reviewDueAt} mode="absolute" /> : '—'}
                  </TableCell>
                  <TableCell className="text-right">
                    {row ? (
                      <Button size="sm" variant="outline" onClick={() => setRevoking(row)}>
                        Revoke
                      </Button>
                    ) : (
                      <Button
                        size="sm"
                        onClick={() => setGranting(feature)}
                        disabled={offer.length === 0}
                        title={
                          offer.length === 0 ? 'The platform offers no provider now' : undefined
                        }
                      >
                        <ShieldCheckIcon aria-hidden />
                        Authorize
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {offer.length === 0 && !status.isLoading ? (
          <p className="text-sm text-muted-foreground">
            The platform does not offer an AI provider and region for analysis now.
          </p>
        ) : null}
      </Section>
      <Section title="History" description="The newest 50 authorizations of any status.">
        {list.data.history.length === 0 ? (
          <p className="text-sm text-muted-foreground">No authorization has been recorded.</p>
        ) : (
          <Table aria-label="Authorization history">
            <TableHeader>
              <TableRow>
                <TableHead>Feature</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Basis and reference</TableHead>
                <TableHead>Data</TableHead>
                <TableHead>Granted</TableHead>
                <TableHead>Revoked</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.data.history.map((row) => (
                <TableRow key={row.id}>
                  <TableCell>{FEATURE_LABELS[row.feature]}</TableCell>
                  <TableCell>{row.status === 'active' ? 'Active' : 'Revoked'}</TableCell>
                  <TableCell className="max-w-64 break-words">
                    {BASIS_LABELS[row.basis]} · {row.reference}
                  </TableCell>
                  <TableCell>
                    {row.dataCategories.join(', ')} · {RETENTION_LABELS[row.providerRetention]}
                  </TableCell>
                  <TableCell>
                    <DateTime value={row.grantedAt} mode="absolute" />
                  </TableCell>
                  <TableCell className="max-w-64 break-words">
                    {row.revokedAt ? (
                      <>
                        <DateTime value={row.revokedAt} mode="absolute" />
                        {row.revokeReason ? ` · ${row.revokeReason}` : ''}
                      </>
                    ) : (
                      '—'
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>
      {granting ? (
        <GrantDialog feature={granting} offer={offer} onClose={() => setGranting(null)} />
      ) : null}
      <RevokeDialog authorization={revoking} onClose={() => setRevoking(null)} />
    </div>
  );
}

function GrantDialog({
  feature,
  offer,
  onClose,
}: {
  feature: AnalysisFeature;
  offer: readonly PlatformOffer[];
  onClose: () => void;
}) {
  const id = useId();
  const [basis, setBasis] = useState<Authorization['basis']>('contract');
  const [reference, setReference] = useState('');
  const [choice, setChoice] = useState(offer[0] ? `${offer[0].provider}|${offer[0].region}` : '');
  const [metadata, setMetadata] = useState(false);
  const [retention, setRetention] = useState<Authorization['providerRetention']>('zero_retention');
  const [reviewDate, setReviewDate] = useState(defaultReviewDate());
  const [attested, setAttested] = useState(false);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const grant = useApiMutation('AiAuthorizationsController_grant_v1', {
    invalidates: ['AiAuthorizationsController_list_v1', 'AiAnalysisController_status_v1'],
    successMessage: 'Authorization recorded',
  });

  const submit = async () => {
    const [provider, region] = choice.split('|');
    const reviewDueAt = reviewDueInstant(reviewDate);
    if (!reference.trim())
      return (setFieldError('Enter the reference of your record (e.g. a DPA).'), false);
    if (!provider || !region) return (setFieldError('Choose a provider and region.'), false);
    if (!reviewDueAt) return (setFieldError('Enter a valid review date.'), false);
    if (!attested) return (setFieldError('Confirm the attestation.'), false);
    setFieldError(null);
    const outcome = await grant.submit({
      body: {
        feature,
        basis,
        reference: reference.trim(),
        provider: provider as PlatformOffer['provider'],
        region,
        dataCategories: metadata ? ['security_facts', 'message_metadata'] : ['security_facts'],
        providerRetention: retention,
        attested,
        reviewDueAt,
      },
    });
    if (outcome.ok) onClose();
    return outcome.ok;
  };

  return (
    <ConfirmDialog
      open
      onOpenChange={(next) => !next && onClose()}
      title={`Authorize ${FEATURE_LABELS[feature].toLowerCase()}`}
      description="Records your organization's authorization to send the selected data of this feature to the AI provider. Bodies, attachment content, URL paths, recipients and notes are never sent."
      confirmLabel="Authorize"
      pending={grant.isPending}
      onConfirm={submit}
      error={
        <div className="grid gap-3">
          <LabelledSelect
            id={`${id}-basis`}
            label="Legal basis"
            value={basis}
            onChange={(v) => setBasis(v as Authorization['basis'])}
            options={Object.entries(BASIS_LABELS).map(([value, label]) => ({ value, label }))}
          />
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-reference`}>Reference</Label>
            <Input
              id={`${id}-reference`}
              value={reference}
              maxLength={256}
              onChange={(e) => setReference(e.target.value)}
            />
          </div>
          <LabelledSelect
            id={`${id}-provider`}
            label="Provider and region"
            value={choice}
            onChange={setChoice}
            options={offer.map((o) => ({
              value: `${o.provider}|${o.region}`,
              label: `${PROVIDER_LABELS[o.provider] ?? o.provider} · ${o.region} · ${o.model}`,
            }))}
          />
          <fieldset className="grid gap-2">
            <legend className="text-sm font-medium">Data categories</legend>
            <div className="flex items-center gap-2 text-sm">
              <Checkbox id={`${id}-facts`} checked disabled />
              <Label htmlFor={`${id}-facts`}>{CATEGORY_LABELS.security_facts} (required)</Label>
            </div>
            <div className="flex items-center gap-2 text-sm">
              <Checkbox
                id={`${id}-metadata`}
                checked={metadata}
                onCheckedChange={(v) => setMetadata(v === true)}
              />
              <Label htmlFor={`${id}-metadata`}>{CATEGORY_LABELS.message_metadata}</Label>
            </div>
          </fieldset>
          <LabelledSelect
            id={`${id}-retention`}
            label="Provider-side retention"
            value={retention}
            onChange={(v) => setRetention(v as Authorization['providerRetention'])}
            options={Object.entries(RETENTION_LABELS).map(([value, label]) => ({ value, label }))}
          />
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-review`}>Review due</Label>
            <Input
              id={`${id}-review`}
              type="date"
              value={reviewDate}
              onChange={(e) => setReviewDate(e.target.value)}
            />
          </div>
          <div className="flex items-start gap-2 text-sm">
            <Checkbox
              id={`${id}-attest`}
              checked={attested}
              onCheckedChange={(v) => setAttested(v === true)}
            />
            <Label htmlFor={`${id}-attest`} className="leading-snug">
              I confirm the legal basis and that the provider&apos;s terms allow this processing.
            </Label>
          </div>
          {fieldError ? (
            <p role="alert" className="text-xs font-medium text-destructive">
              {fieldError}
            </p>
          ) : null}
          <FormErrorSummary
            messages={errorMessages(grant.error)}
            requestId={grant.error?.requestId}
          />
        </div>
      }
    />
  );
}

function RevokeDialog({
  authorization,
  onClose,
}: {
  authorization: Authorization | null;
  onClose: () => void;
}) {
  const id = useId();
  const [reason, setReason] = useState('');
  const [fieldError, setFieldError] = useState<string | null>(null);
  const revoke = useApiMutation('AiAuthorizationsController_revoke_v1', {
    invalidates: ['AiAuthorizationsController_list_v1', 'AiAnalysisController_status_v1'],
    successMessage: 'Authorization revoked',
  });
  const close = () => {
    setReason('');
    setFieldError(null);
    onClose();
  };
  const submit = async () => {
    if (!authorization) return false;
    const trimmed = reason.trim();
    if (!trimmed) return (setFieldError('Enter a reason.'), false);
    setFieldError(null);
    const outcome = await revoke.submit({
      path: { authorizationId: authorization.id },
      body: { reason: trimmed },
    });
    if (outcome.ok) close();
    return outcome.ok;
  };
  return (
    <ConfirmDialog
      open={authorization !== null}
      onOpenChange={(next) => !next && close()}
      title="Revoke the authorization"
      description="Analyses of this feature use the template (no AI) from the next request. The authorization stays in the history."
      confirmLabel="Revoke"
      destructive
      pending={revoke.isPending}
      onConfirm={submit}
      error={
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-reason`}>Reason (required)</Label>
          <Textarea
            id={`${id}-reason`}
            value={reason}
            maxLength={500}
            rows={3}
            onChange={(e) => setReason(e.target.value)}
          />
          {fieldError ? (
            <p role="alert" className="text-xs font-medium text-destructive">
              {fieldError}
            </p>
          ) : null}
          <FormErrorSummary
            messages={errorMessages(revoke.error)}
            requestId={revoke.error?.requestId}
          />
        </div>
      }
    />
  );
}
