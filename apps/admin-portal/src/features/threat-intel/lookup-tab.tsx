'use client';

import { useState } from 'react';
import { CopyableId } from '@/components/domain/copyable-id';
import { SeverityBadge } from '@/components/domain/badges';
import { ToneBadge } from '@/components/domain/tone-badge';
import { UntrustedText } from '@/components/domain/untrusted-text';
import { useZodForm } from '@/components/form';
import { ErrorState } from '@/components/states/error-state';
import { LoadingState } from '@/components/states/loading-state';
import { Button } from '@/components/ui/button';
import { Form } from '@/components/ui/form';
import { useApiQuery } from '@/lib/api/hooks';
import { formatUtc, humanize } from '@/lib/format';
import { ReportSection } from '@/features/reports/report-state';
import { DetailList } from '@/features/messages/controls';
import { SelectField, TextField } from './form-fields';
import { Confidence, GateBadge, SOURCE_KIND_LABEL, TrustBadge } from './intel-ui';
import { LOOKUP_TYPES, lookupSchema } from './schemas';

const MATCH_SOURCE_LABEL: Record<string, string> = {
  hash_catalog: 'Hash catalogue',
  platform_indicator: 'Platform indicator',
  tenant_indicator: 'Your indicator',
};

/**
 * Lookup (step 6.1, extended by step ATP-1 §6.2): the overall gate, reputation score and number
 * of platform sources, then one row per match with its scope, source kind (never a platform
 * source name, TI-I7), trust tier, effective confidence and gate. The organization's own
 * indicators appear as "Your indicator".
 */
export function LookupTab() {
  const [submitted, setSubmitted] = useState<{
    type: (typeof LOOKUP_TYPES)[number];
    value: string;
  } | null>(null);
  const form = useZodForm(lookupSchema, { defaultValues: { type: 'domain', value: '' } });
  const result = useApiQuery(
    'ThreatIntelligenceController_lookup_v1',
    { query: submitted ?? { type: 'domain', value: '' } },
    { enabled: submitted !== null, staleTime: 0, gcTime: 0 },
  );
  const submit = form.handleSubmit((values) => setSubmitted(values));
  const data = result.data;
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <ReportSection
        title="Look up an indicator"
        description="Lookups are audited (the value is stored as a SHA-256) and rate limited."
      >
        <Form {...form}>
          <form
            onSubmit={(event) => void submit(event)}
            className="grid gap-4"
            noValidate
            aria-label="Threat lookup"
          >
            <SelectField
              control={form.control}
              name="type"
              label="Type"
              options={LOOKUP_TYPES}
              labels={{ sha256: 'SHA-256 hash', url: 'URL', domain: 'Domain', ip: 'IP address' }}
              required
            />
            <TextField control={form.control} name="value" label="Value" required mono />
            <Button type="submit" className="justify-self-start" disabled={result.isFetching}>
              {result.isFetching ? 'Looking up …' : 'Look up'}
            </Button>
          </form>
        </Form>
      </ReportSection>
      <ReportSection title="Result">
        {!submitted ? (
          <p className="text-sm text-muted-foreground">Enter a value to look it up.</p>
        ) : result.isLoading ? (
          <LoadingState label="Looking up" rows={3} />
        ) : result.error ? (
          <ErrorState error={result.error} onRetry={() => void result.refetch()} compact />
        ) : data ? (
          <div className="grid gap-3 text-sm">
            <p className="flex flex-wrap items-center gap-2">
              {data.known ? (
                <ToneBadge tone="danger">Known threat</ToneBadge>
              ) : (
                <ToneBadge tone="success">Not known</ToneBadge>
              )}
              <span className="text-muted-foreground">{humanize(data.type)}</span>
              <UntrustedText value={submitted.value} maxLength={80} />
            </p>
            {data.known ? (
              <DetailList
                items={[
                  { label: 'Overall result', value: <GateBadge gate={data.gate ?? null} /> },
                  {
                    label: 'Reputation score',
                    value:
                      data.reputationScore === undefined ? (
                        '—'
                      ) : (
                        <span title="Display only: the result is decided by the strongest single match">
                          {data.reputationScore} / 100
                        </span>
                      ),
                  },
                  {
                    label: 'Platform sources',
                    value: data.sources === undefined ? '—' : String(data.sources),
                  },
                ]}
              />
            ) : null}
            <p className="text-xs text-muted-foreground">
              Normalized value hash: <CopyableId value={data.valueSha256} label="value hash" />
            </p>
            {data.matches.length === 0 ? (
              <p className="text-muted-foreground">
                No indicator or catalogued hash matches. “Not known” is not a verdict that the value
                is safe.
              </p>
            ) : (
              <div
                className="overflow-x-auto"
                role="group"
                aria-label="Matches"
                // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrollable region
                tabIndex={0}
              >
                <table className="w-full border-collapse text-sm">
                  <caption className="sr-only">Matches</caption>
                  <thead>
                    <tr className="border-b text-xs text-muted-foreground">
                      {[
                        'Match',
                        'Source kind',
                        'Trust',
                        'Confidence',
                        'Result',
                        'Severity',
                        'Category',
                        'Last seen',
                        'Expires',
                      ].map((h) => (
                        <th key={h} scope="col" className="px-2 py-1.5 text-left font-semibold">
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {data.matches.map((m, i) => (
                      <tr key={i} className="border-b last:border-0">
                        <td className="px-2 py-1.5">{MATCH_SOURCE_LABEL[m.source] ?? m.source}</td>
                        <td className="px-2 py-1.5">
                          {m.sourceKind ? (SOURCE_KIND_LABEL[m.sourceKind] ?? m.sourceKind) : '—'}
                        </td>
                        <td className="px-2 py-1.5">
                          {m.scope === 'tenant' ? 'Not gated' : <TrustBadge trust={m.trust} />}
                        </td>
                        <td className="px-2 py-1.5">
                          <Confidence
                            confidence={m.effectiveConfidence}
                            effective={m.effectiveConfidence}
                          />
                        </td>
                        <td className="px-2 py-1.5">
                          <GateBadge gate={m.gate ?? null} />
                        </td>
                        <td className="px-2 py-1.5">
                          <SeverityBadge severity={m.severity} />
                        </td>
                        <td className="px-2 py-1.5">
                          {m.category ? humanize(m.category) : 'None'}
                        </td>
                        <td className="px-2 py-1.5">{formatUtc(m.lastSeenAt)}</td>
                        <td className="px-2 py-1.5">
                          {m.expiresAt ? formatUtc(m.expiresAt) : 'Never'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        ) : null}
      </ReportSection>
    </div>
  );
}
