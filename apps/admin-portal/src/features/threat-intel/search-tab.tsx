'use client';

import { useState } from 'react';
import { CopyableId } from '@/components/domain/copyable-id';
import { DateTime } from '@/components/domain/date-time';
import { SeverityBadge } from '@/components/domain/badges';
import { ToneBadge } from '@/components/domain/tone-badge';
import { UntrustedText } from '@/components/domain/untrusted-text';
import { useZodForm } from '@/components/form';
import { ErrorState } from '@/components/states/error-state';
import { LoadingState } from '@/components/states/loading-state';
import { Button } from '@/components/ui/button';
import { Form } from '@/components/ui/form';
import { useApiQuery } from '@/lib/api/hooks';
import { formatNumber } from '@/lib/format';
import { DetailList } from '@/features/messages/controls';
import { ReportSection } from '@/features/reports/report-state';
import { SelectField, TextField } from './form-fields';
import {
  Confidence,
  GateBadge,
  IndicatorStatusBadge,
  SOURCE_KIND_LABEL,
  TYPE_LABEL,
  TagList,
  TrustBadge,
} from './intel-ui';
import { SEARCH_TYPES, searchSchema } from './schemas';

/**
 * Platform — Search (step ATP-1 §6.2 `GET /platform/threat-intel/search`): every platform row
 * listing a value across sources (indicators and hashes, any status), with the source name,
 * trust, confidence, gate and whether the row currently matches; the aggregate gate, reputation
 * score and number of matching sources. Audited (value SHA-256 only); never tenant rows.
 */
export function SearchTab() {
  const [submitted, setSubmitted] = useState<{
    type: (typeof SEARCH_TYPES)[number];
    value: string;
  } | null>(null);
  const form = useZodForm(searchSchema, { defaultValues: { type: 'domain', value: '' } });
  const result = useApiQuery(
    'ThreatIntelSearchController_search_v1',
    { query: submitted ?? { type: 'domain', value: '' } },
    { enabled: submitted !== null, staleTime: 0, gcTime: 0 },
  );
  const submit = form.handleSubmit((values) => setSubmitted(values));
  const data = result.data;
  return (
    <div className="grid gap-4">
      <ReportSection
        title="Search across sources"
        description="Platform rows only (analyst, sandbox and feeds); searches are audited by the value's SHA-256."
      >
        <Form {...form}>
          <form
            onSubmit={(event) => void submit(event)}
            className="grid gap-4 sm:grid-cols-[12rem_1fr_auto] sm:items-end"
            noValidate
            aria-label="Cross-source search"
          >
            <SelectField
              control={form.control}
              name="type"
              label="Type"
              options={SEARCH_TYPES}
              labels={TYPE_LABEL}
              required
            />
            <TextField control={form.control} name="value" label="Value" required mono />
            <Button type="submit" disabled={result.isFetching}>
              {result.isFetching ? 'Searching …' : 'Search'}
            </Button>
          </form>
        </Form>
      </ReportSection>
      {submitted ? (
        <ReportSection title="Rows">
          {result.isLoading ? (
            <LoadingState label="Searching" rows={4} />
          ) : result.error ? (
            <ErrorState error={result.error} onRetry={() => void result.refetch()} compact />
          ) : data ? (
            <div className="grid gap-3 text-sm">
              <DetailList
                items={[
                  { label: 'Aggregate result', value: <GateBadge gate={data.gate} /> },
                  { label: 'Reputation score', value: `${data.reputationScore} / 100` },
                  { label: 'Matching sources', value: formatNumber(data.sources) },
                  {
                    label: 'Value hash',
                    value: <CopyableId value={data.valueSha256} label="value hash" />,
                  },
                ]}
              />
              {data.rows.length === 0 ? (
                <p className="text-muted-foreground">No platform source lists this value.</p>
              ) : (
                <div
                  className="overflow-x-auto"
                  role="group"
                  aria-label="Rows"
                  // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrollable region
                  tabIndex={0}
                >
                  <table className="w-full border-collapse text-sm">
                    <caption className="sr-only">Platform rows listing the value</caption>
                    <thead>
                      <tr className="border-b text-xs text-muted-foreground">
                        {[
                          'Source',
                          'Trust',
                          'Severity',
                          'Confidence',
                          'Gate',
                          'Status',
                          'Matches now',
                          'Listed',
                          'Last seen',
                          'Hits',
                          'Tags',
                        ].map((h) => (
                          <th key={h} scope="col" className="px-2 py-1.5 text-left font-semibold">
                            {h}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {data.rows.map((row, i) => (
                        <tr key={`${row.source}:${row.id ?? i}`} className="border-b last:border-0">
                          <td className="px-2 py-1.5">
                            <span className="grid gap-0.5">
                              {row.sourceName ? (
                                <UntrustedText value={row.sourceName} maxLength={40} />
                              ) : (
                                (SOURCE_KIND_LABEL[row.sourceKind] ?? row.sourceKind)
                              )}
                              <span className="font-mono text-xs text-muted-foreground">
                                {row.source}
                                {row.sourceEnabled === false ? ' (disabled)' : ''}
                              </span>
                            </span>
                          </td>
                          <td className="px-2 py-1.5">
                            <TrustBadge trust={row.trust} />
                          </td>
                          <td className="px-2 py-1.5">
                            <SeverityBadge severity={row.severity} />
                          </td>
                          <td className="px-2 py-1.5">
                            <Confidence
                              confidence={row.confidence}
                              effective={row.effectiveConfidence}
                            />
                          </td>
                          <td className="px-2 py-1.5">
                            <GateBadge gate={row.gate} />
                          </td>
                          <td className="px-2 py-1.5">
                            <IndicatorStatusBadge status={row.status} />
                          </td>
                          <td className="px-2 py-1.5">
                            {row.matching ? (
                              <ToneBadge tone="info">Yes</ToneBadge>
                            ) : (
                              <span className="text-muted-foreground">No</span>
                            )}
                          </td>
                          <td className="px-2 py-1.5">
                            <DateTime value={row.listedAt} />
                          </td>
                          <td className="px-2 py-1.5">
                            <DateTime value={row.lastSeenAt} />
                          </td>
                          <td className="px-2 py-1.5 tabular-nums">{formatNumber(row.hitCount)}</td>
                          <td className="px-2 py-1.5">
                            <TagList tags={row.tags} />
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
      ) : null}
    </div>
  );
}
