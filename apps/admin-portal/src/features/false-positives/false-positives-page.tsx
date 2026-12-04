'use client';

import Link from 'next/link';
import { useMemo, useState } from 'react';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/data-table';
import { DateTime } from '@/components/domain';
import { KpiTile } from '@/components/kpi-tile';
import { PageHeader } from '@/components/page-header';
import { EmptyState } from '@/components/states/empty-state';
import { Card } from '@/components/ui/card';
import { useUrlState } from '@/hooks/use-url-state';
import { useCursorList } from '@/lib/api/hooks';
import { useCan } from '@/lib/auth/me';
import { RouteGate } from '@/lib/auth/route-gate';
import { formatNumber, humanize } from '@/lib/format';
import { RANGE_PRESETS } from '@/lib/range';
import {
  CodeList,
  EnumBadge,
  FilterSelect,
  RangeSelect,
  windowOf,
} from '@/features/messages/controls';
import { messageHref } from '@/features/messages/links';
import { useReport } from '@/features/reports/report-state';
import {
  type FalsePositiveCandidate,
  formatRate,
  FP_REVIEW_FILTERS,
  FP_SOURCES,
  REVIEW_FILTER_LABELS,
  SOURCE_DEFINITIONS,
  SOURCE_LABELS,
  VERDICT_TONE,
} from './model';
import { ReviewDrawer } from './review-drawer';

export const FALSE_POSITIVES_URL_SHAPE = {
  range: z.enum(RANGE_PRESETS).default('7d'),
  source: z.enum(FP_SOURCES).optional(),
  review: z.enum(FP_REVIEW_FILTERS).default('pending'),
};

/** `/false-positives`: false-positive signals, rates and review decisions (step ATP-9 M8). */
export function FalsePositivesPage() {
  return (
    <RouteGate gate={['FalsePositivesController_list_v1']}>
      <FalsePositivesContent />
    </RouteGate>
  );
}

function FalsePositivesContent() {
  const [state, setState] = useUrlState(FALSE_POSITIVES_URL_SHAPE);
  const range = useMemo(() => windowOf(state.range), [state.range]);
  const canReview = useCan('FalsePositivesController_review_v1');
  const canReport = useCan('ReportsController_falsePositives_v1');
  const [reviewing, setReviewing] = useState<FalsePositiveCandidate | null>(null);
  const filters = useMemo(
    () => ({
      from: range.from,
      to: range.to,
      review: state.review,
      ...(state.source ? { source: state.source } : {}),
    }),
    [range.from, range.to, state.review, state.source],
  );
  const list = useCursorList('FalsePositivesController_list_v1', filters, { limit: 25 });
  const columns: DataTableColumn<FalsePositiveCandidate>[] = [
    {
      id: 'source',
      header: 'Signal',
      meta: { label: 'Signal', hideable: false },
      cell: ({ row }) => (
        <span className="grid gap-0.5">
          <span className="font-medium">{SOURCE_LABELS[row.original.source]}</span>
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.sourceId.slice(0, 8)}…
          </span>
        </span>
      ),
    },
    {
      id: 'detector',
      header: 'Detector',
      meta: { label: 'Detector' },
      cell: ({ row }) => humanize(row.original.detector),
    },
    {
      id: 'occurred',
      header: 'Occurred',
      meta: { label: 'Occurred' },
      cell: ({ row }) => <DateTime value={row.original.occurredAt} />,
    },
    {
      id: 'codes',
      header: 'Reason codes',
      meta: { label: 'Reason codes' },
      cell: ({ row }) => (
        <CodeList codes={row.original.reasonCodes} label="Reason codes" emptyLabel="No codes" />
      ),
    },
    {
      id: 'review',
      header: 'Review',
      meta: { label: 'Review' },
      cell: ({ row }) =>
        row.original.review ? (
          <EnumBadge value={row.original.review.verdict} tones={VERDICT_TONE} />
        ) : (
          <span className="text-muted-foreground">Pending</span>
        ),
    },
    {
      id: 'message',
      header: 'Email',
      meta: { label: 'Email' },
      cell: ({ row }) =>
        row.original.message ? (
          <Link
            href={messageHref(row.original.message.id)}
            className="text-primary underline-offset-2 hover:underline"
          >
            Email details
            <span className="sr-only">{` of signal ${row.original.sourceId}`}</span>
          </Link>
        ) : (
          <span className="text-muted-foreground">Not available</span>
        ),
    },
  ];
  const filtered = state.source !== undefined || state.review !== 'pending';
  return (
    <div className="grid min-w-0 gap-6">
      <PageHeader
        title="False positives"
        description="Signals that a detection was probably wrong: BEC false-positive feedback, releases of policy quarantine entries and clicks that continued past a URL warning. A signal is not proof; your review confirms it. Reviews never change messages, quarantine or policies — tune in the linked pages."
        actions={
          <RangeSelect
            value={state.range}
            onChange={(range) => setState({ range })}
            label="Range"
          />
        }
      />
      {canReport ? <RateCards from={range.from} to={range.to} /> : null}
      <DataTable
        tableId="false-positives"
        caption="False-positive candidates"
        columns={columns}
        list={list}
        getRowId={(row) => row.id}
        getRowLabel={(row) => `${SOURCE_LABELS[row.source]} ${row.sourceId}`}
        rowActions={
          canReview
            ? (row) => [
                {
                  label: row.review ? 'Change review' : 'Review',
                  onSelect: () => setReviewing(row),
                },
              ]
            : undefined
        }
        isFiltered={filtered}
        onClearFilters={() => setState({ source: undefined, review: 'pending' })}
        emptyState={
          <EmptyState
            title={state.review === 'pending' ? 'Nothing to review' : 'No signals'}
            description="No false-positive signal matches these filters in the selected range."
          />
        }
        filters={
          <div className="flex flex-wrap items-end gap-3">
            <FilterSelect
              label="Source"
              value={state.source}
              options={FP_SOURCES.map((s) => ({ value: s, label: SOURCE_LABELS[s] }))}
              onChange={(source) => setState({ source: source as typeof state.source })}
            />
            <FilterSelect
              label="Review status"
              value={state.review}
              allowAny={false}
              options={FP_REVIEW_FILTERS.map((r) => ({ value: r, label: REVIEW_FILTER_LABELS[r] }))}
              onChange={(review) =>
                setState({ review: (review as typeof state.review | undefined) ?? 'pending' })
              }
            />
          </div>
        }
      />
      {canReview ? (
        <ReviewDrawer candidate={reviewing} onOpenChange={(open) => !open && setReviewing(null)} />
      ) : null}
    </div>
  );
}

/** The rate cards over `GET /reports/false-positives` (counts and codes only). */
function RateCards({ from, to }: { from: string; to: string }) {
  const report = useReport('ReportsController_falsePositives_v1', { from, to });
  const data = report.data;
  const common = {
    generatedAt: data?.generatedAt,
    loading: report.isLoading,
    error: report.error,
    onRetry: () => void report.refetch(),
  };
  return (
    <section aria-labelledby="fp-rates-heading" className="grid gap-3">
      <h2 id="fp-rates-heading" className="text-lg font-semibold">
        False-positive rates
      </h2>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {FP_SOURCES.map((source) => {
          const entry = data?.sources.find((s) => s.source === source);
          return (
            <KpiTile
              key={source}
              label={SOURCE_LABELS[source]}
              value={entry ? entry.rate : undefined}
              format={(rate) => formatRate(rate)}
              definition={SOURCE_DEFINITIONS[source]}
              emptyText="No base in this range"
              subtitle={
                entry
                  ? `${formatNumber(entry.signals)} ${entry.signals === 1 ? 'signal' : 'signals'} of ${formatNumber(entry.base)}`
                  : undefined
              }
              {...common}
            />
          );
        })}
        <KpiTile
          label="Confirmed by review"
          value={data ? data.reviews.confirmedRate : undefined}
          format={(rate) => formatRate(rate)}
          definition="Confirmed false positives ÷ (confirmed + not a false positive) of the reviews decided in the range (GET /reports/false-positives, reviews)."
          emptyText="No decided reviews in this range"
          subtitle={
            data
              ? `${formatNumber(data.reviews.confirmedFalsePositive)} confirmed · ${formatNumber(data.reviews.notFalsePositive)} not · ${formatNumber(data.reviews.inconclusive)} inconclusive · ${formatNumber(data.reviews.pending)} pending`
              : undefined
          }
          {...common}
        />
      </div>
      {data && data.topConfirmedReasonCodes.length > 0 ? (
        <Card className="gap-2 px-4 py-4">
          <h3 className="text-sm font-medium text-muted-foreground">
            Most frequent codes of confirmed false positives
          </h3>
          <ul className="flex flex-wrap gap-2" aria-label="Confirmed false-positive codes">
            {data.topConfirmedReasonCodes.map((c) => (
              <li key={c.code} className="rounded-sm bg-muted px-1.5 py-0.5 font-mono text-xs">
                {c.code} · {formatNumber(c.count)}
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
    </section>
  );
}
