'use client';

import {
  AlertTriangleIcon,
  DownloadIcon,
  FileDownIcon,
  FileXIcon,
  Loader2Icon,
  Maximize2Icon,
  RefreshCwIcon,
} from 'lucide-react';
import Link from 'next/link';
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { DateTime } from '@/components/domain/date-time';
import { ToneBadge } from '@/components/domain/tone-badge';
import { LoadingState } from '@/components/states/loading-state';
import { Button } from '@/components/ui/button';
import { api, unwrap } from '@/lib/api/client';
import { ApiError } from '@/lib/api/errors';
import { useApiQuery } from '@/lib/api/hooks';
import type { Tone } from '@/lib/design/tokens';
import { cn } from '@/lib/utils';
import { safePortalHref } from './portal-routes';
import type {
  AssistantCard,
  ReportCardData,
  ReportDelivery,
  ReportDocument,
  ReportOmissionReason,
  ReportView,
} from './types';

/**
 * Report cards (step AI-R D9): the card of a `report_generate` result and the pieces the
 * full-size page shares with it. Every figure and label comes from the card or from `GET
 * /assistant/reports/{reportId}` (server-built, I15); the report itself is the server's inert HTML
 * shown only in `<iframe sandbox="" srcDoc>` (I16: no `allow-*` token, so no script, no same
 * origin, no navigation, no form and no popup), never inserted into the portal's own document.
 */

/** The iframe's accessible name. */
export const REPORT_FRAME_TITLE = 'Security report';
export const PURGED_TEXT = 'This report was deleted with the conversation content.';
export const NOT_FOUND_TEXT =
  'This report was not found. Only the person who generated it can open it, and it is removed with its conversation.';

const SECTION_LABELS: Readonly<Record<string, string>> = {
  summary: 'Summary',
  traffic: 'Traffic',
  threats: 'Threats',
  domains: 'Domains',
  delivery: 'Delivery',
  processing: 'Processing',
  url_clicks: 'URL clicks',
  quarantine: 'Quarantine',
  ato: 'Account takeover',
};

export function sectionLabel(section: string): string {
  return SECTION_LABELS[section] ?? section;
}

function omissionText(reason: ReportOmissionReason, code: string | null | undefined): string {
  switch (reason) {
    case 'permission':
      return code ? `needs the permission ${code}` : 'needs a permission you do not have';
    case 'not_enabled':
      return 'not enabled for your organization';
    case 'unexpected_response':
      return 'the data could not be read';
    case 'unavailable':
    default:
      return 'the data was not available';
  }
}

/** "Last 7 days, UTC" (the card's period label; the explicit window already names UTC). */
export function periodText(label: string): string {
  return /\bUTC\b/.test(label) ? label : `${label}, UTC`;
}

/** The period of a stored report view (no label there): `YYYY-MM-DD HH:MM – YYYY-MM-DD HH:MM UTC`. */
export function windowText(from: string, to: string): string {
  return `${utcMinute(from)} – ${utcMinute(to)} UTC`;
}

/** `YYYY-MM-DD HH:MM` in UTC (the text itself when it is not a date). */
export function utcMinute(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toISOString().slice(0, 16).replace('T', ' ');
}

/**
 * `security-report-<YYYY-MM-DD>.<extension>` (the UTC date the report was generated); one helper
 * for the HTML and the PDF name (step AI-7b D7).
 */
export function reportFileName(
  generatedAt: string | null | undefined,
  extension: 'html' | 'pdf' = 'html',
): string {
  const date = generatedAt ? new Date(generatedAt) : null;
  const day = date && !Number.isNaN(date.getTime()) ? date.toISOString().slice(0, 10) : 'download';
  return `security-report-${day}.${extension}`;
}

/**
 * Saves a Blob as a local file on the user's request: a Blob URL on a temporary anchor with
 * `download`, revoked right after the click (the content never becomes a navigable page).
 */
function saveBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = fileName;
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

/** Saves the report HTML as a local file (the HTML of the loaded report document). */
export function downloadReportHtml(html: string, fileName: string): void {
  saveBlob(new Blob([html], { type: 'text/html;charset=utf-8' }), fileName);
}

/** Step AI-7b (D7): texts of the Download PDF button and its errors. */
export const PDF_UNAVAILABLE_TEXT = 'PDF download is not available';
export const PDF_PREPARING_TEXT = 'Preparing PDF…';
export const PDF_BUSY_TEXT = 'The PDF service is busy. Try again in a few seconds.';
export const PDF_DOWN_TEXT = 'PDF download is not available right now.';
export const PDF_NOT_READY_TEXT = 'The report is not ready yet.';
export const PDF_TOO_LARGE_TEXT = 'This report is too large for a PDF. Download the HTML instead.';

const PDF_FILE_NAME = /^[A-Za-z0-9._-]+\.pdf$/;
const PDF_MAGIC = [0x25, 0x50, 0x44, 0x46, 0x2d]; // %PDF-

/**
 * `true` when the report view offers the PDF (D6: `pdf.available`). A document of an older api
 * without the `pdf` field counts as unavailable.
 */
export function isPdfAvailable(report: ReportView | undefined): boolean {
  const pdf = (report as { pdf?: { available?: unknown } } | undefined)?.pdf;
  return report?.status === 'available' && pdf?.available === true;
}

/** The file name the api names in `Content-Disposition` when it is a plain `*.pdf` name. */
export function pdfFileNameFrom(disposition: string | null, fallbackName: string): string {
  const match = disposition?.match(/filename="?([^";]+)"?/i);
  const name = match?.[1]?.trim();
  return name && PDF_FILE_NAME.test(name) ? name : fallbackName;
}

function isBlobLike(value: unknown): value is Blob {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as Blob).slice === 'function' &&
    typeof (value as Blob).type === 'string' &&
    typeof (value as Blob).size === 'number'
  );
}

function invalidPdf(requestId: string | null): ApiError {
  return new ApiError({
    status: 200,
    code: 'assistant_report_pdf_invalid',
    message: 'The response was not a PDF',
    requestId,
    operationId: 'AssistantReportsController_pdf_v1',
  });
}

/**
 * Downloads the report PDF (D7): `GET /assistant/reports/{reportId}/pdf` through the BFF as a
 * Blob, checked to be `application/pdf` starting with `%PDF-`, then saved through a temporary
 * Blob URL. Never the browser print dialog and never a navigation to the route (an error would replace
 * the page). Throws an ApiError (status, code, message, request id) on failure.
 */
export async function downloadReportPdf(reportId: string, fallbackName: string): Promise<void> {
  let disposition: string | null = null;
  let requestId: string | null = null;
  const blob = await unwrap(
    api
      .GET('/api/v1/assistant/reports/{reportId}/pdf', {
        params: { path: { reportId } },
        parseAs: 'blob',
      })
      .then((result) => {
        disposition = result.response.headers.get('content-disposition');
        requestId = result.response.headers.get('x-request-id');
        return result;
      }),
    'AssistantReportsController_pdf_v1',
  );
  // Duck-typed: the fetch implementation's Blob need not be the window's Blob class.
  if (!isBlobLike(blob)) throw invalidPdf(requestId);
  const type = blob.type.split(';')[0]?.trim().toLowerCase();
  if (type !== 'application/pdf' || blob.size < PDF_MAGIC.length) throw invalidPdf(requestId);
  const head = new Uint8Array(await blob.slice(0, PDF_MAGIC.length).arrayBuffer());
  if (!PDF_MAGIC.every((byte, index) => head[index] === byte)) throw invalidPdf(requestId);
  saveBlob(blob, pdfFileNameFrom(disposition, fallbackName));
}

/** The text of a failed PDF download (D7). */
export function reportPdfErrorText(error: ApiError): string {
  const requestId = error.requestId ? ` Request ID: ${error.requestId}` : '';
  switch (error.status) {
    case 404:
      return NOT_FOUND_TEXT;
    case 409:
      return PDF_NOT_READY_TEXT;
    case 410:
      return PURGED_TEXT;
    case 413:
      return PDF_TOO_LARGE_TEXT;
    case 503:
      return error.code === 'assistant_report_pdf_busy' ? PDF_BUSY_TEXT : PDF_DOWN_TEXT + requestId;
    case 502:
    case 504:
      return PDF_DOWN_TEXT + requestId;
    default:
      return `The PDF could not be downloaded: ${error.message} (${error.code}).${requestId}`;
  }
}

/** State of one report's PDF download: running flag, last error, and the start action. */
export function useReportPdfDownload(reportId: string, fallbackName: string) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const start = useCallback(async () => {
    setPending(true);
    setError(null);
    try {
      await downloadReportPdf(reportId, fallbackName);
    } catch (caught) {
      if (mounted.current)
        setError(
          caught instanceof ApiError
            ? caught
            : new ApiError({ status: 0, code: 'error', message: 'The PDF could not be saved' }),
        );
    } finally {
      if (mounted.current) setPending(false);
    }
  }, [reportId, fallbackName]);
  return { pending, error, start };
}

/**
 * The Download PDF button (D7), placed right after Download HTML in the "Report actions" group.
 * Enabled only when the report is available and the view offers the PDF; while the PDF is
 * prepared it shows a spinner and is disabled.
 */
export function ReportPdfButton({
  available,
  pending,
  onDownload,
}: {
  available: boolean;
  pending: boolean;
  onDownload: () => void;
}) {
  const descriptionId = useId();
  const described = !available && !pending;
  return (
    <>
      <Button
        variant="outline"
        size="sm"
        disabled={!available || pending}
        aria-describedby={described ? descriptionId : undefined}
        title={described ? PDF_UNAVAILABLE_TEXT : undefined}
        onClick={onDownload}
      >
        {pending ? (
          <Loader2Icon className="animate-spin" aria-hidden />
        ) : (
          <FileDownIcon aria-hidden />
        )}
        {pending ? PDF_PREPARING_TEXT : 'Download PDF'}
      </Button>
      {described ? (
        <span id={descriptionId} className="sr-only">
          {PDF_UNAVAILABLE_TEXT}
        </span>
      ) : null}
    </>
  );
}

/** The inline error of a failed PDF download, under the report actions. */
export function ReportPdfError({ error }: { error: ApiError | null }) {
  if (!error) return null;
  return (
    <p role="alert" className="text-xs text-destructive">
      {reportPdfErrorText(error)}
    </p>
  );
}

/** Step AI-6 (D5): how often a background report is polled. */
export const REPORT_POLL_MS = 5_000;
export const GENERATING_TEXT = 'Generating in the background…';

/** A report generated in the background that has not finished (report `queued`, job active). */
export function isReportInProgress(doc: ReportDocument | undefined): boolean {
  if (!doc) return false;
  const { report } = doc;
  if (report.status !== 'queued') return false;
  return !report.job || report.job.status === 'queued' || report.job.status === 'running';
}

/** The job's `expiresAt` passed while the report is still queued (the api fails it soon). */
export function isReportJobExpired(doc: ReportDocument | undefined, now: number): boolean {
  const expiresAt = doc?.report.job?.expiresAt;
  return Boolean(expiresAt) && Date.parse(expiresAt ?? '') <= now;
}

/**
 * The poll interval of a report document (D5): every 5 s while it is generated in the
 * background, `false` (stop) at a terminal status (available, failed, purged) or once the job's
 * `expiresAt` passed.
 */
export function reportPollInterval(doc: ReportDocument | undefined, now: number): number | false {
  if (!isReportInProgress(doc) || isReportJobExpired(doc, now)) return false;
  return REPORT_POLL_MS;
}

/** The report document through the BFF (`AssistantReportsController_get_v1`). */
export function useReportDocument(
  reportId: string,
  enabled: boolean,
  options: { now?: () => number } = {},
) {
  const now = options.now ?? Date.now;
  return useApiQuery(
    'AssistantReportsController_get_v1',
    { path: { reportId } },
    {
      enabled,
      staleTime: 30_000,
      refetchOnWindowFocus: false,
      refetchInterval: (query) => reportPollInterval(query.state.data, now()),
    },
  );
}

const JOB_ERRORS: Readonly<Record<string, string>> = {
  assistant_report_job_expired: 'it did not finish in time',
  assistant_report_session_ended: 'your session ended before it was ready',
  assistant_report_not_allowed: 'you no longer have the permissions it needs',
  assistant_report_sources_unavailable: 'no report data was available',
  assistant_report_storage_failed: 'it could not be stored',
  assistant_report_purged: 'it was deleted with the conversation content',
};

/** Plain text of a background report's failure code (D5). */
export function reportFailureText(code: string | null | undefined): string {
  return (code ? JOB_ERRORS[code] : undefined) ?? 'it could not be generated';
}

/**
 * `true` once the element was in (or near) the viewport; immediately without
 * IntersectionObserver (older browsers, tests), so the report is never left unloaded.
 */
function useFirstVisible<T extends Element>() {
  const ref = useRef<T>(null);
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    if (visible) return;
    const element = ref.current;
    if (!element || typeof IntersectionObserver === 'undefined') {
      setVisible(true);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setVisible(true);
          observer.disconnect();
        }
      },
      { rootMargin: '200px' },
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, [visible]);
  return [ref, visible] as const;
}

/**
 * The sandboxed frame of the report HTML. `sandbox=""` (every restriction on), the HTML only as
 * `srcdoc`, no referrer; the card's full content width and 600 px high (460 px below `md`) in the
 * card, the viewport on the page. Step AI-7b (D9): not `loading="lazy"` (the card already defers
 * loading the document until it is visible); callers key it by `${reportId}:${sha256}` so a
 * changed document remounts the frame scrolled to its top.
 */
export function ReportFrame({
  html,
  variant = 'card',
  className,
}: {
  html: string;
  variant?: 'card' | 'page';
  className?: string;
}) {
  return (
    <iframe
      sandbox=""
      srcDoc={html}
      title={REPORT_FRAME_TITLE}
      referrerPolicy="no-referrer"
      className={cn(
        'block w-full min-w-0 rounded-md border bg-white',
        variant === 'card'
          ? 'h-[460px] md:h-[600px]'
          : 'h-[calc(100dvh-16rem)] min-h-[420px] md:h-[calc(100dvh-13rem)]',
        className,
      )}
    />
  );
}

/** A state of a report that has no HTML to show (purged, pending, failed, not found, error). */
export function ReportNotice({
  tone = 'muted',
  children,
}: {
  tone?: 'muted' | 'danger';
  children: React.ReactNode;
}) {
  const Icon = tone === 'danger' ? AlertTriangleIcon : FileXIcon;
  return (
    <div
      className={cn(
        'flex items-start gap-2 rounded-md border p-3 text-sm',
        tone === 'danger' ? 'border-destructive/40' : 'bg-muted/40',
      )}
    >
      <Icon
        className={cn(
          'mt-0.5 size-4 shrink-0',
          tone === 'danger' ? 'text-destructive' : 'text-muted-foreground',
        )}
        aria-hidden
      />
      <div className="grid gap-1">{children}</div>
    </div>
  );
}

/** What to show instead of (or before) the frame for a loaded or failed report document. */
export function ReportState({
  data,
  error,
  loading,
  onRetry,
}: {
  data: ReportDocument | undefined;
  error: ApiError | null;
  loading: boolean;
  onRetry?: () => void;
}) {
  if (loading && !data) return <LoadingState label="Loading the report" rows={4} className="p-1" />;
  if (error && !data) {
    if (error.status === 404) return <ReportNotice>{NOT_FOUND_TEXT}</ReportNotice>;
    if (error.status === 410) return <ReportNotice>{PURGED_TEXT}</ReportNotice>;
    return (
      <ReportNotice tone="danger">
        <p role="alert">
          The report could not be loaded: {error.message} ({error.code})
          {error.requestId ? `. Request ID: ${error.requestId}` : ''}
        </p>
        {onRetry ? (
          <Button variant="outline" size="sm" className="w-fit" onClick={onRetry}>
            Try again
          </Button>
        ) : null}
      </ReportNotice>
    );
  }
  if (!data) return null;
  const { report, html } = data;
  if (report.status === 'purged') return <ReportNotice>{PURGED_TEXT}</ReportNotice>;
  if (report.status === 'queued') {
    if (isReportJobExpired(data, Date.now()) || !isReportInProgress(data))
      return (
        <ReportNotice tone="danger">
          <p>
            The background report did not finish in time. Ask the assistant to generate it again.
          </p>
        </ReportNotice>
      );
    return (
      <div
        role="status"
        className="flex items-start gap-2 rounded-md border bg-muted/40 p-3 text-sm"
      >
        <Loader2Icon
          className="mt-0.5 size-4 shrink-0 animate-spin text-muted-foreground"
          aria-hidden
        />
        <div className="grid gap-1">
          <p className="font-medium">{GENERATING_TEXT}</p>
          <p className="text-muted-foreground">
            The report covers more than a week, so it is prepared in the background. It appears here
            when it is ready; you can keep using the assistant meanwhile.
          </p>
        </div>
      </div>
    );
  }
  if (report.status === 'pending')
    return <ReportNotice>The report is still being prepared. Refresh in a moment.</ReportNotice>;
  if (report.status === 'failed') {
    const code = report.job?.errorCode ?? null;
    return (
      <ReportNotice tone="danger">
        {report.job ? (
          <p>
            The background report failed: {reportFailureText(code)}
            {code ? (
              <>
                {' '}
                (<code className="font-mono">{code}</code>)
              </>
            ) : null}
            . Ask the assistant to generate it again.
          </p>
        ) : (
          <p>The report could not be stored. Ask the assistant to generate it again.</p>
        )}
      </ReportNotice>
    );
  }
  if (html === null)
    return (
      <ReportNotice tone="danger">
        <p>The stored report could not be read. Ask the assistant to generate it again.</p>
      </ReportNotice>
    );
  return null;
}

const DELIVERY_STATUS: Readonly<
  Record<ReportDelivery['status'], { readonly label: string; readonly tone: Tone }>
> = {
  queued: { label: 'Queued', tone: 'info' },
  sent: { label: 'Sent', tone: 'success' },
  failed: { label: 'Failed', tone: 'danger' },
};

const DELIVERY_ERRORS: Readonly<Record<string, string>> = {
  assistant_report_purged: 'the report was deleted before it was sent',
  assistant_report_missing: 'the stored report is missing',
  assistant_report_integrity: 'the stored report failed its integrity check',
  assistant_report_email_timeout: 'it could not be sent within a day',
  assistant_report_recipient_invalid: 'the recipient address is not valid',
};

export function deliveryFailureText(code: string | null): string {
  if (!code) return 'the email could not be sent';
  return DELIVERY_ERRORS[code] ?? 'the email could not be sent';
}

/** Emails of the report, newest first (`report.deliveries`), with Refresh. */
export function ReportDeliveries({
  deliveries,
  refreshing,
  onRefresh,
}: {
  deliveries: readonly ReportDelivery[];
  refreshing: boolean;
  onRefresh: () => void;
}) {
  return (
    <section aria-label="Report emails" className="grid gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-xs font-semibold">Emails</h4>
        <Button variant="ghost" size="sm" onClick={onRefresh} disabled={refreshing}>
          <RefreshCwIcon className={cn(refreshing && 'animate-spin')} aria-hidden />
          {refreshing ? 'Refreshing …' : 'Refresh'}
        </Button>
      </div>
      {deliveries.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          Not emailed yet. Ask the assistant to send this report to your email.
        </p>
      ) : (
        <ul className="grid gap-1.5" aria-label="Emails of this report">
          {deliveries.map((delivery) => {
            const status = DELIVERY_STATUS[delivery.status];
            return (
              <li
                key={delivery.id}
                className="grid gap-1 rounded-md border px-2 py-1.5 text-xs sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center"
              >
                <div className="grid min-w-0 gap-0.5">
                  <span className="truncate font-medium">
                    {delivery.to ?? <span className="text-muted-foreground">Address removed</span>}
                  </span>
                  <span className="text-muted-foreground">
                    Requested <DateTime value={delivery.requestedAt} mode="absolute" />
                    {delivery.sentAt ? (
                      <>
                        {' · Sent '}
                        <DateTime value={delivery.sentAt} mode="absolute" />
                      </>
                    ) : null}
                  </span>
                  {delivery.status === 'failed' ? (
                    <span className="text-destructive">
                      Not sent: {deliveryFailureText(delivery.errorCode)}
                      {delivery.errorCode ? (
                        <>
                          {' '}
                          (<code className="font-mono">{delivery.errorCode}</code>)
                        </>
                      ) : null}
                    </span>
                  ) : null}
                </div>
                <ToneBadge tone={status.tone}>{status.label}</ToneBadge>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

/** Figure chips (formatted server values). */
export function ReportFigures({ figures }: { figures: ReportCardData['figures'] }) {
  if (figures.length === 0) return null;
  return (
    <ul aria-label="Key figures" className="flex flex-wrap gap-1.5">
      {figures.map((figure, index) => (
        <li
          key={`${figure.label}-${index}`}
          className="inline-flex items-baseline gap-1 rounded-full border bg-muted/40 px-2 py-0.5 text-xs"
        >
          <span className="text-muted-foreground">{figure.label}</span>
          <span className="font-semibold tabular-nums">{figure.value}</span>
        </li>
      ))}
    </ul>
  );
}

/** "Not included: Quarantine (needs the permission quarantine:read); …". */
export function ReportOmissions({ omitted }: { omitted: ReportCardData['omitted'] }) {
  if (omitted.length === 0) return null;
  return (
    <p className="text-xs text-muted-foreground">
      <span className="font-medium text-foreground">Not included: </span>
      {omitted
        .map(
          (entry) => `${sectionLabel(entry.section)} (${omissionText(entry.reason, entry.code)})`,
        )
        .join('; ')}
      .
    </p>
  );
}

/** The card of a `report_generate` result (card kind `report`). */
export function ReportCard({ card, onNavigate }: { card: AssistantCard; onNavigate?: () => void }) {
  const report = card.report;
  const [ref, visible] = useFirstVisible<HTMLElement>();
  const query = useReportDocument(report?.reportId ?? '', visible && Boolean(report));
  const pdf = useReportPdfDownload(
    report?.reportId ?? '',
    reportFileName(query.data?.report.createdAt ?? report?.generatedAt, 'pdf'),
  );
  if (!report) return null;
  const data = query.data;
  const html = data?.report.status === 'available' ? data.html : null;
  // Step AI-6 (D5): a queued card has no figures; the polled document carries them once ready.
  const cardQueued = report.status === 'queued' || report.status === 'running';
  const generating = data ? isReportInProgress(data) : cardQueued;
  const figures = report.figures.length > 0 ? report.figures : (data?.report.figures ?? []);
  const omitted =
    report.omitted.length > 0 || !data
      ? report.omitted
      : data.report.omitted.map((entry) => ({ ...entry, code: entry.code ?? null }));
  const generatedAt = report.generatedAt || data?.report.createdAt || null;
  const pdfAvailable = html !== null && isPdfAvailable(data?.report);
  const fullSize = safePortalHref(`/assistant/reports/${report.reportId.toLowerCase()}`);
  return (
    <section
      ref={ref}
      aria-label={`Result: ${card.title}`}
      className="grid min-w-0 gap-2 rounded-lg border bg-card p-3 text-sm shadow-xs"
    >
      <div className="grid gap-0.5">
        <h3 className="text-sm font-semibold">{report.title}</h3>
        <p className="text-xs text-muted-foreground">
          {periodText(report.period.label)} ·{' '}
          {generating ? (
            GENERATING_TEXT
          ) : (
            <>
              Generated <DateTime value={generatedAt} mode="absolute" />
            </>
          )}
        </p>
      </div>
      {generating ? null : <ReportFigures figures={figures} />}
      {generating ? null : <ReportOmissions omitted={omitted} />}
      {generating && !data ? (
        <div role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2Icon className="size-4 animate-spin" aria-hidden />
          {GENERATING_TEXT}
        </div>
      ) : (
        <ReportState
          data={data}
          error={query.error}
          loading={!visible || query.isLoading}
          onRetry={() => void query.refetch()}
        />
      )}
      {html !== null ? (
        <ReportFrame key={`${report.reportId}:${data?.report.sha256 ?? ''}`} html={html} />
      ) : null}
      <div role="group" aria-label="Report actions" className="flex flex-wrap items-center gap-2">
        {fullSize ? (
          <Button asChild variant="outline" size="sm">
            <Link href={fullSize} onClick={onNavigate}>
              <Maximize2Icon aria-hidden />
              Open full size
            </Link>
          </Button>
        ) : null}
        <Button
          variant="outline"
          size="sm"
          disabled={html === null}
          onClick={() => {
            if (html !== null)
              downloadReportHtml(html, reportFileName(data?.report.createdAt ?? generatedAt));
          }}
        >
          <DownloadIcon aria-hidden />
          Download HTML
        </Button>
        <ReportPdfButton
          available={pdfAvailable}
          pending={pdf.pending}
          onDownload={() => void pdf.start()}
        />
      </div>
      <ReportPdfError error={pdf.error} />
      {data ? (
        <ReportDeliveries
          deliveries={data.report.deliveries}
          refreshing={query.isFetching}
          onRefresh={() => void query.refetch()}
        />
      ) : null}
    </section>
  );
}
