'use client';

import { KpiTile } from '@/components/kpi-tile';
import { formatNumber } from '@/lib/format';
import type { SuccessBody } from '@/lib/api/types';
import { useReport } from '@/features/reports/report-state';

export type AtpReport = SuccessBody<'ReportsController_atp_v1'>;

/** Incidents page filtered to the advanced threat protection category (URL state). */
export const ATP_INCIDENTS_HREF = '/incidents?category=email_threat';

/** Threat campaigns (step ATP-5). */
export const CAMPAIGNS_HREF = '/campaigns';

/** "Low 12 · Medium 3 · High 1 · Critical 0 · Unscored 4". */
export function severityBreakdown(severity: AtpReport['severity']): string {
  return [
    `Low ${formatNumber(severity.low)}`,
    `Medium ${formatNumber(severity.medium)}`,
    `High ${formatNumber(severity.high)}`,
    `Critical ${formatNumber(severity.critical)}`,
    `Unscored ${formatNumber(severity.unscored)}`,
  ].join(' · ');
}

/**
 * The dashboard's "Advanced threat protection" section (step ATP-4 A11) over `GET /reports/atp`:
 * ATP severity, BEC, malicious URLs, sandbox, QR codes and open `email_threat` incidents, each a
 * tile with its own loading and error state, and (step ATP-5 C12) the active threat campaigns
 * by severity with those detected in the range, linking to `/campaigns`. Counts only.
 */
export function AtpSection({ from, to }: { from: string; to: string }) {
  const atp = useReport('ReportsController_atp_v1', { from, to });
  const data = atp.data;
  const tile = (
    label: string,
    value: number | undefined,
    definition: string,
    subtitle?: string,
    href?: string,
  ) => (
    <KpiTile
      label={label}
      value={value}
      definition={definition}
      subtitle={subtitle}
      generatedAt={data?.generatedAt}
      href={href}
      loading={atp.isLoading}
      error={atp.error}
      onRetry={() => void atp.refetch()}
    />
  );
  return (
    <section aria-labelledby="dashboard-atp-heading" className="grid gap-3">
      <div className="grid gap-1">
        <h2 id="dashboard-atp-heading" className="text-lg font-semibold">
          Advanced threat protection
        </h2>
        <p className="text-sm text-muted-foreground">
          ATP severity under your risk profile bands, business email compromise, malicious links,
          sandbox and QR-code analysis, email threat incidents and threat campaigns (GET
          /reports/atp).
        </p>
      </div>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {tile(
          'High and critical ATP severity',
          data ? data.severity.high + data.severity.critical : undefined,
          'Messages whose ATP severity, recorded at policy evaluation under your risk profile bands, is high or critical (GET /reports/atp, severity). Messages evaluated before step ATP-4 are unscored.',
          data ? severityBreakdown(data.severity) : undefined,
          '/messages?atpSeverity=high,critical',
        )}
        {tile(
          'Business email compromise',
          data?.bec.messages,
          'Messages whose final verdict is BEC (GET /reports/atp, bec.messages).',
        )}
        {tile(
          'Messages with malicious links',
          data?.maliciousUrls.messages,
          'Messages with at least one URL judged malicious (GET /reports/atp, maliciousUrls).',
          data
            ? `${formatNumber(data.maliciousUrls.results)} malicious URL ${data.maliciousUrls.results === 1 ? 'result' : 'results'}`
            : undefined,
        )}
        {tile(
          'Sandbox submissions',
          data?.sandbox.submissions,
          'Attachments of messages in the range submitted to the sandbox, by outcome (GET /reports/atp, sandbox).',
          data
            ? `${formatNumber(data.sandbox.verdicts.malicious)} malicious · ${formatNumber(data.sandbox.verdicts.suspicious)} suspicious · ${formatNumber(data.sandbox.statuses.pending + data.sandbox.statuses.submitted)} pending`
            : undefined,
        )}
        {tile(
          'QR codes decoded',
          data?.qr.decoded,
          'QR symbols decoded from images, and those whose link was judged suspicious or malicious (GET /reports/atp, qr).',
          data ? `${formatNumber(data.qr.threats)} with a threatening link` : undefined,
        )}
        {tile(
          'Open email threat incidents',
          data?.incidents.active.total,
          'Active (open, investigating, confirmed, mitigated) advanced threat protection incidents now, and those detected in the range (GET /reports/atp, incidents).',
          data
            ? `${formatNumber(data.incidents.active.critical)} critical · ${formatNumber(data.incidents.openedInWindow)} detected in range`
            : undefined,
          ATP_INCIDENTS_HREF,
        )}
        {tile(
          'Active campaigns',
          data?.campaigns.active,
          'Active threat campaigns of your organization now (related inbound messages sharing an email template, a flagged link or attachment), and those detected in the range (GET /reports/atp, campaigns).',
          data
            ? `${formatNumber(data.campaigns.bySeverity.critical)} critical · ${formatNumber(data.campaigns.bySeverity.high)} high · ${formatNumber(data.campaigns.detectedInWindow)} detected in range`
            : undefined,
          CAMPAIGNS_HREF,
        )}
      </div>
    </section>
  );
}
