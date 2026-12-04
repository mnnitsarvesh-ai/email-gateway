import { Inject, Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import {
  type AtpSeverity,
  type DeliveryStatus,
  type DomainStatus,
  type FalsePositiveVerdict,
  type MessageAction,
  type MessageDirection,
  type MessageVerdict,
  Prisma,
  type QuarantinePrimaryEngine,
  type QuarantineReason,
  type SandboxSubmissionStatus,
  type ScanStatus,
  type UrlClickDecision,
} from '@email-gateway/database';
import { SANDBOX_VERDICTS, type SandboxVerdict } from '@email-gateway/security-contracts';
import { API_CONFIG } from '../../api-config.token';
import type { TenantScope } from '../../auth-contracts/tenant-scope';
import type { ApiConfig } from '../../config';
import { assertEcho, InconsistentReadError } from '../../http/listing/echo-check';
import {
  DELIVERY_LATENCY_BOUNDS_MS,
  isConsistentLatency,
  type LatencySamples,
  PROCESSING_LATENCY_BOUNDS_MS,
} from './domain/latency-histogram';
import { isQueryTimeout, ReportQueryTimeoutError } from './domain/report-errors';
import type { ReportGranularity } from './domain/report-window';
import type { DomainVerdictCount } from './domain/top-domains';

export const MESSAGE_DIRECTIONS = [
  'inbound',
  'outbound',
  'internal',
] as const satisfies readonly MessageDirection[];
export const MESSAGE_VERDICTS = [
  'clean',
  'spam',
  'bulk',
  'phishing',
  'malware',
  'bec',
  'dlp_violation',
  'suspicious',
  'unknown',
] as const satisfies readonly MessageVerdict[];
export const MESSAGE_ACTIONS = [
  'deliver',
  'tag',
  'quarantine',
  'discard',
  'reject',
  'require_approval',
  'partial',
] as const satisfies readonly MessageAction[];
export const QUARANTINE_REASONS = [
  'spam',
  'bulk',
  'phishing',
  'malware',
  'bec',
  'dlp',
  'policy',
  'suspicious',
  'engine_unavailable',
  'manual',
] as const satisfies readonly QuarantineReason[];
export const QUARANTINE_PRIMARY_ENGINES = [
  'rspamd',
  'attachment',
  'url',
  'bec',
  'dlp',
  'sandbox',
  'policy',
  'none',
] as const satisfies readonly QuarantinePrimaryEngine[];
export const URL_CLICK_DECISIONS = [
  'allowed',
  'warned',
  'blocked',
  'continued',
  'expired',
  'not_found',
] as const satisfies readonly UrlClickDecision[];

/** `email_deliveries.status` values, in report order (step 7.1 §3.3). */
export const DELIVERY_STATUSES = [
  'pending',
  'in_progress',
  'queued',
  'deferred',
  'delivered',
  'bounced',
  'expired',
  'failed',
  'suppressed',
  'unknown',
] as const satisfies readonly DeliveryStatus[];
/** `email_scans.status` values, in report order (step 7.1 §3.3). */
export const SCAN_STATUSES = [
  'pending',
  'running',
  'completed',
  'failed',
  'timed_out',
] as const satisfies readonly ScanStatus[];
export const DOMAIN_STATUSES = [
  'pending_verification',
  'verified',
  'failed',
  'disabled',
  'active',
  'suspended',
  'deleted',
] as const satisfies readonly DomainStatus[];

/**
 * Bucket expressions (code constants, never input): the UTC start of the hour or day of a
 * DATETIME(3) column as `YYYY-MM-DD HH:00:00`. Columns hold UTC (Prisma writes UTC), so no time
 * zone conversion is involved.
 */
const BUCKET_FORMAT: Readonly<Record<ReportGranularity, string>> = Object.freeze({
  hour: '%Y-%m-%d %H:00:00',
  day: '%Y-%m-%d 00:00:00',
});

function bucketExpression(column: 'received_at' | 'clicked_at', granularity: ReportGranularity) {
  return Prisma.raw(`DATE_FORMAT(${column}, '${BUCKET_FORMAT[granularity]}')`);
}

/**
 * Latency columns of the delivery and processing reports (step 7.1 §3.3.1), built from code
 * constants only (the sample condition, the end column and the histogram bounds; never input):
 * the sample count, the sum of the latencies in microseconds (negative clock skew counted as 0)
 * and, per bound, the samples at or below it (`le0`, `le1`, …; cumulative).
 */
function latencyColumns(
  sampleCondition: string,
  endColumn: 'delivered_at' | 'completed_at',
  bounds: readonly number[],
): Prisma.Sql {
  const diff = `TIMESTAMPDIFF(MICROSECOND, received_at, ${endColumn})`;
  const columns = [
    `SUM(CASE WHEN ${sampleCondition} THEN 1 ELSE 0 END) AS samples`,
    `SUM(CASE WHEN ${sampleCondition} THEN GREATEST(${diff}, 0) ELSE 0 END) AS sumUs`,
    ...bounds.map((bound, i) => {
      if (!Number.isSafeInteger(bound) || bound < 1) throw new Error('invalid histogram bound');
      return `SUM(CASE WHEN ${sampleCondition} AND ${diff} <= ${bound * 1000} THEN 1 ELSE 0 END) AS le${i}`;
    }),
  ];
  return Prisma.raw(columns.join(',\n        '));
}

/** Delivered rows with a delivery time are the delivery latency samples. */
const DELIVERY_SAMPLE = "status = 'delivered' AND delivered_at IS NOT NULL";
/** Completed rounds with a completion time are the processing latency samples. */
const PROCESSING_SAMPLE = "status = 'completed' AND completed_at IS NOT NULL";

/** `YYYY-MM-DD HH:MM:SS` (UTC) → Date. */
export function parseBucket(text: string): Date {
  const date = new Date(`${text.replace(' ', 'T')}.000Z`);
  if (Number.isNaN(date.getTime())) throw new InconsistentReadError('report_bucket');
  return date;
}

export interface ReportRange {
  from: Date;
  to: Date;
}

export interface TrafficCountRow {
  bucket: Date;
  direction: MessageDirection;
  verdict: MessageVerdict | null;
  count: number;
}

export interface DirectionCountRow {
  direction: MessageDirection;
  count: number;
}

export interface OutcomeCountRow {
  verdict: MessageVerdict | null;
  action: MessageAction | null;
  count: number;
}

export interface QuarantineCountRow {
  reason: QuarantineReason;
  primaryEngine: QuarantinePrimaryEngine;
  count: number;
}

export interface ClickCountRow {
  bucket: Date;
  decision: UrlClickDecision;
  count: number;
}

/** Deliveries of one bucket and status, with the latency samples of `delivered` rows. */
export interface DeliveryCountRow {
  bucket: Date;
  status: DeliveryStatus;
  count: number;
  latency: LatencySamples;
}

/** Initial scan rounds of one bucket and status, with the latency samples of completed rounds. */
export interface ScanRoundCountRow {
  bucket: Date;
  status: ScanStatus;
  count: number;
  latency: LatencySamples;
}

/** Step ATP-4: `email_messages.atp_severity` values (Prisma enum `AtpSeverity`). */
export const ATP_SEVERITIES = [
  'low',
  'medium',
  'high',
  'critical',
] as const satisfies readonly AtpSeverity[];
const SANDBOX_SUBMISSION_STATUS_VALUES = [
  'pending',
  'submitted',
  'completed',
  'failed',
  'expired',
  'skipped',
] as const satisfies readonly SandboxSubmissionStatus[];
const SANDBOX_VERDICT_VALUES = SANDBOX_VERDICTS;

export interface AtpSeverityCountRow {
  severity: AtpSeverity | null;
  count: number;
}

export interface SandboxCountRow {
  status: SandboxSubmissionStatus;
  verdict: SandboxVerdict | null;
  count: number;
}

export interface IncidentSeverityCountRow {
  severity: AtpSeverity;
  count: number;
}

/** Step ATP-9 M3: a signal count with how many of the signals carry a stored review. */
export interface SignalCount {
  signals: number;
  reviewed: number;
}

export interface ReleaseSignalRow extends SignalCount {
  detector: QuarantinePrimaryEngine;
}

export const FP_REVIEW_VERDICTS = [
  'confirmed_false_positive',
  'not_false_positive',
  'inconclusive',
] as const satisfies readonly FalsePositiveVerdict[];

export interface ReviewVerdictCountRow {
  verdict: FalsePositiveVerdict;
  count: number;
}

/** A tenant domain referenced by the top-domains report. */
export interface ReportDomain {
  id: bigint;
  publicId: string;
  name: string;
  status: DomainStatus;
  deleted: boolean;
}

type RawCount = { organizationId: bigint; n: unknown };
type RawLatency = { samples: unknown; sumUs: unknown } & Record<`le${number}`, unknown>;

/**
 * The covering index of the message counts (step 6.1 §3.1):
 * `(organization_id, received_at, direction, final_verdict, final_action, domain_id,
 * ingest_source)`. Forced: with few rows of an organization the optimizer may prefer
 * `(organization_id, final_verdict, received_at, id)`, which does not cover `direction` and reads
 * every row; the covering index keeps the traffic, direction and outcome counts index-only at any
 * volume. Step 8.6 D5: rebuilt with `ingest_source` appended (new name, WP1 migration
 * `journal_intake`) so excluding journal intake messages stays index-only.
 */
const MESSAGE_COUNT_INDEX = Prisma.raw(
  'FORCE INDEX (email_messages_org_received_dir_verdict_src_idx)',
);

/** Step 8.6 D5: reports count gateway messages only (journal intake is archive-only). */
const GATEWAY_ONLY = Prisma.raw(`AND ingest_source = 'gateway'`);

/** Step 7.1 §3.2: `(organization_id, received_at, status, delivered_at)`, index-only. */
const DELIVERY_REPORT_INDEX = Prisma.raw('FORCE INDEX (email_deliveries_org_received_status_idx)');

/** Step 7.1 §3.2: `(organization_id, received_at, scan_kind, status, completed_at)`, index-only. */
const PROCESSING_REPORT_INDEX = Prisma.raw(
  'FORCE INDEX (email_scans_org_received_kind_status_idx)',
);

/** Step ATP-4 A8: indexes of the ATP report joins (step 4.3, 4.6, ATP-2, 8.4; no new index). */
const URL_RESULTS_BY_MESSAGE = Prisma.raw(
  'FORCE INDEX (url_scan_results_message_id_received_at_idx)',
);
const URL_RESULTS_BY_SCAN = Prisma.raw(
  'FORCE INDEX (url_scan_results_scan_id_url_seq_received_at_key)',
);
const SANDBOX_BY_SCAN = Prisma.raw(
  'FORCE INDEX (sandbox_submissions_scan_id_attachment_id_received_at_key)',
);
const QR_BY_ORGANIZATION = Prisma.raw(
  'FORCE INDEX (qr_code_findings_organization_id_received_at_idx)',
);
const INCIDENTS_BY_STATUS = Prisma.raw(
  'FORCE INDEX (security_incidents_organization_id_category_status_detected__idx)',
);
const INCIDENTS_BY_SEVERITY = Prisma.raw(
  'FORCE INDEX (security_incidents_organization_id_category_severity_detecte_idx)',
);
/** Step ATP-5 C11: `threat_campaigns (organization_id, last_seen_at, id)`. */
const CAMPAIGNS_BY_LAST_SEEN = Prisma.raw(
  'FORCE INDEX (threat_campaigns_organization_id_last_seen_at_id_idx)',
);
/** Step ATP-5 C11: `threat_campaigns (organization_id, status, severity, last_seen_at)`. */
const CAMPAIGNS_BY_STATUS = Prisma.raw(
  'FORCE INDEX (threat_campaigns_organization_id_status_severity_last_seen_a_idx)',
);

/** Step ATP-9 M3: indexes of the false-positive report (existing ones plus migration 55). */
const BEC_FEEDBACK_BY_ORG = Prisma.raw('FORCE INDEX (bec_feedback_organization_id_created_at_idx)');
const BEC_RESULTS_BY_ORG = Prisma.raw(
  'FORCE INDEX (bec_scan_results_organization_id_received_at_idx)',
);
const RELEASES_BY_ORG = Prisma.raw(
  'FORCE INDEX (quarantine_release_logs_organization_id_created_at_idx)',
);
const QUARANTINE_BY_ORG_TIME = Prisma.raw(
  'FORCE INDEX (quarantine_messages_organization_id_quarantined_at_id_idx)',
);
const CLICKS_BY_ORG = Prisma.raw('FORCE INDEX (url_click_events_organization_id_clicked_at_idx)');
const REVIEWS_BY_VERDICT = Prisma.raw(
  'FORCE INDEX (false_positive_reviews_organization_id_verdict_reviewed_at_idx)',
);
/** Reason codes listed by the false-positive report (M3). */
export const FP_TOP_CODES = 10;

/**
 * The report SQL (step 6.1 D12), exported so the integration suite EXPLAINs exactly what runs.
 * Every statement starts with the tenant predicate `organization_id = <scope>` and constrains the
 * partition column, carries `MAX_EXECUTION_TIME(<REPORTS_QUERY_TIMEOUT_MS>)` (an integer from the
 * validated config; optimizer hints take no placeholders) and binds every value. The
 * organization id is selected and grouped on (it is constant) for the echo check (D15).
 */
export const reportSql = {
  /** Index-only over `email_messages_org_received_dir_verdict_src_idx`. */
  traffic(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
    direction: MessageDirection | undefined,
    timeoutMs: number,
  ): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        ${bucketExpression('received_at', granularity)} AS bucket,
        direction, final_verdict AS verdict, COUNT(*) AS n
      FROM email_messages ${MESSAGE_COUNT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        ${GATEWAY_ONLY}
        ${direction === undefined ? Prisma.empty : Prisma.sql`AND direction = ${direction}`}
      GROUP BY organization_id, bucket, direction, verdict`;
  },

  /** Messages by direction (billing usage); index-only over the same covering index. */
  directions(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        direction, COUNT(*) AS n
      FROM email_messages ${MESSAGE_COUNT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        ${GATEWAY_ONLY}
      GROUP BY organization_id, direction`;
  },

  /**
   * Messages by final verdict and action; index-only over the same covering index (its last
   * column is `final_action`, migration rest_api_index_coverage), so a 31-day window of a
   * high-volume tenant reads index entries only, never the rows.
   */
  outcomes(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        final_verdict AS verdict, final_action AS action, COUNT(*) AS n
      FROM email_messages ${MESSAGE_COUNT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        ${GATEWAY_ONLY}
      GROUP BY organization_id, verdict, action`;
  },

  /** Quarantine entries by reason and primary engine over `(organization_id, quarantined_at, id)`. */
  quarantine(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        reason, primary_engine AS primaryEngine, COUNT(*) AS n
      FROM quarantine_messages
      WHERE organization_id = ${scope.organizationId}
        AND quarantined_at >= ${range.from} AND quarantined_at < ${range.to}
      GROUP BY organization_id, reason, primaryEngine`;
  },

  /** URL clicks by bucket and decision over `(organization_id, clicked_at)`. */
  clicks(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
    timeoutMs: number,
  ): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        ${bucketExpression('clicked_at', granularity)} AS bucket,
        decision, COUNT(*) AS n
      FROM url_click_events
      WHERE organization_id = ${scope.organizationId}
        AND clicked_at >= ${range.from} AND clicked_at < ${range.to}
      GROUP BY organization_id, bucket, decision`;
  },

  /**
   * Deliveries (one row per recipient delivery chain) of messages received in the window, by
   * bucket and status, with the delivery latency histogram of `delivered` rows (step 7.1 §3.3);
   * index-only over `email_deliveries_org_received_status_idx`.
   */
  deliveries(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
    timeoutMs: number,
  ): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        ${bucketExpression('received_at', granularity)} AS bucket,
        status, COUNT(*) AS n,
        ${latencyColumns(DELIVERY_SAMPLE, 'delivered_at', DELIVERY_LATENCY_BOUNDS_MS)}
      FROM email_deliveries ${DELIVERY_REPORT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
      GROUP BY organization_id, bucket, status`;
  },

  /**
   * Initial scan rounds (`scan_kind = 'initial'`) of messages received in the window, by bucket
   * and status, with the time-to-verdict histogram of completed rounds (step 7.1 §3.3);
   * index-only over `email_scans_org_received_kind_status_idx`.
   */
  scanRounds(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
    timeoutMs: number,
  ): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        ${bucketExpression('received_at', granularity)} AS bucket,
        status, COUNT(*) AS n,
        ${latencyColumns(PROCESSING_SAMPLE, 'completed_at', PROCESSING_LATENCY_BOUNDS_MS)}
      FROM email_scans ${PROCESSING_REPORT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        AND scan_kind = 'initial'
      GROUP BY organization_id, bucket, status`;
  },

  /**
   * Inbound messages by tenant domain and final verdict (step 7.1 §3.3, top attacked domains);
   * index-only over the covering message index (domain_id since migration admin_portal_reports).
   */
  domainVerdicts(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        domain_id AS domainId, final_verdict AS verdict, COUNT(*) AS n
      FROM email_messages ${MESSAGE_COUNT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        ${GATEWAY_ONLY}
        AND direction = 'inbound'
      GROUP BY organization_id, domainId, verdict`;
  },

  /** Names and states of referenced domains, inside the tenant only (deleted ones included). */
  domains(scope: TenantScope, ids: readonly bigint[], timeoutMs: number): Prisma.Sql {
    if (ids.length === 0) throw new Error('reportSql.domains: at least one id is required');
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId, id,
        public_id AS publicId, name, status, deleted_at AS deletedAt
      FROM domains
      WHERE organization_id = ${scope.organizationId} AND id IN (${Prisma.join([...ids])})`;
  },

  // ---- Step ATP-4 A8 (`GET /reports/atp`): organization first, `received_at`-pruned. ----

  /**
   * Messages by `atp_severity` (NULL = unscored). Ranges over the covering message index (gateway
   * messages of the window) and reads `atp_severity` from the rows: not index-only (no new index
   * on the hot partitioned table, design §5); bounded by the window, the timeout and the cache.
   */
  atpSeverity(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        atp_severity AS severity, COUNT(*) AS n
      FROM email_messages ${MESSAGE_COUNT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        ${GATEWAY_ONLY}
      GROUP BY organization_id, severity`;
  },

  /** Messages with the final verdict `bec`; index-only over the covering message index. */
  atpBec(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId, COUNT(*) AS n
      FROM email_messages ${MESSAGE_COUNT_INDEX}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        ${GATEWAY_ONLY}
        AND final_verdict = 'bec'
      GROUP BY organization_id`;
  },

  /**
   * Malicious URL results of the window's gateway messages: the organization's messages
   * (covering index, index-only) joined to `url_scan_results` on its `(message_id, received_at)`
   * index (`url_scan_results` has no organization-time index; this keeps the read bounded by the
   * organization's own messages).
   */
  atpMaliciousUrls(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} m.organization_id AS organizationId,
        COUNT(DISTINCT m.id) AS messages, COUNT(*) AS n
      FROM email_messages m ${MESSAGE_COUNT_INDEX}
      JOIN url_scan_results u ${URL_RESULTS_BY_MESSAGE}
        ON u.message_id = m.id AND u.received_at = m.received_at
      WHERE m.organization_id = ${scope.organizationId}
        AND m.received_at >= ${range.from} AND m.received_at < ${range.to}
        AND m.ingest_source = 'gateway'
        AND u.organization_id = ${scope.organizationId}
        AND u.received_at >= ${range.from} AND u.received_at < ${range.to}
        AND u.verdict = 'malicious'
      GROUP BY m.organization_id`;
  },

  /**
   * Sandbox submissions by status and verdict: the organization's scan rounds of the window
   * (`email_scans_org_received_kind_status_idx`) joined to `sandbox_submissions` on its
   * `(scan_id, attachment_id, received_at)` unique key (no organization index on that table).
   */
  atpSandbox(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} s.organization_id AS organizationId,
        x.status AS status, x.sandbox_verdict AS verdict, COUNT(*) AS n
      FROM email_scans s ${PROCESSING_REPORT_INDEX}
      JOIN sandbox_submissions x ${SANDBOX_BY_SCAN}
        ON x.scan_id = s.id AND x.received_at = s.received_at
      WHERE s.organization_id = ${scope.organizationId}
        AND s.received_at >= ${range.from} AND s.received_at < ${range.to}
        AND x.organization_id = ${scope.organizationId}
        AND x.received_at >= ${range.from} AND x.received_at < ${range.to}
      GROUP BY s.organization_id, x.status, x.sandbox_verdict`;
  },

  /**
   * Decoded QR symbols over `(organization_id, received_at)`, and those whose URL (same scan
   * round, `url_seq`) has a suspicious or malicious result (`url_scan_results` unique key).
   */
  atpQr(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} q.organization_id AS organizationId,
        COUNT(*) AS n,
        SUM(CASE WHEN u.verdict IN ('suspicious', 'malicious') THEN 1 ELSE 0 END) AS threats
      FROM qr_code_findings q ${QR_BY_ORGANIZATION}
      LEFT JOIN url_scan_results u ${URL_RESULTS_BY_SCAN}
        ON u.scan_id = q.scan_id AND u.url_seq = q.url_seq AND u.received_at = q.received_at
          AND u.organization_id = q.organization_id
      WHERE q.organization_id = ${scope.organizationId}
        AND q.received_at >= ${range.from} AND q.received_at < ${range.to}
        AND q.status = 'decoded'
      GROUP BY q.organization_id`;
  },

  /** Active `email_threat` incidents by severity (status index, bounded by active incidents). */
  atpActiveIncidents(scope: TenantScope, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        severity, COUNT(*) AS n
      FROM security_incidents ${INCIDENTS_BY_STATUS}
      WHERE organization_id = ${scope.organizationId}
        AND category = 'email_threat'
        AND status IN ('open', 'investigating', 'confirmed', 'mitigated')
      GROUP BY organization_id, severity`;
  },

  /** `email_threat` incidents detected in the window; index-only over the severity index. */
  atpOpenedIncidents(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId, COUNT(*) AS n
      FROM security_incidents ${INCIDENTS_BY_SEVERITY}
      WHERE organization_id = ${scope.organizationId}
        AND category = 'email_threat'
        AND severity IN ('low', 'medium', 'high', 'critical')
        AND detected_at >= ${range.from} AND detected_at < ${range.to}
      GROUP BY organization_id`;
  },

  /**
   * Step ATP-5 C11: active tenant campaigns now by severity; index-only over
   * `(organization_id, status, severity, last_seen_at)`.
   */
  atpActiveCampaigns(scope: TenantScope, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        severity, COUNT(*) AS n
      FROM threat_campaigns ${CAMPAIGNS_BY_STATUS}
      WHERE organization_id = ${scope.organizationId} AND status = 'active'
      GROUP BY organization_id, severity`;
  },

  /**
   * Step ATP-5 C11: campaigns detected in the window (any status), over the organization's
   * campaigns (`(organization_id, last_seen_at, id)`; a tenant holds at most a few thousand).
   */
  atpDetectedCampaigns(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId, COUNT(*) AS n
      FROM threat_campaigns ${CAMPAIGNS_BY_LAST_SEEN}
      WHERE organization_id = ${scope.organizationId}
        AND detected_at >= ${range.from} AND detected_at < ${range.to}
      GROUP BY organization_id`;
  },

  // ---- Step ATP-9 M3 (`GET /reports/false-positives`, `fp-report/1`): organization first. ----

  /**
   * BEC results first marked false positive in the window: the first `false_positive` feedback
   * of each scan (one signal per flagged result however many analysts marked it, as the
   * candidate list; `bec_feedback (organization_id, created_at)`, the earlier-feedback check on
   * `(scan_id, created_by_user_id, kind)`), with how many of those signals have a stored review
   * (review unique key).
   */
  fpBecSignals(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} f.organization_id AS organizationId,
        COUNT(*) AS n, COUNT(r.id) AS reviewed
      FROM bec_feedback f ${BEC_FEEDBACK_BY_ORG}
      LEFT JOIN false_positive_reviews r
        ON r.organization_id = ${scope.organizationId} AND r.source = 'bec_feedback'
          AND r.source_public_id = f.public_id
      WHERE f.organization_id = ${scope.organizationId}
        AND f.created_at >= ${range.from} AND f.created_at < ${range.to}
        AND f.kind = 'false_positive'
        AND NOT EXISTS (SELECT 1 FROM bec_feedback ef
          WHERE ef.scan_id = f.scan_id AND ef.kind = 'false_positive'
            AND ef.organization_id = f.organization_id
            AND (ef.created_at < f.created_at OR (ef.created_at = f.created_at AND ef.id < f.id)))
      GROUP BY f.organization_id`;
  },

  /** BEC results flagged suspicious or malicious in the window (partition-pruned). */
  fpBecBase(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId, COUNT(*) AS n
      FROM bec_scan_results ${BEC_RESULTS_BY_ORG}
      WHERE organization_id = ${scope.organizationId}
        AND received_at >= ${range.from} AND received_at < ${range.to}
        AND verdict IN ('suspicious', 'malicious')
      GROUP BY organization_id`;
  },

  /**
   * First dispatched or delivered releases of policy entries in the window, by the entry's
   * primary engine (one signal per released entry, as the candidate list), with the reviewed
   * count. `quarantine_release_logs (organization_id, created_at)`, the entry by primary key, the
   * earlier-release check on `(quarantine_message_id, release_public_id)`.
   */
  fpReleaseSignals(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} l.organization_id AS organizationId,
        q.primary_engine AS detector, COUNT(*) AS n, COUNT(r.id) AS reviewed
      FROM quarantine_release_logs l ${RELEASES_BY_ORG}
      STRAIGHT_JOIN quarantine_messages q ON q.id = l.quarantine_message_id
      LEFT JOIN false_positive_reviews r
        ON r.organization_id = ${scope.organizationId} AND r.source = 'quarantine_release'
          AND r.source_public_id = q.public_id
      WHERE l.organization_id = ${scope.organizationId}
        AND l.created_at >= ${range.from} AND l.created_at < ${range.to}
        AND l.status IN ('dispatched', 'delivered')
        AND q.organization_id = ${scope.organizationId} AND q.origin = 'policy'
        AND NOT EXISTS (SELECT 1 FROM quarantine_release_logs e
          WHERE e.quarantine_message_id = l.quarantine_message_id
            AND e.status IN ('dispatched', 'delivered')
            AND (e.created_at < l.created_at OR (e.created_at = l.created_at AND e.id < l.id)))
      GROUP BY l.organization_id, q.primary_engine`;
  },

  /** Policy quarantine entries created in the window; `(organization_id, quarantined_at, id)`. */
  fpReleaseBase(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId, COUNT(*) AS n
      FROM quarantine_messages ${QUARANTINE_BY_ORG_TIME}
      WHERE organization_id = ${scope.organizationId}
        AND quarantined_at >= ${range.from} AND quarantined_at < ${range.to}
        AND origin = 'policy'
      GROUP BY organization_id`;
  },

  /**
   * Warned and continued clicks of the window by decision (`url_click_events (organization_id,
   * clicked_at)`, partition-pruned), with the reviewed count of the continued ones.
   */
  fpClicks(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} c.organization_id AS organizationId,
        c.decision AS decision, COUNT(*) AS n, COUNT(r.id) AS reviewed
      FROM url_click_events c ${CLICKS_BY_ORG}
      LEFT JOIN false_positive_reviews r
        ON c.decision = 'continued' AND r.organization_id = ${scope.organizationId}
          AND r.source = 'url_warn_continue' AND r.source_public_id = c.public_id
      WHERE c.organization_id = ${scope.organizationId}
        AND c.clicked_at >= ${range.from} AND c.clicked_at < ${range.to}
        AND c.decision IN ('warned', 'continued')
      GROUP BY c.organization_id, c.decision`;
  },

  /** Review decisions made in the window by verdict; `(organization_id, verdict, reviewed_at)`. */
  fpReviews(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} organization_id AS organizationId,
        verdict, COUNT(*) AS n
      FROM false_positive_reviews ${REVIEWS_BY_VERDICT}
      WHERE organization_id = ${scope.organizationId}
        AND verdict IN ('confirmed_false_positive', 'not_false_positive', 'inconclusive')
        AND reviewed_at >= ${range.from} AND reviewed_at < ${range.to}
      GROUP BY organization_id, verdict`;
  },

  /**
   * The 10 most frequent reason codes of the confirmed false positives reviewed in the window
   * (the stored snapshot, ≤ 16 codes per review), count descending then code.
   */
  fpTopConfirmedCodes(scope: TenantScope, range: ReportRange, timeoutMs: number): Prisma.Sql {
    return Prisma.sql`SELECT ${hint(timeoutMs)} r.organization_id AS organizationId,
        j.code AS code, COUNT(*) AS n
      FROM false_positive_reviews r ${REVIEWS_BY_VERDICT},
        JSON_TABLE(r.reason_codes, '$[*]' COLUMNS (code VARCHAR(64) PATH '$')) j
      WHERE r.organization_id = ${scope.organizationId}
        AND r.verdict = 'confirmed_false_positive'
        AND r.reviewed_at >= ${range.from} AND r.reviewed_at < ${range.to}
        AND j.code IS NOT NULL
      GROUP BY r.organization_id, j.code
      ORDER BY n DESC, code ASC
      LIMIT ${FP_TOP_CODES}`;
  },
};

function hint(timeoutMs: number): Prisma.Sql {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error('MAX_EXECUTION_TIME must be a positive integer');
  }
  return Prisma.raw(`/*+ MAX_EXECUTION_TIME(${timeoutMs}) */`);
}

/** A non-negative integer from a COUNT/SUM column (BIGINT, or DECIMAL for SUM). */
function integer(value: unknown, read = 'report_count'): number {
  const n = Number(typeof value === 'bigint' ? value : String(value));
  if (!Number.isSafeInteger(n) || n < 0) throw new InconsistentReadError(read);
  return n;
}

function count(row: RawCount): number {
  return integer(row.n);
}

/** The latency columns of a row (`samples`, `sumUs`, `le0`…), checked for consistency. */
function latencyOf(
  read: string,
  row: RawLatency,
  bounds: readonly number[],
  rowCount: number,
): LatencySamples {
  const sumUs = Number(String(row.sumUs));
  const value: LatencySamples = {
    samples: integer(row.samples, read),
    sumUs,
    cumulative: bounds.map((_, i) => integer(row[`le${i}`], read)),
  };
  if (!Number.isFinite(sumUs) || value.samples > rowCount || !isConsistentLatency(value)) {
    throw new InconsistentReadError(read);
  }
  return value;
}

function oneOf<T extends string>(read: string, allowed: readonly T[], value: unknown): T {
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
    throw new InconsistentReadError(read);
  }
  return value as T;
}

function nullableOneOf<T extends string>(
  read: string,
  allowed: readonly T[],
  value: unknown,
): T | null {
  return value === null ? null : oneOf(read, allowed, value);
}

/** A positive BIGINT id or NULL. */
function nullableId(read: string, value: unknown): bigint | null {
  if (value === null) return null;
  if (typeof value === 'bigint' && value > 0n) return value;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return BigInt(value);
  throw new InconsistentReadError(read);
}

/** Bucket starts of an aligned range lie inside it. */
function inRange(read: string, bucket: Date, range: ReportRange): Date {
  if (bucket.getTime() < range.from.getTime() || bucket.getTime() >= range.to.getTime()) {
    throw new InconsistentReadError(read);
  }
  return bucket;
}

/**
 * Aggregates for the reports and billing usage (step 6.1 D12), on the replica only
 * (`PrismaReadService`). Each query is bounded by its range, `MAX_EXECUTION_TIME` and the caller's
 * cache; a statement interrupted by the timeout is `ReportQueryTimeoutError`. Every row is
 * echo-checked (organization, enum values, bucket inside the range) before it is used (D15).
 */
@Injectable()
export class ReportsRepository {
  constructor(
    private readonly reader: PrismaReadService,
    @Inject(API_CONFIG) private readonly config: Pick<ApiConfig, 'REPORTS_QUERY_TIMEOUT_MS'>,
  ) {}

  async traffic(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
    direction?: MessageDirection,
  ): Promise<TrafficCountRow[]> {
    const rows = await this.query<
      RawCount & { bucket: string; direction: string; verdict: unknown }
    >('traffic', reportSql.traffic(scope, range, granularity, direction, this.timeoutMs));
    assertEcho('report_traffic', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      bucket: inRange('report_traffic', parseBucket(row.bucket), range),
      direction: oneOf(
        'report_traffic',
        direction ? [direction] : MESSAGE_DIRECTIONS,
        row.direction,
      ),
      verdict: nullableOneOf('report_traffic', MESSAGE_VERDICTS, row.verdict),
      count: count(row),
    }));
  }

  async directions(scope: TenantScope, range: ReportRange): Promise<DirectionCountRow[]> {
    const rows = await this.query<RawCount & { direction: string }>(
      'directions',
      reportSql.directions(scope, range, this.timeoutMs),
    );
    assertEcho('report_directions', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      direction: oneOf('report_directions', MESSAGE_DIRECTIONS, row.direction),
      count: count(row),
    }));
  }

  async outcomes(scope: TenantScope, range: ReportRange): Promise<OutcomeCountRow[]> {
    const rows = await this.query<RawCount & { verdict: unknown; action: unknown }>(
      'outcomes',
      reportSql.outcomes(scope, range, this.timeoutMs),
    );
    assertEcho('report_outcomes', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      verdict: nullableOneOf('report_outcomes', MESSAGE_VERDICTS, row.verdict),
      action: nullableOneOf('report_outcomes', MESSAGE_ACTIONS, row.action),
      count: count(row),
    }));
  }

  async quarantine(scope: TenantScope, range: ReportRange): Promise<QuarantineCountRow[]> {
    const rows = await this.query<RawCount & { reason: unknown; primaryEngine: unknown }>(
      'quarantine',
      reportSql.quarantine(scope, range, this.timeoutMs),
    );
    assertEcho('report_quarantine', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      reason: oneOf('report_quarantine', QUARANTINE_REASONS, row.reason),
      primaryEngine: oneOf('report_quarantine', QUARANTINE_PRIMARY_ENGINES, row.primaryEngine),
      count: count(row),
    }));
  }

  async clicks(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
  ): Promise<ClickCountRow[]> {
    const rows = await this.query<RawCount & { bucket: string; decision: unknown }>(
      'clicks',
      reportSql.clicks(scope, range, granularity, this.timeoutMs),
    );
    assertEcho('report_clicks', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      bucket: inRange('report_clicks', parseBucket(row.bucket), range),
      decision: oneOf('report_clicks', URL_CLICK_DECISIONS, row.decision),
      count: count(row),
    }));
  }

  async deliveries(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
  ): Promise<DeliveryCountRow[]> {
    const rows = await this.query<RawCount & RawLatency & { bucket: string; status: unknown }>(
      'deliveries',
      reportSql.deliveries(scope, range, granularity, this.timeoutMs),
    );
    assertEcho('report_deliveries', rows, { organizationId: scope.organizationId });
    return rows.map((row) => {
      const status = oneOf('report_deliveries', DELIVERY_STATUSES, row.status);
      const n = count(row);
      const latency = latencyOf('report_deliveries', row, DELIVERY_LATENCY_BOUNDS_MS, n);
      // Only delivered rows are latency samples.
      if (status !== 'delivered' && latency.samples !== 0) {
        throw new InconsistentReadError('report_deliveries');
      }
      return {
        bucket: inRange('report_deliveries', parseBucket(row.bucket), range),
        status,
        count: n,
        latency,
      };
    });
  }

  async scanRounds(
    scope: TenantScope,
    range: ReportRange,
    granularity: ReportGranularity,
  ): Promise<ScanRoundCountRow[]> {
    const rows = await this.query<RawCount & RawLatency & { bucket: string; status: unknown }>(
      'scan_rounds',
      reportSql.scanRounds(scope, range, granularity, this.timeoutMs),
    );
    assertEcho('report_scan_rounds', rows, { organizationId: scope.organizationId });
    return rows.map((row) => {
      const status = oneOf('report_scan_rounds', SCAN_STATUSES, row.status);
      const n = count(row);
      const latency = latencyOf('report_scan_rounds', row, PROCESSING_LATENCY_BOUNDS_MS, n);
      // Only completed rounds are latency samples.
      if (status !== 'completed' && latency.samples !== 0) {
        throw new InconsistentReadError('report_scan_rounds');
      }
      return {
        bucket: inRange('report_scan_rounds', parseBucket(row.bucket), range),
        status,
        count: n,
        latency,
      };
    });
  }

  async domainVerdicts(scope: TenantScope, range: ReportRange): Promise<DomainVerdictCount[]> {
    const rows = await this.query<RawCount & { domainId: unknown; verdict: unknown }>(
      'domain_verdicts',
      reportSql.domainVerdicts(scope, range, this.timeoutMs),
    );
    assertEcho('report_domain_verdicts', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      domainId: nullableId('report_domain_verdicts', row.domainId),
      verdict: nullableOneOf('report_domain_verdicts', MESSAGE_VERDICTS, row.verdict),
      count: count(row),
    }));
  }

  /**
   * The referenced domains of the caller's organization. Every id must resolve inside the tenant
   * (a message's domain belongs to its organization): a missing one is an inconsistent read
   * (`503 inconsistent_read`), never shown.
   */
  async domains(scope: TenantScope, ids: readonly bigint[]): Promise<Map<bigint, ReportDomain>> {
    const unique = [...new Set(ids)];
    if (unique.length === 0) return new Map();
    const rows = await this.query<{
      organizationId: bigint;
      id: unknown;
      publicId: unknown;
      name: unknown;
      status: unknown;
      deletedAt: unknown;
    }>('domains', reportSql.domains(scope, unique, this.timeoutMs));
    assertEcho('report_domains', rows, { organizationId: scope.organizationId });
    const found = new Map<bigint, ReportDomain>();
    for (const row of rows) {
      const id = nullableId('report_domains', row.id);
      if (id === null || !unique.includes(id) || found.has(id)) {
        throw new InconsistentReadError('report_domains');
      }
      if (typeof row.publicId !== 'string' || typeof row.name !== 'string') {
        throw new InconsistentReadError('report_domains');
      }
      if (row.deletedAt !== null && !(row.deletedAt instanceof Date)) {
        throw new InconsistentReadError('report_domains');
      }
      const status = oneOf('report_domains', DOMAIN_STATUSES, row.status);
      found.set(id, {
        id,
        publicId: row.publicId,
        name: row.name,
        status,
        deleted: row.deletedAt !== null || status === 'deleted',
      });
    }
    if (found.size !== unique.length) throw new InconsistentReadError('report_domains');
    return found;
  }

  // ---- Step ATP-4 A8 ----

  async atpSeverity(scope: TenantScope, range: ReportRange): Promise<AtpSeverityCountRow[]> {
    const rows = await this.query<RawCount & { severity: unknown }>(
      'atp_severity',
      reportSql.atpSeverity(scope, range, this.timeoutMs),
    );
    assertEcho('report_atp_severity', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      severity: nullableOneOf('report_atp_severity', ATP_SEVERITIES, row.severity),
      count: count(row),
    }));
  }

  async atpBec(scope: TenantScope, range: ReportRange): Promise<number> {
    return this.single('atp_bec', scope, reportSql.atpBec(scope, range, this.timeoutMs));
  }

  async atpMaliciousUrls(
    scope: TenantScope,
    range: ReportRange,
  ): Promise<{ messages: number; results: number }> {
    const rows = await this.query<RawCount & { messages: unknown }>(
      'atp_malicious_urls',
      reportSql.atpMaliciousUrls(scope, range, this.timeoutMs),
    );
    assertEcho('report_atp_malicious_urls', rows, { organizationId: scope.organizationId });
    if (rows.length > 1) throw new InconsistentReadError('report_atp_malicious_urls');
    const row = rows[0];
    if (!row) return { messages: 0, results: 0 };
    const messages = integer(row.messages, 'report_atp_malicious_urls');
    const results = count(row);
    if (messages > results) throw new InconsistentReadError('report_atp_malicious_urls');
    return { messages, results };
  }

  async atpSandbox(scope: TenantScope, range: ReportRange): Promise<SandboxCountRow[]> {
    const rows = await this.query<RawCount & { status: unknown; verdict: unknown }>(
      'atp_sandbox',
      reportSql.atpSandbox(scope, range, this.timeoutMs),
    );
    assertEcho('report_atp_sandbox', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      status: oneOf('report_atp_sandbox', SANDBOX_SUBMISSION_STATUS_VALUES, row.status),
      verdict: nullableOneOf('report_atp_sandbox', SANDBOX_VERDICT_VALUES, row.verdict),
      count: count(row),
    }));
  }

  async atpQr(
    scope: TenantScope,
    range: ReportRange,
  ): Promise<{ decoded: number; threats: number }> {
    const rows = await this.query<RawCount & { threats: unknown }>(
      'atp_qr',
      reportSql.atpQr(scope, range, this.timeoutMs),
    );
    assertEcho('report_atp_qr', rows, { organizationId: scope.organizationId });
    if (rows.length > 1) throw new InconsistentReadError('report_atp_qr');
    const row = rows[0];
    if (!row) return { decoded: 0, threats: 0 };
    const decoded = count(row);
    const threats = integer(row.threats, 'report_atp_qr');
    if (threats > decoded) throw new InconsistentReadError('report_atp_qr');
    return { decoded, threats };
  }

  async atpActiveIncidents(scope: TenantScope): Promise<IncidentSeverityCountRow[]> {
    const rows = await this.query<RawCount & { severity: unknown }>(
      'atp_active_incidents',
      reportSql.atpActiveIncidents(scope, this.timeoutMs),
    );
    assertEcho('report_atp_active_incidents', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      severity: oneOf('report_atp_active_incidents', ATP_SEVERITIES, row.severity),
      count: count(row),
    }));
  }

  async atpOpenedIncidents(scope: TenantScope, range: ReportRange): Promise<number> {
    return this.single(
      'atp_opened_incidents',
      scope,
      reportSql.atpOpenedIncidents(scope, range, this.timeoutMs),
    );
  }

  /** Step ATP-5 C11: active campaigns now by severity. */
  async atpActiveCampaigns(scope: TenantScope): Promise<IncidentSeverityCountRow[]> {
    const rows = await this.query<RawCount & { severity: unknown }>(
      'atp_active_campaigns',
      reportSql.atpActiveCampaigns(scope, this.timeoutMs),
    );
    assertEcho('report_atp_active_campaigns', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      severity: oneOf('report_atp_active_campaigns', ATP_SEVERITIES, row.severity),
      count: count(row),
    }));
  }

  /** Step ATP-5 C11: campaigns detected in the window. */
  async atpDetectedCampaigns(scope: TenantScope, range: ReportRange): Promise<number> {
    return this.single(
      'atp_detected_campaigns',
      scope,
      reportSql.atpDetectedCampaigns(scope, range, this.timeoutMs),
    );
  }

  // ---- Step ATP-9 M3 ----

  async fpBecSignals(scope: TenantScope, range: ReportRange): Promise<SignalCount> {
    return this.signalCount(
      'fp_bec_signals',
      scope,
      reportSql.fpBecSignals(scope, range, this.timeoutMs),
    );
  }

  async fpBecBase(scope: TenantScope, range: ReportRange): Promise<number> {
    return this.single('fp_bec_base', scope, reportSql.fpBecBase(scope, range, this.timeoutMs));
  }

  async fpReleaseSignals(scope: TenantScope, range: ReportRange): Promise<ReleaseSignalRow[]> {
    const rows = await this.query<RawCount & { detector: unknown; reviewed: unknown }>(
      'fp_release_signals',
      reportSql.fpReleaseSignals(scope, range, this.timeoutMs),
    );
    assertEcho('report_fp_release_signals', rows, { organizationId: scope.organizationId });
    return rows.map((row) => {
      const signals = count(row);
      const reviewed = integer(row.reviewed, 'report_fp_release_signals');
      if (reviewed > signals) throw new InconsistentReadError('report_fp_release_signals');
      return {
        detector: oneOf('report_fp_release_signals', QUARANTINE_PRIMARY_ENGINES, row.detector),
        signals,
        reviewed,
      };
    });
  }

  async fpReleaseBase(scope: TenantScope, range: ReportRange): Promise<number> {
    return this.single(
      'fp_release_base',
      scope,
      reportSql.fpReleaseBase(scope, range, this.timeoutMs),
    );
  }

  /** Warned and continued clicks; `continued` carries the reviewed count. */
  async fpClicks(
    scope: TenantScope,
    range: ReportRange,
  ): Promise<{ warned: number; continued: SignalCount }> {
    const rows = await this.query<RawCount & { decision: unknown; reviewed: unknown }>(
      'fp_clicks',
      reportSql.fpClicks(scope, range, this.timeoutMs),
    );
    assertEcho('report_fp_clicks', rows, { organizationId: scope.organizationId });
    const out = { warned: 0, continued: { signals: 0, reviewed: 0 } };
    for (const row of rows) {
      const decision = oneOf('report_fp_clicks', ['warned', 'continued'] as const, row.decision);
      const n = count(row);
      const reviewed = integer(row.reviewed, 'report_fp_clicks');
      if (decision === 'warned') {
        if (reviewed !== 0) throw new InconsistentReadError('report_fp_clicks');
        out.warned += n;
      } else {
        if (reviewed > n) throw new InconsistentReadError('report_fp_clicks');
        out.continued.signals += n;
        out.continued.reviewed += reviewed;
      }
    }
    return out;
  }

  async fpReviews(scope: TenantScope, range: ReportRange): Promise<ReviewVerdictCountRow[]> {
    const rows = await this.query<RawCount & { verdict: unknown }>(
      'fp_reviews',
      reportSql.fpReviews(scope, range, this.timeoutMs),
    );
    assertEcho('report_fp_reviews', rows, { organizationId: scope.organizationId });
    return rows.map((row) => ({
      verdict: oneOf('report_fp_reviews', FP_REVIEW_VERDICTS, row.verdict),
      count: count(row),
    }));
  }

  async fpTopConfirmedCodes(
    scope: TenantScope,
    range: ReportRange,
  ): Promise<Array<{ code: string; count: number }>> {
    const rows = await this.query<RawCount & { code: unknown }>(
      'fp_top_codes',
      reportSql.fpTopConfirmedCodes(scope, range, this.timeoutMs),
    );
    assertEcho('report_fp_top_codes', rows, { organizationId: scope.organizationId });
    if (rows.length > FP_TOP_CODES) throw new InconsistentReadError('report_fp_top_codes');
    return rows.map((row) => {
      if (typeof row.code !== 'string' || row.code.length === 0 || row.code.length > 64) {
        throw new InconsistentReadError('report_fp_top_codes');
      }
      return { code: row.code, count: count(row) };
    });
  }

  /** A signal count (`GROUP BY organization_id`, 0 or 1 row) with its reviewed count. */
  private async signalCount(
    name: string,
    scope: TenantScope,
    sql: Prisma.Sql,
  ): Promise<SignalCount> {
    const rows = await this.query<RawCount & { reviewed: unknown }>(name, sql);
    assertEcho(`report_${name}`, rows, { organizationId: scope.organizationId });
    if (rows.length > 1) throw new InconsistentReadError(`report_${name}`);
    const row = rows[0];
    if (!row) return { signals: 0, reviewed: 0 };
    const signals = count(row);
    const reviewed = integer(row.reviewed, `report_${name}`);
    if (reviewed > signals) throw new InconsistentReadError(`report_${name}`);
    return { signals, reviewed };
  }

  /** A single-count statement (`GROUP BY organization_id`): 0 or 1 row. */
  private async single(name: string, scope: TenantScope, sql: Prisma.Sql): Promise<number> {
    const rows = await this.query<RawCount>(name, sql);
    assertEcho(`report_${name}`, rows, { organizationId: scope.organizationId });
    if (rows.length > 1) throw new InconsistentReadError(`report_${name}`);
    return rows[0] ? count(rows[0]) : 0;
  }

  private get timeoutMs(): number {
    return this.config.REPORTS_QUERY_TIMEOUT_MS;
  }

  private async query<R>(name: string, sql: Prisma.Sql): Promise<R[]> {
    try {
      return await this.reader.client.$queryRaw<R[]>(sql);
    } catch (err) {
      if (isQueryTimeout(err)) throw new ReportQueryTimeoutError(name);
      throw err;
    }
  }
}
