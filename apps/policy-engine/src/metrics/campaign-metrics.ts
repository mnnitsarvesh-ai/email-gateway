import type { Counter, Histogram, MetricsService } from '@email-gateway/common';

/** `result` of `campaign_events_total` (bounded; never tenant ids). */
export const CAMPAIGN_EVENT_RESULTS = [
  'seeded',
  'joined',
  'none',
  'duplicate',
  'disabled',
  'skipped_direction',
  'skipped_outcome',
  'skipped_missing',
  'error',
] as const;
export type CampaignEventResult = (typeof CAMPAIGN_EVENT_RESULTS)[number];

/** `result` of `campaign_retention_total`. */
export const CAMPAIGN_RETENTION_RESULTS = [
  'dormant',
  'deleted',
  'skipped_incident',
  'ok',
  'skipped_not_leader',
  'error',
] as const;

/**
 * The `campaigns` role's series (step ATP-5 C4, C10; docs/plan/steps/45-atp-campaign-correlation.md).
 */
export class CampaignMetrics {
  readonly events: Counter<'result'>;
  readonly duration: Histogram;
  readonly created: Counter;
  readonly membersAdded: Counter;
  readonly redisAfterCommitErrors: Counter;
  readonly retention: Counter<'result'>;

  constructor(metrics: MetricsService) {
    this.events = metrics.counter(
      'campaign_events_total',
      'mail.message.scanned.v1 events of the campaign correlator by result (seeded, joined, none, duplicate, disabled, skipped_*, error)',
      ['result'],
    );
    for (const result of CAMPAIGN_EVENT_RESULTS) this.events.inc({ result }, 0);
    this.duration = metrics.histogram(
      'campaign_correlation_duration_seconds',
      'Duration of one correlation: fact reads, the organization lock, the window script, the decision and the writer transaction',
      [],
      [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
    );
    this.created = metrics.counter(
      'campaigns_created_total',
      'Tenant campaigns seeded by the correlator',
    );
    this.membersAdded = metrics.counter(
      'campaign_members_added_total',
      'Campaign member rows inserted (seed backfill and joins)',
    );
    this.redisAfterCommitErrors = metrics.counter(
      'campaign_redis_after_commit_errors_total',
      'Redis campaign map writes that failed after the correlation committed (the MySQL indicator fallback covers later joins)',
    );
    this.retention = metrics.counter(
      'campaign_retention_total',
      'Campaign lifecycle job: campaigns made dormant, deleted, skipped for an incident or legal hold, and runs by result (ok, skipped_not_leader, error)',
      ['result'],
    );
    for (const result of CAMPAIGN_RETENTION_RESULTS) this.retention.inc({ result }, 0);
  }
}
