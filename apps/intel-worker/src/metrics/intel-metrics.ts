import type { Counter, Gauge, Histogram, MetricsService } from '@email-gateway/common';

/** `ti_sync_duration_seconds` buckets (a sync runs seconds to tens of minutes). */
export const SYNC_DURATION_BUCKETS = [1, 5, 15, 60, 300, 900, 1800, 3600];

/** `outcome` values of `ti_sync_entries_total` (TI17). */
export const ENTRY_OUTCOMES = [
  'inserted',
  'updated',
  'unchanged',
  'reactivated',
  'removed',
  'rejected',
] as const;
export type EntryOutcome = (typeof ENTRY_OUTCOMES)[number];

/** The leader-elected jobs (`ti_leader{job}`). */
export const LEADER_JOBS = ['scheduler', 'maintenance', 'sightings'] as const;
export type LeaderJobName = (typeof LEADER_JOBS)[number];

/**
 * Metrics of the intel-worker (step ATP-1 TI17). `source` is the `source_key` (bounded: ≤ 100
 * sources by validation); every other label is a closed vocabulary. The per-source gauges are
 * refreshed from MySQL by every replica (so alerts use `max by (source)`), the counters count the
 * runs of this replica.
 */
export class IntelMetrics {
  readonly runs: Counter<'source' | 'status'>;
  readonly duration: Histogram<'source'>;
  readonly entries: Counter<'source' | 'outcome'>;
  readonly rejected: Counter<'source' | 'reason'>;
  readonly warnings: Counter<'source' | 'warning'>;
  readonly fetches: Counter<'outcome'>;
  readonly lastSuccess: Gauge<'source'>;
  readonly consecutiveFailures: Gauge<'source'>;
  readonly stale: Gauge<'source'>;
  readonly activeIndicators: Gauge<'source'>;
  readonly sightingsFlush: Counter<'result'>;
  readonly sightingsRows: Counter;
  readonly mapEntries: Gauge;
  readonly mapCapped: Gauge;
  readonly leader: Gauge<'job'>;
  readonly maintenanceRows: Counter<'task'>;

  constructor(metrics: MetricsService) {
    this.runs = metrics.counter('ti_sync_runs_total', 'Feed sync runs by final status', [
      'source',
      'status',
    ]);
    this.duration = metrics.histogram(
      'ti_sync_duration_seconds',
      'Duration of feed sync runs',
      ['source'],
      SYNC_DURATION_BUCKETS,
    );
    this.entries = metrics.counter(
      'ti_sync_entries_total',
      'Feed entries by write outcome (inserted, updated, unchanged, reactivated, removed, rejected)',
      ['source', 'outcome'],
    );
    this.rejected = metrics.counter(
      'ti_sync_rejected_total',
      'Rejected feed entries by reason (TI_REJECT_REASONS)',
      ['source', 'reason'],
    );
    this.warnings = metrics.counter(
      'ti_sync_warnings_total',
      'Sync run warnings (TI_SYNC_WARNING_CODES, e.g. removal_guard)',
      ['source', 'warning'],
    );
    this.fetches = metrics.counter(
      'ti_fetch_total',
      'Guarded feed GET requests by outcome (succeeded, not_modified, or a TI_SYNC_ERROR_CODES value)',
      ['outcome'],
    );
    this.lastSuccess = metrics.gauge(
      'ti_source_last_success_timestamp_seconds',
      'Unix time of the last successful (succeeded or partial) sync of an enabled source',
      ['source'],
    );
    this.consecutiveFailures = metrics.gauge(
      'ti_source_consecutive_failures',
      'Consecutive failed syncs of an enabled source',
      ['source'],
    );
    this.stale = metrics.gauge(
      'ti_source_stale',
      '1 when an enabled source has had no successful sync within 3 x its schedule',
      ['source'],
    );
    this.activeIndicators = metrics.gauge(
      'ti_source_active_indicators',
      'Active (unexpired, not suppressed) indicators and hashes of an enabled source',
      ['source'],
    );
    this.sightingsFlush = metrics.counter(
      'ti_sightings_flush_total',
      'Sightings flush passes of the leader by result',
      ['result'],
    );
    this.sightingsRows = metrics.counter(
      'ti_sightings_flushed_rows_total',
      'Indicator and hash rows whose hit_count a sightings flush incremented',
    );
    this.mapEntries = metrics.gauge(
      'ti_rspamd_map_entries',
      'Hosts in the Rspamd bad-URL host map served by this replica',
    );
    this.mapCapped = metrics.gauge(
      'ti_rspamd_map_capped',
      '1 when the Rspamd host map hit TI_RSPAMD_MAP_MAX_ENTRIES (newest entries kept)',
    );
    this.leader = metrics.gauge(
      'ti_leader',
      '1 while this replica holds the leader lock of the job',
      ['job'],
    );
    this.maintenanceRows = metrics.counter(
      'ti_maintenance_rows_total',
      'Rows removed or repaired by the maintenance leader by task',
      ['task'],
    );
    for (const job of LEADER_JOBS) this.leader.set({ job }, 0);
    this.mapEntries.set(0);
    this.mapCapped.set(0);
  }
}
