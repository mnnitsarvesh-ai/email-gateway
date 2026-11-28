import type { IntelMetrics } from '../metrics/intel-metrics';
import { isStale } from './policy';
import type { SourceHealthRow } from './types';

/**
 * Refreshes the per-source gauges of TI17 from MySQL (every replica, so a scrape of any replica
 * shows every enabled source; alerts use `max by (source)`). Sources that are disabled, deleting
 * or gone lose their series.
 */
export class SourceGauges {
  constructor(
    private readonly deps: {
      sourceHealth: () => Promise<SourceHealthRow[]>;
      metrics: IntelMetrics;
      now?: () => Date;
    },
  ) {}

  async refresh(): Promise<number> {
    const rows = await this.deps.sourceHealth();
    const now = this.deps.now?.() ?? new Date();
    const m = this.deps.metrics;
    for (const gauge of [m.lastSuccess, m.consecutiveFailures, m.stale, m.activeIndicators])
      gauge.reset();
    for (const row of rows) {
      const labels = { source: row.key };
      if (row.lastSuccessAt)
        m.lastSuccess.set(labels, Math.floor(row.lastSuccessAt.getTime() / 1000));
      m.consecutiveFailures.set(labels, row.consecutiveFailures);
      m.stale.set(labels, isStale(row, now) ? 1 : 0);
      m.activeIndicators.set(labels, row.activeIndicatorCount);
    }
    return rows.length;
  }
}
