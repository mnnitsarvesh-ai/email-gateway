/* eslint-disable @typescript-eslint/require-await -- in-memory fakes of async interfaces */
import { MetricsService } from '@email-gateway/common';
import { describe, expect, it } from 'vitest';
import { IntelMetrics } from '../metrics/intel-metrics';
import { SourceGauges } from './source-gauges';
import type { SourceHealthRow } from './types';

const NOW = new Date('2026-11-28T12:00:00.000Z');

describe('SourceGauges (TI17)', () => {
  it('exposes the per-source gauges and drops sources that are gone', async () => {
    const service = new MetricsService({ service: 'intel-worker-test' });
    const metrics = new IntelMetrics(service);
    let rows: SourceHealthRow[] = [
      {
        key: 'it-ti-a',
        scheduleMinutes: 60,
        lastSuccessAt: new Date(NOW.getTime() - 4 * 3_600_000),
        consecutiveFailures: 3,
        activeIndicatorCount: 12,
        updatedAt: NOW,
      },
      {
        key: 'it-ti-b',
        scheduleMinutes: 60,
        lastSuccessAt: new Date(NOW.getTime() - 60_000),
        consecutiveFailures: 0,
        activeIndicatorCount: 4,
        updatedAt: NOW,
      },
    ];
    const gauges = new SourceGauges({ sourceHealth: async () => rows, metrics, now: () => NOW });
    expect(await gauges.refresh()).toBe(2);
    let text = await service.metrics();
    expect(text).toContain('ti_source_stale{source="it-ti-a",service="intel-worker-test"} 1');
    expect(text).toContain('ti_source_stale{source="it-ti-b",service="intel-worker-test"} 0');
    expect(text).toContain(
      'ti_source_consecutive_failures{source="it-ti-a",service="intel-worker-test"} 3',
    );
    expect(text).toContain(
      'ti_source_active_indicators{source="it-ti-b",service="intel-worker-test"} 4',
    );
    expect(text).toMatch(
      /ti_source_last_success_timestamp_seconds\{source="it-ti-b",service="intel-worker-test"\} \d+/,
    );
    rows = rows.slice(1);
    await gauges.refresh();
    text = await service.metrics();
    expect(text).not.toContain('source="it-ti-a"');
    expect(text).toContain('ti_leader{job="scheduler",service="intel-worker-test"} 0');
  });
});
