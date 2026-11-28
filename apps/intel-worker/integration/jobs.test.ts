import { Prisma } from '@email-gateway/database';
import { sightingHour, sightingKey } from '@email-gateway/threat-intel';
import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { IntelComponents } from '../src/components';
import { Maintenance } from '../src/maintenance/maintenance';
import { RSPAMD_MAP_SERVICE, RspamdMapController } from '../src/rspamd/map.controller';
import { LeaderJob } from '../src/shared/loops';
import { LOCK_SCHEDULER } from '../src/sync/policy';
import { Scheduler } from '../src/sync/scheduler';
import {
  activeValues,
  cleanup,
  createSource,
  fixtureUrl,
  indicators,
  platformGeneration,
  runs,
  sourceRow,
  startHarness,
  type CreatedSource,
  type Harness,
} from './support/harness';

/**
 * The leader jobs and the HTTP surface (step ATP-1 §10.3): two schedulers (only one runs a
 * source), "sync now", stale run recovery, the `deleting` purge, retention, the sightings flush,
 * the Rspamd host map (content, ETag / 304, 404 when disabled) and the metrics.
 */

let h: Harness;
let components: IntelComponents;
let metricsText: () => Promise<string>;
const list = (n: number, prefix = 'job') =>
  Array.from({ length: n }, (_, i) => ({
    value: `${prefix}-${i}.ti-feed.test`,
    type: 'domain' as const,
  }));
const plainSource = (extra: Partial<Parameters<typeof createSource>[1]> = {}) =>
  createSource(h, {
    format: 'plain_list',
    url: fixtureUrl('/lists/plain.txt'),
    config: { indicatorType: 'auto' },
    ...extra,
  });

/** A scheduler restricted to the given sources (other suites' sources are never touched). */
function schedulerFor(c: IntelComponents, sources: CreatedSource[]): Scheduler {
  const ids = new Set(sources.map((s) => String(s.id)));
  return new Scheduler({
    dueSources: async (now, limit) =>
      (await c.repo.dueSources(now, 1000)).filter((r) => ids.has(String(r.id))).slice(0, limit),
    runner: c.runner,
    sourceLocks: c.sourceLocks,
    concurrency: 2,
    logger: h.logger,
  });
}

function maintenanceFor(
  c: IntelComponents,
  sources: CreatedSource[],
  now?: () => Date,
): Maintenance {
  return new Maintenance({
    prisma: h.intel,
    sourceLocks: c.sourceLocks,
    metrics: (c.runner as unknown as { deps: { metrics: never } }).deps.metrics,
    logger: h.logger,
    config: { expiredRetentionDays: 30, syncRunRetentionDays: 90, staleMinutes: 60 },
    sourceIds: sources.map((s) => s.id),
    ...(now ? { now } : {}),
  });
}

beforeAll(async () => {
  h = await startHarness();
  await cleanup(h);
  const built = await h.components();
  components = built.components;
  metricsText = () => built.metrics.metrics();
});
afterAll(async () => {
  await cleanup(h);
  await h.close();
});
beforeEach(() => h.fixture.reset());
afterEach(async () => cleanup(h));

describe('scheduler', () => {
  it('two schedulers on two lock connections run a due source exactly once', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(3) });
    const { components: other } = await h.components();
    const a = schedulerFor(components, [source]);
    const b = schedulerFor(other, [source]);
    const started = (await a.tick()) + (await b.tick());
    expect(started).toBe(1);
    await Promise.all([a.drain(), b.drain()]);
    expect(await runs(h, source)).toHaveLength(1);
    expect((await runs(h, source))[0]).toMatchObject({ trigger: 'schedule', status: 'succeeded' });
    // Not due any more: next_run_at = now + schedule.
    expect((await a.tick()) + (await b.tick())).toBe(0);
  });

  it('only one replica holds the scheduler leadership', async () => {
    const { components: other, locks: otherLocks } = await h.components();
    const { locks } = await h.components();
    const ran: string[] = [];
    const jobA = new LeaderJob(
      'scheduler',
      `${LOCK_SCHEDULER}:it-w3`,
      1000,
      () => Promise.resolve(void ran.push('a')),
      { locks, logger: h.logger },
    );
    const jobB = new LeaderJob(
      'scheduler',
      `${LOCK_SCHEDULER}:it-w3`,
      1000,
      () => Promise.resolve(void ran.push('b')),
      { locks: otherLocks, logger: h.logger },
    );
    expect(await jobA.runOnce()).toBe(false);
    expect(await jobB.runOnce()).toBe('not_leader');
    expect(ran).toEqual(['a']);
    await jobA.stop();
    expect(await jobB.runOnce()).toBe(false);
    expect(ran).toEqual(['a', 'b']);
    await jobB.stop();
    void other;
  });

  it('"sync now" runs a not-yet-due source as manual and clears sync_requested_at', async () => {
    const source = await plainSource({ nextRunAt: new Date(Date.now() + 3_600_000) });
    h.fixture.applyScenario({ entries: list(2) });
    const scheduler = schedulerFor(components, [source]);
    expect(await scheduler.tick()).toBe(0);
    await h.admin.$executeRaw(
      Prisma.sql`UPDATE threat_intel_sources SET sync_requested_at = NOW(3) WHERE id = ${source.id}`,
    );
    expect(await scheduler.tick()).toBe(1);
    await scheduler.drain();
    expect((await runs(h, source))[0]).toMatchObject({ trigger: 'manual', status: 'succeeded' });
    expect((await sourceRow(h, source))?.sync_requested_at).toBeNull();
  });

  it('retries a failed source with trigger retry', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ failure: '500' });
    const scheduler = schedulerFor(components, [source]);
    await scheduler.tick();
    await scheduler.drain();
    await h.admin.$executeRaw(
      Prisma.sql`UPDATE threat_intel_sources SET next_run_at = NOW(3) WHERE id = ${source.id}`,
    );
    h.fixture.applyScenario({ failure: null, entries: list(1) });
    await scheduler.tick();
    await scheduler.drain();
    expect((await runs(h, source)).map((r) => [r.trigger, r.status])).toEqual([
      ['schedule', 'failed'],
      ['retry', 'succeeded'],
    ]);
    expect((await sourceRow(h, source))?.consecutive_failures).toBe(0);
  });
});

describe('maintenance', () => {
  it('recovers stale running runs (worker_lost), during a run and in the hourly pass', async () => {
    const a = await plainSource();
    const b = await plainSource();
    for (const s of [a, b]) {
      await h.admin.$executeRaw(Prisma.sql`
        INSERT INTO threat_intel_sync_runs (source_id, \`trigger\`, status, started_at, created_at)
        VALUES (${s.id}, 'schedule', 'running', NOW(3) - INTERVAL 2 HOUR, NOW(3))`);
    }
    h.fixture.applyScenario({ entries: list(1) });
    await components.runner.run(a.id, 'schedule');
    expect((await runs(h, a))[0]).toMatchObject({ status: 'failed', error_code: 'worker_lost' });
    const report = await maintenanceFor(components, [a, b]).runOnce();
    expect(report.staleRuns).toBe(1);
    expect((await runs(h, b))[0]).toMatchObject({ status: 'failed', error_code: 'worker_lost' });
  });

  it('purges a deleting source: indicators and hashes, then the source and its runs; bumps the generation', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({
      entries: [...list(3), { value: 'a'.repeat(64), type: 'file_sha256' }],
    });
    await components.runner.run(source.id, 'schedule');
    await h.admin.$executeRaw(
      Prisma.sql`UPDATE threat_intel_sources SET enabled = 0, status = 'deleting' WHERE id = ${source.id}`,
    );
    const g0 = await platformGeneration(h);
    const report = await maintenanceFor(components, [source]).runOnce();
    expect(report).toMatchObject({ deletedSources: 1, deletedIndicators: 3, deletedHashes: 1 });
    expect(await indicators(h, source)).toHaveLength(0);
    expect(await sourceRow(h, source)).toBeUndefined();
    expect(await runs(h, source)).toHaveLength(0);
    expect(await platformGeneration(h)).toBeGreaterThan(g0);
  });

  it('applies retention: expired feed rows after 30 days, sync runs after 90 days', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(3) });
    await components.runner.run(source.id, 'schedule');
    const rows = await indicators(h, source);
    await h.admin.$executeRaw(
      Prisma.sql`UPDATE threat_indicators SET expires_at = NOW(3) - INTERVAL 40 DAY WHERE id = ${rows[0]!.id}`,
    );
    await h.admin.$executeRaw(
      Prisma.sql`UPDATE threat_indicators SET expires_at = NOW(3) - INTERVAL 10 DAY WHERE id = ${rows[1]!.id}`,
    );
    await h.admin.$executeRaw(Prisma.sql`
      INSERT INTO threat_intel_sync_runs (source_id, \`trigger\`, status, started_at, finished_at, created_at)
      VALUES (${source.id}, 'schedule', 'succeeded', NOW(3) - INTERVAL 100 DAY, NOW(3) - INTERVAL 100 DAY, NOW(3))`);
    const report = await maintenanceFor(components, [source]).runOnce();
    expect(report).toMatchObject({ expiredIndicators: 1, syncRuns: 1 });
    const left = (await indicators(h, source)).map((r) => r.id);
    expect(left).not.toContain(rows[0]!.id);
    expect(left).toContain(rows[1]!.id);
    expect(await runs(h, source)).toHaveLength(1);
  });
});

describe('sightings flush (TI12)', () => {
  it('applies the hour buckets to hit_count / last_hit_at and deletes them', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(2) });
    await components.runner.run(source.id, 'schedule');
    const [first, second] = await indicators(h, source);
    const now = new Date();
    const current = sightingKey('threat_indicators', sightingHour(now));
    const previous = sightingKey(
      'threat_indicators',
      sightingHour(new Date(now.getTime() - 3_600_000)),
    );
    await h.redis.hincrby(current, String(first!.id), 2);
    await h.redis.hincrby(previous, String(first!.id), 3);
    await h.redis.hincrby(current, String(second!.id), 1);
    const result = await components.sightings.runOnce();
    expect(result.increments).toBe(6);
    const after = await indicators(h, source);
    expect(after.find((r) => r.id === first!.id)?.hit_count).toBe(5);
    expect(after.find((r) => r.id === second!.id)?.hit_count).toBe(1);
    expect(after.find((r) => r.id === first!.id)?.last_hit_at).not.toBeNull();
    expect(await h.redis.exists(current, previous)).toBe(0);
    expect(await metricsText()).toContain(
      'ti_sightings_flush_total{result="succeeded",service="intel-worker-it"}',
    );
  });
});

describe('Rspamd host map (TI16)', () => {
  let app: INestApplication;
  let base: string;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [RspamdMapController],
      providers: [{ provide: RSPAMD_MAP_SERVICE, useValue: components.map }],
    }).compile();
    app = moduleRef.createNestApplication({ logger: false });
    await app.listen(0, '127.0.0.1');
    base = (await app.getUrl()).replace('[::1]', '127.0.0.1');
  });
  afterAll(async () => app.close());

  it('exports only gated platform domains of exporting sources, with ETag / 304', async () => {
    const csv = {
      header: true,
      columns: { value: 'value', type: 'type', severity: 'severity', confidence: 'confidence' },
    };
    const exporting = await createSource(h, {
      format: 'csv',
      url: fixtureUrl('/csv/feed.csv'),
      config: csv,
      trust: 'high',
      rspamdExport: true,
    });
    const silent = await createSource(h, {
      format: 'csv',
      url: fixtureUrl('/csv/feed.csv'),
      config: csv,
      trust: 'high',
      rspamdExport: false,
    });
    const lowTrust = await createSource(h, {
      format: 'csv',
      url: fixtureUrl('/csv/feed.csv'),
      config: csv,
      trust: 'low',
      rspamdExport: true,
    });
    h.fixture.applyScenario({
      entries: [
        { value: 'map-yes.ti-feed.test', type: 'domain', severity: 'high', confidence: 90 },
        {
          value: 'map-low-confidence.ti-feed.test',
          type: 'domain',
          severity: 'high',
          confidence: 60,
        },
        { value: 'map-medium.ti-feed.test', type: 'domain', severity: 'medium', confidence: 95 },
        { value: 'http://map-url.ti-feed.test/x', type: 'url', severity: 'high', confidence: 95 },
        { value: '192.0.2.44', type: 'ip', severity: 'high', confidence: 95 },
      ],
    });
    for (const s of [exporting, silent, lowTrust]) await components.runner.run(s.id, 'schedule');
    const snapshot = await components.map.refresh();
    expect(snapshot?.body).toContain('\nmap-yes.ti-feed.test\n');
    for (const absent of ['map-low-confidence', 'map-medium', 'map-url', '192.0.2.44'])
      expect(snapshot?.body).not.toContain(absent);

    const res = await fetch(`${base}/maps/eg-bad-url-hosts.map`);
    expect(res.status).toBe(200);
    const etag = res.headers.get('etag');
    expect(etag).toBe(snapshot?.etag);
    expect(res.headers.get('last-modified')).toBeTruthy();
    expect(await res.text()).toBe(snapshot?.body);
    expect(
      (
        await fetch(`${base}/maps/eg-bad-url-hosts.map`, {
          headers: { 'If-None-Match': etag ?? '' },
        })
      ).status,
    ).toBe(304);

    // Disabling the exporting source removes its hosts at the next refresh (a new ETag).
    await h.admin.$executeRaw(
      Prisma.sql`UPDATE threat_intel_sources SET enabled = 0 WHERE id = ${exporting.id}`,
    );
    const next = await components.map.refresh();
    expect(next?.body).not.toContain('map-yes.ti-feed.test');
    expect(next?.etag).not.toBe(etag);
    expect(
      (
        await fetch(`${base}/maps/eg-bad-url-hosts.map`, {
          headers: { 'If-None-Match': etag ?? '' },
        })
      ).status,
    ).toBe(200);
    expect(await activeValues(h, silent)).toContain('map-yes.ti-feed.test');
  });

  it('answers 404 while the map is disabled', async () => {
    const { components: off } = await h.components({ TI_RSPAMD_MAP_ENABLED: 'false' });
    const moduleRef = await Test.createTestingModule({
      controllers: [RspamdMapController],
      providers: [{ provide: RSPAMD_MAP_SERVICE, useValue: off.map }],
    }).compile();
    const disabled = moduleRef.createNestApplication({ logger: false });
    await disabled.listen(0, '127.0.0.1');
    try {
      const url = (await disabled.getUrl()).replace('[::1]', '127.0.0.1');
      expect((await fetch(`${url}/maps/eg-bad-url-hosts.map`)).status).toBe(404);
      expect(await off.map.refresh()).toBeNull();
    } finally {
      await disabled.close();
    }
  });
});

describe('metrics (TI17)', () => {
  it('exposes run, entry, fetch and per-source gauge series', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(3) });
    await components.runner.run(source.id, 'schedule');
    h.fixture.applyScenario({ failure: '500' });
    await components.runner.run(source.id, 'schedule');
    await components.gauges.refresh();
    const text = await metricsText();
    expect(text).toContain(
      `ti_sync_runs_total{source="${source.key}",status="succeeded",service="intel-worker-it"} 1`,
    );
    expect(text).toContain(
      `ti_sync_runs_total{source="${source.key}",status="failed",service="intel-worker-it"} 1`,
    );
    expect(text).toContain(
      `ti_sync_entries_total{source="${source.key}",outcome="inserted",service="intel-worker-it"} 3`,
    );
    expect(text).toMatch(/ti_fetch_total\{outcome="succeeded",service="intel-worker-it"\} \d+/);
    expect(text).toMatch(/ti_fetch_total\{outcome="http_status",service="intel-worker-it"\} \d+/);
    expect(text).toContain(
      `ti_source_consecutive_failures{source="${source.key}",service="intel-worker-it"} 1`,
    );
    expect(text).toContain(
      `ti_source_active_indicators{source="${source.key}",service="intel-worker-it"} 3`,
    );
    expect(text).toContain(`ti_source_stale{source="${source.key}",service="intel-worker-it"} 0`);
    expect(text).toMatch(
      new RegExp(`ti_sync_duration_seconds_count\\{[^}]*source="${source.key}"[^}]*\\} 2`),
    );
    expect(text).toContain('ti_leader{job="scheduler",service="intel-worker-it"} 0');
  });
});
