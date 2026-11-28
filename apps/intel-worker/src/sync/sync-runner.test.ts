import { DEFAULT_FEED_LIMITS, ThreatIntelCredentialCipher } from '@email-gateway/threat-intel';
import { describe, expect, it } from 'vitest';
import {
  FakeFeedHttp,
  FakeRepo,
  sha256,
  silentLogger,
  sourceRow,
  testMetrics,
  type FakeRoute,
} from './sync.test-support';
import { SyncRunner } from './sync-runner';
import type { SourceRow } from './types';

const KEY = '0f'.repeat(32);
const URL = 'https://feeds.ti-feed.test/lists/plain.txt';
const T0 = new Date('2026-11-28T12:00:00.000Z');

function harness(
  source: SourceRow,
  routes: Record<string, FakeRoute>,
  options: { maxEntries?: number; maxRemovalPercent?: number } = {},
) {
  const repo = new FakeRepo(source);
  const http = new FakeFeedHttp(routes);
  const metrics = testMetrics();
  let clock = T0.getTime();
  const runner = new SyncRunner({
    repo,
    cipher: new ThreatIntelCredentialCipher({ key: KEY }),
    http,
    metrics,
    logger: silentLogger,
    config: {
      staleMinutes: 60,
      maxRemovalPercent: options.maxRemovalPercent ?? 50,
      protectedDomains: ['mail-gateway.test'],
      thresholds: { maliciousMin: 80, suspiciousMin: 40 },
      limits: { ...DEFAULT_FEED_LIMITS, maxEntries: options.maxEntries ?? 1000, batchSize: 2 },
    },
    now: () => new Date(clock),
  });
  return {
    repo,
    http,
    metrics,
    runner,
    /** Advances the clock (each run starts later than the previous one). */
    tick: (ms = 60_000) => {
      clock += ms;
    },
    now: () => new Date(clock),
  };
}

const list = (...values: string[]): FakeRoute => ({ body: `# synthetic\n${values.join('\n')}\n` });

describe('SyncRunner outcomes (TI3)', () => {
  it('inserts, keeps unchanged rows, re-lists, removes missing rows and bumps the generation', async () => {
    const h = harness(sourceRow(), {
      [URL]: list(
        'a.ti-feed.test',
        'b.ti-feed.test',
        'c.ti-feed.test',
        'd.ti-feed.test',
        sha256('generated-1'),
      ),
    });
    const first = await h.runner.run(1n, 'schedule');
    expect(first).toMatchObject({
      status: 'succeeded',
      errorCode: null,
      counts: { inserted: 5, updated: 0, unchanged: 0, removed: 0 },
    });
    expect(h.repo.rows.filter((r) => r.table === 'malware_signatures')).toHaveLength(1);
    expect(h.repo.rows.find((r) => r.table === 'malware_signatures')?.category).toBeNull();
    const gen1 = h.repo.generation;
    expect(gen1).toBeGreaterThan(0);
    expect(h.repo.runs[0]?.record).toMatchObject({
      status: 'succeeded',
      entriesTotal: 5,
      entriesAccepted: 5,
      inserted: 5,
      pages: 1,
    });
    expect(h.repo.updates.at(-1)?.update).toMatchObject({
      outcome: 'success',
      consecutiveFailures: 0,
      activeIndicatorCount: 5,
    });

    // Unchanged: no write, no generation bump; last_seen_at advances.
    h.tick();
    const second = await h.runner.run(1n, 'schedule');
    expect(second?.counts).toMatchObject({ inserted: 0, updated: 0, unchanged: 5, removed: 0 });
    expect(h.repo.generation).toBe(gen1);
    expect(h.repo.rows.every((r) => r.lastSeenAt.getTime() === h.now().getTime())).toBe(true);

    // d disappears (1 of 5 = 20 % ≤ 50 %): removed (expires now).
    h.tick();
    h.http.routes[URL] = list(
      'a.ti-feed.test',
      'b.ti-feed.test',
      'c.ti-feed.test',
      sha256('generated-1'),
    );
    const third = await h.runner.run(1n, 'schedule');
    expect(third).toMatchObject({ status: 'succeeded', counts: { unchanged: 4, removed: 1 } });
    expect(h.repo.activeValues(1n, h.now())).not.toContain('d.ti-feed.test');
    expect(h.repo.generation).toBe(gen1 + 1);

    // d comes back: reactivated with listed_at = now (re-listed).
    h.tick();
    h.http.routes[URL] = list(
      'a.ti-feed.test',
      'b.ti-feed.test',
      'c.ti-feed.test',
      'd.ti-feed.test',
      sha256('generated-1'),
    );
    const fourth = await h.runner.run(1n, 'schedule');
    expect(fourth?.counts).toMatchObject({ reactivated: 1, unchanged: 4 });
    const d = h.repo.rows.find((r) => r.value === 'd.ti-feed.test');
    expect(d?.expiresAt).toBeNull();
    expect(d?.listedAt.getTime()).toBe(h.now().getTime());
  });

  it('re-lists a row whose gate rises and updates it in place', async () => {
    const source = sourceRow({
      format: 'csv',
      url: 'https://feeds.ti-feed.test/csv/feed.csv',
      config: {
        header: true,
        columns: { value: 'value', severity: 'severity', confidence: 'confidence' },
      },
    });
    const h = harness(source, {
      'https://feeds.ti-feed.test/csv/feed.csv': {
        body: 'value,severity,confidence\nx.ti-feed.test,high,50\n',
      },
    });
    await h.runner.run(1n, 'schedule');
    const listed = h.repo.rows[0]?.listedAt.getTime();
    h.tick();
    h.http.routes['https://feeds.ti-feed.test/csv/feed.csv'] = {
      body: 'value,severity,confidence\nx.ti-feed.test,high,95\n',
    };
    const run = await h.runner.run(1n, 'schedule');
    expect(run?.counts).toMatchObject({ updated: 1 });
    expect(h.repo.rows[0]?.confidence).toBe(95);
    expect(h.repo.rows[0]?.listedAt.getTime()).toBe(h.now().getTime());
    expect(h.repo.rows[0]?.listedAt.getTime()).not.toBe(listed);
  });

  it('skips removals above TI_MAX_REMOVAL_PERCENT: partial with removal_guard', async () => {
    const h = harness(sourceRow(), {
      [URL]: list('a.ti-feed.test', 'b.ti-feed.test', 'c.ti-feed.test', 'd.ti-feed.test'),
    });
    await h.runner.run(1n, 'schedule');
    h.tick();
    h.http.routes[URL] = list('a.ti-feed.test');
    const run = await h.runner.run(1n, 'schedule');
    expect(run).toMatchObject({
      status: 'partial',
      warnings: ['removal_guard'],
      counts: { removed: 0 },
    });
    expect(h.repo.activeValues(1n, h.now())).toHaveLength(4);
    expect(h.repo.updates.at(-1)?.update.outcome).toBe('success');
  });

  it('ends partial on the entry limit: rows stay, nothing is removed, validators are not stored', async () => {
    const h = harness(
      sourceRow(),
      {
        [URL]: {
          ...list('a.ti-feed.test', 'b.ti-feed.test', 'c.ti-feed.test'),
          headers: { etag: '"v1"' },
        },
      },
      { maxEntries: 2 },
    );
    const run = await h.runner.run(1n, 'schedule');
    expect(run).toMatchObject({
      status: 'partial',
      warnings: ['entry_limit'],
      counts: { inserted: 2, removed: 0 },
    });
    expect(h.repo.updates.at(-1)?.update.cursor).toBeUndefined();
  });

  it('fails without removals or cursor advance and retries with backoff', async () => {
    const h = harness(sourceRow({ syncCursor: { etag: '"old"' } }), {
      [URL]: list('a.ti-feed.test', 'b.ti-feed.test'),
    });
    await h.runner.run(1n, 'schedule');
    const before = h.repo.activeValues(1n, h.now());
    h.tick();
    h.http.routes[URL] = { status: 500 };
    const run = await h.runner.run(1n, 'schedule');
    expect(run).toMatchObject({
      status: 'failed',
      errorCode: 'http_status',
      counts: { removed: 0 },
    });
    expect(h.repo.activeValues(1n, h.now())).toEqual(before);
    const update = h.repo.updates.at(-1)?.update;
    expect(update).toMatchObject({
      outcome: 'failure',
      consecutiveFailures: 1,
      errorCode: 'http_status',
    });
    expect(update?.cursor).toBeUndefined();
    expect((update?.nextRunAt.getTime() ?? 0) - h.now().getTime()).toBe(5 * 60_000);
    expect(h.repo.runs.at(-1)?.record).toMatchObject({
      status: 'failed',
      errorCode: 'http_status',
      httpStatus: 500,
    });
    h.tick();
    await h.runner.run(1n, 'retry');
    expect(h.repo.updates.at(-1)?.update).toMatchObject({
      outcome: 'failure',
      consecutiveFailures: 2,
    });
    expect((h.repo.updates.at(-1)?.update.nextRunAt.getTime() ?? 0) - h.now().getTime()).toBe(
      10 * 60_000,
    );
  });

  it('maps 401 to auth_error and a blocked redirect to blocked', async () => {
    const h = harness(sourceRow(), { [URL]: { status: 401 } });
    expect(await h.runner.run(1n, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'auth_error',
    });
    h.http.routes[URL] = { failure: 'blocked' };
    expect(await h.runner.run(1n, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'blocked',
    });
  });

  it('cancels when the source is disabled between batches', async () => {
    const h = harness(sourceRow(), {
      [URL]: list(
        'a.ti-feed.test',
        'b.ti-feed.test',
        'c.ti-feed.test',
        'd.ti-feed.test',
        'e.ti-feed.test',
      ),
    });
    h.repo.onSourceState = (calls) => {
      if (calls === 1) {
        const s = h.repo.sources.get('1');
        if (s) s.enabled = false;
      }
    };
    const run = await h.runner.run(1n, 'schedule');
    expect(run?.status).toBe('cancelled');
    expect(h.repo.rows.length).toBeLessThan(5);
    expect(h.repo.updates.at(-1)?.update.outcome).toBe('cancelled');
  });

  it('returns null for a disabled, deleting or unknown source (no run row)', async () => {
    const h = harness(sourceRow({ enabled: false }), { [URL]: list('a.ti-feed.test') });
    expect(await h.runner.run(1n, 'schedule')).toBeNull();
    expect(await h.runner.run(99n, 'schedule')).toBeNull();
    expect(h.repo.runs).toHaveLength(0);
  });

  it('treats 304 as succeeded without writes and keeps the stored cursor', async () => {
    const h = harness(sourceRow(), {
      [URL]: { ...list('a.ti-feed.test'), headers: { etag: '"v1"' } },
    });
    await h.runner.run(1n, 'schedule');
    expect(h.repo.sources.get('1')?.syncCursor).toEqual({ etag: '"v1"' });
    h.tick();
    const run = await h.runner.run(1n, 'schedule');
    expect(run).toMatchObject({
      status: 'succeeded',
      counts: { inserted: 0, unchanged: 0, removed: 0 },
    });
    expect(h.repo.updates.at(-1)?.update.cursor).toBeUndefined();
    expect(h.repo.activeValues(1n, h.now())).toEqual(['a.ti-feed.test']);
  });

  it('counts rejections by reason (normalization and protected values)', async () => {
    const h = harness(sourceRow(), {
      [URL]: list(
        'a.ti-feed.test',
        'a.ti-feed.test',
        'co.uk',
        'portal.mail-gateway.test',
        '10.0.0.0/8',
        'd41d8cd98f00b204e9800998ecf8427e',
      ),
    });
    const run = await h.runner.run(1n, 'schedule');
    expect(run?.counts.inserted).toBe(1);
    expect(h.repo.runs[0]?.record?.rejectedByReason).toEqual({
      duplicate: 1,
      public_suffix: 1,
      protected_value: 1,
      unsupported_type: 1,
      unsupported_hash: 1,
    });
    expect(h.repo.runs[0]?.record).toMatchObject({
      entriesTotal: 6,
      entriesAccepted: 1,
      entriesRejected: 5,
    });
  });

  it('marks a stale running run worker_lost and clears a manual request', async () => {
    const requested = new Date(T0.getTime() - 1000);
    const h = harness(sourceRow({ syncRequestedAt: requested }), { [URL]: list('a.ti-feed.test') });
    h.repo.runs.push({
      id: 100n,
      sourceId: 1n,
      trigger: 'schedule',
      status: 'running',
      startedAt: new Date(T0.getTime() - 2 * 3_600_000),
    });
    await h.runner.run(1n, 'manual');
    expect(h.repo.runs.find((r) => r.id === 100n)?.status).toBe('failed');
    expect(h.repo.sources.get('1')?.syncRequestedAt).toBeNull();
    expect(h.repo.runs.at(-1)?.trigger).toBe('manual');
  });
});

describe('SyncRunner credentials (TI11)', () => {
  const cipher = new ThreatIntelCredentialCipher({ key: KEY });
  const publicId = '0193b2c4-1111-7000-8000-000000000001';

  it('applies the decrypted credential as request headers', async () => {
    const { ciphertext } = cipher.encryptCredential(
      { kind: 'header', value: 'fixture-token-one' },
      { sourcePublicId: publicId, credentialVersion: 3 },
    );
    const h = harness(
      sourceRow({
        authKind: 'header',
        authHeaderName: 'X-Api-Key',
        credentialCiphertext: ciphertext,
        credentialVersion: 3,
      }),
      { [URL]: list('a.ti-feed.test') },
    );
    expect(await h.runner.run(1n, 'schedule')).toMatchObject({ status: 'succeeded' });
    expect(h.http.requests[0]?.headers?.['X-Api-Key']).toBe('fixture-token-one');
  });

  it('fails with credential_unavailable on a missing, foreign-AAD or undecryptable credential', async () => {
    const { ciphertext } = cipher.encryptCredential(
      { kind: 'bearer', value: 'fixture-token-one' },
      { sourcePublicId: publicId, credentialVersion: 1 },
    );
    for (const overrides of [
      { authKind: 'bearer' as const, credentialCiphertext: null },
      { authKind: 'bearer' as const, credentialCiphertext: ciphertext, credentialVersion: 2 },
      {
        authKind: 'header' as const,
        authHeaderName: 'X-Api-Key',
        credentialCiphertext: ciphertext,
        credentialVersion: 1,
      },
      {
        authKind: 'bearer' as const,
        credentialCiphertext: 'v1.k0000000.garbage',
        credentialVersion: 1,
      },
    ]) {
      const h = harness(sourceRow(overrides), { [URL]: list('a.ti-feed.test') });
      expect(await h.runner.run(1n, 'schedule')).toMatchObject({
        status: 'failed',
        errorCode: 'credential_unavailable',
      });
      expect(h.http.requests).toHaveLength(0);
    }
  });

  it('fails with config_invalid on a bad ti-source-config/1 document', async () => {
    const h = harness(sourceRow({ config: { indicatorType: 'nonsense' } }), {
      [URL]: list('a.ti-feed.test'),
    });
    expect(await h.runner.run(1n, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'config_invalid',
    });
  });
});
