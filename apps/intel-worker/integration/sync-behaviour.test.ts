import { Prisma } from '@email-gateway/database';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { IntelComponents } from '../src/components';
import { SyncRunner } from '../src/sync/sync-runner';
import type { IntelSql } from '../src/sync/sql-repository';
import {
  activeValues,
  cleanup,
  createSource,
  fixtureUrl,
  indicators,
  json,
  runs,
  sourceRow,
  startHarness,
  type Harness,
} from './support/harness';

/**
 * Sync behaviour against the real writer and the in-process fixture (step ATP-1 §10.3): the
 * mass-removal guard, limits, failures (no removals, no cursor advance), idempotent replay and
 * concurrent writers, cancellation, credentials (sent, never logged, never recorded as values,
 * dropped across origins) and the SSRF guard on redirects.
 */

let h: Harness;
let components: IntelComponents;
const list = (n: number, prefix = 'host') =>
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

beforeAll(async () => {
  h = await startHarness();
  await cleanup(h);
  ({ components } = await h.components());
});
afterAll(async () => {
  await cleanup(h);
  await h.close();
});
beforeEach(() => h.fixture.reset());
afterEach(async () => cleanup(h));

describe('removal guard and limits', () => {
  it('skips removals above TI_MAX_REMOVAL_PERCENT and ends partial with removal_guard', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(10) });
    await components.runner.run(source.id, 'schedule');
    h.fixture.applyScenario({ entries: list(4) });
    const run = await components.runner.run(source.id, 'schedule');
    expect(run).toMatchObject({
      status: 'partial',
      warnings: ['removal_guard'],
      counts: { removed: 0 },
    });
    expect(await activeValues(h, source)).toHaveLength(10);
    expect(json((await runs(h, source)).at(-1)?.warnings)).toEqual(['removal_guard']);
    // Within the limit (5 of 10) the next run removes.
    h.fixture.applyScenario({ entries: list(5) });
    const ok = await components.runner.run(source.id, 'schedule');
    expect(ok).toMatchObject({ status: 'succeeded', counts: { removed: 5 } });
  });

  it('ends partial on the entry limit (rows stay, no removals)', async () => {
    const { components: limited } = await h.components({ TI_MAX_INDICATORS_PER_SOURCE: '3' });
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(6) });
    const run = await limited.runner.run(source.id, 'schedule');
    expect(run).toMatchObject({
      status: 'partial',
      warnings: ['entry_limit'],
      counts: { inserted: 3, removed: 0 },
    });
    expect(json((await sourceRow(h, source))?.sync_cursor)).toBeNull();
  });

  it('ends partial on the byte limit of a streamed list (oversized response)', async () => {
    const { components: limited } = await h.components({
      TI_MAX_FEED_BYTES: '1048576',
      TI_MAX_JSON_BYTES: '65536',
    });
    const source = await plainSource();
    h.fixture.applyScenario({
      entries: list(3),
      failure: 'oversized',
      oversizeBytes: 2 * 1024 * 1024,
    });
    const run = await limited.runner.run(source.id, 'schedule');
    expect(run).toMatchObject({ status: 'partial', counts: { inserted: 3, removed: 0 } });
    expect(run?.warnings).toContain('byte_limit');
  });

  it('fails a gzip bomb as too_large (decoded-bytes cap)', async () => {
    const { components: limited } = await h.components({
      TI_MAX_FEED_BYTES: '1048576',
      TI_MAX_JSON_BYTES: '65536',
    });
    const source = await createSource(h, {
      format: 'json',
      url: fixtureUrl('/json/items?page=1'),
      config: { itemsPointer: '/items', ndjson: false, fields: { value: '/value' } },
    });
    h.fixture.applyScenario({ failure: 'gzip_bomb', bombBytes: 8 * 1024 * 1024 });
    expect(await limited.runner.run(source.id, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'too_large',
    });
  });
});

describe('failures', () => {
  it('a failed run writes no removals, keeps the cursor and backs off', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(4) });
    await components.runner.run(source.id, 'schedule');
    const cursor = json((await sourceRow(h, source))?.sync_cursor);
    h.fixture.applyScenario({ entries: list(1), failure: '500' });
    const run = await components.runner.run(source.id, 'schedule');
    expect(run).toMatchObject({
      status: 'failed',
      errorCode: 'http_status',
      counts: { removed: 0 },
    });
    expect(await activeValues(h, source)).toHaveLength(4);
    const row = await sourceRow(h, source);
    expect(json(row?.sync_cursor)).toEqual(cursor);
    expect(row).toMatchObject({ consecutive_failures: 1, last_error_code: 'http_status' });
    expect(row?.last_failure_at).not.toBeNull();
    const delay = (row?.next_run_at?.getTime() ?? 0) - Date.now();
    expect(delay).toBeGreaterThan(4 * 60_000);
    expect(delay).toBeLessThanOrEqual(5 * 60_000);
    expect((await runs(h, source)).at(-1)).toMatchObject({
      status: 'failed',
      error_code: 'http_status',
      http_status: 500,
    });
  });

  it('maps malformed JSON to parse_error, a truncated body to a failure and slow answers to timeout', async () => {
    const jsonSource = await createSource(h, {
      format: 'json',
      url: fixtureUrl('/json/items?page=1'),
      config: { itemsPointer: '/items', ndjson: false, fields: { value: '/value' } },
    });
    h.fixture.applyScenario({ failure: 'malformed' });
    expect(await components.runner.run(jsonSource.id, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'parse_error',
    });
    h.fixture.applyScenario({ failure: 'truncated' });
    const truncated = await components.runner.run(jsonSource.id, 'schedule');
    expect(truncated?.status).toBe('failed');
    expect(['connection_error', 'parse_error', 'timeout']).toContain(truncated?.errorCode);
    const { components: impatient } = await h.components({
      TI_FETCH_TIMEOUT_MS: '5000',
      TI_FETCH_CONNECT_TIMEOUT_MS: '1000',
    });
    h.fixture.applyScenario({ failure: 'slow', slowMs: 8000 });
    expect(await impatient.runner.run(jsonSource.id, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'timeout',
    });
  });

  it('blocks a redirect to an internal address (SSRF guard)', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ failure: 'redirect_internal' });
    expect(await components.runner.run(source.id, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'blocked',
    });
    expect(h.fixture.requests.every((r) => r.host.startsWith('feeds.ti-feed.test'))).toBe(true);
  });
});

describe('idempotency', () => {
  it('a replayed run converges and two concurrent writers create no duplicates', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(25) });
    const { components: other } = await h.components();
    // Two runners on the same source at once (as two leaders after a lost lock).
    const [a, b] = await Promise.all([
      components.runner.run(source.id, 'schedule'),
      other.runner.run(source.id, 'schedule'),
    ]);
    expect(a?.status).toBe('succeeded');
    expect(b?.status).toBe('succeeded');
    const rows = await indicators(h, source);
    expect(rows).toHaveLength(25);
    expect(new Set(rows.map((r) => r.value)).size).toBe(25);
    const replay = await components.runner.run(source.id, 'schedule');
    expect(replay?.counts).toMatchObject({ inserted: 0, updated: 0, removed: 0 });
    expect(await indicators(h, source)).toHaveLength(25);
  });
});

describe('cancellation', () => {
  it('ends cancelled when the source is disabled between batches', async () => {
    const source = await plainSource();
    h.fixture.applyScenario({ entries: list(2500) });
    const repo = components.repo;
    let disabled = false;
    const flipping = new Proxy(repo, {
      get(target, prop, receiver) {
        if (prop === 'sourceState') {
          return async (id: bigint) => {
            if (!disabled) {
              disabled = true;
              await h.admin.$executeRaw(
                Prisma.sql`UPDATE threat_intel_sources SET enabled = 0 WHERE id = ${source.id}`,
              );
            }
            return target.sourceState(id);
          };
        }
        const value = Reflect.get(target, prop, receiver) as unknown;
        return typeof value === 'function'
          ? (value as (...args: unknown[]) => unknown).bind(target)
          : value;
      },
    });
    const runner = new SyncRunner<IntelSql>({
      repo: flipping,
      cipher: h.cipher,
      http: (components.runner as unknown as { deps: { http: never } }).deps.http,
      metrics: (components.runner as unknown as { deps: { metrics: never } }).deps.metrics,
      logger: h.logger,
      config: {
        staleMinutes: 60,
        maxRemovalPercent: 50,
        protectedDomains: [],
        thresholds: { maliciousMin: 80, suspiciousMin: 40 },
        limits: {
          maxBytes: 67_108_864,
          maxJsonBytes: 16_777_216,
          maxEntries: 500_000,
          maxPages: 200,
          maxLineBytes: 4096,
          maxMispEvents: 500,
          batchSize: 1000,
        },
      },
    });
    const run = await runner.run(source.id, 'schedule');
    expect(run?.status).toBe('cancelled');
    expect((await indicators(h, source)).length).toBeLessThan(2500);
    expect((await runs(h, source)).at(-1)?.status).toBe('cancelled');
  });
});

describe('credentials (TI11)', () => {
  it('sends the decrypted header, never logs it and the fixture records header names only', async () => {
    h.logs.lines.length = 0;
    const source = await plainSource({
      authKind: 'header',
      authHeaderName: 'X-Api-Key',
      credential: { kind: 'header', value: 'fixture-token-one' },
    });
    h.fixture.applyScenario({
      entries: list(2),
      auth: { header: 'X-Api-Key', value: 'fixture-token-one' },
    });
    expect(await components.runner.run(source.id, 'schedule')).toMatchObject({
      status: 'succeeded',
    });
    const request = h.fixture.requests.at(-1);
    expect(request?.headerNames).toContain('x-api-key');
    expect(JSON.stringify(h.fixture.requests)).not.toContain('fixture-token-one');
    expect(h.logs.text).toContain('ti sync finished');
    expect(h.logs.text).not.toContain('fixture-token-one');
    // A wrong credential is an auth error.
    const wrong = await plainSource({ credential: { kind: 'bearer', value: 'fixture-token-two' } });
    expect(await components.runner.run(wrong.id, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'auth_error',
    });
    expect(h.logs.text).not.toContain('fixture-token-two');
  });

  it('drops the credential on a cross-origin redirect', async () => {
    const source = await plainSource({
      authKind: 'header',
      authHeaderName: 'X-Api-Key',
      credential: { kind: 'header', value: 'fixture-token-one' },
    });
    h.fixture.applyScenario({
      entries: list(2),
      auth: { header: 'X-Api-Key', value: 'fixture-token-one' },
      failure: 'redirect_cross_origin',
    });
    const run = await components.runner.run(source.id, 'schedule');
    // The redirect is checked by the fixture's own auth before the failure mode: the first hop
    // carries the header, the mirror hop must not.
    expect(run).toMatchObject({ status: 'failed', errorCode: 'auth_error' });
    const [first, mirror] = h.fixture.requests;
    expect(first?.host).toContain('feeds.ti-feed.test');
    expect(first?.headerNames).toContain('x-api-key');
    expect(mirror?.host).toContain('mirror.ti-feed.test');
    expect(mirror?.headerNames).not.toContain('x-api-key');
  });

  it('fails with credential_unavailable when the ciphertext belongs to another version', async () => {
    const source = await plainSource({
      credential: { kind: 'bearer', value: 'fixture-token-one' },
    });
    await h.admin.$executeRaw(
      Prisma.sql`UPDATE threat_intel_sources SET credential_version = 7 WHERE id = ${source.id}`,
    );
    expect(await components.runner.run(source.id, 'schedule')).toMatchObject({
      status: 'failed',
      errorCode: 'credential_unavailable',
    });
    expect(h.fixture.requests).toHaveLength(0);
  });
});
