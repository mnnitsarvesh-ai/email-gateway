import { LocalFeedProvider } from '@email-gateway/url-security';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  CachedIntelQuery,
  hashCacheKey,
  platformCacheKey,
  tenantCacheKey,
  type IntelLookupResult,
} from './cache';
import {
  intelThresholdsFromConfig,
  TI_CACHE_CONFIG_FIELDS,
  TI_GATE_CONFIG_FIELDS,
  validateThreatIntelGateConfig,
} from './consumer-config';
import { bumpGeneration, IntelGenerations, orgScopeKey } from './generations';
import {
  aggregateHashRows,
  InconsistentReadError,
  IntelRepository,
  type IntelHashRow,
} from './repository';
import { flushSightings, sightingHour, sightingKey, SightingsRecorder } from './sightings';
import { FakeRedis, FakeSql, sha256, type RecordedQuery } from './testing.test-support';

const NOW = new Date('2026-11-28T12:34:56.000Z');
const ORG = 42n;
const HMAC = 'h'.repeat(40);
const H1 = sha256('bad.ti-feed.test');
const H2 = sha256('other.ti-feed.test');

interface Row {
  id: bigint;
  organization_id: bigint | null;
  org_scope: bigint;
  source: string;
  source_id: bigint | null;
  indicator_type: string;
  value_sha256: string;
  severity: string;
  category: string | null;
  confidence: number;
  expires_at: Date | null;
  status: string;
}
const indicator = (extra: Partial<Row>): Row => ({
  id: 1n,
  organization_id: null,
  org_scope: 0n,
  source: 'analyst',
  source_id: null,
  indicator_type: 'domain',
  value_sha256: H1,
  severity: 'high',
  category: 'phishing',
  confidence: 100,
  expires_at: null,
  status: 'active',
  ...extra,
});
const source = (id: bigint, trust: string, enabled = 1, status = 'active') => ({
  id,
  trust,
  enabled,
  status,
});

/** A fake database serving indicator, hash, source and generation queries from tables. */
function database(tables: {
  indicators?: Row[];
  hashes?: Array<Record<string, unknown>>;
  sources?: Array<ReturnType<typeof source>>;
  generations?: Array<{ scope_key: string; generation: bigint }>;
  override?: (q: RecordedQuery) => unknown[] | Error | undefined;
}) {
  return new FakeSql((q) => {
    const custom = tables.override?.(q);
    if (custom !== undefined) return custom;
    if (q.sql.includes('FROM threat_indicators')) {
      const [kind, ...rest] = q.values as [string, ...unknown[]];
      return (tables.indicators ?? []).filter(
        (r) =>
          r.indicator_type === kind &&
          rest.includes(r.value_sha256) &&
          rest.includes(r.org_scope) &&
          r.status === 'active',
      );
    }
    if (q.sql.includes('FROM malware_signatures')) {
      return (tables.hashes ?? []).filter((r) => q.values.includes(r.sha256));
    }
    if (q.sql.includes('FROM threat_intel_sources')) {
      return (tables.sources ?? []).filter((s) => q.values.includes(s.id));
    }
    if (q.sql.includes('FROM threat_intel_generations')) {
      return (tables.generations ?? []).filter((g) => q.values.includes(g.scope_key));
    }
    return [];
  });
}

describe('IntelRepository (TI9)', () => {
  it('queries parameterized, scoped, active and unexpired rows in chunks of 500', async () => {
    const sql = database({});
    const hashes = Array.from({ length: 501 }, (_, i) => sha256(`v${i}`));
    await new IntelRepository(sql).indicatorRows('domain', hashes, ORG, NOW);
    const queries = sql.queries.filter((q) => q.sql.includes('FROM threat_indicators'));
    expect(queries).toHaveLength(2);
    expect(queries[0]!.sql).toContain("status = 'active'");
    expect(queries[0]!.sql).toContain('org_scope IN (?,?)');
    expect(queries[0]!.sql).toContain('(expires_at IS NULL OR expires_at > ?)');
    expect(queries[0]!.values.slice(-3)).toEqual([0n, ORG, NOW]);
    expect(queries[0]!.values).toHaveLength(1 + 500 + 2 + 1);
    await new IntelRepository(sql).indicatorRows('ip', [H1], null, NOW);
    expect(sql.queries.at(-1)!.sql).toContain('org_scope IN (?)');
    await expect(
      new IntelRepository(sql).indicatorRows('domain', ['nope'], null, NOW),
    ).rejects.toThrow(/invalid hash/);
  });

  it('maps kinds and trust: analyst, sandbox, feeds by their source, tenant, legacy', async () => {
    const sql = database({
      indicators: [
        indicator({ id: 1n }),
        indicator({ id: 2n, source: 'sandbox', confidence: 90 }),
        indicator({ id: 3n, source: 'feed:hi', source_id: 7n, confidence: 85 }),
        indicator({ id: 4n, source: 'feed:off', source_id: 8n }),
        indicator({ id: 5n, source: 'feed:del', source_id: 9n }),
        indicator({ id: 6n, source: 'feed:gone', source_id: 10n }),
        indicator({ id: 7n, source: 'feed:legacy' }),
        indicator({
          id: 8n,
          organization_id: ORG,
          org_scope: ORG,
          source: 'tenant',
          confidence: 10,
        }),
        indicator({ id: 9n, source: 'feed:auth', source_id: 11n }),
      ],
      sources: [
        source(7n, 'high'),
        source(8n, 'high', 0),
        source(9n, 'high', 1, 'deleting'),
        source(11n, 'authoritative'),
      ],
    });
    const rows = await new IntelRepository(sql).indicatorRows('domain', [H1], ORG, NOW);
    expect(rows.map((r) => [r.id, r.scope, r.sourceKind, r.trust])).toEqual([
      [1n, 'platform', 'analyst', 'authoritative'],
      [2n, 'platform', 'sandbox', 'high'],
      [3n, 'platform', 'feed', 'high'],
      [7n, 'platform', 'feed', 'low'],
      [8n, 'tenant', 'tenant', null],
      [9n, 'platform', 'feed', 'high'],
    ]);
    const sourceQuery = sql.queries.find((q) => q.sql.includes('FROM threat_intel_sources'))!;
    expect(sourceQuery.sql).toMatch(
      /^SELECT id, trust, enabled, status FROM threat_intel_sources WHERE id IN/,
    );
  });

  it('echo-checks every row (kind, hash, scope, status, expiry) → InconsistentReadError', async () => {
    const bad: Array<Partial<Row>> = [
      { indicator_type: 'url' },
      { value_sha256: H2 },
      { org_scope: 99n, organization_id: 99n },
      { org_scope: 0n, organization_id: ORG },
      { status: 'suppressed' },
      { expires_at: new Date(NOW.getTime() - 1) },
    ];
    for (const extra of bad) {
      const sql = database({
        override: (q) =>
          q.sql.includes('FROM threat_indicators') ? [indicator(extra)] : undefined,
      });
      await expect(
        new IntelRepository(sql).indicatorRows('domain', [H1], ORG, NOW),
        Object.keys(extra).join(','),
      ).rejects.toBeInstanceOf(InconsistentReadError);
    }
    const wrongSource = database({
      indicators: [indicator({ source_id: 7n })],
      override: (q) => (q.sql.includes('threat_intel_sources') ? [source(8n, 'high')] : undefined),
    });
    await expect(
      new IntelRepository(wrongSource).indicatorRows('domain', [H1], null, NOW),
    ).rejects.toBeInstanceOf(InconsistentReadError);
  });

  it('memoizes the source query per platform generation', async () => {
    const sql = database({
      indicators: [indicator({ source_id: 7n })],
      sources: [source(7n, 'medium')],
    });
    const repository = new IntelRepository(sql);
    const count = () => sql.queries.filter((q) => q.sql.includes('threat_intel_sources')).length;
    await repository.indicatorRows('domain', [H1], null, NOW, { platformGeneration: 5n });
    await repository.indicatorRows('domain', [H1], null, NOW, { platformGeneration: 5n });
    expect(count()).toBe(1);
    await repository.indicatorRows('domain', [H1], null, NOW, { platformGeneration: 6n });
    expect(count()).toBe(2);
    await repository.indicatorRows('domain', [H1], null, NOW);
    expect(count()).toBe(3);
  });

  it('reads hash rows and aggregates them with the gate (TI7)', async () => {
    const hash = sha256('generated-sample-6');
    const sql = database({
      hashes: [
        {
          id: 1n,
          sha256: hash,
          source: 'feed:lo',
          source_id: 3n,
          severity: 'critical',
          confidence: 100,
          family: 'x',
          expires_at: null,
          status: 'active',
        },
        {
          id: 2n,
          sha256: hash,
          source: 'sandbox',
          source_id: null,
          severity: 'high',
          confidence: 90,
          family: 'y',
          expires_at: null,
          status: 'active',
        },
      ],
      sources: [source(3n, 'low')],
    });
    const rows = await new IntelRepository(sql).hashRows([hash], NOW);
    expect(rows.map((r) => [r.id, r.sourceKind, r.trust])).toEqual([
      [1n, 'feed', 'low'],
      [2n, 'sandbox', 'high'],
    ]);
    const aggregate = aggregateHashRows(rows).get(hash)!;
    expect(aggregate).toMatchObject({
      gate: 'malicious',
      confidence: 90,
      family: 'y',
      sourceKind: 'sandbox',
      sources: 2,
    });
    const onlyLow = aggregateHashRows(rows.filter((r) => r.id === 1n)).get(hash)!;
    expect(onlyLow).toMatchObject({ gate: 'suspicious', confidence: 50 });
    const bad = database({
      override: (q) =>
        q.sql.includes('malware_signatures')
          ? [
              {
                ...rows[0],
                sha256: H2,
                status: 'active',
                source: 'x',
                source_id: null,
                expires_at: null,
              },
            ]
          : undefined,
    });
    await expect(new IntelRepository(bad).hashRows([hash], NOW)).rejects.toBeInstanceOf(
      InconsistentReadError,
    );
  });
});

describe('IntelGenerations and bumpGeneration', () => {
  it('reads platform and tenant generations with an in-process memo', async () => {
    let clock = 0;
    const sql = database({
      generations: [
        { scope_key: 'platform', generation: 3n },
        { scope_key: 'org:42', generation: 9n },
      ],
    });
    const generations = new IntelGenerations(sql, { memoMs: 1000, now: () => clock });
    expect(await generations.get(ORG)).toEqual({ platform: 3n, tenant: 9n });
    expect(await generations.get(7n)).toEqual({ platform: 3n, tenant: null });
    const reads = sql.queries.length;
    clock = 500;
    await generations.get(ORG);
    expect(sql.queries.length).toBe(reads);
    clock = 1500;
    await generations.get(ORG);
    expect(sql.queries.length).toBe(reads + 1);
    generations.invalidate();
    await generations.get(null);
    expect(sql.queries.length).toBe(reads + 2);
    expect(() => new IntelGenerations(sql, { memoMs: -1 })).toThrow();
  });

  it('bumps inside the writer transaction with an upsert', async () => {
    const sql = new FakeSql();
    await bumpGeneration(sql, 'platform');
    await bumpGeneration(sql, orgScopeKey(ORG));
    expect(sql.executes[0]!.sql).toContain('ON DUPLICATE KEY UPDATE generation = generation + 1');
    expect(sql.executes.map((e) => e.values)).toEqual([
      ['platform', null],
      ['org:42', 42n],
    ]);
    await expect(bumpGeneration(sql, 'org:abc')).rejects.toThrow();
    expect(() => orgScopeKey(0n)).toThrow();
  });
});

describe('CachedIntelQuery (TI9)', () => {
  const tables = {
    indicators: [
      indicator({ id: 1n, value_sha256: H1, expires_at: new Date(NOW.getTime() + 120_000) }),
      indicator({
        id: 2n,
        value_sha256: H1,
        organization_id: ORG,
        org_scope: ORG,
        source: 'tenant',
      }),
    ],
    generations: [
      { scope_key: 'platform', generation: 3n },
      { scope_key: 'org:42', generation: 9n },
    ],
  };
  const setup = (
    extra: {
      redis?: FakeRedis | null;
      enabled?: boolean;
      tables?: Parameters<typeof database>[0];
    } = {},
  ) => {
    const sql = database(extra.tables ?? tables);
    const redis = extra.redis === undefined ? new FakeRedis() : extra.redis;
    const results: Array<[IntelLookupResult, number]> = [];
    const sightingsRedis = new FakeRedis();
    const query = new CachedIntelQuery({
      repository: new IntelRepository(sql),
      generations: new IntelGenerations(sql, { memoMs: 0 }),
      redis,
      hmacKey: HMAC,
      enabled: extra.enabled ?? true,
      positiveTtlSeconds: 300,
      negativeTtlSeconds: 60,
      timeoutMs: 50,
      now: () => NOW,
      sightings: new SightingsRecorder({ redis: sightingsRedis, enabled: true, now: () => NOW }),
      onLookup: (r, n) => results.push([r, n]),
    });
    const indicatorQueries = () =>
      sql.queries.filter((q) => q.sql.includes('FROM threat_indicators')).length;
    return { sql, redis, query, results, indicatorQueries, sightingsRedis };
  };

  it('misses, stores sealed entries under generation keys with capped TTLs, then hits', async () => {
    const { redis, query, results, indicatorQueries } = setup();
    const rows = await query.indicatorRows('domain', [H1, H2], ORG);
    expect(rows.map((r) => [r.id, r.scope])).toEqual([
      [1n, 'platform'],
      [2n, 'tenant'],
    ]);
    await new Promise((r) => setTimeout(r, 5));
    const r = redis!;
    expect([...r.store.keys()].sort()).toEqual(
      [
        platformCacheKey(3n, 'domain', H1),
        platformCacheKey(3n, 'domain', H2),
        tenantCacheKey(ORG, 9n, 'domain', H1),
        tenantCacheKey(ORG, 9n, 'domain', H2),
      ].sort(),
    );
    expect(platformCacheKey(3n, 'domain', H1)).toBe(`eg:ti:v1:p:3:domain:${H1}`);
    expect(tenantCacheKey(ORG, 9n, 'domain', H1)).toBe(`eg:ti:v1:o42:9:domain:${H1}`);
    expect(hashCacheKey(3n, H1)).toBe(`eg:ti:v1:h:3:${H1}`);
    expect(r.store.get(platformCacheKey(3n, 'domain', H1))!.ttl).toBe(120);
    expect(r.store.get(platformCacheKey(3n, 'domain', H2))!.ttl).toBe(60);
    expect(r.store.get(tenantCacheKey(ORG, 9n, 'domain', H1))!.ttl).toBe(300);
    expect(r.store.get(platformCacheKey(3n, 'domain', H1))!.value).toMatch(/^[0-9a-f]{64}\.\{/);
    const before = indicatorQueries();
    const again = await query.indicatorRows('domain', [H1, H2], ORG);
    expect(again.map((x) => x.id)).toEqual([1n, 2n]);
    expect(indicatorQueries()).toBe(before);
    expect(results).toEqual([
      ['miss', 4],
      ['hit', 4],
    ]);
  });

  it('isolates tenants: another organization never reads the first one’s entries', async () => {
    const { query } = setup({
      tables: {
        ...tables,
        generations: [...tables.generations, { scope_key: 'org:43', generation: 9n }],
      },
    });
    await query.indicatorRows('domain', [H1], ORG);
    const other = await query.indicatorRows('domain', [H1], 43n);
    expect(other.map((r) => r.scope)).toEqual(['platform']);
    const platformOnly = await query.indicatorRows('domain', [H1], null);
    expect(platformOnly.map((r) => r.id)).toEqual([1n]);
  });

  it('skips the tenant query for an organization without a generation row', async () => {
    const { sql, query } = setup();
    await query.indicatorRows('domain', [H1], 7n);
    const q = sql.queries.find((x) => x.sql.includes('FROM threat_indicators'))!;
    expect(q.sql).toContain('org_scope IN (?)');
  });

  it('a forged, moved or malformed entry falls back to MySQL and is overwritten', async () => {
    const { redis, query, results, indicatorQueries } = setup();
    const key = platformCacheKey(3n, 'domain', H1);
    const forged = { kind: 'domain', sha: H1, rows: [] };
    redis!.store.set(key, { value: `${'0'.repeat(64)}.${JSON.stringify(forged)}`, ttl: 60 });
    const moved = query.seal(platformCacheKey(3n, 'domain', H2), forged);
    redis!.store.set(platformCacheKey(3n, 'domain', H2), { value: moved, ttl: 60 });
    const rows = await query.indicatorRows('domain', [H1, H2], null);
    expect(rows.map((r) => r.id)).toEqual([1n]);
    expect(indicatorQueries()).toBe(1);
    expect(results).toContainEqual(['bypass', 2]);
    // A correctly sealed entry with rows of another scope is rejected too.
    const crossScope = query.seal(key, {
      kind: 'domain',
      sha: H1,
      rows: [
        {
          id: '2',
          scope: 'tenant',
          severity: 'high',
          category: null,
          confidence: 100,
          trust: null,
          sourceKind: 'tenant',
          sourceId: null,
          expiresAt: null,
        },
      ],
    });
    expect(query.open(key, crossScope, z.unknown())).not.toBeNull();
    redis!.store.set(key, { value: crossScope, ttl: 60 });
    const again = await query.indicatorRows('domain', [H1], null);
    expect(again.map((r) => r.scope)).toEqual(['platform']);
  });

  it('Redis errors and timeouts fall back to MySQL; disabled cache always queries MySQL', async () => {
    const failing = new FakeRedis();
    failing.failing = true;
    const a = setup({ redis: failing });
    expect((await a.query.indicatorRows('domain', [H1], null)).map((r) => r.id)).toEqual([1n]);
    expect(a.results[0]).toEqual(['bypass', 1]);
    const hanging = new FakeRedis();
    hanging.hanging = true;
    const b = setup({ redis: hanging });
    expect((await b.query.indicatorRows('domain', [H1], null)).map((r) => r.id)).toEqual([1n]);
    const c = setup({ enabled: false });
    await c.query.indicatorRows('domain', [H1], null);
    await c.query.indicatorRows('domain', [H1], null);
    expect(c.indicatorQueries()).toBe(2);
    expect(c.redis!.calls).toEqual([]);
    const d = setup({ redis: null });
    expect((await d.query.indicatorRows('domain', [H1], null)).map((r) => r.id)).toEqual([1n]);
  });

  it('a MySQL failure propagates (→ provider error, never clear) and is counted', async () => {
    const { query, results } = setup({
      tables: {
        ...tables,
        override: (q) =>
          q.sql.includes('FROM threat_indicators') ? new Error('db down') : undefined,
      },
    });
    await expect(query.indicatorRows('domain', [H1], null)).rejects.toThrow('db down');
    expect(results.at(-1)).toEqual(['error', 1]);
    const provider = new LocalFeedProvider(query.feedQuery());
    const [answer] = await provider.lookup(
      [{ kind: 'domain', value: 'bad.ti-feed.test' }],
      new AbortController().signal,
      { organizationId: null },
    );
    expect(answer).toMatchObject({ status: 'error', detail: 'query_failed' });
  });

  it('feeds local_feed/2 end to end: tenant beats platform on a tie, platform only without org', async () => {
    const { query } = setup();
    const provider = new LocalFeedProvider(query.feedQuery());
    const signal = new AbortController().signal;
    const [tenant] = await provider.lookup(
      [{ kind: 'domain', value: 'bad.ti-feed.test' }],
      signal,
      { organizationId: ORG },
    );
    expect(tenant).toMatchObject({
      status: 'listed',
      scope: 'tenant',
      gate: 'malicious',
      detail: 'tenant',
    });
    const [platform] = await provider.lookup(
      [{ kind: 'domain', value: 'sub.bad.ti-feed.test' }],
      signal,
      { organizationId: null },
    );
    expect(platform).toMatchObject({
      status: 'listed',
      scope: 'platform',
      gate: 'malicious',
      trust: 'authoritative',
    });
  });

  it('caches hash rows under the platform generation and records sightings', async () => {
    const hash = sha256('generated-sample-7');
    const { query, redis, sql, sightingsRedis } = setup({
      tables: {
        ...tables,
        hashes: [
          {
            id: 5n,
            sha256: hash,
            source: 'analyst',
            source_id: null,
            severity: 'high',
            confidence: 100,
            family: null,
            expires_at: null,
            status: 'active',
          },
        ],
      },
    });
    const rows: IntelHashRow[] = await query.hashRows([hash, hash]);
    expect(rows.map((r) => r.id)).toEqual([5n]);
    await new Promise((r) => setTimeout(r, 5));
    expect(redis!.store.has(hashCacheKey(3n, hash))).toBe(true);
    await query.hashRows([hash]);
    expect(sql.queries.filter((q) => q.sql.includes('malware_signatures'))).toHaveLength(1);
    const bucket = sightingsRedis.hashes.get(sightingKey('malware_signatures', sightingHour(NOW)));
    expect(bucket?.get('5')).toBe(2);
    expect(await query.hashRows([])).toEqual([]);
  });

  it('validates its options', () => {
    const base = {
      repository: new IntelRepository(new FakeSql()),
      generations: new IntelGenerations(new FakeSql(), { memoMs: 0 }),
      redis: null,
      enabled: true,
    };
    expect(
      () =>
        new CachedIntelQuery({
          ...base,
          hmacKey: 'short',
          positiveTtlSeconds: 300,
          negativeTtlSeconds: 60,
        }),
    ).toThrow(/TI_CACHE_HMAC_KEY/);
    expect(
      () =>
        new CachedIntelQuery({
          ...base,
          hmacKey: HMAC,
          positiveTtlSeconds: 3601,
          negativeTtlSeconds: 60,
        }),
    ).toThrow();
    expect(
      () =>
        new CachedIntelQuery({
          ...base,
          hmacKey: HMAC,
          positiveTtlSeconds: 300,
          negativeTtlSeconds: 601,
        }),
    ).toThrow();
  });
});

describe('sightings (TI12)', () => {
  it('records hits in hourly buckets with a 3-day TTL, best effort', async () => {
    const redis = new FakeRedis();
    const recorder = new SightingsRecorder({ redis, enabled: true, now: () => NOW });
    await recorder.record('threat_indicators', [1n, 2n, 2n]);
    await recorder.record('threat_indicators', [1n]);
    const key = sightingKey('threat_indicators', '2026112812');
    expect(key).toBe('eg:ti:hits:threat_indicators:2026112812');
    expect([...redis.hashes.get(key)!]).toEqual([
      ['1', 2],
      ['2', 1],
    ]);
    expect(redis.expires.get(key)).toBe(259_200);
    redis.failing = true;
    const outcomes: string[] = [];
    await new SightingsRecorder({ redis, enabled: true, onResult: (r) => outcomes.push(r) }).record(
      'threat_indicators',
      [1n],
    );
    expect(outcomes).toEqual(['error']);
    const off = new FakeRedis();
    await new SightingsRecorder({ redis: off, enabled: false }).record('threat_indicators', [1n]);
    expect(off.calls).toEqual([]);
  });

  it('flushes closed and current buckets (and a crashed flush) into hit_count / last_hit_at', async () => {
    const redis = new FakeRedis();
    const recorder = (at: Date) => new SightingsRecorder({ redis, enabled: true, now: () => at });
    await recorder(new Date('2026-11-28T10:15:00Z')).record('threat_indicators', [1n, 2n]);
    await recorder(new Date('2026-11-28T10:45:00Z')).record('threat_indicators', [1n]);
    await recorder(NOW).record('malware_signatures', [5n]);
    redis.hashes.set(
      'eg:ti:hits:threat_indicators:2026112809:flushing',
      new Map([
        ['3', 4],
        ['bad', 1],
      ]),
    );
    const sql = new FakeSql();
    const result = await flushSightings({ redis, sql, now: NOW });
    expect(result).toEqual({ buckets: 3, rows: 4, increments: 8 });
    const statements = sql.executes.map((e) => [e.sql.match(/UPDATE (\w+)/)?.[1], e.values]);
    expect(statements).toEqual([
      [
        'threat_indicators',
        [4, new Date('2026-11-28T09:59:59.999Z'), new Date('2026-11-28T09:59:59.999Z'), 3n],
      ],
      [
        'threat_indicators',
        [2, new Date('2026-11-28T10:59:59.999Z'), new Date('2026-11-28T10:59:59.999Z'), 1n],
      ],
      [
        'threat_indicators',
        [1, new Date('2026-11-28T10:59:59.999Z'), new Date('2026-11-28T10:59:59.999Z'), 2n],
      ],
      ['malware_signatures', [1, NOW, NOW, 5n]],
    ]);
    expect(sql.executes[0]!.sql).toContain('last_hit_at = GREATEST(COALESCE(last_hit_at, ?), ?)');
    expect(redis.hashes.size).toBe(0);
    expect((await flushSightings({ redis, sql, now: NOW })).buckets).toBe(0);
  });
});

describe('consumer config fragments (TI18)', () => {
  const schema = z
    .object({ ...TI_GATE_CONFIG_FIELDS, ...TI_CACHE_CONFIG_FIELDS })
    .superRefine(validateThreatIntelGateConfig);

  it('applies the defaults and bounds of the design', () => {
    const parsed = schema.parse({ TI_CACHE_HMAC_KEY: HMAC });
    expect(parsed).toEqual({
      TI_MALICIOUS_MIN_CONFIDENCE: 80,
      TI_SUSPICIOUS_MIN_CONFIDENCE: 40,
      TI_CACHE_ENABLED: true,
      TI_CACHE_HMAC_KEY: HMAC,
      TI_CACHE_POSITIVE_TTL_SECONDS: 300,
      TI_CACHE_NEGATIVE_TTL_SECONDS: 60,
      TI_GENERATION_MEMO_MS: 1000,
      TI_SIGHTINGS_ENABLED: true,
    });
    expect(intelThresholdsFromConfig(parsed)).toEqual({ maliciousMin: 80, suspiciousMin: 40 });
    expect(
      schema.parse({
        TI_CACHE_HMAC_KEY: HMAC,
        TI_CACHE_ENABLED: 'false',
        TI_MALICIOUS_MIN_CONFIDENCE: '90',
      }),
    ).toMatchObject({
      TI_CACHE_ENABLED: false,
      TI_MALICIOUS_MIN_CONFIDENCE: 90,
    });
    for (const bad of [
      {},
      { TI_CACHE_HMAC_KEY: 'short' },
      { TI_CACHE_HMAC_KEY: HMAC, TI_MALICIOUS_MIN_CONFIDENCE: '49' },
      {
        TI_CACHE_HMAC_KEY: HMAC,
        TI_MALICIOUS_MIN_CONFIDENCE: '60',
        TI_SUSPICIOUS_MIN_CONFIDENCE: '61',
      },
      { TI_CACHE_HMAC_KEY: HMAC, TI_CACHE_POSITIVE_TTL_SECONDS: '3601' },
      { TI_CACHE_HMAC_KEY: HMAC, TI_CACHE_NEGATIVE_TTL_SECONDS: '0' },
      { TI_CACHE_HMAC_KEY: HMAC, TI_CACHE_ENABLED: 'yes' },
    ]) {
      const result = schema.safeParse(bad);
      expect(result.success, JSON.stringify(bad)).toBe(false);
      if (!result.success) expect(JSON.stringify(result.error.issues)).not.toContain(HMAC);
    }
  });
});
