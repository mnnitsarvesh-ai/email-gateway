import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import type { Prisma } from '@email-gateway/database';
import {
  cidrCandidates,
  type IntelFeedQuery,
  type IntelFeedRow,
  ReputationService,
  type ProviderAnswer,
  type ReputationItem,
  type ReputationLookup,
  type ReputationProvider,
} from '@email-gateway/url-security';
import {
  atoIntelFeedQuery,
  type AtoIntelRedis,
  AtoReputation,
  createAtoReputation,
  toAtoIpReputation,
} from './reputation';

const signal = new AbortController().signal;

function provider(
  id: string,
  answer: (item: ReputationItem) => Partial<ProviderAnswer>,
): ReputationProvider & { seen: string[] } {
  const p = {
    id,
    version: `${id}/1`,
    kinds: ['ip'] as const,
    cacheable: false,
    seen: [] as string[],
    lookup(items: readonly ReputationItem[]): Promise<ProviderAnswer[]> {
      p.seen.push(...items.map((i) => `${i.kind}:${i.value}`));
      return Promise.resolve(
        items.map((i) => ({
          kind: i.kind,
          value: i.value,
          status: 'clear' as const,
          category: null,
          severity: null,
          detail: null,
          ...answer(i),
        })),
      );
    },
  };
  return p;
}

const service = (...providers: ReputationProvider[]) =>
  new ReputationService(providers, { timeoutMs: 500, breakerThreshold: 3, breakerResetMs: 1000 });

const lookup = (p: Partial<ReputationLookup>): ReputationLookup => ({
  kind: 'ip',
  value: '192.0.2.1',
  status: 'clear',
  category: null,
  severity: null,
  detail: null,
  provider: 'local_feed',
  version: 'v',
  cache: 'none',
  ...p,
});

describe('toAtoIpReputation (D7 normalized result)', () => {
  it('listed → the most severe listed answer; a legacy answer without a gate has no confidence', () => {
    expect(
      toAtoIpReputation([
        lookup({ status: 'listed', severity: 'medium', category: 'spam' }),
        lookup({ status: 'listed', severity: 'critical', category: 'c2', provider: 'other' }),
      ]),
    ).toEqual({
      status: 'listed',
      severity: 'critical',
      category: 'c2',
      confidence: null,
      providers: ['local_feed', 'other'],
    });
  });

  it('step ATP-1 TI5: the gate decides — malicious → high, suspicious → medium, informational → clear (low)', () => {
    expect(
      toAtoIpReputation([
        lookup({ status: 'listed', severity: 'critical', gate: 'suspicious', confidence: 70 }),
        lookup({ status: 'listed', severity: 'high', gate: 'malicious', confidence: 90 }),
      ]),
    ).toMatchObject({ status: 'listed', severity: 'high', confidence: 'high' });
    expect(
      toAtoIpReputation([
        lookup({ status: 'listed', severity: 'critical', gate: 'suspicious', confidence: 50 }),
      ]),
    ).toMatchObject({ status: 'listed', severity: 'critical', confidence: 'medium' });
    expect(
      toAtoIpReputation([
        lookup({ status: 'listed', severity: 'critical', gate: 'informational', confidence: 20 }),
      ]),
    ).toEqual({
      status: 'clear',
      severity: null,
      category: null,
      confidence: 'low',
      providers: ['local_feed'],
    });
    // An error with only an informational answer stays an error (never clear).
    expect(
      toAtoIpReputation([
        lookup({ status: 'listed', gate: 'informational', confidence: 10 }),
        lookup({ status: 'error', provider: 'other' }),
      ]).status,
    ).toBe('error');
  });

  it('errors are error (never clear), no answer is error, all clear is clear', () => {
    expect(toAtoIpReputation([lookup({}), lookup({ status: 'error' })]).status).toBe('error');
    expect(toAtoIpReputation([]).status).toBe('error');
    expect(toAtoIpReputation([lookup({})])).toMatchObject({ status: 'clear', severity: null });
  });
});

describe('AtoReputation.lookupIps (the single ReputationService adapter)', () => {
  it('sends ip items through ReputationService and separates the feed from DNSBL (T1 vs T2)', async () => {
    const feed = provider('local_feed', (i) =>
      i.value === '192.0.2.66' ? { status: 'listed', severity: 'high', category: 'other' } : {},
    );
    const dnsbl = provider('dnsbl', (i) =>
      i.value === '192.0.2.77' ? { status: 'listed', category: 'other' } : {},
    );
    const rep = new AtoReputation(service(feed, dnsbl), null, 1);
    const out = await rep.lookupIps(1n, ['192.0.2.66', '192.0.2.77', '192.0.2.66'], signal);
    expect(feed.seen).toEqual(['ip:192.0.2.66', 'ip:192.0.2.77']);
    expect(out.get('192.0.2.66')).toEqual({
      reputation: {
        status: 'listed',
        severity: 'high',
        category: 'other',
        confidence: null,
        providers: ['local_feed'],
      },
      dnsblListed: false,
    });
    expect(out.get('192.0.2.77')).toMatchObject({
      reputation: { status: 'clear' },
      dnsblListed: true,
    });
  });

  it('honours the tenant switches and an unconfigured DNSBL', async () => {
    const feed = provider('local_feed', () => ({ status: 'listed', severity: 'low' }));
    const dnsbl = provider('dnsbl', () => ({ status: 'listed' }));
    const rep = new AtoReputation(service(feed, dnsbl), null, 1);
    const off = await rep.lookupIps(1n, ['192.0.2.1'], signal, {
      useLocalFeed: false,
      useDnsbl: false,
    });
    expect(off.get('192.0.2.1')).toEqual({ reputation: null, dnsblListed: null });
    const noZones = new AtoReputation(service(feed), null, 0);
    expect((await noZones.lookupIps(1n, ['192.0.2.1'], signal)).get('192.0.2.1')?.dnsblListed).toBe(
      null,
    );
    expect(noZones.dnsblConfigured).toBe(false);
    expect((await rep.lookupIps(1n, [], signal)).size).toBe(0);
  });

  it('a DNSBL error is unknown (null), never clear', async () => {
    const feed = provider('local_feed', () => ({}));
    const dnsbl = provider('dnsbl', () => ({ status: 'error' }));
    const rep = new AtoReputation(service(feed, dnsbl), null, 1);
    expect((await rep.lookupIps(1n, ['192.0.2.9'], signal)).get('192.0.2.9')?.dnsblListed).toBe(
      null,
    );
  });
});

const sha = (v: string): string => createHash('sha256').update(v).digest('hex');
const TI_CONFIG = {
  ATO_DNS_SERVERS: ['127.0.0.1:9'],
  ATO_REPUTATION_TIMEOUT_MS: 1_000,
  ATO_HMAC_KEY: 'a'.repeat(40),
  TI_MALICIOUS_MIN_CONFIDENCE: 80,
  TI_SUSPICIOUS_MIN_CONFIDENCE: 40,
  TI_CACHE_ENABLED: true,
  TI_CACHE_HMAC_KEY: 'b'.repeat(40),
  TI_CACHE_POSITIVE_TTL_SECONDS: 300,
  TI_CACHE_NEGATIVE_TTL_SECONDS: 60,
  TI_GENERATION_MEMO_MS: 0,
  TI_SIGHTINGS_ENABLED: false,
};

describe('AtoReputation with local_feed/2 (step ATP-1 TI4, TI5, TI9)', () => {
  /** In-memory rows: platform rows or tenant rows of an organization. */
  const rows: Array<IntelFeedRow & { organizationId: bigint | null }> = [];
  const seen: Array<bigint | null> = [];
  const query: IntelFeedQuery = (kind, hashes, organizationId) => {
    seen.push(organizationId);
    return Promise.resolve(
      rows
        .filter(
          (r) =>
            r.indicatorType === kind &&
            hashes.includes(r.valueSha256) &&
            (r.organizationId === null || r.organizationId === organizationId),
        )
        .map(({ organizationId: _o, ...r }) => r),
    );
  };
  const row = (
    kind: 'ip' | 'cidr',
    value: string,
    over: Partial<IntelFeedRow> & { organizationId?: bigint | null } = {},
  ) => ({
    id: BigInt(rows.length + 1),
    scope: 'platform' as const,
    valueSha256: sha(value),
    indicatorType: kind,
    severity: 'high',
    category: 'c2',
    confidence: 90,
    trust: 'high' as const,
    sourceKind: 'feed' as const,
    organizationId: null,
    ...over,
  });
  const rep = createAtoReputation(TI_CONFIG, {
    prisma: { $queryRaw: () => Promise.reject(new Error('not used')) },
    redis: null,
    metrics: null,
    feedQuery: query,
  });

  it('passes the organization; gated platform rows count, low trust is medium, weak is clear', async () => {
    rows.push(row('ip', '192.0.2.10'));
    rows.push(row('ip', '192.0.2.11', { trust: 'low', confidence: 100, severity: 'critical' }));
    rows.push(row('ip', '192.0.2.12', { trust: 'medium', confidence: 20 }));
    const out = await rep.lookupIps(7n, ['192.0.2.10', '192.0.2.11', '192.0.2.12'], signal);
    expect(new Set(seen)).toEqual(new Set([7n]));
    expect(out.get('192.0.2.10')?.reputation).toMatchObject({
      status: 'listed',
      confidence: 'high',
    });
    expect(out.get('192.0.2.11')?.reputation).toMatchObject({
      status: 'listed',
      confidence: 'medium',
    });
    expect(out.get('192.0.2.12')?.reputation).toMatchObject({ status: 'clear', confidence: 'low' });
  });

  it("tenant IP and CIDR indicators count for the sign-in's organization only", async () => {
    const cidr = cidrCandidates('198.51.100.77').find((c) => c.endsWith('/24'))!;
    rows.push(
      row('cidr', cidr, { scope: 'tenant', trust: null, sourceKind: 'tenant', organizationId: 9n }),
    );
    const own = await rep.lookupIps(9n, ['198.51.100.77'], signal);
    expect(own.get('198.51.100.77')?.reputation).toMatchObject({
      status: 'listed',
      confidence: 'high',
    });
    const other = await rep.lookupIps(10n, ['198.51.100.77'], signal);
    expect(other.get('198.51.100.77')?.reputation).toMatchObject({ status: 'clear' });
  });

  it('the shared repository behind the cache: Redis down → MySQL, only permitted source columns', async () => {
    const sql: string[] = [];
    const prisma = {
      $queryRaw: <T>(q: Prisma.Sql): Promise<T> => {
        sql.push(q.sql);
        if (q.sql.includes('threat_intel_generations'))
          return Promise.resolve([{ scope_key: 'platform', generation: 3n }] as T);
        if (q.sql.includes('threat_intel_sources'))
          return Promise.resolve([{ id: 4n, trust: 'high', enabled: 1, status: 'active' }] as T);
        // Only the `ip` query matches (the covering `cidr` query finds nothing).
        if (q.values[0] !== 'ip') return Promise.resolve([] as T);
        return Promise.resolve([
          {
            id: 1n,
            organization_id: null,
            org_scope: 0n,
            source: 'feed:it-ato',
            source_id: 4n,
            indicator_type: 'ip',
            value_sha256: sha('192.0.2.50'),
            severity: 'critical',
            category: 'c2',
            confidence: 95,
            expires_at: null,
            status: 'active',
          },
        ] as T);
      },
    };
    const failing: AtoIntelRedis = {
      mget: () => Promise.reject(new Error('down')),
      set: () => Promise.reject(new Error('down')),
      hincrby: () => Promise.reject(new Error('down')),
      expire: () => Promise.reject(new Error('down')),
    };
    const feed = atoIntelFeedQuery(TI_CONFIG, { prisma, redis: failing, metrics: null });
    const viaCache = createAtoReputation(TI_CONFIG, {
      prisma,
      redis: null,
      metrics: null,
      feedQuery: feed,
    });
    const out = await viaCache.lookupIps(5n, ['192.0.2.50'], signal);
    expect(out.get('192.0.2.50')?.reputation).toMatchObject({
      status: 'listed',
      severity: 'critical',
      confidence: 'high',
    });
    expect(sql.find((q) => q.includes('threat_intel_sources'))).toMatch(
      /SELECT id, trust, enabled, status\s+FROM threat_intel_sources/,
    );
  });
});
