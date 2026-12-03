import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { Counter, Histogram, MetricsService } from '@email-gateway/common';
import {
  TI_GATES,
  TI_SCOPES,
  type IntelThresholds,
  type TiGate,
  type TiScope,
} from '@email-gateway/security-contracts';
import {
  CachedIntelQuery,
  IntelGenerations,
  IntelRepository,
  intelThresholdsFromConfig,
  SightingsRecorder,
  type IntelCacheRedisLike,
  type IntelHashRow,
  type IntelLookupResult,
  type IntelSqlClient,
  type SightingsRedisLike,
  type ThreatIntelGateConfig,
} from '@email-gateway/threat-intel';
import type { IntelFeedQuery } from '@email-gateway/url-security';

/**
 * The threat-intelligence lookup of the email-worker's mail-path engines (step ATP-1 TI9, TI12,
 * TI17; ADR-0110): one `IntelRepository` on the engine's writer client (MySQL authoritative),
 * `IntelGenerations` (memo `TI_GENERATION_MEMO_MS`) and the HMAC-authenticated
 * `CachedIntelQuery` on the shared Redis under `TI_CACHE_HMAC_KEY`, plus the optional
 * `SightingsRecorder`. A Redis failure falls back to MySQL inside the cache; a MySQL failure
 * propagates to the engine (url: the attempt fails, never `clean`; attachment: the attempt
 * fails; bec, step ATP-4 A3: the sender check records `bec.sender.ti_unavailable` and the BEC
 * attempt succeeds).
 *
 * Series (bounded labels only): `ti_lookup_total{consumer,result}` (hit, miss, bypass, error per
 * key), `ti_lookup_duration_seconds{consumer}` (one lookup call), `ti_gate_total{consumer,gate,
 * scope}` (gate of each listed answer or aggregated hash).
 */

/** Step ATP-4 A3: `bec` (the sender check of the bec engine). */
export const INTEL_CONSUMERS = ['url', 'attachment', 'bec'] as const;
export type IntelConsumer = (typeof INTEL_CONSUMERS)[number];
const LOOKUP_RESULTS: readonly IntelLookupResult[] = ['hit', 'miss', 'bypass', 'error'];
const DURATION_BUCKETS = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5];

export class IntelMetrics {
  private readonly lookups: Counter<'consumer' | 'result'>;
  private readonly duration: Histogram<'consumer'>;
  private readonly gates: Counter<'consumer' | 'gate' | 'scope'>;

  constructor(
    registry: MetricsService,
    readonly consumer: IntelConsumer,
  ) {
    this.lookups = registry.counter(
      'ti_lookup_total',
      'Threat-intelligence lookups per key, by consumer and result (hit, miss, bypass, error)',
      ['consumer', 'result'],
    );
    this.duration = registry.histogram(
      'ti_lookup_duration_seconds',
      'Duration of one threat-intelligence lookup call (cache and MySQL), by consumer',
      ['consumer'],
      DURATION_BUCKETS,
    );
    this.gates = registry.counter(
      'ti_gate_total',
      'Threat-intelligence answers by consumer, gate (malicious, suspicious, informational) and scope (platform, tenant)',
      ['consumer', 'gate', 'scope'],
    );
    for (const result of LOOKUP_RESULTS) this.lookups.inc({ consumer, result }, 0);
  }

  lookup(result: IntelLookupResult, count: number): void {
    if (count > 0) this.lookups.inc({ consumer: this.consumer, result }, count);
  }

  observe(seconds: number): void {
    this.duration.observe({ consumer: this.consumer }, Math.max(0, seconds));
  }

  gate(gate: TiGate | undefined, scope: TiScope | undefined): void {
    if (gate === undefined || !(TI_GATES as readonly string[]).includes(gate)) return;
    const label = scope !== undefined && (TI_SCOPES as readonly string[]).includes(scope);
    this.gates.inc({ consumer: this.consumer, gate, scope: label ? scope : 'platform' });
  }
}

/** The `TI_*` keys the lookup is built from (validated by the worker's config schema). */
export interface IntelLookupConfig extends ThreatIntelGateConfig {
  TI_CACHE_ENABLED: boolean;
  TI_CACHE_HMAC_KEY?: string | undefined;
  TI_CACHE_POSITIVE_TTL_SECONDS: number;
  TI_CACHE_NEGATIVE_TTL_SECONDS: number;
  TI_GENERATION_MEMO_MS: number;
  TI_SIGHTINGS_ENABLED: boolean;
}

/** The ioredis subset the cache and the sightings use. */
export type IntelRedis = IntelCacheRedisLike & SightingsRedisLike;

export interface IntelLookup {
  query: CachedIntelQuery;
  thresholds: IntelThresholds;
  metrics: IntelMetrics;
  /** The `local_feed/2` query, timed (`ti_lookup_duration_seconds`). */
  feedQuery: IntelFeedQuery;
  /** Platform hash rows (attachment engine), timed. */
  hashRows(sha256s: readonly string[], signal?: AbortSignal): Promise<IntelHashRow[]>;
}

/** Builds the lookup of one consumer (`url`, `attachment` or `bec`). */
export function createIntelLookup(input: {
  config: Readonly<IntelLookupConfig>;
  prisma: IntelSqlClient;
  redis: IntelRedis | null;
  registry: MetricsService;
  consumer: IntelConsumer;
  now?: () => Date;
}): IntelLookup {
  const { config } = input;
  const metrics = new IntelMetrics(input.registry, input.consumer);
  const cacheOn = config.TI_CACHE_ENABLED && input.redis !== null;
  if (cacheOn && !config.TI_CACHE_HMAC_KEY) {
    throw new Error('TI_CACHE_HMAC_KEY is required when TI_CACHE_ENABLED is true');
  }
  const sightings =
    config.TI_SIGHTINGS_ENABLED && input.redis !== null
      ? new SightingsRecorder({
          redis: input.redis,
          enabled: true,
          ...(input.now ? { now: input.now } : {}),
        })
      : null;
  const query = new CachedIntelQuery({
    repository: new IntelRepository(input.prisma),
    generations: new IntelGenerations(input.prisma, {
      memoMs: config.TI_GENERATION_MEMO_MS,
      ...(input.now ? { now: () => input.now!().getTime() } : {}),
    }),
    redis: cacheOn ? input.redis : null,
    // Never used without the cache; a process-local key keeps the constructor contract.
    hmacKey: cacheOn ? (config.TI_CACHE_HMAC_KEY as string) : randomBytes(32).toString('hex'),
    enabled: cacheOn,
    positiveTtlSeconds: config.TI_CACHE_POSITIVE_TTL_SECONDS,
    negativeTtlSeconds: config.TI_CACHE_NEGATIVE_TTL_SECONDS,
    sightings,
    onLookup: (result, count) => metrics.lookup(result, count),
    ...(input.now ? { now: input.now } : {}),
  });
  const timed = async <T>(task: () => Promise<T>): Promise<T> => {
    const started = performance.now();
    try {
      return await task();
    } finally {
      metrics.observe((performance.now() - started) / 1000);
    }
  };
  const feed = query.feedQuery();
  return {
    query,
    thresholds: intelThresholdsFromConfig(config),
    metrics,
    feedQuery: (kind, hashes, organizationId, signal) =>
      timed(() => feed(kind, hashes, organizationId, signal)),
    hashRows: (sha256s, signal) => timed(() => query.hashRows(sha256s, signal)),
  };
}
