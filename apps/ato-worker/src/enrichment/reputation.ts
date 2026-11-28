import { performance } from 'node:perf_hooks';
import type { AtoIpReputation } from '@email-gateway/ato-detection';
import type { IntelThresholds } from '@email-gateway/security-contracts';
import {
  CachedIntelQuery,
  IntelGenerations,
  IntelRepository,
  intelThresholdsFromConfig,
  SightingsRecorder,
  type IntelCacheRedisLike,
  type IntelLookupResult,
  type IntelSqlClient,
  type SightingsRedisLike,
  type ThreatIntelCacheConfig,
  type ThreatIntelGateConfig,
} from '@email-gateway/threat-intel';
import {
  createReputationProviders,
  parseDnsblZones,
  ReputationService,
  RestrictedResolver,
  UrlCache,
  type IntelFeedQuery,
  type ProviderAnswer,
  type RedisLike as CacheRedis,
  type ReputationItem,
  type ReputationLookup,
} from '@email-gateway/url-security';
import type { AtoMetrics } from '../metrics/ato-metrics';

/**
 * The Reputation contract of step 8.4 D7 (PO5): this file is the ONLY place in the ato-worker that
 * calls url-security's `ReputationService`. Every ATO IP lookup builds
 * `ReputationItem { kind: 'ip', value }` and calls `ReputationService.lookup(items, signal,
 * { organizationId })`; rules consume only the normalized `AtoIpReputation` (feed providers) and
 * the DNSBL flag (T2).
 *
 * Providers (step ATP-1 TI5, TI9): `local_feed/2` over the shared `@email-gateway/threat-intel`
 * repository — platform `ip` rows and the covering `cidr` rows (analyst, sandbox, enabled feed
 * sources) plus the sign-in organization's own tenant IP/CIDR indicators — behind the
 * generation-invalidated cache sealed with `TI_CACHE_HMAC_KEY`; with `ATO_DNSBL_IP_ZONES`, a DNSBL
 * provider over those zones only (its answers in the `ato` namespace of the URL cache, sealed with
 * `ATO_HMAC_KEY`, unchanged). The gate decides what counts as listed: `malicious` and
 * `suspicious` answers are `listed` (confidence `high` / `medium`), `informational` answers are
 * `clear` with confidence `low` (`AtoIpReputation.confidence` is a tier, so the effective
 * confidence is expressed as its gate band). No ATO rule, table or event changed. Errors and
 * timeouts are `error`, never `clear`. ATO never reads `threat_indicators` for IPs directly.
 */

/** One IP's result: the feed reputation (T1, T6) and the DNSBL listing (T2). */
export interface AtoIpLookup {
  /** Null when no feed provider was consulted (the tenant disabled the local feed). */
  reputation: AtoIpReputation | null;
  /** True listed, false clear, null when DNSBL is not configured, disabled or failed. */
  dnsblListed: boolean | null;
}

export interface AtoReputationOptions {
  /** Per-organization switches (`settings.ipReputation.useLocalFeed`, `.useDnsbl`). */
  useLocalFeed: boolean;
  useDnsbl: boolean;
}

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 } as const;
const DNSBL_PROVIDER = 'dnsbl';

const GATE_RANK = { informational: 1, suspicious: 2, malicious: 3 } as const;
/** The gate band of the effective confidence (TI5): malicious → high, suspicious → medium. */
const GATE_CONFIDENCE = { malicious: 'high', suspicious: 'medium', informational: 'low' } as const;

/** A listed answer that counts (gate malicious|suspicious, or a legacy answer without a gate). */
const counts = (a: ProviderAnswer): boolean =>
  a.status === 'listed' && (a.gate === undefined || a.gate !== 'informational');

/**
 * Maps the feed answers of one IP to `AtoIpReputation` (TI5): the strongest counted answer (gate,
 * then severity) decides; its confidence is the gate band of its effective confidence (`high` /
 * `medium`; null for a legacy answer without a gate). Only informational answers → `clear` with
 * confidence `low`. Any error without a counted answer → `error` (never `clear`).
 */
export function toAtoIpReputation(answers: readonly ReputationLookup[]): AtoIpReputation {
  const providers = [...new Set(answers.map((a) => a.provider))].sort();
  const listed = answers.filter(counts);
  if (listed.length > 0) {
    const top = [...listed].sort(
      (a, b) =>
        (b.gate ? GATE_RANK[b.gate] : 0) - (a.gate ? GATE_RANK[a.gate] : 0) ||
        SEVERITY_RANK[b.severity ?? 'low'] - SEVERITY_RANK[a.severity ?? 'low'],
    )[0] as ProviderAnswer;
    return {
      status: 'listed',
      severity: top.severity ?? 'medium',
      category: top.category,
      confidence: top.gate ? GATE_CONFIDENCE[top.gate] : null,
      providers,
    };
  }
  const error = answers.some((a) => a.status === 'error');
  const informational = answers.some((a) => a.status === 'listed' && a.gate === 'informational');
  if (!error && informational) {
    return { status: 'clear', severity: null, category: null, confidence: 'low', providers };
  }
  return {
    status: error || answers.length === 0 ? 'error' : 'clear',
    severity: null,
    category: null,
    confidence: null,
    providers,
  };
}

export class AtoReputation {
  readonly dnsblZones: number;

  constructor(
    private readonly service: ReputationService,
    private readonly metrics: AtoMetrics | null,
    dnsblZones: number,
  ) {
    this.dnsblZones = dnsblZones;
  }

  /** Whether the DNSBL capability (T2) exists on this worker. */
  get dnsblConfigured(): boolean {
    return this.dnsblZones > 0;
  }

  /**
   * `AtoReputation.lookupIps(organizationId, ips, signal)` (D7). The organization is the sign-in's
   * (the worker's own message context, TI-I3): `local_feed/2` adds that organization's tenant IP
   * and CIDR indicators to the platform rows.
   */
  async lookupIps(
    organizationId: bigint,
    ips: readonly string[],
    signal: AbortSignal,
    options: AtoReputationOptions = { useLocalFeed: true, useDnsbl: true },
  ): Promise<Map<string, AtoIpLookup>> {
    const unique = [...new Set(ips)];
    const out = new Map<string, AtoIpLookup>();
    if (unique.length === 0) return out;
    const items: ReputationItem[] = unique.map((value) => ({ kind: 'ip', value }));
    let answers: ReputationLookup[];
    try {
      answers = await this.service.lookup(items, signal, { organizationId });
    } catch {
      answers = [];
    }
    for (const a of answers) {
      this.metrics?.reputationLookups.inc({ provider: a.provider, result: a.status });
      if (a.provider !== DNSBL_PROVIDER && a.status === 'listed' && a.gate !== undefined) {
        this.metrics?.tiGate(a.gate, a.scope);
      }
    }
    for (const ip of unique) {
      const mine = answers.filter((a) => a.kind === 'ip' && a.value === ip);
      const feed = mine.filter((a) => a.provider !== DNSBL_PROVIDER);
      const dnsbl = mine.filter((a) => a.provider === DNSBL_PROVIDER);
      let dnsblListed: boolean | null = null;
      if (options.useDnsbl && this.dnsblConfigured && dnsbl.length > 0) {
        if (dnsbl.some((a) => a.status === 'listed')) dnsblListed = true;
        else if (dnsbl.every((a) => a.status === 'clear')) dnsblListed = false;
      }
      out.set(ip, {
        reputation: options.useLocalFeed ? toAtoIpReputation(feed) : null,
        dnsblListed,
      });
    }
    return out;
  }
}

/** The ioredis subset of the threat-intel cache and sightings. */
export type AtoIntelRedis = IntelCacheRedisLike & SightingsRedisLike;

/**
 * The `local_feed/2` query of the ato-worker (TI9): the shared `IntelRepository` on the writer,
 * `IntelGenerations` and the `CachedIntelQuery` under `TI_CACHE_HMAC_KEY` (Redis down → MySQL;
 * MySQL down → the provider answers `error`). Timed (`ti_lookup_duration_seconds`).
 */
export function atoIntelFeedQuery(
  config: ThreatIntelCacheConfig,
  deps: {
    prisma: IntelSqlClient;
    redis: AtoIntelRedis | null;
    metrics: AtoMetrics | null;
    now?: () => Date;
  },
): IntelFeedQuery {
  const cacheOn = config.TI_CACHE_ENABLED && deps.redis !== null;
  const query = new CachedIntelQuery({
    repository: new IntelRepository(deps.prisma),
    generations: new IntelGenerations(deps.prisma, {
      memoMs: config.TI_GENERATION_MEMO_MS,
      ...(deps.now ? { now: () => deps.now!().getTime() } : {}),
    }),
    redis: cacheOn ? deps.redis : null,
    hmacKey: config.TI_CACHE_HMAC_KEY,
    enabled: cacheOn,
    positiveTtlSeconds: config.TI_CACHE_POSITIVE_TTL_SECONDS,
    negativeTtlSeconds: config.TI_CACHE_NEGATIVE_TTL_SECONDS,
    sightings:
      config.TI_SIGHTINGS_ENABLED && deps.redis !== null
        ? new SightingsRecorder({
            redis: deps.redis,
            enabled: true,
            ...(deps.now ? { now: deps.now } : {}),
          })
        : null,
    onLookup: (result: IntelLookupResult, count: number) => deps.metrics?.tiLookup(result, count),
    ...(deps.now ? { now: deps.now } : {}),
  });
  const feed = query.feedQuery();
  return async (kind, hashes, organizationId, signal) => {
    const started = performance.now();
    try {
      return await feed(kind, hashes, organizationId, signal);
    } finally {
      deps.metrics?.tiLookupDuration((performance.now() - started) / 1000);
    }
  };
}

export interface AtoReputationConfig extends ThreatIntelGateConfig, ThreatIntelCacheConfig {
  ATO_DNSBL_IP_ZONES?: string | undefined;
  ATO_DNS_SERVERS: readonly string[];
  ATO_REPUTATION_TIMEOUT_MS: number;
  ATO_HMAC_KEY: string;
}

/**
 * Builds the adapter: `local_feed/2` always (threat-intel repository + cache, thresholds from
 * `TI_*_MIN_CONFIDENCE`), `dnsbl` over `ATO_DNSBL_IP_ZONES` when set, the restricted resolver
 * (`ATO_DNS_SERVERS`), and the namespaced cache `eg:ato:rep:v1:…` sealed with `ATO_HMAC_KEY`
 * (DNSBL answers only; the feed has its own generation-invalidated cache).
 */
export function createAtoReputation(
  config: AtoReputationConfig,
  deps: {
    prisma: IntelSqlClient;
    redis: (CacheRedis & AtoIntelRedis) | null;
    metrics: AtoMetrics | null;
    now?: () => Date;
    resolver?: RestrictedResolver;
    /** Replaces the threat-intel query (tests). */
    feedQuery?: IntelFeedQuery;
  },
): AtoReputation {
  const now = deps.now ?? (() => new Date());
  const zones = parseDnsblZones(config.ATO_DNSBL_IP_ZONES ?? null);
  const resolver =
    deps.resolver ??
    new RestrictedResolver({
      servers: config.ATO_DNS_SERVERS,
      timeoutMs: Math.max(100, Math.floor(config.ATO_REPUTATION_TIMEOUT_MS / 2)),
      tries: 1,
    });
  const providers = createReputationProviders(
    {
      providers: zones.length > 0 ? ['local_feed', 'dnsbl'] : ['local_feed'],
      dnsblIpZones: config.ATO_DNSBL_IP_ZONES ?? null,
    },
    {
      resolver,
      feedQuery:
        deps.feedQuery ??
        atoIntelFeedQuery(config, {
          prisma: deps.prisma,
          redis: deps.redis,
          metrics: deps.metrics,
          ...(deps.now ? { now: deps.now } : {}),
        }),
      intelThresholds: intelThresholdsFromConfig(config) satisfies IntelThresholds,
    },
  );
  const cache = deps.redis
    ? new UrlCache({ client: deps.redis, hmacKey: config.ATO_HMAC_KEY, namespace: 'ato' })
    : null;
  const service = new ReputationService(providers, {
    timeoutMs: config.ATO_REPUTATION_TIMEOUT_MS,
    breakerThreshold: 5,
    breakerResetMs: 30_000,
    cache,
    now: () => now().getTime(),
  });
  return new AtoReputation(service, deps.metrics, zones.length);
}
