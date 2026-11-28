import { performance } from 'node:perf_hooks';
import type { IntelThresholds } from '@email-gateway/security-contracts';
import {
  CachedIntelQuery,
  IntelGenerations,
  IntelRepository,
  intelThresholdsFromConfig,
  SightingsRecorder,
  type IntelCacheRedisLike,
  type IntelSqlClient,
  type SightingsRedisLike,
} from '@email-gateway/threat-intel';
import type { IntelFeedQuery } from '@email-gateway/url-security';
import type { ClickConfig } from '../config';
import type { ClickMetrics } from './click-metrics';

/**
 * The click-time threat-intelligence lookup (step ATP-1 TI9; U14 step 4): the shared
 * `IntelRepository` on the click-service's own account `gateway_click` (SELECT on
 * `threat_indicators`, SELECT on `threat_intel_generations`, column-level SELECT
 * `(id, trust, enabled, status)` on `threat_intel_sources` — the repository's source query reads
 * exactly those columns), `IntelGenerations` and the HMAC-authenticated `CachedIntelQuery` on the
 * click Redis under `TI_CACHE_HMAC_KEY` (Redis down → MySQL; MySQL down → the local-feed answer
 * is `error`, the recheck reports `reputation` unanswered, never `clean`). Optional sightings.
 *
 * The organization of a lookup is the clicked message's (the stored, echo-checked `message_urls`
 * row of the verified token), never a request value: the recheck passes it per call.
 */
export interface ClickIntel {
  feedQuery: IntelFeedQuery;
  thresholds: IntelThresholds;
}

export type ClickIntelRedis = IntelCacheRedisLike & SightingsRedisLike;

export function createClickIntel(input: {
  config: Pick<
    ClickConfig,
    | 'TI_MALICIOUS_MIN_CONFIDENCE'
    | 'TI_SUSPICIOUS_MIN_CONFIDENCE'
    | 'TI_CACHE_ENABLED'
    | 'TI_CACHE_HMAC_KEY'
    | 'TI_CACHE_POSITIVE_TTL_SECONDS'
    | 'TI_CACHE_NEGATIVE_TTL_SECONDS'
    | 'TI_GENERATION_MEMO_MS'
    | 'TI_SIGHTINGS_ENABLED'
  >;
  prisma: IntelSqlClient;
  redis: ClickIntelRedis | null;
  metrics: ClickMetrics;
}): ClickIntel {
  const { config, metrics } = input;
  const cacheOn = config.TI_CACHE_ENABLED && input.redis !== null;
  const query = new CachedIntelQuery({
    repository: new IntelRepository(input.prisma),
    generations: new IntelGenerations(input.prisma, { memoMs: config.TI_GENERATION_MEMO_MS }),
    redis: cacheOn ? input.redis : null,
    hmacKey: config.TI_CACHE_HMAC_KEY,
    enabled: cacheOn,
    positiveTtlSeconds: config.TI_CACHE_POSITIVE_TTL_SECONDS,
    negativeTtlSeconds: config.TI_CACHE_NEGATIVE_TTL_SECONDS,
    sightings:
      config.TI_SIGHTINGS_ENABLED && input.redis !== null
        ? new SightingsRecorder({ redis: input.redis, enabled: true })
        : null,
    onLookup: (result, count) => metrics.tiLookup(result, count),
  });
  const feed = query.feedQuery();
  return {
    thresholds: intelThresholdsFromConfig(config),
    feedQuery: async (kind, hashes, organizationId, signal) => {
      const started = performance.now();
      try {
        return await feed(kind, hashes, organizationId, signal);
      } finally {
        metrics.tiLookupDuration((performance.now() - started) / 1000);
      }
    },
  };
}
