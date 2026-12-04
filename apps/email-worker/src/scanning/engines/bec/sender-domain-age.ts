import type { SenderDomainAge } from '@email-gateway/bec';
import {
  type GuardedFetcher,
  RdapProvider,
  ReputationService,
  type UrlCache,
} from '@email-gateway/url-security';
import type { WorkerConfig } from '../../../config';
import type { EngineDeps } from '../../registry';
import { createGuardedFetcherFactory, createUrlCache } from '../url/registration';
import { UrlMetrics } from '../url/url-metrics';

/**
 * Sender-domain age of inbound mail (step ATP-7 G3, ADR-0118): one RDAP lookup of the From
 * registrable domain through url-security's `RdapProvider` inside a `ReputationService` (its
 * timeout, circuit breaker and the url engine's authenticated Redis cache: RDAP answers are public
 * registration data, never tenant data, so D9 is respected), with the url engine's guarded fetcher
 * construction (SSRF guard, restricted resolver, egress proxy; `createGuardedFetcherFactory`).
 *
 * Results: listed `new_domain` → `new`; clear `not_found` → `not_found`; clear → `established`;
 * an error, timeout, open breaker or anything else → `unavailable` (the bec engine adds the
 * informational code `bec.sender.domain_age_unavailable`; never an attempt failure).
 */
export interface SenderDomainAgeChecker {
  check(registrableDomain: string, signal: AbortSignal): Promise<SenderDomainAge>;
}

export class RdapSenderDomainAge implements SenderDomainAgeChecker {
  constructor(private readonly reputation: ReputationService) {}

  async check(registrableDomain: string, signal: AbortSignal): Promise<SenderDomainAge> {
    try {
      const answers = await this.reputation.lookup(
        [{ kind: 'domain', value: registrableDomain }],
        signal,
        // Platform-only context: the RDAP provider never uses it (no tenant data in the lookup).
        { organizationId: null },
      );
      const answer = answers.find((a) => a.provider === 'rdap');
      if (!answer) return 'unavailable';
      if (answer.status === 'listed') return answer.detail === 'new_domain' ? 'new' : 'unavailable';
      if (answer.status === 'clear') {
        return answer.detail === 'not_found' ? 'not_found' : 'established';
      }
      return 'unavailable';
    } catch {
      return 'unavailable';
    }
  }
}

export interface SenderDomainAgeOptions {
  /** Replaces the guarded fetcher (tests: an in-process fake RDAP, never the internet). */
  fetcher?: GuardedFetcher;
  /** Replaces the URL cache (tests); `null` = no cache. */
  cache?: UrlCache | null;
  now?: () => number;
}

/**
 * The checker of the worker, or null when switched off (`BEC_SENDER_DOMAIN_AGE_ENABLED=false` or
 * an empty `URL_RDAP_BASE_URL`): the engine then passes `not_checked`.
 */
export function createSenderDomainAge(
  deps: Pick<EngineDeps, 'config' | 'redis' | 'registry'>,
  options: SenderDomainAgeOptions = {},
): SenderDomainAgeChecker | null {
  const config: Readonly<WorkerConfig> = deps.config;
  const baseUrl = config.URL_RDAP_BASE_URL?.trim() ?? '';
  if (!config.BEC_SENDER_DOMAIN_AGE_ENABLED || baseUrl === '') return null;
  const metrics = UrlMetrics.for(deps.registry);
  const fetcher = options.fetcher ?? createGuardedFetcherFactory(config, { metrics })('rdap');
  const provider = new RdapProvider(fetcher, {
    baseUrl,
    newDomainDays: config.URL_NEW_DOMAIN_DAYS,
    concurrency: 1,
    ...(options.now ? { now: options.now } : {}),
  });
  // The url engine's authenticated cache when this worker has it (URL_CACHE_ENABLED, Redis and
  // URL_CACHE_HMAC_KEY); a bec-only replica without the URL cache key looks up uncached.
  const cache =
    options.cache !== undefined
      ? options.cache
      : config.URL_CACHE_ENABLED && deps.redis && config.URL_CACHE_HMAC_KEY
        ? createUrlCache(config, deps.redis, metrics)
        : null;
  const reputation = new ReputationService([provider], {
    timeoutMs: config.BEC_SENDER_DOMAIN_AGE_TIMEOUT_MS,
    breakerThreshold: config.URL_PROVIDER_BREAKER_THRESHOLD,
    breakerResetMs: config.URL_PROVIDER_BREAKER_RESET_MS,
    cache,
    ...(options.now ? { now: options.now } : {}),
  });
  return new RdapSenderDomainAge(reputation);
}
