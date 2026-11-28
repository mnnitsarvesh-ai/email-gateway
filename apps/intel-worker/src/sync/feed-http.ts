import type { FeedHttpClient } from '@email-gateway/threat-intel';
import {
  ConcurrencyLimiter,
  GuardedGetClient,
  parseDialMap,
  readCaFile,
  RestrictedResolver,
  SsrfGuard,
  type DnsBackendFactory,
  type GuardedGetRequest,
  type GuardedGetResponse,
  type GuardedGetResult,
} from '@email-gateway/url-security';
import type { IntelWorkerConfig } from '../config';

/**
 * The guarded GET client of feed syncs (TI10; `@email-gateway/url-security` `GuardedGetClient`):
 * https only (TEST-ONLY `TI_ALLOW_HTTP_SOURCES`), the SSRF guard on every resolved address
 * (`URL_FETCH_DENY_CIDRS` / `URL_FETCH_DENY_HOSTS` added), the restricted resolver of the URL engine
 * (`URL_DNS_SERVERS`), the optional egress proxy (`TI_EGRESS_PROXY_URL` + token) and host
 * allow-list (`TI_EGRESS_ALLOWED_HOSTS`), connect / total timeouts, the raw byte cap
 * (`TI_MAX_FEED_BYTES`, also the decoded cap of gzip / deflate). The TEST-ONLY seams
 * (`TI_FETCH_TEST_ALLOW_CIDRS`, `TI_FETCH_TEST_DIAL_MAP`, `URL_FETCH_CA_FILE`) are refused outside
 * APP_ENV local/ci by the config and again by the client.
 */
export interface FeedHttpOptions {
  /** Tests: a DNS backend factory (fake answers) instead of the system / configured servers. */
  dnsBackendFactory?: DnsBackendFactory;
  /** Tests: an extra trusted CA (PEM) instead of `URL_FETCH_CA_FILE`. */
  ca?: string | Buffer | null;
  onResult?: (result: GuardedGetResult<unknown>) => void;
}

export function createFeedHttpClient(
  config: IntelWorkerConfig,
  options: FeedHttpOptions = {},
): GuardedGetClient {
  const env = { nodeEnv: config.NODE_ENV, appEnv: config.APP_ENV };
  const guard = new SsrfGuard({
    allowedPorts: [80, 443],
    denyCidrs: config.URL_FETCH_DENY_CIDRS,
    denyHosts: config.URL_FETCH_DENY_HOSTS,
    testAllowCidrs: config.TI_FETCH_TEST_ALLOW_CIDRS,
    nodeEnv: config.NODE_ENV,
    appEnv: config.APP_ENV,
  });
  const resolver = new RestrictedResolver(
    {
      servers: config.URL_DNS_SERVERS,
      timeoutMs: config.URL_DNS_TIMEOUT_MS,
      tries: config.URL_DNS_TRIES,
    },
    ...(options.dnsBackendFactory ? [options.dnsBackendFactory] : []),
  );
  const ca = options.ca !== undefined ? options.ca : readCaFile(config.URL_FETCH_CA_FILE);
  return new GuardedGetClient({
    guard,
    resolver,
    connectTimeoutMs: config.TI_FETCH_CONNECT_TIMEOUT_MS,
    totalTimeoutMs: config.TI_FETCH_TIMEOUT_MS,
    maxBodyBytes: config.TI_MAX_FEED_BYTES,
    allowedHosts: config.TI_EGRESS_ALLOWED_HOSTS,
    proxy:
      config.TI_EGRESS_PROXY_URL && config.TI_EGRESS_PROXY_TOKEN
        ? { url: config.TI_EGRESS_PROXY_URL, token: config.TI_EGRESS_PROXY_TOKEN }
        : null,
    limiter: new ConcurrencyLimiter(Math.max(2, config.TI_SYNC_CONCURRENCY * 2)),
    allowHttp: config.TI_ALLOW_HTTP_SOURCES,
    dialMap: parseDialMap(config.TI_FETCH_TEST_DIAL_MAP, env),
    ca: ca ?? null,
    env,
    hooks: options.onResult ? { onResult: options.onResult } : {},
  });
}

/** Totals of one run's requests (pages, raw bytes, the last status). */
export interface RequestTotals {
  pages: number;
  bytes: number;
  httpStatus: number | null;
}

/**
 * The client one run hands to its adapter: every request carries the run's credential headers
 * (the guarded client drops them on a cross-origin redirect) and is counted. The headers are never
 * logged, stored or returned.
 */
export class RunHttpClient implements FeedHttpClient {
  readonly totals: RequestTotals = { pages: 0, bytes: 0, httpStatus: null };

  constructor(
    private readonly base: FeedHttpClient,
    private readonly credentialHeaders: Readonly<Record<string, string>>,
  ) {}

  async fetch<T>(
    request: GuardedGetRequest,
    consume: (response: GuardedGetResponse) => Promise<T>,
  ): Promise<GuardedGetResult<T>> {
    const result = await this.base.fetch(
      { ...request, headers: { ...this.credentialHeaders, ...(request.headers ?? {}) } },
      consume,
    );
    this.totals.pages += 1;
    this.totals.bytes += result.bytes;
    if (result.httpStatus !== null) this.totals.httpStatus = result.httpStatus;
    return result;
  }
}
