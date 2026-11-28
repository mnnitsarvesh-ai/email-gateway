import { baseConfigSchema, loadConfig, redisConfigSchema } from '@email-gateway/config';
import {
  intelThresholdsFromConfig,
  TI_GATE_CONFIG_FIELDS,
  validateThreatIntelGateConfig,
} from '@email-gateway/threat-intel';
import {
  parseDialMap,
  testSeamsAllowed,
  validateTestAllowCidrs,
} from '@email-gateway/url-security';
import type { IntelThresholds } from '@email-gateway/security-contracts';
import { isIP } from 'node:net';
import { z } from 'zod';

const int = (min: number, max: number) => z.coerce.number().int().min(min).max(max);
const flag = z.enum(['true', 'false', '1', '0']).transform((v) => v === 'true' || v === '1');
const blankToUndefined = (v: unknown) => (typeof v === 'string' && v.trim() === '' ? undefined : v);
const list = z
  .string()
  .default('')
  .transform((value) =>
    value
      .split(',')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0),
  );
const hostList = list.transform((entries) =>
  entries.map((entry) => entry.toLowerCase().replace(/\.+$/, '')),
);
const hex64 = z.string().regex(/^[0-9a-fA-F]{64}$/, 'must be 64 hexadecimal characters (32 bytes)');
const optionalUrl = z.preprocess(blankToUndefined, z.url().max(512).optional());
const optionalText = (max: number) =>
  z.preprocess(blankToUndefined, z.string().max(max).optional());

/** Environments where the TEST-ONLY seams are allowed (APP_ENV). */
export const TEST_SEAM_ENVIRONMENTS: readonly string[] = ['local', 'ci'];

/**
 * intel-worker (step ATP-1 TI10, TI18; docs/plan/steps/39-atp-threat-intelligence.md,
 * ADR-0108; docs/deployment/intel-worker.md). Its own MySQL account on the writer
 * (`INTEL_DATABASE_URL`, `gateway_intel`: the threat-intelligence tables only), Redis (sightings
 * buckets), no broker, no S3. Feed egress only through the guarded GET client of
 * `@email-gateway/url-security` (SSRF guard, optional egress proxy and host allow-list). Holder
 * of `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY` (decrypt only). Shared keys read here: the restricted
 * resolver of the URL engine (`URL_DNS_SERVERS`, `URL_DNS_TIMEOUT_MS`, `URL_DNS_TRIES`), its
 * deny lists (`URL_FETCH_DENY_CIDRS`, `URL_FETCH_DENY_HOSTS`) and, TEST-ONLY, the test CA
 * (`URL_FETCH_CA_FILE`). Messages of refused values name keys, never values.
 */
export const configSchema = baseConfigSchema
  .extend(redisConfigSchema.shape)
  .extend({
    /** The `gateway_intel` account on the MySQL writer (table grants on the TI tables only). */
    INTEL_DATABASE_URL: z
      .string()
      .startsWith('mysql://', 'INTEL_DATABASE_URL must be a mysql:// URL'),
    /** HTTP port of /health/live, /health/ready, /metrics and the optional Rspamd map. */
    INTEL_WORKER_HTTP_PORT: int(1, 65_535).default(3088),
    HTTP_HOST: z.string().default('0.0.0.0'),

    // TI11 credential custody: decrypt only (the api encrypts).
    THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY: hex64,
    THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS: z.preprocess(
      blankToUndefined,
      hex64.optional(),
    ),

    // TI5 gate thresholds (the Rspamd map exports gate `malicious` only).
    ...TI_GATE_CONFIG_FIELDS,

    // TI12 sightings flush.
    TI_SIGHTINGS_ENABLED: flag.default(true),
    TI_SIGHTINGS_FLUSH_SECONDS: int(30, 3600).default(300),

    // TI10 scheduler.
    TI_SCHEDULER_TICK_SECONDS: int(5, 300).default(15),
    TI_SYNC_CONCURRENCY: int(1, 8).default(2),
    TI_RUN_STALE_MINUTES: int(5, 1440).default(60),

    // TI10 limits.
    TI_MAX_FEED_BYTES: int(1_048_576, 1_073_741_824).default(67_108_864),
    TI_MAX_JSON_BYTES: int(65_536, 268_435_456).default(16_777_216),
    TI_MAX_INDICATORS_PER_SOURCE: int(1, 5_000_000).default(500_000),
    TI_MAX_PAGES: int(1, 10_000).default(200),
    TI_MISP_MAX_EVENTS: int(1, 10_000).default(500),
    TI_FETCH_CONNECT_TIMEOUT_MS: int(1000, 60_000).default(10_000),
    TI_FETCH_TIMEOUT_MS: int(5000, 1_800_000).default(120_000),

    // TI3 removal guard and §3.6 retention.
    TI_MAX_REMOVAL_PERCENT: int(1, 100).default(50),
    TI_EXPIRED_RETENTION_DAYS: int(1, 3650).default(30),
    TI_SYNC_RUN_RETENTION_DAYS: int(1, 3650).default(90),

    // TI10 egress.
    TI_EGRESS_PROXY_URL: optionalUrl,
    TI_EGRESS_PROXY_TOKEN: optionalText(512),
    TI_EGRESS_ALLOWED_HOSTS: hostList,

    // TEST-ONLY seams (refused outside APP_ENV local/ci).
    TI_ALLOW_HTTP_SOURCES: flag.default(false),
    TI_FETCH_TEST_ALLOW_CIDRS: list,
    TI_FETCH_TEST_DIAL_MAP: z.string().default(''),

    /** ATP1-17: domains (and subdomains, and their parents) no feed may list. */
    TI_PROTECTED_DOMAINS: hostList,
    /** The click and portal hosts are protected too (hosts of these URL keys, when names). */
    URL_CLICK_BASE_URL: optionalUrl,
    PORTAL_PUBLIC_URL: optionalUrl,

    // TI16 Rspamd map (off by default).
    TI_RSPAMD_MAP_ENABLED: flag.default(false),
    TI_RSPAMD_MAP_REFRESH_SECONDS: int(30, 86_400).default(300),
    TI_RSPAMD_MAP_MAX_ENTRIES: int(1, 1_000_000).default(200_000),

    // Shared with the URL engine: the restricted resolver and the guard's deny lists.
    URL_DNS_SERVERS: list,
    URL_DNS_TIMEOUT_MS: int(100, 30_000).default(2000),
    URL_DNS_TRIES: int(1, 5).default(2),
    URL_FETCH_DENY_CIDRS: list,
    URL_FETCH_DENY_HOSTS: hostList,
    /** TEST-ONLY for the intel-worker: an extra trusted CA (the local test-pki CA). */
    URL_FETCH_CA_FILE: optionalText(1024),
  })
  .superRefine((cfg, ctx) => {
    validateThreatIntelGateConfig(cfg, ctx);
    if (cfg.TI_MAX_JSON_BYTES > cfg.TI_MAX_FEED_BYTES) {
      ctx.addIssue({
        code: 'custom',
        path: ['TI_MAX_JSON_BYTES'],
        message: 'TI_MAX_JSON_BYTES must not exceed TI_MAX_FEED_BYTES',
      });
    }
    if (cfg.TI_FETCH_CONNECT_TIMEOUT_MS > cfg.TI_FETCH_TIMEOUT_MS) {
      ctx.addIssue({
        code: 'custom',
        path: ['TI_FETCH_CONNECT_TIMEOUT_MS'],
        message: 'TI_FETCH_CONNECT_TIMEOUT_MS must not exceed TI_FETCH_TIMEOUT_MS',
      });
    }
    if (cfg.TI_EGRESS_PROXY_URL !== undefined) {
      if (!cfg.TI_EGRESS_PROXY_URL.startsWith('http://')) {
        ctx.addIssue({
          code: 'custom',
          path: ['TI_EGRESS_PROXY_URL'],
          message: 'TI_EGRESS_PROXY_URL must be an http:// URL (the egress proxy)',
        });
      }
      if (cfg.TI_EGRESS_PROXY_TOKEN === undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['TI_EGRESS_PROXY_TOKEN'],
          message: 'TI_EGRESS_PROXY_TOKEN is required with TI_EGRESS_PROXY_URL',
        });
      }
    }
    const env = { nodeEnv: cfg.NODE_ENV, appEnv: cfg.APP_ENV };
    if (!testSeamsAllowed(env)) {
      const seams: [string, boolean][] = [
        ['TI_ALLOW_HTTP_SOURCES', cfg.TI_ALLOW_HTTP_SOURCES],
        ['TI_FETCH_TEST_ALLOW_CIDRS', cfg.TI_FETCH_TEST_ALLOW_CIDRS.length > 0],
        ['TI_FETCH_TEST_DIAL_MAP', cfg.TI_FETCH_TEST_DIAL_MAP.trim() !== ''],
        ['URL_FETCH_CA_FILE', cfg.URL_FETCH_CA_FILE !== undefined],
      ];
      for (const [key, set] of seams) {
        if (set) {
          ctx.addIssue({
            code: 'custom',
            path: [key],
            message: `${key} is a test seam and is refused outside APP_ENV local/ci`,
          });
        }
      }
      return;
    }
    try {
      validateTestAllowCidrs(cfg.TI_FETCH_TEST_ALLOW_CIDRS, env);
    } catch {
      ctx.addIssue({
        code: 'custom',
        path: ['TI_FETCH_TEST_ALLOW_CIDRS'],
        message: 'TI_FETCH_TEST_ALLOW_CIDRS may only list documentation ranges',
      });
    }
    try {
      parseDialMap(cfg.TI_FETCH_TEST_DIAL_MAP, env);
    } catch {
      ctx.addIssue({
        code: 'custom',
        path: ['TI_FETCH_TEST_DIAL_MAP'],
        message: 'TI_FETCH_TEST_DIAL_MAP must be ip:port=ip:port[,…]',
      });
    }
  });

export type IntelWorkerConfig = z.infer<typeof configSchema>;

export function loadIntelWorkerConfig(
  env: NodeJS.ProcessEnv = process.env,
): Readonly<IntelWorkerConfig> {
  return loadConfig(configSchema, env);
}

/** The gate thresholds of the config. */
export const thresholdsOf = (config: IntelWorkerConfig): IntelThresholds =>
  intelThresholdsFromConfig(config);

const hostOf = (url: string | undefined): string | null => {
  if (!url) return null;
  try {
    const host = new URL(url).hostname.toLowerCase().replace(/\.+$/, '');
    if (!host || host === 'localhost' || isIP(host.replace(/^\[|\]$/g, '')) !== 0) return null;
    return host.includes('.') ? host : null;
  } catch {
    return null;
  }
};

/**
 * The protected domains of normalization (ATP1-17): `TI_PROTECTED_DOMAINS` plus the host names of
 * `URL_CLICK_BASE_URL` and `PORTAL_PUBLIC_URL` (when they are domain names), de-duplicated.
 */
export function protectedDomainsOf(config: IntelWorkerConfig): string[] {
  const hosts = [
    ...config.TI_PROTECTED_DOMAINS,
    hostOf(config.URL_CLICK_BASE_URL),
    hostOf(config.PORTAL_PUBLIC_URL),
  ].filter((h): h is string => typeof h === 'string' && h.length > 0);
  return [...new Set(hosts)];
}
