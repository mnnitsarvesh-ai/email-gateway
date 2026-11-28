import { ConfigValidationError } from '@email-gateway/config';
import { describe, expect, it } from 'vitest';
import { loadIntelWorkerConfig, protectedDomainsOf, thresholdsOf } from './config';

const KEY = 'a'.repeat(64);
const base = {
  REDIS_URL: 'redis://:pw@127.0.0.1:6379/0',
  INTEL_DATABASE_URL: 'mysql://gateway_intel:pw@127.0.0.1:3306/email_gateway',
  THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY: KEY,
};

const issues = (env: Record<string, string>): string => {
  try {
    loadIntelWorkerConfig(env);
    return '';
  } catch (error) {
    if (error instanceof ConfigValidationError) return error.issues.join('\n');
    throw error;
  }
};

describe('intel-worker config (TI18)', () => {
  it('applies the documented defaults', () => {
    const config = loadIntelWorkerConfig(base);
    expect(config.INTEL_WORKER_HTTP_PORT).toBe(3088);
    expect(config.TI_SCHEDULER_TICK_SECONDS).toBe(15);
    expect(config.TI_SYNC_CONCURRENCY).toBe(2);
    expect(config.TI_RUN_STALE_MINUTES).toBe(60);
    expect(config.TI_MAX_FEED_BYTES).toBe(67_108_864);
    expect(config.TI_MAX_JSON_BYTES).toBe(16_777_216);
    expect(config.TI_MAX_INDICATORS_PER_SOURCE).toBe(500_000);
    expect(config.TI_MAX_PAGES).toBe(200);
    expect(config.TI_MISP_MAX_EVENTS).toBe(500);
    expect(config.TI_FETCH_CONNECT_TIMEOUT_MS).toBe(10_000);
    expect(config.TI_FETCH_TIMEOUT_MS).toBe(120_000);
    expect(config.TI_MAX_REMOVAL_PERCENT).toBe(50);
    expect(config.TI_EXPIRED_RETENTION_DAYS).toBe(30);
    expect(config.TI_SYNC_RUN_RETENTION_DAYS).toBe(90);
    expect(config.TI_SIGHTINGS_ENABLED).toBe(true);
    expect(config.TI_SIGHTINGS_FLUSH_SECONDS).toBe(300);
    expect(config.TI_RSPAMD_MAP_ENABLED).toBe(false);
    expect(config.TI_RSPAMD_MAP_REFRESH_SECONDS).toBe(300);
    expect(config.TI_RSPAMD_MAP_MAX_ENTRIES).toBe(200_000);
    expect(config.TI_ALLOW_HTTP_SOURCES).toBe(false);
    expect(config.TI_EGRESS_ALLOWED_HOSTS).toEqual([]);
    expect(thresholdsOf(config)).toEqual({ maliciousMin: 80, suspiciousMin: 40 });
  });

  it('requires the database URL and a 64-hex credential key, never echoing values', () => {
    const text = issues({
      ...base,
      INTEL_DATABASE_URL: 'postgres://x',
      THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY: 'not-a-key',
    });
    expect(text).toContain('INTEL_DATABASE_URL');
    expect(text).toContain('THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY');
    expect(text).not.toContain('not-a-key');
    expect(issues({ ...base, THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS: 'zz' })).toContain(
      '_PREVIOUS',
    );
    expect(
      loadIntelWorkerConfig({ ...base, THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS: '' })
        .THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS,
    ).toBeUndefined();
  });

  it('enforces bounds and cross-key rules', () => {
    expect(issues({ ...base, TI_SYNC_CONCURRENCY: '0' })).toContain('TI_SYNC_CONCURRENCY');
    expect(issues({ ...base, TI_MAX_REMOVAL_PERCENT: '101' })).toContain('TI_MAX_REMOVAL_PERCENT');
    expect(
      issues({ ...base, TI_MAX_FEED_BYTES: '2097152', TI_MAX_JSON_BYTES: '4194304' }),
    ).toContain('TI_MAX_JSON_BYTES');
    expect(
      issues({ ...base, TI_FETCH_CONNECT_TIMEOUT_MS: '60000', TI_FETCH_TIMEOUT_MS: '5000' }),
    ).toContain('TI_FETCH_CONNECT_TIMEOUT_MS');
    expect(issues({ ...base, TI_SUSPICIOUS_MIN_CONFIDENCE: '90' })).toContain(
      'TI_SUSPICIOUS_MIN_CONFIDENCE',
    );
    expect(issues({ ...base, TI_EGRESS_PROXY_URL: 'http://url-egress-proxy:3128' })).toContain(
      'TI_EGRESS_PROXY_TOKEN',
    );
    expect(
      issues({
        ...base,
        TI_EGRESS_PROXY_URL: 'https://proxy.test:3128',
        TI_EGRESS_PROXY_TOKEN: 'fixture-token-one',
      }),
    ).toContain('TI_EGRESS_PROXY_URL');
    expect(
      issues({
        ...base,
        TI_EGRESS_PROXY_URL: 'http://url-egress-proxy:3128',
        TI_EGRESS_PROXY_TOKEN: 'fixture-token-one',
      }),
    ).toBe('');
  });

  it('refuses the TEST-ONLY seams outside APP_ENV local/ci', () => {
    const prod = { ...base, NODE_ENV: 'production', APP_ENV: 'production' };
    expect(issues(prod)).toBe('');
    expect(issues({ ...prod, TI_ALLOW_HTTP_SOURCES: 'true' })).toContain(
      'TI_ALLOW_HTTP_SOURCES is a test seam',
    );
    expect(issues({ ...prod, TI_FETCH_TEST_ALLOW_CIDRS: '203.0.113.0/24' })).toContain(
      'TI_FETCH_TEST_ALLOW_CIDRS',
    );
    expect(
      issues({ ...prod, TI_FETCH_TEST_DIAL_MAP: '203.0.113.30:80=127.0.0.1:18095' }),
    ).toContain('TI_FETCH_TEST_DIAL_MAP');
    // `<KEY>_FILE` is also read by loadConfig's file-secret convention: point it at a real file.
    expect(issues({ ...prod, URL_FETCH_CA_FILE: `${process.cwd()}/package.json` })).toContain(
      'URL_FETCH_CA_FILE',
    );
    expect(issues({ ...base, APP_ENV: 'staging', TI_ALLOW_HTTP_SOURCES: 'true' })).toContain(
      'test seam',
    );
  });

  it('accepts the seams locally, but only documentation ranges and valid dial maps', () => {
    const local = {
      ...base,
      APP_ENV: 'local',
      TI_ALLOW_HTTP_SOURCES: 'true',
      TI_FETCH_TEST_ALLOW_CIDRS: '203.0.113.0/24',
      TI_FETCH_TEST_DIAL_MAP: '203.0.113.30:80=127.0.0.1:18095,203.0.113.30:443=127.0.0.1:18096',
    };
    const config = loadIntelWorkerConfig(local);
    expect(config.TI_ALLOW_HTTP_SOURCES).toBe(true);
    expect(config.TI_FETCH_TEST_ALLOW_CIDRS).toEqual(['203.0.113.0/24']);
    expect(issues({ ...local, TI_FETCH_TEST_ALLOW_CIDRS: '10.0.0.0/8' })).toContain(
      'documentation ranges',
    );
    expect(issues({ ...local, TI_FETCH_TEST_DIAL_MAP: 'nonsense' })).toContain(
      'TI_FETCH_TEST_DIAL_MAP',
    );
  });

  it('protects TI_PROTECTED_DOMAINS plus the click and portal host names', () => {
    const config = loadIntelWorkerConfig({
      ...base,
      TI_PROTECTED_DOMAINS: 'Mail-Gateway.test, journal.gateway.test.',
      URL_CLICK_BASE_URL: 'https://protect.gateway.test',
      PORTAL_PUBLIC_URL: 'http://localhost:3001',
    });
    expect(protectedDomainsOf(config)).toEqual([
      'mail-gateway.test',
      'journal.gateway.test',
      'protect.gateway.test',
    ]);
  });
});
