import { describe, expect, it } from 'vitest';
import { loadWorkerConfig } from '../config';

const base = {
  DATABASE_URL: 'mysql://test:test@localhost:3306/test',
  RABBITMQ_EMAIL_WORKER_URL: 'amqp://ew:secret-pw@localhost:5672/email-gateway',
  RABBITMQ_SCANNER_URL: 'amqp://sc:scanner-pw@localhost:5672/email-gateway',
  SCAN_RSPAMD_URL: 'http://127.0.0.1:11333',
  REDIS_URL: 'redis://localhost:6379',
  ATTACHMENT_CACHE_HMAC_KEY: 'test-content-cache-mac-key-0123456789',
  URL_CACHE_HMAC_KEY: 'test-url-cache-mac-key-0123456789abcdef',
  TI_CACHE_HMAC_KEY: 'test-ti-cache-mac-key-0123456789abcdef',
  BEC_CONTEXT_HMAC_KEY: 'test-bec-context-hmac-key-0123456789abcdef',
  DLP_EVIDENCE_KEY: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
  URL_TOKEN_KEY_CURRENT: '0123456789abcdef'.repeat(4),
  URL_DNSBL_DOMAIN_ZONES: 'dbl.scan.test=127.0.1.2:spam',
  S3_REGION: 'ap-south-1',
  S3_BUCKET_MAIL: 'test-mail',
  S3_BUCKET_ARCHIVE: 'test-archive',
};

const load = (env: Record<string, string> = {}) => loadWorkerConfig({ ...base, ...env });
const refusal = (env: Record<string, string>, key: string) =>
  expect(() => load(env)).toThrow(new RegExp(`${key}:`));

describe('ATP-3 static analysis and URL depth config (step ATP-3 §3.4)', () => {
  it('applies the design defaults', () => {
    expect(load()).toMatchObject({
      ATTACHMENT_STATIC_ENABLED: true,
      ATTACHMENT_STATIC_MAX_BYTES: 16_777_216,
      ATTACHMENT_STATIC_MAX_ENTRIES: 20,
      ATTACHMENT_STATIC_MAX_TOTAL_BYTES: 67_108_864,
      ATTACHMENT_STATIC_BUDGET_MS: 5_000,
      ATTACHMENT_STATIC_INFLATE_BYTES: 33_554_432,
      ATTACHMENT_FIRST_SEEN_ENABLED: true,
      ATTACHMENT_FIRST_SEEN_LOOKBACK_DAYS: 30,
      URL_HEURISTICS_ENABLED: true,
      URL_DOCUMENT_URLS_ENABLED: true,
      URL_DOWNLOAD_SCAN_ENABLED: true,
      URL_DOWNLOAD_MAX_PER_MESSAGE: 3,
      URL_DOCUMENT_MESSAGE_BUDGET_MS: 30_000,
      URL_DOWNLOAD_MESSAGE_BUDGET_MS: 40_000,
    });
    expect(load({ ATTACHMENT_STATIC_ENABLED: 'false' }).ATTACHMENT_STATIC_ENABLED).toBe(false);
  });

  it('refuses the §3.4 cross-field violations, naming the key', () => {
    // SA4: the soft budget must end before the CPU kill (10 s by default).
    refusal({ ATTACHMENT_STATIC_BUDGET_MS: '10000' }, 'ATTACHMENT_STATIC_BUDGET_MS');
    refusal(
      { ATTACHMENT_STATIC_MAX_BYTES: '67108865', ATTACHMENT_STATIC_MAX_TOTAL_BYTES: '67108864' },
      'ATTACHMENT_STATIC_MAX_BYTES',
    );
    refusal({ URL_DOWNLOAD_MAX_BYTES: '30000000' }, 'URL_DOWNLOAD_MAX_BYTES');
    refusal(
      { NODE_ENV: 'production', URL_DOCUMENT_EXTRACTOR_RLIMITS: 'best_effort' },
      'URL_DOCUMENT_EXTRACTOR_RLIMITS',
    );
    refusal(
      { NODE_ENV: 'production', URL_DOWNLOAD_INSPECTOR_RLIMITS: 'best_effort' },
      'URL_DOWNLOAD_INSPECTOR_RLIMITS',
    );
    // The stage budgets must fit the engine timeout; a per-job limit above its stage budget is
    // allowed (the budget aborts that job: incomplete / not scanned).
    expect(() => load({ DLP_EXTRACT_TIMEOUT_MS: '60000' })).not.toThrow();
    expect(() => load({ URL_DOWNLOAD_MESSAGE_BUDGET_MS: '20000' })).not.toThrow();
    // 15 s QR + 30 s documents + 10 s fetch + 40 s downloads = 95 s ≥ 90 s.
    refusal({ SCAN_URL_TIMEOUT_MS: '90000' }, 'SCAN_URL_TIMEOUT_MS');
    refusal({ URL_DOWNLOAD_MESSAGE_BUDGET_MS: '70000' }, 'SCAN_URL_TIMEOUT_MS');
    // Each budget counts only when its stage is enabled.
    expect(() => load({ SCAN_URL_TIMEOUT_MS: '90000', QR_DECODE_ENABLED: 'false' })).not.toThrow();
    expect(() =>
      load({ SCAN_URL_TIMEOUT_MS: '60000', URL_DOWNLOAD_SCAN_ENABLED: 'false' }),
    ).not.toThrow();
    // Switched off, the pool keys are not checked.
    expect(() =>
      load({
        NODE_ENV: 'development',
        URL_DOWNLOAD_SCAN_ENABLED: 'false',
        URL_DOWNLOAD_INSPECTOR_RLIMITS: 'best_effort',
        URL_DOWNLOAD_MAX_BYTES: '30000000',
      }),
    ).not.toThrow();
  });

  it('refuses values outside the bounds', () => {
    refusal({ ATTACHMENT_STATIC_MAX_ENTRIES: '1001' }, 'ATTACHMENT_STATIC_MAX_ENTRIES');
    refusal({ ATTACHMENT_STATIC_INFLATE_BYTES: '67108865' }, 'ATTACHMENT_STATIC_INFLATE_BYTES');
    refusal({ ATTACHMENT_FIRST_SEEN_LOOKBACK_DAYS: '0' }, 'ATTACHMENT_FIRST_SEEN_LOOKBACK_DAYS');
    refusal({ URL_DOCUMENT_MAX_ATTACHMENTS: '0' }, 'URL_DOCUMENT_MAX_ATTACHMENTS');
    refusal({ URL_DOWNLOAD_MAX_PER_MESSAGE: '51' }, 'URL_DOWNLOAD_MAX_PER_MESSAGE');
  });
});
