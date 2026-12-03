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

describe('QR decoding config (step ATP-2 §3.4)', () => {
  it('applies the design defaults', () => {
    expect(load()).toMatchObject({
      QR_DECODE_ENABLED: true,
      QR_DECODER_POOL_SIZE: 2,
      QR_DECODER_MAX_JOBS: 500,
      QR_DECODER_HEAP_MB: 128,
      QR_DECODER_RLIMITS: 'required',
      QR_DECODE_TIMEOUT_MS: 5_000,
      QR_DECODE_CPU_SECONDS: 3,
      QR_DECODE_MAX_RSS_MB: 512,
      QR_MAX_IMAGE_BYTES: 8_388_608,
      QR_MAX_IMAGE_PIXELS: 36_000_000,
      QR_MIN_IMAGE_DIMENSION: 21,
      QR_MAX_FRAMES: 100,
      QR_MAX_IMAGES_PER_MESSAGE: 20,
      QR_MAX_TOTAL_BYTES: 33_554_432,
      QR_MESSAGE_BUDGET_MS: 15_000,
      QR_MAX_SYMBOLS_PER_IMAGE: 8,
      QR_MAX_PAYLOAD_CHARS: 4_096,
    });
    expect(load({ QR_DECODE_ENABLED: 'false' }).QR_DECODE_ENABLED).toBe(false);
  });

  it('refuses the §3.4 cross-field violations, naming the key', () => {
    refusal({ QR_DECODE_TIMEOUT_MS: '15000' }, 'QR_DECODE_TIMEOUT_MS');
    refusal({ QR_MESSAGE_BUDGET_MS: '120000' }, 'QR_MESSAGE_BUDGET_MS');
    refusal({ QR_DECODE_MAX_RSS_MB: '128' }, 'QR_DECODE_MAX_RSS_MB');
    refusal({ QR_MAX_IMAGE_BYTES: '40000000' }, 'QR_MAX_IMAGE_BYTES');
    refusal({ QR_DECODE_CPU_SECONDS: '6' }, 'QR_DECODE_CPU_SECONDS');
    refusal({ NODE_ENV: 'production', QR_DECODER_RLIMITS: 'best_effort' }, 'QR_DECODER_RLIMITS');
  });

  it('refuses values outside the bounds', () => {
    refusal({ QR_DECODER_POOL_SIZE: '0' }, 'QR_DECODER_POOL_SIZE');
    refusal({ QR_MAX_SYMBOLS_PER_IMAGE: '256' }, 'QR_MAX_SYMBOLS_PER_IMAGE');
    refusal({ QR_MAX_PAYLOAD_CHARS: '65536' }, 'QR_MAX_PAYLOAD_CHARS');
    refusal({ QR_DECODER_RLIMITS: 'maybe' }, 'QR_DECODER_RLIMITS');
  });

  it('skips the cross-field rules when decoding is off', () => {
    expect(
      load({ QR_DECODE_ENABLED: 'false', QR_DECODE_TIMEOUT_MS: '20000' }).QR_DECODE_TIMEOUT_MS,
    ).toBe(20_000);
  });
});
