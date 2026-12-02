import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ConfigValidationError } from '@email-gateway/config';
import { describe, expect, it } from 'vitest';
import { forbiddenKeysPresent, loadRendererConfig } from './config';

const TOKEN = 'r'.repeat(40);
const base = { REPORT_RENDER_TOKEN: TOKEN };

function issuesOf(env: NodeJS.ProcessEnv): string[] {
  try {
    loadRendererConfig(env);
  } catch (error) {
    expect(error).toBeInstanceOf(ConfigValidationError);
    return (error as ConfigValidationError).issues;
  }
  throw new Error('expected a ConfigValidationError');
}

describe('report-renderer config', () => {
  it('loads the design defaults (§4.6)', () => {
    expect(loadRendererConfig(base)).toMatchObject({
      HTTP_HOST: '127.0.0.1',
      REPORT_RENDER_HTTP_PORT: 3095,
      REPORT_RENDER_CONCURRENCY: 2,
      REPORT_RENDER_QUEUE_MAX: 8,
      REPORT_RENDER_JOB_TIMEOUT_MS: 30_000,
      REPORT_RENDER_MAX_HTML_BYTES: 2_097_152,
      REPORT_RENDER_MAX_PDF_BYTES: 20_971_520,
      REPORT_RENDER_MAX_PAGES: 200,
      REPORT_RENDER_MAX_RENDERS_PER_BROWSER: 100,
    });
  });

  it('requires a token of at least 32 characters and never echoes it', () => {
    expect(issuesOf({}).join()).toMatch(/REPORT_RENDER_TOKEN/);
    const short = 'short-secret-value-1234';
    const issues = issuesOf({ REPORT_RENDER_TOKEN: short });
    expect(issues.join()).toMatch(/REPORT_RENDER_TOKEN/);
    expect(issues.join()).not.toContain(short);
  });

  it('reads the token through REPORT_RENDER_TOKEN_FILE', () => {
    const dir = mkdtempSync(join(tmpdir(), 'renderer-cfg-'));
    const file = join(dir, 'token');
    writeFileSync(file, `${TOKEN}\n`);
    expect(loadRendererConfig({ REPORT_RENDER_TOKEN_FILE: file }).REPORT_RENDER_TOKEN).toBe(TOKEN);
  });

  it.each([
    ['REPORT_RENDER_HTTP_PORT', '0', '65536', '3095'],
    ['REPORT_RENDER_CONCURRENCY', '0', '9', '8'],
    ['REPORT_RENDER_QUEUE_MAX', '-1', '65', '0'],
    ['REPORT_RENDER_JOB_TIMEOUT_MS', '4999', '110001', '110000'],
    ['REPORT_RENDER_MAX_HTML_BYTES', '65535', '4194305', '65536'],
    ['REPORT_RENDER_MAX_PDF_BYTES', '1048575', '52428801', '52428800'],
    ['REPORT_RENDER_MAX_PAGES', '0', '1001', '1000'],
    ['REPORT_RENDER_MAX_RENDERS_PER_BROWSER', '0', '10001', '1'],
  ])('bounds %s', (key, below, above, edge) => {
    expect(issuesOf({ ...base, [key]: below }).join()).toContain(key);
    expect(issuesOf({ ...base, [key]: above }).join()).toContain(key);
    expect(loadRendererConfig({ ...base, [key]: edge })).toMatchObject({ [key]: Number(edge) });
  });

  it.each([
    'DATABASE_URL',
    'DATABASE_READ_URL',
    'REDIS_URL',
    'CLICK_DATABASE_URL',
    'S3_BUCKET_MAIL',
    'S3_SECRET_ACCESS_KEY',
    'RABBITMQ_URL',
    'RABBITMQ_ASSISTANT_URL',
    'ASSISTANT_ANTHROPIC_API_KEY',
    'ASSISTANT_REPORT_PDF_ENABLED',
    'AUTH_JWT_SECRET',
    'MYSQL_ROOT_PASSWORD',
    'ARCHIVE_ROOT_KEY',
    'URL_TOKEN_KEY_CURRENT',
    'URL_CACHE_HMAC_KEY',
    'DATABASE_URL_FILE',
    'AUTH_JWT_SECRET_FILE',
    'S3_SECRET_ACCESS_KEY_FILE',
  ])('refuses to start with %s set, naming the key only', (key) => {
    const secret = 'mysql://user:very-secret-value@db:3306/x';
    const issues = issuesOf({ ...base, [key]: secret });
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatch(new RegExp(`^${key}: must not be set`));
    expect(issues.join()).not.toContain('very-secret-value');
  });

  it('ignores empty forbidden keys and lists several sorted', () => {
    expect(forbiddenKeysPresent({ DATABASE_URL: '', S3_ENDPOINT: '' })).toEqual([]);
    expect(
      forbiddenKeysPresent({ REDIS_URL: 'x', AUTH_TOKEN_PEPPER: 'y', REPORT_RENDER_TOKEN: TOKEN }),
    ).toEqual(['AUTH_TOKEN_PEPPER', 'REDIS_URL']);
    // Its own keys and unrelated keys are fine.
    expect(
      forbiddenKeysPresent({ PATH: '/bin', PLAYWRIGHT_BROWSERS_PATH: '/ms', NODE_ENV: 'x' }),
    ).toEqual([]);
  });
});
