import { baseConfigSchema, ConfigValidationError, loadConfig } from '@email-gateway/config';
import { z } from 'zod';

const int = z.coerce.number().int();
const port = int.min(1).max(65535);

/**
 * Keys the report renderer must never hold (step AI-7b D1, I33): database, Redis, click-database
 * URLs and every S3, broker, assistant (LLM), auth, MySQL, archive and URL token/cache key. A
 * Chromium exploit must find no data credential; the process refuses to start when any of them is
 * set (non-empty), including the `<KEY>_FILE` secret indirection. Names only, never values.
 */
export const FORBIDDEN_KEYS = [
  'DATABASE_URL',
  'DATABASE_READ_URL',
  'REDIS_URL',
  'CLICK_DATABASE_URL',
] as const;
export const FORBIDDEN_PREFIXES = [
  'S3_',
  'RABBITMQ_',
  'ASSISTANT_',
  'AUTH_',
  'MYSQL_',
  'ARCHIVE_',
  'URL_TOKEN_',
  'URL_CACHE_',
] as const;

/** Names (never values) of forbidden keys present and non-empty in `env`, sorted. */
export function forbiddenKeysPresent(env: NodeJS.ProcessEnv): string[] {
  return Object.keys(env)
    .filter((key) => (env[key] ?? '') !== '')
    .filter((key) => {
      const base = key.endsWith('_FILE') ? key.slice(0, -'_FILE'.length) : key;
      return (
        (FORBIDDEN_KEYS as readonly string[]).includes(base) ||
        FORBIDDEN_PREFIXES.some((prefix) => base.startsWith(prefix))
      );
    })
    .sort();
}

/**
 * report-renderer configuration (design §4.6): its listener, the shared bearer token and the
 * render limits. Nothing else.
 */
export const rendererConfigSchema = baseConfigSchema.extend({
  /** 127.0.0.1 on the host (host-run development), 0.0.0.0 in containers. */
  HTTP_HOST: z.string().min(1).default('127.0.0.1'),
  REPORT_RENDER_HTTP_PORT: port.default(3095),
  /** Bearer token of the api (only protects the renderer's CPU; grants no data). */
  REPORT_RENDER_TOKEN: z
    .string()
    .min(32, 'REPORT_RENDER_TOKEN must be at least 32 characters')
    .max(512, 'REPORT_RENDER_TOKEN must be at most 512 characters'),
  REPORT_RENDER_CONCURRENCY: int.min(1).max(8).default(2),
  REPORT_RENDER_QUEUE_MAX: int.min(0).max(64).default(8),
  /** Deadline of navigation + PDF; stays below the api's REPORT_RENDER_TIMEOUT_MS (35 s). */
  REPORT_RENDER_JOB_TIMEOUT_MS: int.min(5000).max(110_000).default(30_000),
  REPORT_RENDER_MAX_HTML_BYTES: int.min(65_536).max(4_194_304).default(2_097_152),
  REPORT_RENDER_MAX_PDF_BYTES: int.min(1_048_576).max(52_428_800).default(20_971_520),
  REPORT_RENDER_MAX_PAGES: int.min(1).max(1000).default(200),
  REPORT_RENDER_MAX_RENDERS_PER_BROWSER: int.min(1).max(10_000).default(100),
});

export type RendererConfig = z.infer<typeof rendererConfigSchema>;

/** Loads the configuration; refuses (ConfigValidationError naming keys only) forbidden keys. */
export function loadRendererConfig(env: NodeJS.ProcessEnv = process.env): Readonly<RendererConfig> {
  const present = forbiddenKeysPresent(env);
  if (present.length > 0) {
    throw new ConfigValidationError(
      present.map(
        (key) => `${key}: must not be set for the isolated report renderer (step AI-7b D1, I33)`,
      ),
    );
  }
  return loadConfig(rendererConfigSchema, env);
}
