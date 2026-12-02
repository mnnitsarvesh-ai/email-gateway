#!/usr/bin/env node
// Host-run report renderer (step AI-7b D1, docs/deployment/report-renderer.md "Host-run
// development"). The repository .env holds keys the renderer must never see (database, Redis, S3,
// broker, LLM, auth...; the process refuses to start with them), so `--env-file` is not used:
// this script reads ../../.env itself, keeps ONLY the renderer's allow-listed keys and starts the
// already built dist/main.js with that scrubbed environment plus PATH, HOME and
// PLAYWRIGHT_BROWSERS_PATH (the host Playwright browser cache). Nothing is built here and no value
// is printed. Local development only: the network isolation of the renderer is a Compose /
// Kubernetes property.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const appDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const envFile = join(appDir, '..', '..', '.env');

/** Keys passed through from .env (exact names) and prefixes. */
const ALLOWED_KEYS = new Set(['LOG_LEVEL', 'SERVICE_VERSION', 'NODE_ENV', 'APP_ENV', 'HTTP_HOST']);
const ALLOWED_PREFIXES = ['REPORT_RENDER_'];
/** REPORT_RENDER_URL / _TIMEOUT_MS are the api's keys; harmless but not the renderer's. */
const API_ONLY = new Set(['REPORT_RENDER_URL', 'REPORT_RENDER_TIMEOUT_MS']);

const allowed = (key) =>
  !API_ONLY.has(key) &&
  (ALLOWED_KEYS.has(key) || ALLOWED_PREFIXES.some((prefix) => key.startsWith(prefix)));

/** Minimal .env parser (KEY=value, optional quotes, # comments); ${VAR} is not expanded. */
function parseEnvFile(path) {
  const out = {};
  for (const line of readFileSync(path, 'utf8').split(/\r?\n/)) {
    const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/.exec(line);
    if (!match) continue;
    let value = match[2];
    if (/^(['"]).*\1$/.test(value)) value = value.slice(1, -1);
    else value = value.replace(/\s+#.*$/, '');
    out[match[1]] = value;
  }
  return out;
}

const fromFile = existsSync(envFile) ? parseEnvFile(envFile) : {};
const env = {};
for (const [key, value] of Object.entries(fromFile)) if (allowed(key)) env[key] = value;
// The shell may override a renderer key for one run (e.g. REPORT_RENDER_MAX_PAGES=5 pnpm dev).
for (const [key, value] of Object.entries(process.env))
  if (allowed(key) && value !== undefined) env[key] = value;
for (const key of ['PATH', 'HOME', 'PLAYWRIGHT_BROWSERS_PATH'])
  if (process.env[key]) env[key] = process.env[key];
env.HTTP_HOST ??= '127.0.0.1';

if (!env.REPORT_RENDER_TOKEN) {
  console.error(
    'REPORT_RENDER_TOKEN is not set: append the report renderer keys of .env.example to .env (step AI-7b).',
  );
  process.exit(1);
}

const child = spawn(process.execPath, ['--enable-source-maps', 'dist/main.js'], {
  cwd: appDir,
  env,
  stdio: 'inherit',
});
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal));
child.on('exit', (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
