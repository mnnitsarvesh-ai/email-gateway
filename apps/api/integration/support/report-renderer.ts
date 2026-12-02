import { type ChildProcess, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

/**
 * The REAL report renderer for the api's stack test (step AI-7b §8 "Portal, e2e and the stack
 * test", WP3): the BUILT `apps/report-renderer` (`node dist/main.js`; build it first with
 * `pnpm --filter @email-gateway/report-renderer build`) as a child process with a SCRUBBED
 * environment — only its own `REPORT_RENDER_*` keys (an ephemeral port and a random token
 * generated here), `HTTP_HOST=127.0.0.1`, `LOG_LEVEL`, `NODE_ENV`, `PATH`, `HOME` and
 * `PLAYWRIGHT_BROWSERS_PATH` when set — never the api's database, Redis, S3, broker, LLM or auth
 * keys (the renderer refuses to start with them, I33). Chromium is the headless shell of the
 * renderer's pinned playwright-core (1.64.1) from the host Playwright cache. No value is printed.
 */

const RENDERER_DIR = resolve(__dirname, '../../../report-renderer');
const MAIN = join(RENDERER_DIR, 'dist', 'main.js');
const READY_TIMEOUT_MS = 45_000;

export interface RealRenderer {
  readonly url: string;
  readonly token: string;
  readonly child: ChildProcess;
  /** The renderer's own log lines (sizes and codes only; never report content). */
  output(): string;
  /** SIGTERM, then SIGKILL after 10 s; resolves once the process exited. */
  stop(): Promise<void>;
}

/** The Playwright browser cache of this host (PLAYWRIGHT_BROWSERS_PATH or the platform default). */
function browsersPath(): string {
  const configured = process.env.PLAYWRIGHT_BROWSERS_PATH;
  if (configured && configured !== '0') return configured;
  if (process.platform === 'darwin') return join(homedir(), 'Library', 'Caches', 'ms-playwright');
  if (process.platform === 'win32')
    return join(process.env.LOCALAPPDATA ?? homedir(), 'ms-playwright');
  return join(process.env.XDG_CACHE_HOME ?? join(homedir(), '.cache'), 'ms-playwright');
}

/**
 * Throws (the suite FAILS, it does not skip) unless the renderer is built and the Chromium
 * headless shell of the renderer's playwright-core is installed in the host Playwright cache.
 */
export function assertRendererPrerequisites(): void {
  if (!existsSync(MAIN))
    throw new Error(
      `The report renderer is not built (${MAIN} is missing): run ` +
        '`pnpm --filter @email-gateway/report-renderer build` before this suite.',
    );
  let pkgDir: string;
  try {
    // playwright-core is a dependency of the renderer (not of the api): resolve it from there.
    pkgDir = dirname(require.resolve('playwright-core/package.json', { paths: [RENDERER_DIR] }));
  } catch {
    throw new Error(
      'playwright-core is not installed for apps/report-renderer: run `pnpm install` first.',
    );
  }
  const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8')) as {
    version: string;
  };
  const browsers = JSON.parse(readFileSync(join(pkgDir, 'browsers.json'), 'utf8')) as {
    browsers: Array<{ name: string; revision: string; browserVersion?: string }>;
  };
  const shell = browsers.browsers.find((b) => b.name === 'chromium-headless-shell');
  if (!shell) throw new Error(`playwright-core ${pkg.version} names no chromium-headless-shell`);
  const dir = join(browsersPath(), `chromium_headless_shell-${shell.revision}`);
  const installed = existsSync(dir) && readdirSync(dir).length > 0;
  if (!installed)
    throw new Error(
      `The Chromium headless shell of playwright-core ${pkg.version} (revision ${shell.revision}, ` +
        `Chromium ${shell.browserVersion ?? '?'}) is not installed in ${browsersPath()}. Install it ` +
        'with `pnpm --filter @email-gateway/report-renderer exec playwright-core install ' +
        '--only-shell chromium`, then run this suite again.',
    );
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((done) => server.close(() => done()));
  return port;
}

/** Starts the built renderer and waits for `/health/ready` (the first Chromium launch). */
export async function startRealRenderer(extra: Record<string, string> = {}): Promise<RealRenderer> {
  assertRendererPrerequisites();
  const port = await freePort();
  const token = randomBytes(32).toString('base64url'); // 43 characters
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: process.env.HOME ?? homedir(),
    NODE_ENV: 'test',
    LOG_LEVEL: 'info',
    HTTP_HOST: '127.0.0.1',
    REPORT_RENDER_HTTP_PORT: String(port),
    REPORT_RENDER_TOKEN: token,
    ...extra,
  };
  if (process.env.PLAYWRIGHT_BROWSERS_PATH)
    env.PLAYWRIGHT_BROWSERS_PATH = process.env.PLAYWRIGHT_BROWSERS_PATH;
  const child = spawn(process.execPath, ['dist/main.js'], { cwd: RENDERER_DIR, env });
  let output = '';
  child.stdout?.on('data', (chunk: Buffer) => (output += chunk.toString()));
  child.stderr?.on('data', (chunk: Buffer) => (output += chunk.toString()));
  const url = `http://127.0.0.1:${port}`;

  const stop = async (): Promise<void> => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const exited = new Promise((done) => child.once('exit', done));
    child.kill('SIGTERM');
    await Promise.race([exited, new Promise((done) => setTimeout(done, 10_000))]);
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await exited;
    }
  };

  const deadline = Date.now() + READY_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (child.exitCode !== null)
      throw new Error(`The report renderer exited (${child.exitCode}):\n${output.slice(-4000)}`);
    try {
      const ready = await fetch(`${url}/health/ready`);
      if (ready.ok) return { url, token, child, output: () => output, stop };
    } catch {
      // not listening yet
    }
    await new Promise((done) => setTimeout(done, 250));
  }
  await stop();
  throw new Error(
    `The report renderer was not ready within ${READY_TIMEOUT_MS / 1000} s (Chromium headless ` +
      `shell of playwright-core 1.64.1 in the host Playwright cache?):\n${output.slice(-4000)}`,
  );
}

/**
 * Pages of a PDF counted from its page objects: `/Type /Page` not followed by a name character
 * (`/Pages` and `/PageLabel` never count). Chromium (Skia) writes page dictionaries uncompressed.
 */
export function countPdfPages(pdf: Buffer): number {
  return pdf.toString('latin1').match(/\/Type\s*\/Page(?![A-Za-z0-9_])/g)?.length ?? 0;
}
