import type { Logger } from '@email-gateway/logger';
import type { HealthDetails } from '@email-gateway/shared-types';
import { chromium, type Browser, type LaunchOptions } from 'playwright-core';
import { browserEnvironment, CHROMIUM_ARGS } from './chromium';

/** Why the browser is restarted (`report_render_browser_restarts_total{reason}`). */
export type RestartReason = 'max_renders' | 'crash' | 'timeout' | 'launch_failed';

export interface BrowserPoolOptions {
  maxRendersPerBrowser: number;
  logger: Logger;
  executablePath?: string | undefined;
  onRestart?: (reason: RestartReason) => void;
  /** Tests: replaces `chromium.launch`. */
  launch?: (options: LaunchOptions) => Promise<Browser>;
}

/** The browser could not be launched (→ `503 render_not_ready`). */
export class BrowserUnavailableError extends Error {
  constructor() {
    super('browser unavailable');
    this.name = 'BrowserUnavailableError';
  }
}

/**
 * One headless Chromium (chromium-headless-shell of the pinned playwright-core) per process
 * (design D1). Launched at start; readiness waits for the first successful launch. Restarted
 * after REPORT_RENDER_MAX_RENDERS_PER_BROWSER renders, after a crash/disconnect and after a job
 * that hit its deadline; a restart waits until no render is running. Chromium's own sandbox is
 * used when the kernel allows it (probed at the first launch), else `chromiumSandbox: false`
 * with the container controls, reported in the readiness details.
 */
export class BrowserPool {
  readonly healthName = 'browser';
  private browser: Browser | null = null;
  private launching: Promise<Browser> | null = null;
  private connected = false;
  private everLaunched = false;
  private lastLaunchFailed = false;
  private rendersSinceLaunch = 0;
  private active = 0;
  private pendingRestart: RestartReason | null = null;
  private idleWaiters: Array<() => void> = [];
  private sandbox: boolean | null = null;
  private versionText: string | null = null;
  private closed = false;
  private restartCount = 0;

  constructor(private readonly options: BrowserPoolOptions) {}

  /** Chromium version of the current (or last) browser. */
  get browserVersion(): string | null {
    return this.versionText;
  }

  /** Browser restarts of this process (any reason, including failed launches). */
  get restarts(): number {
    return this.restartCount;
  }

  get chromiumSandbox(): boolean | null {
    return this.sandbox;
  }

  /** True once a browser was launched successfully (readiness, `render_not_ready`). */
  get ready(): boolean {
    return this.everLaunched && !this.closed;
  }

  /** Runs `job` with the current browser (launching or restarting it first when needed). */
  async run<T>(job: (browser: Browser) => Promise<T>): Promise<T> {
    const browser = await this.acquire();
    this.active += 1;
    try {
      return await job(browser);
    } finally {
      this.active -= 1;
      this.rendersSinceLaunch += 1;
      this.evaluate();
      if (this.active === 0) this.wakeIdle();
    }
  }

  /** Requests a restart before the next render (a job that hit its deadline, a crash). */
  requestRestart(reason: RestartReason): void {
    if (reason === 'crash') this.connected = false;
    this.pendingRestart ??= reason;
  }

  private evaluate(): void {
    if (this.pendingRestart) return;
    if (!this.connected) this.pendingRestart = 'crash';
    else if (this.rendersSinceLaunch >= this.options.maxRendersPerBrowser)
      this.pendingRestart = 'max_renders';
  }

  private wakeIdle(): void {
    const waiters = this.idleWaiters;
    this.idleWaiters = [];
    for (const wake of waiters) wake();
  }

  private async acquire(): Promise<Browser> {
    if (this.closed) throw new BrowserUnavailableError();
    if (!this.pendingRestart && this.browser && !this.connected) this.pendingRestart = 'crash';
    while (this.pendingRestart && this.active > 0) {
      await new Promise<void>((resolve) => this.idleWaiters.push(resolve));
    }
    if (this.pendingRestart) {
      const reason = this.pendingRestart;
      this.pendingRestart = null;
      await this.restart(reason);
    }
    if (this.browser && this.connected) return this.browser;
    try {
      return await this.launch();
    } catch {
      throw new BrowserUnavailableError();
    }
  }

  private async restart(reason: RestartReason): Promise<void> {
    this.restartCount += 1;
    this.options.onRestart?.(reason);
    this.options.logger.info({ reason, renders: this.rendersSinceLaunch }, 'restarting browser');
    const old = this.browser;
    this.browser = null;
    this.connected = false;
    if (old) await old.close().catch(() => undefined);
  }

  /** Launches (one launch at a time); probes the Chromium sandbox at the first launch. */
  launch(): Promise<Browser> {
    this.launching ??= this.doLaunch().finally(() => {
      this.launching = null;
    });
    return this.launching;
  }

  private async doLaunch(): Promise<Browser> {
    const launch = this.options.launch ?? ((o: LaunchOptions) => chromium.launch(o));
    const base: LaunchOptions = {
      headless: true,
      args: [...CHROMIUM_ARGS],
      env: browserEnvironment(),
      timeout: 30_000,
      handleSIGINT: false,
      handleSIGTERM: false,
      handleSIGHUP: false,
      ...(this.options.executablePath ? { executablePath: this.options.executablePath } : {}),
    };
    let browser: Browser;
    try {
      if (this.sandbox === null) {
        try {
          browser = await launch({ ...base, chromiumSandbox: true });
          this.sandbox = true;
        } catch {
          this.options.logger.warn(
            'Chromium sandbox unavailable (no unprivileged user namespaces); using chromiumSandbox=false with the container controls',
          );
          browser = await launch({ ...base, chromiumSandbox: false });
          this.sandbox = false;
        }
      } else {
        browser = await launch({ ...base, chromiumSandbox: this.sandbox });
      }
    } catch (error) {
      this.lastLaunchFailed = true;
      this.restartCount += 1;
      this.options.onRestart?.('launch_failed');
      this.options.logger.error(
        { errName: error instanceof Error ? error.name : typeof error },
        'browser launch failed',
      );
      throw error;
    }
    if (this.closed) {
      await browser.close().catch(() => undefined);
      throw new BrowserUnavailableError();
    }
    this.lastLaunchFailed = false;
    this.everLaunched = true;
    this.browser = browser;
    this.connected = true;
    this.rendersSinceLaunch = 0;
    this.versionText = browser.version();
    browser.on('disconnected', () => {
      if (this.browser === browser) this.connected = false;
    });
    this.options.logger.info(
      { browserVersion: this.versionText, chromiumSandbox: this.sandbox },
      'browser launched',
    );
    return browser;
  }

  /**
   * Readiness: ready after the first successful launch (kicked off here when nothing is
   * launching). Details carry the sandbox mode and the Chromium version.
   */
  checkHealth(): Promise<HealthDetails> {
    if (this.closed) return Promise.reject(new Error('browser pool closed'));
    if (!this.everLaunched) {
      if (!this.launching) void this.launch().catch(() => undefined);
      return Promise.reject(new Error('browser not launched yet'));
    }
    if (!this.connected && this.active === 0 && !this.launching && this.lastLaunchFailed)
      return Promise.reject(new Error('browser launch failed'));
    return Promise.resolve({
      chromiumSandbox: this.sandbox ?? false,
      browserVersion: this.versionText ?? 'unknown',
      rendersSinceLaunch: this.rendersSinceLaunch,
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    const browser = this.browser;
    this.browser = null;
    this.connected = false;
    if (browser) await browser.close().catch(() => undefined);
  }
}
