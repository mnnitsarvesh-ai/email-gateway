import { createLogger } from '@email-gateway/logger';
import { describe, expect, it } from 'vitest';
import { BrowserPool, BrowserUnavailableError, type RestartReason } from './browser-pool';
import { browserEnvironment, CHROMIUM_ARGS } from './chromium';
import { fakeLauncher } from './fake-playwright.test-support';

function pool(options: { sandbox?: boolean; fail?: boolean; max?: number } = {}) {
  const launcher = fakeLauncher(options);
  const restarts: RestartReason[] = [];
  const p = new BrowserPool({
    maxRendersPerBrowser: options.max ?? 3,
    logger: createLogger({ service: 'test', level: 'fatal' }),
    onRestart: (reason) => restarts.push(reason),
    launch: launcher.launch,
  });
  return { p, restarts, ...launcher };
}

describe('BrowserPool', () => {
  it('launches with the D1 flags and a scrubbed environment, probing the sandbox', async () => {
    const { p, launches } = pool({ sandbox: false });
    await p.launch();
    expect(launches.map((l) => l.chromiumSandbox)).toEqual([true, false]);
    const options = launches[1];
    expect(options?.args).toEqual([...CHROMIUM_ARGS]);
    expect(options?.args).toEqual(
      expect.arrayContaining([
        '--host-resolver-rules=MAP * ~NOTFOUND',
        '--proxy-server=http://127.0.0.1:9',
        '--proxy-bypass-list=<-loopback>',
        '--disable-quic',
        '--no-pings',
        '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      ]),
    );
    expect(options?.env).toEqual(browserEnvironment());
    expect(Object.keys(options?.env ?? {}).sort()).toEqual(['HOME', 'LANG', 'PATH', 'TMPDIR']);
    expect(options?.env).toMatchObject({ HOME: '/tmp', TMPDIR: '/tmp', LANG: 'C.UTF-8' });
    expect(options?.proxy).toBeUndefined();
    expect(options?.headless).toBe(true);
  });

  it('is ready only after the first successful launch; details carry the sandbox mode', async () => {
    const { p } = pool({ sandbox: true });
    expect(p.ready).toBe(false);
    await expect(p.checkHealth()).rejects.toThrow(/not launched/);
    await p.launch();
    expect(p.ready).toBe(true);
    expect(await p.checkHealth()).toMatchObject({
      chromiumSandbox: true,
      browserVersion: '156.0.8078.4',
      rendersSinceLaunch: 0,
    });
  });

  it('reports a failed launch (not ready, launch_failed, BrowserUnavailableError on run)', async () => {
    const { p, restarts } = pool({ fail: true });
    await expect(p.launch()).rejects.toThrow();
    expect(p.ready).toBe(false);
    expect(restarts).toContain('launch_failed');
    await expect(p.run(() => Promise.resolve(1))).rejects.toBeInstanceOf(BrowserUnavailableError);
  });

  it('restarts after REPORT_RENDER_MAX_RENDERS_PER_BROWSER renders', async () => {
    const { p, browsers, restarts } = pool({ max: 2 });
    for (let i = 0; i < 5; i += 1) await p.run(() => Promise.resolve());
    expect(restarts).toEqual(['max_renders', 'max_renders']);
    expect(browsers).toHaveLength(3);
    expect(browsers[0]?.closed).toBe(true);
    expect(browsers[1]?.closed).toBe(true);
    expect(p.restarts).toBe(2);
  });

  it('restarts after a crash/disconnect', async () => {
    const { p, browsers, restarts } = pool({ max: 100 });
    await p.run(() => Promise.resolve());
    browsers[0]?.crash();
    await p.run(() => Promise.resolve());
    expect(restarts).toEqual(['crash']);
    expect(browsers).toHaveLength(2);
  });

  it('restarts after a timed-out job, waiting for running jobs first', async () => {
    const { p, browsers, restarts } = pool({ max: 100 });
    let finishLong!: () => void;
    const long = p.run(
      () =>
        new Promise<void>((resolve) => {
          finishLong = resolve;
        }),
    );
    await p.run(() => {
      p.requestRestart('timeout');
      return Promise.resolve();
    });
    // The next job waits: the long job still runs on the old browser.
    let started = false;
    const next = p.run(() => {
      started = true;
      return Promise.resolve();
    });
    await new Promise((r) => setTimeout(r, 10));
    expect(started).toBe(false);
    expect(browsers[0]?.closed).toBe(false);
    finishLong();
    await long;
    await next;
    expect(started).toBe(true);
    expect(restarts).toEqual(['timeout']);
    expect(browsers[0]?.closed).toBe(true);
    expect(browsers).toHaveLength(2);
  });

  it('close() closes the browser and refuses further runs', async () => {
    const { p, browsers } = pool();
    await p.launch();
    await p.close();
    expect(browsers[0]?.closed).toBe(true);
    await expect(p.run(() => Promise.resolve())).rejects.toBeInstanceOf(BrowserUnavailableError);
    await expect(p.checkHealth()).rejects.toThrow(/closed/);
  });
});
