import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createIntelLookup, type IntelRedis } from '../src/scanning/intel/intel-lookup';
import { ScanFixtures } from './support/scan';
import {
  emlWithHtml,
  linksHtml,
  requireUrlTest,
  testCaFile,
  UrlFixtures,
  UrlPipeline,
  type UrlState,
} from './support/urls';

/**
 * The url engine's threat-intelligence path against the real stack (step ATP-1 §10.3): platform
 * rows of each trust tier through the gate (`url-map/2`), a tenant indicator that affects only
 * its organization, the generation-invalidated cache (hit after warm-up, a bump visible on the
 * next scan) and Redis down → direct MySQL. Hosts are unique per run (`ti-<suffix>-*.clean-site
 * .test`), so concurrent suites never see these rows; fetching is off (feed answers only).
 */

const fx = new ScanFixtures();
const ufx = new UrlFixtures(fx);
let ca: ReturnType<typeof testCaFile>;
let pipeline: UrlPipeline;
const host = (label: string): string => `ti-${fx.suffix}-${label}.clean-site.test`;
const OFF = { URL_SCAN_TIME_FETCH: 'off' };

beforeAll(async () => {
  ca = testCaFile();
  await requireUrlTest();
  pipeline = UrlPipeline.start(fx, ca.path, { overrides: OFF });
});

afterAll(async () => {
  await pipeline?.close();
  await ufx.cleanup();
  await fx.cleanup();
  ca?.cleanup();
});

async function scanIn(p: UrlPipeline, org: bigint, urls: string[]): Promise<UrlState> {
  const message = await ufx.message(org, emlWithHtml(linksHtml(...urls)));
  expect(await p.deliver(fx.parsed(message))).toBe('handled');
  return ufx.state(message);
}

function codesOf(state: UrlState, url: string): { verdict: string; codes: string[] } {
  const row = state.messageUrls.find((u) => u.url === url);
  if (!row) throw new Error(`URL not stored: ${url}`);
  const result = state.results.find((r) => r.urlSeq === row.urlSeq);
  if (!result) throw new Error('no result');
  return { verdict: result.verdict, codes: result.reasonCodes as string[] };
}

async function counter(p: UrlPipeline, pattern: RegExp): Promise<number> {
  const text = await p.registry.metrics();
  let total = 0;
  for (const line of text.split('\n')) {
    if (pattern.test(line)) total += Number(line.slice(line.lastIndexOf(' ') + 1));
  }
  return total;
}

describe('url engine: confidence and source-trust gate (TI5, TI6)', () => {
  it('maps platform rows by trust tier: high → feed_malicious, medium/low → feed_suspicious, weak → informational', async () => {
    const urls = {
      analyst: `http://${host('analyst')}/a`,
      high: `http://${host('high')}/a`,
      medium: `http://${host('medium')}/a`,
      low: `http://${host('low')}/a`,
      weak: `http://${host('weak')}/a`,
    };
    await ufx.indicator('domain', host('analyst'), 'high', 'phishing', {
      trust: 'analyst',
      confidence: 100,
    });
    await ufx.indicator('domain', host('high'), 'high', 'phishing', { trust: 'high' });
    await ufx.indicator('domain', host('medium'), 'critical', 'phishing', {
      trust: 'medium',
      confidence: 100,
    });
    await ufx.indicator('domain', host('low'), 'critical', 'phishing', {
      trust: 'low',
      confidence: 100,
    });
    await ufx.indicator('domain', host('weak'), 'critical', 'phishing', {
      trust: 'low',
      confidence: 20,
    });
    const org = await fx.organization('ti-gate');
    const state = await scanIn(pipeline, org, Object.values(urls));
    for (const url of [urls.analyst, urls.high]) {
      expect(codesOf(state, url)).toMatchObject({ verdict: 'malicious' });
      expect(codesOf(state, url).codes).toContain('url.feed_malicious');
    }
    for (const url of [urls.medium, urls.low]) {
      const { verdict, codes } = codesOf(state, url);
      expect(verdict).toBe('suspicious');
      expect(codes).toContain('url.feed_suspicious');
      expect(codes).not.toContain('url.feed_malicious');
    }
    expect(codesOf(state, urls.weak).codes).toContain('url.intel_low_confidence');
    expect(codesOf(state, urls.weak).codes).not.toContain('url.feed_suspicious');
    expect(state.finals[0]).toMatchObject({ outcome: 'malicious' });
    expect(state.finals[0]!.settingsVersion).toMatch(/^url-map\/3;/);
    expect(
      await counter(
        pipeline,
        /^ti_gate_total\{.*consumer="url".*gate="suspicious".*scope="platform"/,
      ),
    ).toBeGreaterThanOrEqual(2);
  });

  it('a tenant indicator affects only its own organization (TI-I3)', async () => {
    const own = await fx.organization('ti-tenant-a');
    const other = await fx.organization('ti-tenant-b');
    const url = `http://${host('tenant')}/landing`;
    await ufx.indicator('domain', host('tenant'), 'high', 'phishing', {
      organizationId: own,
      confidence: 100,
    });
    const a = await scanIn(pipeline, own, [url]);
    expect(codesOf(a, url)).toMatchObject({ verdict: 'malicious' });
    expect(codesOf(a, url).codes).toContain('url.tenant_indicator_malicious');
    const b = await scanIn(pipeline, other, [url]);
    expect(codesOf(b, url).codes).not.toContain('url.tenant_indicator_malicious');
    expect(codesOf(b, url).verdict).not.toBe('malicious');
  });
});

describe('url engine: generation-invalidated cache (TI9, TI-I1)', () => {
  it('a warm cache answers the next scan; a generation bump is visible at once', async () => {
    const org = await fx.organization('ti-cache');
    const url = `http://${host('later')}/x`;
    const first = await scanIn(pipeline, org, [url]);
    expect(codesOf(first, url).codes).not.toContain('url.feed_malicious');
    const hitsBefore = await counter(pipeline, /^ti_lookup_total\{.*consumer="url".*result="hit"/);
    const again = await scanIn(pipeline, org, [url]);
    expect(codesOf(again, url).codes).not.toContain('url.feed_malicious');
    expect(
      await counter(pipeline, /^ti_lookup_total\{.*consumer="url".*result="hit"/),
    ).toBeGreaterThan(hitsBefore);
    // Listed after the warm-up: the write bumps the platform generation → new key space.
    const id = await ufx.indicator('domain', host('later'), 'high', 'phishing');
    const listed = await scanIn(pipeline, org, [url]);
    expect(codesOf(listed, url).codes).toContain('url.feed_malicious');
    await ufx.removeIndicator(id);
    const removed = await scanIn(pipeline, org, [url]);
    expect(codesOf(removed, url).codes).not.toContain('url.feed_malicious');
  });

  it('Redis unavailable → the lookup goes to MySQL and the verdict is unchanged', async () => {
    const failing: IntelRedis = {
      mget: () => Promise.reject(new Error('redis down')),
      set: () => Promise.reject(new Error('redis down')),
      hincrby: () => Promise.reject(new Error('redis down')),
      expire: () => Promise.reject(new Error('redis down')),
    };
    const down = UrlPipeline.start(fx, ca.path, {
      overrides: OFF,
      engine: {
        intel: createIntelLookup({
          config: pipeline.config,
          prisma: fx.prisma,
          redis: failing,
          registry: pipeline.registry,
          consumer: 'url',
        }),
      },
    });
    try {
      await ufx.indicator('domain', host('nocache'), 'high', 'phishing');
      const org = await fx.organization('ti-redis-down');
      const url = `http://${host('nocache')}/x`;
      const bypassBefore = await counter(
        pipeline,
        /^ti_lookup_total\{.*consumer="url".*result="bypass"/,
      );
      const state = await scanIn(down, org, [url]);
      expect(codesOf(state, url)).toMatchObject({ verdict: 'malicious' });
      expect(codesOf(state, url).codes).toContain('url.feed_malicious');
      expect(
        await counter(pipeline, /^ti_lookup_total\{.*consumer="url".*result="bypass"/),
      ).toBeGreaterThan(bypassBefore);
    } finally {
      await down.close();
    }
  });
});
