import {
  GuardedGetClient,
  RestrictedResolver,
  SsrfGuard,
  type DnsBackend,
} from '@email-gateway/url-security';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import zlib from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { feedProviderFor } from './adapters';
import { defaultRemovalMode, parseSourceConfig, TI_SOURCE_CONFIG_VERSION } from './config';
import { planIntelDiff } from './diff';
import { RunNormalizer, type NormalizedIndicator } from './normalize';
import { sha256, testLimits } from './testing.test-support';
import { FeedConfigError, type FeedSyncContext } from './types';

/**
 * The sync pipeline of one run (adapter → normalization → diff plan) over url-security's real
 * GuardedGetClient against an in-process HTTP server on 127.0.0.1 (fake DNS answering a
 * documentation address, the TEST-ONLY dial map and plain http, as the intel-worker's local
 * suites do). Nothing leaves the machine.
 */

const NOW = new Date('2026-11-28T12:00:00.000Z');
let server: http.Server;
let port: number;
const seenHeaders: http.IncomingHttpHeaders[] = [];
const LIST = [
  '# synthetic fixture list',
  'phish.ti-feed.test',
  'phish.ti-feed.test',
  'http://phish.ti-feed.test/login',
  '198.51.100.0/24',
  '10.0.0.0/8',
  'co.uk',
  'click.gateway.test',
  sha256('generated-sample-8'),
].join('\n');

beforeAll(async () => {
  server = http.createServer((req, res) => {
    seenHeaders.push(req.headers);
    if (req.url === '/lists/plain.txt') {
      res.writeHead(200, { 'content-encoding': 'gzip', etag: '"e1"' });
      res.end(zlib.gzipSync(Buffer.from(LIST)));
      return;
    }
    if (req.url === '/redirect') {
      res.writeHead(302, { location: 'http://127.0.0.1/lists/plain.txt' });
      res.end();
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});
afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function client(): GuardedGetClient {
  const backend: DnsBackend = {
    resolve4: (name) =>
      name === 'feeds.ti-feed.test'
        ? Promise.resolve(['203.0.113.30'])
        : Promise.reject(Object.assign(new Error('nx'), { code: 'ENOTFOUND' })),
    resolve6: () => Promise.reject(Object.assign(new Error('nodata'), { code: 'ENODATA' })),
    cancel: () => undefined,
  };
  return new GuardedGetClient({
    guard: new SsrfGuard({
      allowedPorts: [80, 443],
      testAllowCidrs: ['203.0.113.0/24'],
      nodeEnv: 'test',
    }),
    resolver: new RestrictedResolver({}, () => backend),
    connectTimeoutMs: 1000,
    totalTimeoutMs: 4000,
    maxBodyBytes: 1_000_000,
    allowHttp: true,
    dialMap: new Map([['203.0.113.30:80', { host: '127.0.0.1', port }]]),
    env: { appEnv: 'ci' },
  });
}

function context(url: string, headers: Record<string, string> = {}): FeedSyncContext {
  const http = client();
  return {
    source: {
      key: 'it-ti-plain',
      url,
      format: 'plain_list',
      config: { indicatorType: 'auto' },
      defaults: { severity: 'high', confidence: 90, category: 'phishing', ttlDays: null },
      cursor: null,
      removalMode: 'expire_missing',
    },
    // The worker applies the decrypted credential as headers on every request.
    http: {
      fetch: (request, consume) =>
        http.fetch({ ...request, headers: { ...headers, ...request.headers } }, consume),
    },
    limits: testLimits(),
    signal: new AbortController().signal,
    now: () => NOW,
  };
}

describe('sync pipeline over the guarded GET client', () => {
  it('fetches (gzip), normalizes, dedupes and plans the writes of a plain list', async () => {
    const normalizer = new RunNormalizer({
      protectedDomains: ['click.gateway.test'],
      now: NOW,
      defaults: { severity: 'high', confidence: 90, category: 'phishing', ttlDays: null },
    });
    const accepted: NormalizedIndicator[] = [];
    const rejected: Record<string, number> = {};
    let complete = false;
    const ctx = context('http://feeds.ti-feed.test/lists/plain.txt', {
      Authorization: 'Bearer fixture-token-one',
    });
    for await (const batch of feedProviderFor('plain_list').sync(ctx)) {
      for (const entry of batch.entries) {
        const outcome = normalizer.normalize(entry);
        if (outcome.ok) accepted.push(outcome.indicator);
        else rejected[outcome.reason] = (rejected[outcome.reason] ?? 0) + 1;
      }
      complete = batch.complete;
      if (batch.complete) expect(batch.cursor).toEqual({ etag: '"e1"' });
    }
    expect(complete).toBe(true);
    expect(accepted.map((i) => [i.table, i.indicatorType, i.value])).toEqual([
      ['threat_indicators', 'domain', 'phish.ti-feed.test'],
      ['threat_indicators', 'url', 'http://phish.ti-feed.test/login'],
      ['threat_indicators', 'cidr', '198.51.100.0/24'],
      ['malware_signatures', 'file_sha256', sha256('generated-sample-8')],
    ]);
    expect(rejected).toEqual({
      duplicate: 1,
      unsupported_type: 1,
      public_suffix: 1,
      protected_value: 1,
    });
    expect(seenHeaders.at(-1)).toMatchObject({
      authorization: 'Bearer fixture-token-one',
      'user-agent': 'EmailGateway-ThreatIntel/1',
    });
    const plan = planIntelDiff({
      entries: accepted.filter((i) => i.table === 'threat_indicators'),
      existing: [],
      trust: 'high',
      now: NOW,
    });
    expect(plan.counts).toEqual({ inserted: 3, updated: 0, unchanged: 0, reactivated: 0 });
  });

  it('fails the run when a redirect points into the internal network (blocked)', async () => {
    await expect(async () => {
      for await (const batch of feedProviderFor('plain_list').sync(
        context('http://feeds.ti-feed.test/redirect'),
      )) {
        void batch;
      }
    }).rejects.toMatchObject({ name: 'FeedSyncError', code: 'blocked' });
  });
});

describe('ti-source-config/1 helpers', () => {
  it('parses per format, refuses unknown formats and oversized documents', () => {
    expect(TI_SOURCE_CONFIG_VERSION).toBe('ti-source-config/1');
    expect(parseSourceConfig('csv', { header: true, columns: { value: 'v' } })).toEqual({
      delimiter: ',',
      quote: '"',
      header: true,
      columns: { value: 'v' },
    });
    expect(() => parseSourceConfig('yara_bundle' as never, {})).toThrow(FeedConfigError);
    expect(() =>
      parseSourceConfig('csv', {
        header: true,
        columns: { value: 'v' },
        severityMap: Object.fromEntries(Array.from({ length: 2000 }, (_, i) => [`k${i}`, 'low'])),
      }),
    ).toThrow(/16 KiB/);
    expect(() =>
      parseSourceConfig('json', { itemsPointer: '/a~2', ndjson: false, fields: { value: '/v' } }),
    ).toThrow(FeedConfigError);
  });

  it('defaults removal modes per format (TI3)', () => {
    expect(defaultRemovalMode('plain_list')).toBe('expire_missing');
    expect(defaultRemovalMode('csv')).toBe('expire_missing');
    expect(defaultRemovalMode('json')).toBe('expire_missing');
    expect(defaultRemovalMode('stix_taxii', { mode: 'bundle' })).toBe('expire_missing');
    expect(defaultRemovalMode('stix_taxii', { mode: 'taxii' })).toBe('keep_until_expiry');
    expect(defaultRemovalMode('misp_feed')).toBe('keep_until_expiry');
  });
});
