import { describe, expect, it } from 'vitest';
import {
  FeedConfigError,
  FeedSyncError,
  type FeedSyncContext,
  type TiSourceDescriptor,
} from '../types';
import {
  collect,
  entriesOf,
  FakeHttp,
  type FakeRoute,
  rejectedOf,
  sha256,
  testLimits,
} from '../testing.test-support';
import { CsvAdapter } from './csv';
import { feedProviderFor, createFeedProviders } from './index';
import { JsonAdapter, resolvePointer } from './json';
import { MispFeedAdapter, mispUrls } from './misp';
import { PlainListAdapter } from './plain-list';
import { StixTaxiiAdapter, stixCategory } from './stix';

const NOW = new Date('2026-11-28T12:00:00.000Z');

function ctx(
  http: FakeHttp,
  source: Partial<TiSourceDescriptor> & Pick<TiSourceDescriptor, 'format' | 'config' | 'url'>,
  limits = testLimits(),
): FeedSyncContext {
  return {
    source: {
      key: 'fixture-feed',
      defaults: { severity: 'medium', confidence: 50, category: null, ttlDays: null },
      cursor: null,
      removalMode: 'expire_missing',
      ...source,
    },
    http,
    limits,
    signal: new AbortController().signal,
    now: () => NOW,
  };
}

const PLAIN = 'https://feeds.ti-feed.test/lists/plain.txt';

describe('adapter registry', () => {
  it('has one adapter per format with versioned names', () => {
    const providers = createFeedProviders();
    expect(Object.keys(providers)).toEqual([
      'plain_list',
      'csv',
      'json',
      'stix_taxii',
      'misp_feed',
    ]);
    for (const [format, provider] of Object.entries(providers)) {
      expect(provider.format).toBe(format);
      expect(provider.version).toBe(`ti-adapter-${format}/1`);
    }
    expect(feedProviderFor('csv')).toBeInstanceOf(CsvAdapter);
  });

  it('validates configs strictly (FeedConfigError names paths, never values)', () => {
    expect(() =>
      new PlainListAdapter().validateConfig({ indicatorType: 'domain', extra: 1 }),
    ).toThrow(FeedConfigError);
    expect(() =>
      new CsvAdapter().validateConfig({ header: false, columns: { value: 'v' } }),
    ).toThrow(/columns\.value/);
    expect(() =>
      new JsonAdapter().validateConfig({
        itemsPointer: 'items',
        ndjson: false,
        fields: { value: '/v' },
      }),
    ).toThrow(/itemsPointer/);
    expect(() =>
      new JsonAdapter().validateConfig({
        itemsPointer: '',
        ndjson: true,
        fields: { value: '/v' },
        nextPointer: '/next',
      }),
    ).toThrow(/nextPointer/);
    expect(() => new StixTaxiiAdapter().validateConfig({ mode: 'feed' })).toThrow(FeedConfigError);
    expect(() => new MispFeedAdapter().validateConfig({ includeNonIds: 'yes' })).toThrow(
      FeedConfigError,
    );
    try {
      new CsvAdapter().validateConfig({
        header: true,
        columns: { value: 'secret-looking-value', bogus: 1 },
      });
    } catch (error) {
      expect(String((error as Error).message)).not.toContain('secret-looking-value');
    }
  });
});

describe('plain_list', () => {
  const body = [
    '# fixture list (synthetic)\n',
    '; another comment\n',
    'bad-1.ti-feed.test\n',
    '\n',
    `http://phish.ti-feed.test/login trailing comment\r\n`,
    '198.51.100.7\n',
    `${'x'.repeat(5000)}\n`,
    `${sha256('generated-sample-1')}\n`,
    '203.0.113.0/24',
  ];

  it('streams values in batches, skips comments, rejects over-long lines, completes the snapshot', async () => {
    const http = FakeHttp.of({ [PLAIN]: { body, headers: { ETag: '"v7"' } } });
    const batches = await collect(
      new PlainListAdapter().sync(
        ctx(http, { format: 'plain_list', url: PLAIN, config: { indicatorType: 'auto' } }),
      ),
    );
    expect(entriesOf(batches).map((e) => e.value)).toEqual([
      'bad-1.ti-feed.test',
      'http://phish.ti-feed.test/login',
      '198.51.100.7',
      sha256('generated-sample-1'),
      '203.0.113.0/24',
    ]);
    expect(entriesOf(batches).every((e) => e.typeHint === 'auto')).toBe(true);
    expect(batches.map((b) => b.entries.length)).toEqual([3, 2]);
    expect(rejectedOf(batches)).toEqual({ too_long: 1 });
    const last = batches.at(-1)!;
    expect(last).toMatchObject({
      complete: true,
      cursor: { etag: '"v7"' },
      pages: 1,
      httpStatus: 200,
    });
    expect(batches.slice(0, -1).every((b) => !b.complete)).toBe(true);
    expect(http.requests[0]).toMatchObject({ url: PLAIN });
  });

  it('honours custom comment prefixes and a fixed type', async () => {
    const http = FakeHttp.of({
      [PLAIN]: { body: '// c\n# not a comment here\nbad.ti-feed.test\n' },
    });
    const batches = await collect(
      new PlainListAdapter().sync(
        ctx(http, {
          format: 'plain_list',
          url: PLAIN,
          config: { indicatorType: 'domain', commentPrefixes: ['//'] },
        }),
      ),
    );
    expect(entriesOf(batches)).toEqual([
      { value: '#', typeHint: 'domain' },
      { value: 'bad.ti-feed.test', typeHint: 'domain' },
    ]);
  });

  it('sends the stored validators and reports 304 as notModified (no removals)', async () => {
    const http = FakeHttp.of({ [PLAIN]: { status: 304 } });
    const batches = await collect(
      new PlainListAdapter().sync(
        ctx(http, {
          format: 'plain_list',
          url: PLAIN,
          config: { indicatorType: 'auto' },
          cursor: { etag: '"v7"', lastModified: 'Sat, 28 Nov 2026 10:00:00 GMT' },
        }),
      ),
    );
    expect(http.requests[0]?.headers).toEqual({
      'If-None-Match': '"v7"',
      'If-Modified-Since': 'Sat, 28 Nov 2026 10:00:00 GMT',
    });
    expect(batches).toEqual([
      { entries: [], complete: false, notModified: true, pages: 1, httpStatus: 304 },
    ]);
  });

  it('stops at the entry limit (entry_limit, partial)', async () => {
    const lines = Array.from({ length: 20 }, (_, i) => `d${i}.ti-feed.test\n`);
    const http = FakeHttp.of({ [PLAIN]: { body: lines } });
    const batches = await collect(
      new PlainListAdapter().sync(
        ctx(
          http,
          { format: 'plain_list', url: PLAIN, config: { indicatorType: 'domain' } },
          testLimits({ maxEntries: 7 }),
        ),
      ),
    );
    expect(entriesOf(batches)).toHaveLength(7);
    expect(batches.at(-1)).toMatchObject({ complete: false, warnings: ['entry_limit'] });
  });

  it('keeps entries streamed before the byte cap and finishes partial (byte_limit)', async () => {
    const lines = Array.from({ length: 10 }, (_, i) => `d${i}.ti-feed.test\n`);
    const http = FakeHttp.of({ [PLAIN]: { body: lines } });
    const batches = await collect(
      new PlainListAdapter().sync(
        ctx(
          http,
          { format: 'plain_list', url: PLAIN, config: { indicatorType: 'domain' } },
          testLimits({ maxBytes: 60 }),
        ),
      ),
    );
    expect(entriesOf(batches).length).toBeGreaterThan(0);
    expect(entriesOf(batches).length).toBeLessThan(10);
    expect(batches.at(-1)).toMatchObject({ complete: false, warnings: ['byte_limit'] });
  });

  it('fails the run on transport errors with the TI_SYNC_ERROR_CODES outcome', async () => {
    for (const [route, code] of [
      [{ status: 500 }, 'http_status'],
      [{ status: 401 }, 'auth_error'],
      [{ failure: 'blocked' as const }, 'blocked'],
      [{ failure: 'tls_error' as const }, 'tls_error'],
    ] as const) {
      const http = FakeHttp.of({ [PLAIN]: route });
      await expect(
        collect(
          new PlainListAdapter().sync(
            ctx(http, { format: 'plain_list', url: PLAIN, config: { indicatorType: 'auto' } }),
          ),
        ),
      ).rejects.toMatchObject({ name: 'FeedSyncError', code });
    }
  });
});

describe('csv', () => {
  const URL_ = 'https://feeds.ti-feed.test/csv/feed.csv';
  const csv = [
    'Indicator,Kind,Level,Score,Class,Seen,Until,Ref,Labels\n',
    'bad.ti-feed.test,hostname,crit,90,phish,2026-11-01T00:00:00Z,2027-01-01T00:00:00Z,ref-1,"tlp:green;family:x"\n',
    '"http://phish.ti-feed.test/a,b",url,low,,,,,,\n',
    '198.51.100.9,weird-kind,high,10,,,,,\n',
    ',domain,high,10,,,,,\n',
    'broken"field,domain\n',
  ];
  const config = {
    header: true,
    columns: {
      value: 'indicator',
      type: 'Kind',
      severity: 'Level',
      confidence: 'Score',
      category: 'Class',
      firstSeen: 'Seen',
      expires: 'Until',
      externalId: 'Ref',
      tags: 'Labels',
    },
    severityMap: { crit: 'critical' },
    categoryMap: { phish: 'phishing' },
  };

  it('maps columns by header name with value maps; rejects bad rows', async () => {
    const http = FakeHttp.of({ [URL_]: { body: csv } });
    const batches = await collect(
      new CsvAdapter().sync(ctx(http, { format: 'csv', url: URL_, config })),
    );
    expect(entriesOf(batches)).toEqual([
      {
        value: 'bad.ti-feed.test',
        typeHint: 'domain',
        severity: 'critical',
        confidence: 90,
        category: 'phishing',
        firstSeen: new Date('2026-11-01T00:00:00Z'),
        expires: new Date('2027-01-01T00:00:00Z'),
        externalId: 'ref-1',
        tags: ['tlp:green', 'family:x'],
      },
      { value: 'http://phish.ti-feed.test/a,b', typeHint: 'url', severity: 'low' },
    ]);
    expect(rejectedOf(batches)).toEqual({ invalid_value: 3 });
    expect(batches.at(-1)?.complete).toBe(true);
  });

  it('maps columns by index without a header and uses the fixed type', async () => {
    const http = FakeHttp.of({ [URL_]: { body: 'x;bad.ti-feed.test;high\ny;198.51.100.1;low\n' } });
    const batches = await collect(
      new CsvAdapter().sync(
        ctx(http, {
          format: 'csv',
          url: URL_,
          config: {
            delimiter: ';',
            header: false,
            columns: { value: 1, severity: 2 },
            fixedType: 'auto',
          },
        }),
      ),
    );
    expect(entriesOf(batches)).toEqual([
      { value: 'bad.ti-feed.test', typeHint: 'auto', severity: 'high' },
      { value: '198.51.100.1', typeHint: 'auto', severity: 'low' },
    ]);
  });

  it('fails with config_invalid when a mapped header column is missing', async () => {
    const http = FakeHttp.of({ [URL_]: { body: 'a,b\n1,2\n' } });
    await expect(
      collect(
        new CsvAdapter().sync(
          ctx(http, {
            format: 'csv',
            url: URL_,
            config: { header: true, columns: { value: 'nope' } },
          }),
        ),
      ),
    ).rejects.toMatchObject({ code: 'config_invalid' });
  });

  it('rejects over-long records as too_long', async () => {
    const http = FakeHttp.of({ [URL_]: { body: `${'z'.repeat(200)}\nok.ti-feed.test\n` } });
    const batches = await collect(
      new CsvAdapter().sync(
        ctx(
          http,
          { format: 'csv', url: URL_, config: { header: false, columns: { value: 0 } } },
          testLimits({ maxLineBytes: 100 }),
        ),
      ),
    );
    expect(entriesOf(batches).map((e) => e.value)).toEqual(['ok.ti-feed.test']);
    expect(rejectedOf(batches)).toEqual({ too_long: 1 });
  });
});

describe('json', () => {
  const BASE = 'https://feeds.ti-feed.test/json/items';
  const page = (n: number, next: string | null) =>
    JSON.stringify({
      data: {
        items: [
          {
            ioc: { v: `p${n}a.ti-feed.test` },
            t: 'host',
            sev: 'hi',
            conf: '75',
            cat: 'malware',
            tags: ['tlp:amber'],
          },
          { ioc: { v: `p${n}b.ti-feed.test` }, t: 'domain', exp: 1_900_000_000 },
          { ioc: { v: 42 } },
        ],
      },
      links: { 'next/page': next },
    });
  const config = {
    itemsPointer: '/data/items',
    ndjson: false,
    fields: {
      value: '/ioc/v',
      type: '/t',
      severity: '/sev',
      confidence: '/conf',
      category: '/cat',
      expires: '/exp',
      tags: '/tags',
    },
    typeMap: { host: 'domain' },
    severityMap: { hi: 'high' },
    nextPointer: '/links/next~1page',
  };

  it('resolves RFC 6901 pointers', () => {
    const doc = { a: { 'b/c': [10, { '~k': 'v' }] } };
    expect(resolvePointer(doc, '')).toBe(doc);
    expect(resolvePointer(doc, '/a/b~1c/0')).toBe(10);
    expect(resolvePointer(doc, '/a/b~1c/1/~0k')).toBe('v');
    expect(resolvePointer(doc, '/a/missing')).toBeUndefined();
    expect(resolvePointer(doc, '/a/b~1c/01')).toBeUndefined();
    expect(resolvePointer(doc, 'a')).toBeUndefined();
    expect(resolvePointer(Object.create({ inherited: 1 }), '/inherited')).toBeUndefined();
  });

  it('follows same-origin next pages and completes after the last', async () => {
    const http = FakeHttp.of({
      [BASE]: { body: page(1, '/json/items?page=2') },
      [`${BASE}?page=2`]: { body: page(2, null) },
    });
    const batches = await collect(
      new JsonAdapter().sync(ctx(http, { format: 'json', url: BASE, config })),
    );
    expect(entriesOf(batches).map((e) => e.value)).toEqual([
      'p1a.ti-feed.test',
      'p1b.ti-feed.test',
      'p2a.ti-feed.test',
      'p2b.ti-feed.test',
    ]);
    expect(entriesOf(batches)[0]).toMatchObject({
      typeHint: 'domain',
      severity: 'high',
      confidence: 75,
      category: 'malware',
      tags: ['tlp:amber'],
    });
    expect(entriesOf(batches)[1]?.expires).toEqual(new Date(1_900_000_000_000));
    expect(rejectedOf(batches)).toEqual({ invalid_value: 2 });
    expect(batches.at(-1)).toMatchObject({ complete: true, pages: 2 });
    expect(http.requests.map((r) => r.url)).toEqual([BASE, `${BASE}?page=2`]);
  });

  it('refuses a cross-origin next page (blocked), a loop and a non-array items pointer', async () => {
    const cross = FakeHttp.of({ [BASE]: { body: page(1, 'https://elsewhere.test/items') } });
    await expect(
      collect(new JsonAdapter().sync(ctx(cross, { format: 'json', url: BASE, config }))),
    ).rejects.toMatchObject({
      code: 'blocked',
      detail: 'next_cross_origin',
    });
    const loop = FakeHttp.of({ [BASE]: { body: page(1, BASE) } });
    await expect(
      collect(new JsonAdapter().sync(ctx(loop, { format: 'json', url: BASE, config }))),
    ).rejects.toMatchObject({
      code: 'parse_error',
      detail: 'pagination_loop',
    });
    const bad = FakeHttp.of({ [BASE]: { body: '{"data":{"items":{}}}' } });
    await expect(
      collect(new JsonAdapter().sync(ctx(bad, { format: 'json', url: BASE, config }))),
    ).rejects.toMatchObject({
      code: 'parse_error',
    });
  });

  it('stops at maxPages (page_limit, partial) and refuses an oversized document', async () => {
    const http = new FakeHttp((url) => ({
      body: page(
        Number(url.searchParams.get('page') ?? 1),
        `/json/items?page=${Number(url.searchParams.get('page') ?? 1) + 1}`,
      ),
    }));
    const batches = await collect(
      new JsonAdapter().sync(
        ctx(http, { format: 'json', url: BASE, config }, testLimits({ maxPages: 3 })),
      ),
    );
    expect(http.requests).toHaveLength(3);
    expect(batches.at(-1)).toMatchObject({ complete: false, warnings: ['page_limit'] });
    const big = FakeHttp.of({ [BASE]: { body: page(1, null) } });
    await expect(
      collect(
        new JsonAdapter().sync(
          ctx(big, { format: 'json', url: BASE, config }, testLimits({ maxJsonBytes: 50 })),
        ),
      ),
    ).rejects.toMatchObject({ code: 'too_large' });
  });

  it('streams NDJSON line by line', async () => {
    const http = FakeHttp.of({
      [`${BASE}.ndjson`]: {
        body: [
          '{"v":"a.ti-feed.test"}\n{"v":"b.ti',
          '-feed.test","s":"critical"}\nnot json\n\n{"v":""}\n',
        ],
      },
    });
    const batches = await collect(
      new JsonAdapter().sync(
        ctx(http, {
          format: 'json',
          url: `${BASE}.ndjson`,
          config: { itemsPointer: '', ndjson: true, fields: { value: '/v', severity: '/s' } },
        }),
      ),
    );
    expect(entriesOf(batches)).toEqual([
      { value: 'a.ti-feed.test', typeHint: 'auto' },
      { value: 'b.ti-feed.test', typeHint: 'auto', severity: 'critical' },
    ]);
    expect(rejectedOf(batches)).toEqual({ invalid_value: 2 });
    expect(batches.at(-1)?.complete).toBe(true);
  });
});

describe('stix_taxii', () => {
  const COLLECTION = 'https://feeds.ti-feed.test/taxii2/api/collections/c1/objects/';
  const indicator = (id: string, pattern: string, extra: Record<string, unknown> = {}) => ({
    type: 'indicator',
    spec_version: '2.1',
    id: `indicator--${id}`,
    pattern,
    pattern_type: 'stix',
    valid_from: '2026-11-01T00:00:00Z',
    ...extra,
  });

  it('maps a bundle: confidence, validity, revoked, categories, labels, unsupported patterns', async () => {
    const bundle = {
      type: 'bundle',
      id: 'bundle--1',
      objects: [
        { type: 'identity', id: 'identity--x', name: 'fixture' },
        indicator(
          '00000000-0000-4000-8000-000000000001',
          "[domain-name:value = 'bad.ti-feed.test']",
          {
            confidence: 85,
            valid_until: '2027-02-01T00:00:00Z',
            indicator_types: ['malicious-activity', 'phishing'],
            labels: ['TLP:GREEN'],
          },
        ),
        indicator(
          '00000000-0000-4000-8000-000000000002',
          "[url:value = 'http://gone.ti-feed.test/']",
          { revoked: true },
        ),
        indicator('00000000-0000-4000-8000-000000000003', "[process:name = 'x']"),
        indicator('00000000-0000-4000-8000-000000000004', "[domain-name:value = 'x.test']", {
          pattern_type: 'sigma',
        }),
        indicator(
          '00000000-0000-4000-8000-000000000005',
          `[file:hashes.MD5 = '${'d'.repeat(32)}']`,
        ),
      ],
    };
    const http = FakeHttp.of({
      'https://feeds.ti-feed.test/stix/bundle.json': { body: JSON.stringify(bundle) },
    });
    const batches = await collect(
      new StixTaxiiAdapter().sync(
        ctx(http, {
          format: 'stix_taxii',
          url: 'https://feeds.ti-feed.test/stix/bundle.json',
          config: { mode: 'bundle' },
        }),
      ),
    );
    expect(entriesOf(batches)).toEqual([
      {
        value: 'bad.ti-feed.test',
        typeHint: 'domain',
        confidence: 85,
        category: 'phishing',
        firstSeen: new Date('2026-11-01T00:00:00Z'),
        expires: new Date('2027-02-01T00:00:00Z'),
        externalId: 'indicator--00000000-0000-4000-8000-000000000001',
        tags: ['tlp:green'],
      },
      {
        value: 'http://gone.ti-feed.test/',
        typeHint: 'url',
        firstSeen: new Date('2026-11-01T00:00:00Z'),
        externalId: 'indicator--00000000-0000-4000-8000-000000000002',
        revoked: true,
      },
    ]);
    expect(rejectedOf(batches)).toEqual({ unsupported_pattern: 2, unsupported_hash: 1 });
    expect(batches.at(-1)?.complete).toBe(true);
    const notBundle = FakeHttp.of({
      'https://feeds.ti-feed.test/stix/bundle.json': { body: '{"type":"x"}' },
    });
    await expect(
      collect(
        new StixTaxiiAdapter().sync(
          ctx(notBundle, {
            format: 'stix_taxii',
            url: 'https://feeds.ti-feed.test/stix/bundle.json',
            config: { mode: 'bundle' },
          }),
        ),
      ),
    ).rejects.toMatchObject({ code: 'parse_error' });
  });

  it('maps labels to categories (most specific first)', () => {
    expect(stixCategory({ indicator_types: ['malicious-activity'] })).toBe('other');
    expect(stixCategory({ labels: ['command-and-control', 'compromised'] })).toBe('c2');
    expect(stixCategory({ indicator_types: ['malware'], labels: ['phishing'] })).toBe('phishing');
    expect(stixCategory({ indicator_types: ['attribution'] })).toBeNull();
  });

  it('pages a TAXII collection with added_after, next and the date-added cursor', async () => {
    const http = new FakeHttp((url): FakeRoute => {
      const next = url.searchParams.get('next');
      if (next === null) {
        return {
          headers: {
            'X-TAXII-Date-Added-Last': '2026-11-27T10:00:00.000Z',
            'Content-Type': 'application/taxii+json;version=2.1',
          },
          body: JSON.stringify({
            more: true,
            next: 'page-2',
            objects: [
              indicator(
                '00000000-0000-4000-8000-00000000000a',
                "[ipv4-addr:value = '198.51.100.0/24']",
              ),
            ],
          }),
        };
      }
      return {
        headers: { 'X-TAXII-Date-Added-Last': '2026-11-28T09:00:00.000Z' },
        body: JSON.stringify({
          more: false,
          objects: [
            indicator(
              '00000000-0000-4000-8000-00000000000b',
              "[email-addr:value = 'x@bad.ti-feed.test']",
            ),
          ],
        }),
      };
    });
    const batches = await collect(
      new StixTaxiiAdapter().sync(
        ctx(http, {
          format: 'stix_taxii',
          url: COLLECTION,
          config: { mode: 'taxii', pageLimit: 2 },
          cursor: { addedAfter: '2026-11-20T00:00:00.000Z' },
          removalMode: 'keep_until_expiry',
        }),
      ),
    );
    expect(entriesOf(batches).map((e) => [e.typeHint, e.value])).toEqual([
      ['cidr', '198.51.100.0/24'],
      ['email', 'x@bad.ti-feed.test'],
    ]);
    const first = new URL(http.requests[0]!.url);
    expect(first.searchParams.get('added_after')).toBe('2026-11-20T00:00:00.000Z');
    expect(first.searchParams.get('match[type]')).toBe('indicator');
    expect(first.searchParams.get('limit')).toBe('2');
    expect(http.requests[0]!.accept).toBe('application/taxii+json;version=2.1');
    expect(new URL(http.requests[1]!.url).searchParams.get('next')).toBe('page-2');
    expect(batches.at(-1)).toMatchObject({
      complete: true,
      cursor: { addedAfter: '2026-11-28T09:00:00.000Z' },
      pages: 2,
    });
  });

  it('drops a cursor far in the future (cursor_reset) and stops at maxPages', async () => {
    const http = new FakeHttp(() => ({
      body: JSON.stringify({ more: true, next: `n${Math.random()}`, objects: [] }),
    }));
    const batches = await collect(
      new StixTaxiiAdapter().sync(
        ctx(
          http,
          {
            format: 'stix_taxii',
            url: COLLECTION,
            config: { mode: 'taxii' },
            cursor: { addedAfter: '2030-01-01T00:00:00.000Z' },
          },
          testLimits({ maxPages: 2 }),
        ),
      ),
    );
    expect(new URL(http.requests[0]!.url).searchParams.has('added_after')).toBe(false);
    expect(http.requests).toHaveLength(2);
    expect(batches.at(-1)).toMatchObject({ complete: false });
    expect(batches.at(-1)?.warnings?.sort()).toEqual(['cursor_reset', 'page_limit']);
  });
});

describe('misp_feed', () => {
  const BASE = 'https://feeds.ti-feed.test/misp/';
  const E1 = '5f0c0000-0000-4000-8000-000000000001';
  const E2 = '5f0c0000-0000-4000-8000-000000000002';
  const E3 = '5f0c0000-0000-4000-8000-000000000003';
  const A = (n: number) => `6a000000-0000-4000-8000-00000000000${n}`;
  const manifest = {
    [E1]: { info: 'one', timestamp: '1700000100' },
    [E2]: { info: 'two', timestamp: '1700000200' },
    [E3]: { info: 'old', timestamp: '1600000000' },
    '../../etc/passwd': { timestamp: '1800000000' },
  };
  const event1 = {
    Event: {
      uuid: E1,
      threat_level_id: '1',
      Tag: [{ name: 'tlp:green' }],
      Attribute: [
        { type: 'domain', value: 'bad.ti-feed.test', to_ids: true, uuid: A(1) },
        {
          type: 'ip-dst|port',
          value: '198.51.100.7|443',
          to_ids: true,
          uuid: A(2),
          Tag: [{ name: 'family:x' }],
        },
        {
          type: 'filename|sha256',
          value: `dropper.bin|${sha256('generated-sample-2')}`,
          to_ids: true,
        },
        { type: 'md5', value: 'e'.repeat(32), to_ids: true },
        { type: 'text', value: 'note', to_ids: false },
        { type: 'url', value: 'http://soft.ti-feed.test/', to_ids: false },
        { type: 'hostname', value: 'gone.ti-feed.test', to_ids: true, deleted: true },
      ],
      Object: [{ Attribute: [{ type: 'ip-src', value: '203.0.113.0/24', to_ids: true }] }],
    },
  };
  const event2 = {
    Event: {
      uuid: E2,
      threat_level_id: '4',
      Attribute: [{ type: 'email-src', value: 'x@bad.ti-feed.test', to_ids: '1' }],
    },
  };
  const routes = {
    [`${BASE}manifest.json`]: { body: JSON.stringify(manifest) },
    [`${BASE}${E1}.json`]: { body: JSON.stringify(event1) },
    [`${BASE}${E2}.json`]: { body: JSON.stringify(event2) },
  };

  it('derives the manifest URL and the event base', () => {
    expect(mispUrls('https://feeds.ti-feed.test/misp')).toEqual({
      manifest: 'https://feeds.ti-feed.test/misp/manifest.json',
      base: new URL('https://feeds.ti-feed.test/misp/'),
    });
    expect(mispUrls('https://feeds.ti-feed.test/misp/manifest.json?x=1').manifest).toBe(
      'https://feeds.ti-feed.test/misp/manifest.json',
    );
  });

  it('reads newer events oldest first and maps attributes, IDS flags, deletions, levels and tags', async () => {
    const http = FakeHttp.of(routes);
    const batches = await collect(
      new MispFeedAdapter().sync(
        ctx(http, {
          format: 'misp_feed',
          url: BASE,
          config: { includeNonIds: false },
          cursor: { mispTimestamp: 1_650_000_000 },
          removalMode: 'keep_until_expiry',
        }),
      ),
    );
    expect(http.requests.map((r) => r.url)).toEqual([
      `${BASE}manifest.json`,
      `${BASE}${E1}.json`,
      `${BASE}${E2}.json`,
    ]);
    expect(entriesOf(batches)).toEqual([
      {
        value: 'bad.ti-feed.test',
        typeHint: 'domain',
        severity: 'high',
        externalId: A(1),
        tags: ['tlp:green'],
      },
      {
        value: '198.51.100.7',
        typeHint: 'ip',
        severity: 'high',
        externalId: A(2),
        tags: ['tlp:green', 'family:x'],
      },
      {
        value: sha256('generated-sample-2'),
        typeHint: 'file_sha256',
        severity: 'high',
        tags: ['tlp:green'],
      },
      {
        value: 'gone.ti-feed.test',
        typeHint: 'domain',
        severity: 'high',
        tags: ['tlp:green'],
        revoked: true,
      },
      { value: '203.0.113.0/24', typeHint: 'cidr', severity: 'high', tags: ['tlp:green'] },
      { value: 'x@bad.ti-feed.test', typeHint: 'email' },
    ]);
    expect(rejectedOf(batches)).toEqual({ unsupported_hash: 1, unsupported_type: 1, not_ids: 1 });
    expect(batches.at(-1)).toMatchObject({
      complete: true,
      cursor: { mispTimestamp: 1_700_000_200 },
      pages: 3,
    });
  });

  it('includes non-IDS attributes with confidence at most 30 when configured', async () => {
    const http = FakeHttp.of(routes);
    const batches = await collect(
      new MispFeedAdapter().sync(
        ctx(http, {
          format: 'misp_feed',
          url: BASE,
          config: { includeNonIds: true },
          cursor: { mispTimestamp: 1_700_000_150 },
        }),
      ),
    );
    expect(entriesOf(batches)).toEqual([{ value: 'x@bad.ti-feed.test', typeHint: 'email' }]);
    const all = await collect(
      new MispFeedAdapter().sync(
        ctx(FakeHttp.of(routes), {
          format: 'misp_feed',
          url: BASE,
          config: { includeNonIds: true },
          cursor: { mispTimestamp: 1_650_000_000 },
        }),
      ),
    );
    expect(entriesOf(all).find((e) => e.value === 'http://soft.ti-feed.test/')).toMatchObject({
      maxConfidence: 30,
    });
    expect(rejectedOf(all)).toEqual({ unsupported_hash: 1, unsupported_type: 1 });
  });

  it('stops at maxEvents with the cursor at the last event read (entry_limit, partial)', async () => {
    const http = FakeHttp.of(routes);
    const batches = await collect(
      new MispFeedAdapter().sync(
        ctx(http, {
          format: 'misp_feed',
          url: BASE,
          config: { includeNonIds: false, maxEvents: 1 },
          cursor: { mispTimestamp: 1_650_000_000 },
        }),
      ),
    );
    expect(http.requests).toHaveLength(2);
    expect(batches.at(-1)).toMatchObject({
      complete: false,
      cursor: { mispTimestamp: 1_700_000_100 },
      warnings: ['entry_limit'],
    });
  });

  it('fails the run when an event file fails or is malformed (cursor not advanced)', async () => {
    const missing = FakeHttp.of({ [`${BASE}manifest.json`]: routes[`${BASE}manifest.json`] });
    await expect(
      collect(
        new MispFeedAdapter().sync(
          ctx(missing, { format: 'misp_feed', url: BASE, config: { includeNonIds: false } }),
        ),
      ),
    ).rejects.toBeInstanceOf(FeedSyncError);
    const bad = FakeHttp.of({ ...routes, [`${BASE}${E3}.json`]: { body: '{"nope":1}' } });
    await expect(
      collect(
        new MispFeedAdapter().sync(
          ctx(bad, { format: 'misp_feed', url: BASE, config: { includeNonIds: false } }),
        ),
      ),
    ).rejects.toMatchObject({ code: 'parse_error', detail: 'event_invalid' });
  });
});
