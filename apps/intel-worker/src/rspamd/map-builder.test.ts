import { describe, expect, it } from 'vitest';
import { buildRspamdMap, conditionalAnswer } from './map-builder';

const at = (n: number) => new Date(Date.UTC(2026, 10, 28, 0, 0, n));

describe('Rspamd host map (TI16)', () => {
  it('lists plain hosts once, sorted, with a stable strong ETag', () => {
    const map = buildRspamdMap(
      [
        { value: 'Phish.TI-feed.test', listedAt: at(1) },
        { value: 'bad.ti-feed.test', listedAt: at(2) },
        { value: 'phish.ti-feed.test', listedAt: at(3) },
        { value: 'http://url.ti-feed.test/x', listedAt: at(4) },
        { value: '192.0.2.10', listedAt: at(5) },
        { value: '198.51.100.0/24', listedAt: at(6) },
        { value: 'bad host.test', listedAt: at(7) },
      ],
      100,
    );
    expect(map.body).toBe(
      '# eg-bad-url-hosts (intel-worker, step ATP-1 TI16): 2 hosts\nbad.ti-feed.test\nphish.ti-feed.test\n',
    );
    expect(map.entries).toBe(2);
    expect(map.capped).toBe(false);
    expect(map.etag).toMatch(/^"[0-9a-f]{32}"$/);
    expect(
      buildRspamdMap(
        [
          { value: 'bad.ti-feed.test', listedAt: at(9) },
          { value: 'phish.ti-feed.test', listedAt: at(1) },
        ],
        100,
      ).etag,
    ).toBe(map.etag);
  });

  it('keeps the newest listings when capped', () => {
    const map = buildRspamdMap(
      [
        { value: 'old.ti-feed.test', listedAt: at(1) },
        { value: 'new.ti-feed.test', listedAt: at(9) },
        { value: 'mid.ti-feed.test', listedAt: at(5) },
      ],
      2,
    );
    expect(map.capped).toBe(true);
    expect(map.entries).toBe(2);
    expect(map.body).toContain('new.ti-feed.test');
    expect(map.body).toContain('mid.ti-feed.test');
    expect(map.body).not.toContain('old.ti-feed.test');
  });

  it('builds an empty map without candidates', () => {
    const map = buildRspamdMap([], 10);
    expect(map.entries).toBe(0);
    expect(map.body).toBe('# eg-bad-url-hosts (intel-worker, step ATP-1 TI16): 0 hosts\n');
  });

  it('answers conditional requests (If-None-Match before If-Modified-Since)', () => {
    const lastModified = new Date('2026-11-28T10:00:00.500Z');
    const etag = '"abc"';
    expect(conditionalAnswer({ ifNoneMatch: '"abc"' }, etag, lastModified)).toBe('not_modified');
    expect(conditionalAnswer({ ifNoneMatch: '"x", W/"abc"' }, etag, lastModified)).toBe(
      'not_modified',
    );
    expect(conditionalAnswer({ ifNoneMatch: '*' }, etag, lastModified)).toBe('not_modified');
    expect(
      conditionalAnswer(
        { ifNoneMatch: '"x"', ifModifiedSince: lastModified.toUTCString() },
        etag,
        lastModified,
      ),
    ).toBe('full');
    expect(
      conditionalAnswer({ ifModifiedSince: lastModified.toUTCString() }, etag, lastModified),
    ).toBe('not_modified');
    expect(
      conditionalAnswer({ ifModifiedSince: 'Sat, 28 Nov 2026 09:59:59 GMT' }, etag, lastModified),
    ).toBe('full');
    expect(conditionalAnswer({ ifModifiedSince: 'garbage' }, etag, lastModified)).toBe('full');
    expect(conditionalAnswer({}, etag, lastModified)).toBe('full');
  });
});
