import { describe, expect, it } from 'vitest';
import { HtmlTooComplexError, parseHtmlBounded } from './bounded-parse';
import { collectDataImages } from './data-images';
import { extractMessageUrls, rewritableOccurrences } from './collect';
import { extractFromHtml, findMetaRefresh, srcsetUrls } from './html';
import { extractFromText } from './text';
import { extractLandingFeatures } from '../landing';

/** Step 14.1 CONTENT-01: hostile parts cost bounded, near-linear time. */
const timed = <T>(run: () => T): { value: T; ms: number } => {
  const started = performance.now();
  const value = run();
  return { value, ms: performance.now() - started };
};

describe('parseHtmlBounded', () => {
  it('parses ordinary markup like parse5', () => {
    const doc = parseHtmlBounded('<p>a<b>b</b></p>');
    expect(doc.childNodes.some((n) => n.nodeName === 'html')).toBe(true);
  });

  it.each([
    ['unclosed div', '<div>', 'depth'],
    ['unclosed formatting', '<b>', 'depth'],
    ['nested templates', '<template>', 'depth'],
    ['table/formatting pairs', '<nobr><table>', 'elements'],
    ['font/table pairs', '<font><table>', 'elements'],
  ])('aborts quickly on %s', (_name, unit, reason) => {
    const html = unit.repeat(Math.ceil(1_048_576 / unit.length));
    const { value, ms } = timed(() => {
      try {
        parseHtmlBounded(html);
        return null;
      } catch (err) {
        return err;
      }
    });
    expect(value).toBeInstanceOf(HtmlTooComplexError);
    expect((value as HtmlTooComplexError).reason).toBe(reason);
    expect(ms).toBeLessThan(3_000);
  });

  it('honours explicit limits', () => {
    expect(() => parseHtmlBounded('<div>'.repeat(20), { maxDepth: 10 })).toThrow(
      HtmlTooComplexError,
    );
    expect(() => parseHtmlBounded('<i></i>'.repeat(20), { maxElements: 10 })).toThrow(
      HtmlTooComplexError,
    );
    expect(() => parseHtmlBounded('<div>'.repeat(5), { maxDepth: 10 })).not.toThrow();
  });
});

describe('hostile parts (CONTENT-01)', () => {
  it('trims a long run of unbalanced closing brackets in linear time', () => {
    const text = `see http://a.example/${')'.repeat(200_000)} now`;
    const { value, ms } = timed(() => extractFromText(text));
    expect(value.occurrences.map((o) => o.raw)).toEqual(['http://a.example/']);
    expect(ms).toBeLessThan(1_000);
  });

  it('keeps balanced brackets and drops trailing punctuation as before', () => {
    const raws = extractFromText(
      'a http://w.example/wiki/A_(b)). b http://x.example/[1]]], c (http://y.example/q?a=(1))!',
    ).occurrences.map((o) => o.raw);
    expect(raws).toEqual([
      'http://w.example/wiki/A_(b)',
      'http://x.example/[1]',
      'http://y.example/q?a=(1)',
    ]);
  });

  it('strips srcset commas in linear time', () => {
    const { value, ms } = timed(() => srcsetUrls(`a${','.repeat(200_000)}b,`));
    // One URL (interior commas belong to it); only the trailing comma ends the candidate.
    expect(value).toHaveLength(1);
    expect(value[0] === `a${','.repeat(200_000)}b`).toBe(true);
    expect(ms).toBeLessThan(1_000);
  });

  it('marks an over-complex HTML part incomplete and still sees its URLs (not rewritable)', () => {
    const html = `<a href="http://deep.example/x">x</a>${'<div>'.repeat(200_000)}`;
    const { value, ms } = timed(() => extractFromHtml(html));
    expect(ms).toBeLessThan(3_000);
    expect(value.limitHit).toBe(true);
    expect(value.occurrences.map((o) => o.candidate)).toEqual(['http://deep.example/x']);
    expect(value.occurrences.every((o) => !o.rewritable)).toBe(true);
    expect(rewritableOccurrences('html', html)).toEqual([]);
    const message = extractMessageUrls([{ kind: 'html', origin: 'body', content: html }]);
    expect(message.limitHit).toBe(true);
    expect(message.messageCodes['limit.url_count']).toBe(1);
  });

  it('bounds the other parse5 callers', () => {
    const deep = `<meta http-equiv=refresh content="0;url=http://r.example/">${'<div>'.repeat(200_000)}`;
    expect(findMetaRefresh(deep)).toBeNull();
    expect(
      collectDataImages(`<img src="data:image/png;base64,AAAA">${'<div>'.repeat(200_000)}`, {
        maxImages: 5,
        maxBytes: 1024,
      }),
    ).toEqual({ images: [], truncated: true });
    expect(extractLandingFeatures(`<form>${'<div>'.repeat(200_000)}`, 'http://p.example/')).toEqual(
      {
        passwordFields: 0,
        forms: 0,
        crossOriginFormAction: false,
        formActionHosts: [],
        titleBrandMatches: [],
      },
    );
  });
});
