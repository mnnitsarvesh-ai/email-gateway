import { describe, expect, it } from 'vitest';
import { fakePdf } from './fake-playwright.test-support';
import { countPdfPages, isPdf } from './page-count';

describe('countPdfPages', () => {
  it('counts /Type /Page objects and never /Pages', () => {
    expect(countPdfPages(fakePdf(1))).toBe(1);
    expect(countPdfPages(fakePdf(7))).toBe(7);
  });

  it('accepts any whitespace and rejects longer names', () => {
    const pdf = Buffer.from(
      '%PDF-1.7\n<</Type/Page>> <</Type /Page\n>> <</Type\n/Page/Parent 2 0 R>> <</Type /Pages>> <</Type /PageLabel>> <</Type /Page_x>>',
    );
    expect(countPdfPages(pdf)).toBe(3);
  });

  it('works on a Buffer slice and on binary content', () => {
    const big = Buffer.concat([Buffer.from([0, 255, 128, 47]), fakePdf(3), Buffer.from([0xff])]);
    expect(countPdfPages(big.subarray(4, big.length - 1))).toBe(3);
    expect(countPdfPages(Buffer.alloc(0))).toBe(0);
  });
});

describe('isPdf', () => {
  it('requires the %PDF- header', () => {
    expect(isPdf(fakePdf())).toBe(true);
    expect(isPdf(Buffer.from('%PDF'))).toBe(false);
    expect(isPdf(Buffer.from('<html>%PDF-1.4'))).toBe(false);
  });
});
