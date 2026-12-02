import { describe, expect, it } from 'vitest';
import { pdfOptions } from './chromium';
import {
  escapeHtml,
  footerTemplate,
  headerSlots,
  headerTemplate,
  sanitizeHeaderValue,
} from './header-footer';

const header = {
  title: 'Security report: last 7 days',
  period: '2026-11-25 00:00 – 2026-12-02 00:00 UTC',
  generated: '2026-12-02 09:00 UTC',
};

describe('header and footer templates', () => {
  it('place title left, period right, generated and page numbers in the footer', () => {
    const h = headerTemplate(header);
    expect(h.indexOf('Security report: last 7 days')).toBeLessThan(h.indexOf('2026-11-25 00:00'));
    const f = footerTemplate(header);
    expect(f).toContain('Generated 2026-12-02 09:00 UTC');
    expect(f).toContain(
      'Page <span class="pageNumber"></span> of <span class="totalPages"></span>',
    );
    for (const t of [h, f]) {
      expect(t).toContain('font-size:8px');
      expect(t).toContain('color:#52514e');
      expect(t).toContain('justify-content:space-between');
      expect(t).toContain('padding:0 12mm');
      expect(t).not.toMatch(/<img|<script|url\(|https?:|src=|href=/i);
    }
  });

  it('escape hostile values (script, quotes, ampersands)', () => {
    const hostile = {
      title: '<script>alert(1)</script><img src=x onerror=alert(2)>',
      period: `"'><svg onload=alert(3)>&amp;`,
      generated: '</span></div><script>x()</script>',
    };
    const h = headerTemplate(hostile) + footerTemplate(hostile);
    expect(h).not.toMatch(/<script|<img|<svg|<\/span><\/div><script/);
    expect(h).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(h).toContain('&quot;&#39;&gt;&lt;svg onload=alert(3)&gt;&amp;amp;');
    // Only the template's own tags remain.
    const tags = h.match(/<\/?[a-z]+/g) ?? [];
    expect(new Set(tags)).toEqual(new Set(['<div', '<span', '</span', '</div']));
  });

  it('remove controls, bidi and zero-width characters and trim', () => {
    const value =
      '  a\u0000b\u0007c\u001b\u007fd\u0085e\u009f\u202ef\u202ag\u2066h\u2069i\u200ej\u200fk\u200bl\u200cm\u200dn\ufeffo\n\tp  ';
    expect(sanitizeHeaderValue(value, 200)).toBe('abcdefghijklmnop');
    expect(headerSlots({ title: '\u202eevil', period: '', generated: '' }).title).toBe('evil');
  });

  it('cap 10 000 characters at 200/200/64 code points without splitting surrogates', () => {
    const long = 'x'.repeat(10_000);
    const slots = headerSlots({ title: long, period: long, generated: long });
    expect(slots.title).toHaveLength(200);
    expect(slots.period).toHaveLength(200);
    expect(slots.generated).toHaveLength(64);
    const emoji = '😀'.repeat(300);
    expect(Array.from(sanitizeHeaderValue(emoji, 200))).toHaveLength(200);
    expect(sanitizeHeaderValue(emoji, 200)).toBe('😀'.repeat(200));
    // Escaping happens after capping: an escaped entity is never cut in half.
    expect(headerSlots({ title: '&'.repeat(300), period: '', generated: '' }).title).toBe(
      '&amp;'.repeat(200),
    );
  });

  it('escapeHtml covers & < > " \'', () => {
    expect(escapeHtml(`&<>"'`)).toBe('&amp;&lt;&gt;&quot;&#39;');
  });
});

describe('pdfOptions', () => {
  it('are A4 with the design margins, header/footer, tagged, no outline (D1)', () => {
    const o = pdfOptions(header);
    expect(o).toMatchObject({
      format: 'A4',
      printBackground: true,
      displayHeaderFooter: true,
      margin: { top: '18mm', bottom: '16mm', left: '12mm', right: '12mm' },
      preferCSSPageSize: false,
      tagged: true,
      outline: false,
    });
    expect(o.headerTemplate).toBe(headerTemplate(header));
    expect(o.footerTemplate).toBe(footerTemplate(header));
  });
});
