import { HEADER_CAPS, type RenderHeader } from './contract';

/**
 * Characters removed from header values before escaping (D1): C0 and C1 controls (including tab,
 * newline and DEL), the bidi embedding/override/isolate controls U+202A–U+202E and U+2066–U+2069,
 * the marks U+200E/U+200F and the zero-width characters U+200B–U+200D and U+FEFF.
 */
// eslint-disable-next-line no-control-regex
const STRIPPED = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;

const ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/** HTML-escapes `& < > " '`. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ESCAPES[c] ?? c);
}

/**
 * Removes controls, bidi and zero-width characters, trims and caps at `max` code points (a
 * surrogate pair is never split).
 */
export function sanitizeHeaderValue(value: string, max: number): string {
  const cleaned = value.replace(STRIPPED, '').trim();
  const codePoints = Array.from(cleaned);
  return codePoints.length <= max ? cleaned : codePoints.slice(0, max).join('').trimEnd();
}

/** The three slots, sanitized and escaped. */
export function headerSlots(header: RenderHeader): RenderHeader {
  return {
    title: escapeHtml(sanitizeHeaderValue(header.title, HEADER_CAPS.title)),
    period: escapeHtml(sanitizeHeaderValue(header.period, HEADER_CAPS.period)),
    generated: escapeHtml(sanitizeHeaderValue(header.generated, HEADER_CAPS.generated)),
  };
}

/**
 * Inline style of both templates: Chromium renders them in a separate document without the
 * page's styles; 8 px system font, #52514e, full width inside the 12 mm side margins. No image,
 * no URL, no script.
 */
const ROW_STYLE =
  'box-sizing:border-box;width:100%;padding:0 12mm;display:flex;justify-content:space-between;' +
  'gap:8mm;font-size:8px;line-height:1.2;color:#52514e;' +
  "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;" +
  '-webkit-print-color-adjust:exact;print-color-adjust:exact';
const LEFT_STYLE = 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0';
const RIGHT_STYLE = 'white-space:nowrap;flex:none';

/** Header: title left, period right. */
export function headerTemplate(header: RenderHeader): string {
  const s = headerSlots(header);
  return (
    `<div style="${ROW_STYLE}"><span style="${LEFT_STYLE}">${s.title}</span>` +
    `<span style="${RIGHT_STYLE}">${s.period}</span></div>`
  );
}

/** Footer: "Generated <generated>" left, "Page x of y" right (Chromium fills the two spans). */
export function footerTemplate(header: RenderHeader): string {
  const s = headerSlots(header);
  return (
    `<div style="${ROW_STYLE}"><span style="${LEFT_STYLE}">Generated ${s.generated}</span>` +
    `<span style="${RIGHT_STYLE}">Page <span class="pageNumber"></span> of ` +
    `<span class="totalPages"></span></span></div>`
  );
}
