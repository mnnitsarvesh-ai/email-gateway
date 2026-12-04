/**
 * Text hygiene of the analysis (step ATP-8 A5, A7.3): attacker-controlled metadata on the way in
 * and model sentences on the way out. Deterministic and pure.
 */

/* eslint-disable no-control-regex -- control characters are exactly what these patterns remove */
/** C0/C1 control characters (tab and newlines are folded to spaces first). */
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;
/* eslint-enable no-control-regex */
/** Bidirectional overrides, isolates and marks. */
const BIDI = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
/** Zero-width characters and the BOM / word joiner, soft hyphen. */
const ZERO_WIDTH = /[\u00ad\u180e\u200b-\u200d\u2060-\u2064\ufeff]/g;

/** Removes control, bidi and zero-width characters, folds whitespace and trims. */
export function stripInvisible(text: string): string {
  return text
    .replace(/[\t\r\n\v\f]+/g, ' ')
    .replace(CONTROL, '')
    .replace(BIDI, '')
    .replace(ZERO_WIDTH, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

/** Truncates to at most `max` code points (no broken surrogate pair). */
export function truncate(text: string, max: number): string {
  const points = Array.from(text);
  return points.length <= max ? text : points.slice(0, max).join('');
}

/** An attacker-controlled metadata string for the model input: stripped and truncated. */
export function sanitizeUntrusted(text: string, max: number): string {
  return truncate(stripInvisible(text.normalize('NFC')), max);
}

export const LINK_REMOVED = '[link removed]';

/** Markdown images and links, then bare URLs and `www.` hosts (A7.3). */
const MARKDOWN_IMAGE = /!\[[^\]]*\]\([^)]*\)/g;
const MARKDOWN_LINK = /\[[^\]]*\]\([^)]*\)/g;
const URL_LIKE = /\b(?:[a-z][a-z0-9+.-]{1,20}:\/\/|www\.|mailto:|data:|javascript:)[^\s<>"'`\]]*/gi;
const HTML_TAG = /<\/?[a-z!][^<>]*>/gi;

/**
 * A model sentence as plain text (A7.3): invisible characters stripped, markdown links/images
 * and URLs replaced by `[link removed]`, HTML tags removed, whitespace folded.
 */
export function sanitizeModelText(text: string, max: number): string {
  const cleaned = stripInvisible(text.normalize('NFC'))
    .replace(MARKDOWN_IMAGE, LINK_REMOVED)
    .replace(MARKDOWN_LINK, LINK_REMOVED)
    .replace(URL_LIKE, LINK_REMOVED)
    .replace(HTML_TAG, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
  return truncate(cleaned, max);
}

/** Whether a text still contains anything URL-shaped (tests and the corpus assertions). */
export function containsUrl(text: string): boolean {
  URL_LIKE.lastIndex = 0;
  const found = URL_LIKE.test(text);
  URL_LIKE.lastIndex = 0;
  return found;
}
