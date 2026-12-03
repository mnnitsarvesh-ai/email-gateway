import type { QrPayloadKind } from '@email-gateway/security-contracts';
import { extractFromText } from '../extract/text';

/**
 * Classification of a decoded QR payload (step ATP-2 QR6): a pure function of the payload text.
 * URL candidates are the URL of a `url` payload plus the `http(s)://` / `www.` URLs found by the
 * text extractor inside `text`, `contact` and `email` payloads (ATP2-6). The candidates are fed to
 * the extractor as a `qr` part; non-URL payload text never leaves the worker's memory.
 */

/** URL candidates per payload at most. */
export const QR_MAX_URL_CANDIDATES = 16;

export interface QrPayloadClassification {
  kind: QrPayloadKind;
  /** `http(s)://` URLs (a `www.` host becomes `http://www.…`), unique, at most 16. */
  urlCandidates: string[];
}

/** A URI scheme followed by a non-space (`Note: see …` is text, `bitcoin:1A…` is `other`). */
const SCHEME = /^([a-z][a-z0-9+.-]*):(?=\S)/i;

/** Unescapes a MECARD/MEBKM field value (`\:`, `\;`, `\,`, `\\`). */
const unescapeField = (value: string): string => value.replace(/\\([\\:;,"])/g, '$1');

/** The value of `NAME:` inside a `;`-separated MECARD-style payload (escapes honoured). */
function mecardField(body: string, name: string): string | null {
  let i = 0;
  while (i < body.length) {
    let end = i;
    while (end < body.length && body[end] !== ';') end += body[end] === '\\' ? 2 : 1;
    const field = body.slice(i, end);
    if (field.slice(0, name.length + 1).toUpperCase() === `${name}:`) {
      return unescapeField(field.slice(name.length + 1));
    }
    i = end + 1;
  }
  return null;
}

/** The http(s) URLs a text holds, as the text extractor finds them. */
function urlsInText(text: string): string[] {
  const { occurrences } = extractFromText(text, { maxOccurrences: QR_MAX_URL_CANDIDATES * 4 });
  const urls: string[] = [];
  for (const occurrence of occurrences) {
    if (!urls.includes(occurrence.candidate)) urls.push(occurrence.candidate);
    if (urls.length >= QR_MAX_URL_CANDIDATES) break;
  }
  return urls;
}

/** The candidate of a bookmark-style URL value: a bare host gets `http://`. */
function bookmarkUrl(value: string): string[] {
  const trimmed = value.trim();
  if (trimmed === '') return [];
  const scheme = SCHEME.exec(trimmed)?.[1]?.toLowerCase();
  if (scheme !== undefined && scheme !== 'http' && scheme !== 'https') return [];
  const candidate =
    scheme === undefined && !/^www\./i.test(trimmed) ? `http://${trimmed}` : trimmed;
  return urlsInText(candidate).slice(0, 1);
}

const startsWith = (text: string, prefix: string): boolean =>
  text.slice(0, prefix.length).toUpperCase() === prefix.toUpperCase();

/** Classifies one decoded payload (QR6). */
export function classifyQrPayload(payload: string): QrPayloadClassification {
  const text = payload.replace(/^[\s\uFEFF]+/, '');
  if (/^(?:https?:\/\/|www\.)/i.test(text)) {
    return { kind: 'url', urlCandidates: urlsInText(text.split(/\s/, 1)[0] ?? '').slice(0, 1) };
  }
  if (startsWith(text, 'URLTO:')) {
    return { kind: 'url', urlCandidates: bookmarkUrl(text.slice('URLTO:'.length)) };
  }
  if (startsWith(text, 'MEBKM:')) {
    const url = mecardField(text.slice('MEBKM:'.length), 'URL');
    return { kind: 'url', urlCandidates: url === null ? [] : bookmarkUrl(url) };
  }
  if (startsWith(text, 'WIFI:')) return { kind: 'wifi', urlCandidates: [] };
  if (startsWith(text, 'BEGIN:VCARD') || startsWith(text, 'MECARD:')) {
    return { kind: 'contact', urlCandidates: urlsInText(text) };
  }
  if (startsWith(text, 'MATMSG:') || startsWith(text, 'mailto:')) {
    return { kind: 'email', urlCandidates: urlsInText(text) };
  }
  const scheme = SCHEME.exec(text)?.[1]?.toLowerCase();
  if (scheme === 'tel') return { kind: 'tel', urlCandidates: [] };
  if (scheme === 'sms' || scheme === 'smsto') return { kind: 'sms', urlCandidates: [] };
  if (scheme === 'geo') return { kind: 'geo', urlCandidates: [] };
  if (scheme !== undefined) return { kind: 'other', urlCandidates: [] };
  return { kind: 'text', urlCandidates: urlsInText(text) };
}
