import { createHash } from 'node:crypto';
import { Deadline } from '../text/deadline';
import { htmlToText } from '../text/html';

/**
 * Template SimHash `tpl-simhash/1` (step ATP-5 C2, docs/plan/steps/45-atp-campaign-correlation.md;
 * ADR-0117 §2): a 64-bit locality-sensitive fingerprint of the masked subject and body of one
 * inbound message, so messages of one phishing template that differ per recipient (names,
 * numbers, links, addresses, tokens) get equal or near-equal hashes. Deterministic: no
 * randomness, no keys. Pure (no I/O); the text never leaves this function, only the 64 bits do.
 *
 * Text: NFKC, lower case; masks (in this order): e-mail addresses → `‹e›`, URLs → `‹u›`, tokens
 * of ≥ 16 hex / base64 characters (all hex, or letters mixed with digits) → `‹h›`, digit runs
 * with `.,:/-` separators → `‹n›`; then tokens are the letter/digit runs (and the masks), tokens
 * longer than 40 characters are dropped, and tokens equal to a recipient local part (or one of its
 * letter/digit parts) or to a recipient display-name token become `‹r›`.
 *
 * Shingles: 3-token windows over `subject tokens + ‹s› + body tokens` (the first 2 000 body
 * tokens). Fewer than 8 shingles → `null`. Feature of a shingle = the first 8 bytes (big-endian
 * uint64) of SHA-256(`tpl/1|` + the three tokens joined by one space); every occurrence counts;
 * bit i of the result is 1 iff the signed sum of bit i over all features is > 0.
 */

export const TEMPLATE_FINGERPRINT_VERSION = 'tpl-simhash/1';
export const TEMPLATE_MIN_SHINGLES = 8;
export const TEMPLATE_MAX_BODY_TOKENS = 2000;
export const TEMPLATE_MAX_TOKEN_CHARS = 40;
export const TEMPLATE_SHINGLE_SIZE = 3;

export const MASK_EMAIL = '‹e›';
export const MASK_URL = '‹u›';
export const MASK_NUMBER = '‹n›';
export const MASK_RECIPIENT = '‹r›';
export const MASK_HASH = '‹h›';
export const MASK_SUBJECT_END = '‹s›';

export interface TemplateRecipient {
  /** The recipient address (envelope or header). */
  address?: string | null;
  /** The display name of a header mailbox. */
  displayName?: string | null;
}

export interface TemplateInput {
  subject: string | null;
  /** The stored text body as read (already bounded by the caller). */
  textBody: string | null;
  /** The stored HTML body (converted with `htmlToText`) unless `htmlText` is given. */
  htmlBody?: string | null;
  /** HTML already converted to text (the BEC rules' `html_text` source); wins over `htmlBody`. */
  htmlText?: string | null;
  recipients: readonly TemplateRecipient[];
}

export interface TemplateOptions {
  deadline?: Deadline;
  /** Code points read over subject and body (BEC_TEXT_MAX_CHARS; default 40 000). */
  maxChars?: number;
}

export interface TemplateSimhash {
  simhash: bigint;
  shingles: number;
}

const EMAIL_RE = /[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+/gu;
const URL_RE = /\b(?:[a-z][a-z0-9+.-]{1,15}:\/\/|www\.)[^\s<>"'`]+/gu;
const LONG_TOKEN_RE = /[\p{L}\p{N}+/=_-]{16,}/gu;
const NUMBER_RE = /\p{N}+(?:[.,:/-]\p{N}+)*/gu;
const TOKEN_RE = /‹[eunrhs]›|[\p{L}\p{N}]+/gu;
const HEX_RE = /^[0-9a-f]+$/;

const isHashLike = (value: string): boolean => {
  const core = value.replace(/[+/=_-]/g, '');
  if (core.length < 16) return false;
  if (HEX_RE.test(core)) return true;
  return /\p{N}/u.test(core) && /\p{L}/u.test(core);
};

const takeCodePoints = (value: string, max: number): string => {
  if (value.length <= max) return value;
  let count = 0;
  let index = 0;
  for (const cp of value) {
    if (count >= max) return value.slice(0, index);
    count += 1;
    index += cp.length;
  }
  return value;
};

/** The recipient tokens masked as `‹r›` (local parts, their parts, display-name tokens). */
export function recipientTokens(recipients: readonly TemplateRecipient[]): Set<string> {
  const tokens = new Set<string>();
  const add = (value: string): void => {
    for (const match of value
      .normalize('NFKC')
      .toLowerCase()
      .matchAll(/[\p{L}\p{N}]+/gu)) {
      if (match[0].length >= 2) tokens.add(match[0]);
    }
  };
  for (const recipient of recipients) {
    const address = recipient.address?.trim();
    if (address) {
      const at = address.lastIndexOf('@');
      const local = (at > 0 ? address.slice(0, at) : address).normalize('NFKC').toLowerCase();
      if (/^[\p{L}\p{N}]+$/u.test(local) && local.length >= 2) tokens.add(local);
      add(local);
    }
    if (recipient.displayName) add(recipient.displayName);
  }
  return tokens;
}

/**
 * Masked tokens of one text (NFKC, lower case, masks of the module comment), at most `max`.
 * The deadline is checked per token.
 */
export function templateTokens(
  text: string,
  recipients: ReadonlySet<string>,
  max: number,
  deadline: Deadline,
): string[] {
  const masked = text
    .normalize('NFKC')
    .toLowerCase()
    .replace(EMAIL_RE, ` ${MASK_EMAIL} `)
    .replace(URL_RE, ` ${MASK_URL} `)
    .replace(LONG_TOKEN_RE, (match) => (isHashLike(match) ? ` ${MASK_HASH} ` : match))
    .replace(NUMBER_RE, ` ${MASK_NUMBER} `);
  const tokens: string[] = [];
  for (const match of masked.matchAll(TOKEN_RE)) {
    deadline.check();
    const token = match[0];
    if (token.length > TEMPLATE_MAX_TOKEN_CHARS) continue;
    tokens.push(recipients.has(token) ? MASK_RECIPIENT : token);
    if (tokens.length >= max) break;
  }
  return tokens;
}

/** First 8 bytes (big-endian uint64) of SHA-256(`tpl/1|` + shingle). */
export function shingleFeature(shingle: readonly string[]): bigint {
  const digest = createHash('sha256')
    .update(`tpl/1|${shingle.join(' ')}`, 'utf8')
    .digest();
  return digest.readBigUInt64BE(0);
}

/**
 * `tpl-simhash/1` of one message, or `null` when the masked text has fewer than 8 shingles.
 * Throws `BecTextTimeoutError` past the deadline (the caller records the fingerprint as
 * unavailable).
 */
export function templateSimhash(
  input: TemplateInput,
  options: TemplateOptions = {},
): TemplateSimhash | null {
  const deadline = options.deadline ?? Deadline.none();
  const maxChars = options.maxChars ?? 40_000;
  const recipients = recipientTokens(input.recipients);
  const subjectText = takeCodePoints(input.subject ?? '', maxChars);
  let body = input.htmlText ?? null;
  if (body === null && input.htmlBody) body = htmlToText(input.htmlBody, { deadline }).text;
  // The HTML text when the message has one (what the recipient sees), else the text body.
  if (body === null || body.trim() === '') body = input.textBody ?? '';
  body = takeCodePoints(body, Math.max(0, maxChars - [...subjectText].length));

  const subject = templateTokens(subjectText, recipients, Number.MAX_SAFE_INTEGER, deadline);
  const bodyTokens = templateTokens(body, recipients, TEMPLATE_MAX_BODY_TOKENS, deadline);
  const tokens = [...subject, MASK_SUBJECT_END, ...bodyTokens];
  const shingles = tokens.length - TEMPLATE_SHINGLE_SIZE + 1;
  if (shingles < TEMPLATE_MIN_SHINGLES) return null;

  const sums = new Int32Array(64);
  for (let i = 0; i < shingles; i += 1) {
    deadline.check();
    const feature = shingleFeature(tokens.slice(i, i + TEMPLATE_SHINGLE_SIZE));
    for (let bit = 0; bit < 64; bit += 1) {
      sums[bit]! += (feature >> BigInt(bit)) & 1n ? 1 : -1;
    }
  }
  let simhash = 0n;
  for (let bit = 0; bit < 64; bit += 1) {
    if (sums[bit]! > 0) simhash |= 1n << BigInt(bit);
  }
  return { simhash, shingles };
}

/** 16 lower-case hex digits of a SimHash (the `template` fingerprint value). */
export const simhashHex = (simhash: bigint): string =>
  BigInt.asUintN(64, simhash).toString(16).padStart(16, '0');

/** Hamming distance of two 64-bit SimHashes. */
export function hammingDistance(a: bigint, b: bigint): number {
  let x = BigInt.asUintN(64, a ^ b);
  let count = 0;
  while (x !== 0n) {
    x &= x - 1n;
    count += 1;
  }
  return count;
}

/** Number of 16-bit bands of a 64-bit SimHash (Hamming distance ≤ 3 ⇒ one band is equal). */
export const TEMPLATE_BANDS = 4;

/**
 * The four band keys `<band 0..3>:<4 hex>` of a SimHash (16 hex digits, band 0 = the most
 * significant 16 bits). Two hashes within Hamming distance 3 share at least one band key
 * (pigeonhole: 3 differing bits touch at most 3 of the 4 bands). Equal to `templateBands` of
 * security-contracts (the correlator's `template_band` keys; the same golden vector is tested in both).
 */
export function simhashBands(hex: string): string[] {
  if (!/^[0-9a-f]{16}$/.test(hex)) throw new RangeError('expected 16 lower-case hex digits');
  return Array.from({ length: TEMPLATE_BANDS }, (_, i) => `${i}:${hex.slice(i * 4, i * 4 + 4)}`);
}
