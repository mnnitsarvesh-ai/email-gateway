import type { TiIndicatorType, TiRejectReason } from '@email-gateway/security-contracts';

/**
 * The supported STIX 2.1 pattern subset (docs/plan/steps/39-atp-threat-intelligence.md TI10):
 * observation expressions `[<object>:<path> = '<value>']`, comparisons inside one observation and
 * observations joined only by `OR`, at most 50 comparisons and 4 096 characters. Paths:
 * `url:value`, `domain-name:value`, `ipv4-addr:value`, `ipv6-addr:value` (a CIDR value is a `cidr`
 * indicator), `file:hashes.'SHA-256'` (MD5 / SHA-1 hashes are `unsupported_hash`),
 * `email-addr:value`. Everything else — `AND`, `FOLLOWEDBY`, qualifiers (`WITHIN`, `START`,
 * `REPEATS`), other operators, other paths — is `unsupported_pattern`. A hand-written tokenizer, no
 * regular expression over the whole pattern (bounded, linear).
 */

export const STIX_MAX_PATTERN_CHARS = 4096;
export const STIX_MAX_COMPARISONS = 50;

export interface StixPatternValue {
  type: TiIndicatorType;
  value: string;
}

/** `rejected`: comparisons of an otherwise supported pattern that map to no indicator. */
export type StixPatternResult =
  | { ok: true; values: StixPatternValue[]; rejected: TiRejectReason[] }
  | { ok: false; reason: TiRejectReason };

type Token =
  | { t: 'lbracket' }
  | { t: 'rbracket' }
  | { t: 'lparen' }
  | { t: 'rparen' }
  | { t: 'or' }
  | { t: 'eq' }
  | { t: 'other' }
  | { t: 'path'; text: string }
  | { t: 'string'; text: string };

const UNSUPPORTED: StixPatternResult = { ok: false, reason: 'unsupported_pattern' };

function tokenize(pattern: string): Token[] | null {
  const tokens: Token[] = [];
  let i = 0;
  while (i < pattern.length) {
    const c = pattern[i] as string;
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      i += 1;
    } else if (c === '[') {
      tokens.push({ t: 'lbracket' });
      i += 1;
    } else if (c === ']') {
      tokens.push({ t: 'rbracket' });
      i += 1;
    } else if (c === '(') {
      tokens.push({ t: 'lparen' });
      i += 1;
    } else if (c === ')') {
      tokens.push({ t: 'rparen' });
      i += 1;
    } else if (c === '=') {
      tokens.push({ t: 'eq' });
      i += 1;
    } else if (c === "'") {
      // String literal: \' and \\ escapes only.
      let text = '';
      i += 1;
      let closed = false;
      while (i < pattern.length) {
        const d = pattern[i] as string;
        if (d === '\\') {
          const e = pattern[i + 1];
          if (e !== "'" && e !== '\\') return null;
          text += e;
          i += 2;
        } else if (d === "'") {
          closed = true;
          i += 1;
          break;
        } else {
          text += d;
          i += 1;
        }
      }
      if (!closed) return null;
      tokens.push({ t: 'string', text });
    } else if (/[A-Za-z]/.test(c)) {
      // A word: an operator keyword or an object path (`ipv4-addr:value`, `file:hashes.'SHA-256'`).
      let j = i;
      while (j < pattern.length && /[A-Za-z0-9_\-:.]/.test(pattern[j] as string)) j += 1;
      let word = pattern.slice(i, j);
      // A quoted hash key directly after `hashes.`.
      if (word.endsWith('.') && pattern[j] === "'") {
        const close = pattern.indexOf("'", j + 1);
        if (close < 0) return null;
        word += pattern.slice(j, close + 1);
        j = close + 1;
      }
      i = j;
      const upper = word.toUpperCase();
      if (upper === 'OR') tokens.push({ t: 'or' });
      else if (word.includes(':')) tokens.push({ t: 'path', text: word });
      else tokens.push({ t: 'other' }); // AND, FOLLOWEDBY, WITHIN, LIKE, MATCHES, IN, NOT, …
    } else {
      tokens.push({ t: 'other' }); // !=, <, >, numbers, …
      i += 1;
    }
  }
  return tokens;
}

/** Maps a path and value onto an indicator (or a rejection). */
function mapComparison(path: string, value: string): StixPatternValue | TiRejectReason {
  const normalizedPath = path.replace(/"/g, "'");
  switch (normalizedPath) {
    case 'url:value':
      return { type: 'url', value };
    case 'domain-name:value':
      return { type: 'domain', value };
    case 'ipv4-addr:value':
    case 'ipv6-addr:value':
      return { type: value.includes('/') ? 'cidr' : 'ip', value };
    case 'email-addr:value':
      return { type: 'email', value };
    case "file:hashes.'SHA-256'":
    case 'file:hashes.SHA256':
    case "file:hashes.'SHA256'":
      return { type: 'file_sha256', value };
    case "file:hashes.'MD5'":
    case 'file:hashes.MD5':
    case "file:hashes.'SHA-1'":
    case "file:hashes.'SHA1'":
    case 'file:hashes.SHA1':
      return 'unsupported_hash';
    default:
      return 'unsupported_pattern';
  }
}

/** Parses a STIX pattern of the supported subset into its indicator values. */
export function parseStixPattern(pattern: string): StixPatternResult {
  if (pattern.length === 0 || pattern.length > STIX_MAX_PATTERN_CHARS) return UNSUPPORTED;
  const tokens = tokenize(pattern);
  if (tokens === null) return UNSUPPORTED;
  const values: StixPatternValue[] = [];
  const rejected: TiRejectReason[] = [];
  let i = 0;
  let depth = 0;
  const peek = (): Token | undefined => tokens[i];
  // Grammar: obs (OR obs)* ; obs := '(' obs (OR obs)* ')' | '[' cmp (OR cmp)* ']' ; cmp := path '=' string
  const comparison = (): boolean => {
    const path = tokens[i];
    const eq = tokens[i + 1];
    const literal = tokens[i + 2];
    if (path?.t !== 'path' || eq?.t !== 'eq' || literal?.t !== 'string') return false;
    i += 3;
    if (values.length + rejected.length >= STIX_MAX_COMPARISONS) return false;
    const mapped = mapComparison(path.text, literal.text);
    if (typeof mapped === 'string') rejected.push(mapped);
    else values.push(mapped);
    return true;
  };
  const observation = (): boolean => {
    const token = peek();
    if (token?.t === 'lparen') {
      if (++depth > 8) return false;
      i += 1;
      if (!observation()) return false;
      while (peek()?.t === 'or') {
        i += 1;
        if (!observation()) return false;
      }
      if (peek()?.t !== 'rparen') return false;
      i += 1;
      depth -= 1;
      return true;
    }
    if (token?.t !== 'lbracket') return false;
    i += 1;
    if (!comparison()) return false;
    while (peek()?.t === 'or') {
      i += 1;
      if (!comparison()) return false;
    }
    if (peek()?.t !== 'rbracket') return false;
    i += 1;
    return true;
  };
  if (!observation()) return UNSUPPORTED;
  while (peek()?.t === 'or') {
    i += 1;
    if (!observation()) return UNSUPPORTED;
  }
  if (i !== tokens.length) return UNSUPPORTED;
  if (values.length === 0) return { ok: false, reason: rejected[0] ?? 'unsupported_pattern' };
  return { ok: true, values, rejected };
}
