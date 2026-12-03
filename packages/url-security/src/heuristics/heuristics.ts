import { FILE_TYPES } from '@email-gateway/security-contracts';
import { normalizeUrl, type NormalizedUrl } from '../normalize/url';
import { tldTierOf, type SuspiciousTlds } from '../tld/list';

/**
 * Path, query and TLD heuristics of one URL (step ATP-3 SA7, SA8, ADR-0114): pure, bounded,
 * computed by the url engine after extraction and appended to the URL's extraction flags, so they
 * are stored in `message_urls.flags` and the click-service re-maps the same codes (url-map/3).
 * Nothing here fetches, resolves or logs; the recipient addresses are compared in memory only.
 */

export const URL_HEURISTIC_CODES = [
  'url.tld_high_risk',
  'url.tld_elevated_risk',
  'url.path_executable_file',
  'url.path_credential_keywords',
  'url.query_redirect_param',
  'url.query_recipient_address',
  'url.encoded_payload',
  'url.heuristics_combined',
] as const;
export type UrlHeuristicCode = (typeof URL_HEURISTIC_CODES)[number];

/** The codes whose combination (≥ 2 distinct) gives `url.heuristics_combined`. */
export const COMBINABLE_HEURISTIC_CODES: readonly UrlHeuristicCode[] = Object.freeze([
  'url.tld_elevated_risk',
  'url.path_credential_keywords',
  'url.query_redirect_param',
  'url.query_recipient_address',
  'url.encoded_payload',
]);

/** Bounds of the inputs (SA8). */
export const HEURISTIC_BOUNDS = Object.freeze({
  urlChars: 2048,
  queryParams: 64,
  recipients: 50,
  /** Shortest run that counts as an encoded payload. */
  payloadChars: 200,
});

/** Extensions of `FILE_TYPES` of the families executable, script, disk_image (incl. hta, lnk). */
export const EXECUTABLE_PATH_EXTENSIONS: ReadonlySet<string> = new Set(
  FILE_TYPES.filter(
    (t) =>
      t.family === 'executable' ||
      t.family === 'script' ||
      t.family === 'disk_image' ||
      t.id === 'hta' ||
      t.id === 'lnk',
  ).flatMap((t) => t.extensions),
);

export const CREDENTIAL_KEYWORDS: ReadonlySet<string> = new Set([
  'login',
  'log-in',
  'signin',
  'sign-in',
  'logon',
  'verify',
  'verification',
  'account',
  'password',
  'passwd',
  'credential',
  'authenticate',
  'wallet',
  'unlock',
  'suspend',
  'secure',
  'update',
  'confirm',
  'billing',
  'webmail',
  'owa',
  'sso',
  'mfa',
  'recover',
]);

export const REDIRECT_PARAMETERS: ReadonlySet<string> = new Set([
  'url',
  'u',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'redir',
  'return',
  'returnurl',
  'return_url',
  'next',
  'goto',
  'dest',
  'destination',
  'target',
  'continue',
  'r',
  'link',
  'out',
]);

export interface HeuristicContext {
  /** Effective suspicious TLD tiers of the tenant (contracts `effectiveSuspiciousTlds`). */
  tlds: SuspiciousTlds;
  /** The message's recipient addresses (≤ 50 used, compared case-insensitively). */
  recipients: readonly string[];
}

export type HeuristicUrl = Pick<
  NormalizedUrl,
  'host' | 'hostKind' | 'registrableDomain' | 'redirect'
>;

/** Percent-decodes leniently (an invalid sequence keeps the input). */
function decode(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch {
    return value;
  }
}

/** Distinct keywords of the fixed list in a decoded, lower-cased path. */
export function credentialKeywordsOf(path: string): string[] {
  const found = new Set<string>();
  const text = decode(path).toLowerCase();
  for (const token of text.split(/[^a-z0-9-]+/)) {
    if (!token) continue;
    if (CREDENTIAL_KEYWORDS.has(token)) found.add(token);
    for (const part of token.split('-')) if (CREDENTIAL_KEYWORDS.has(part)) found.add(part);
  }
  return [...found].sort();
}

const BASE64ISH = /^[A-Za-z0-9+/_-]+={0,2}$/;
const HEXISH = /^[0-9a-fA-F]+$/;

function isEncodedRun(value: string): boolean {
  if (value.length < HEURISTIC_BOUNDS.payloadChars) return false;
  return BASE64ISH.test(value) || HEXISH.test(value);
}

function base64Forms(value: string): string[] {
  const std = Buffer.from(value, 'utf8').toString('base64').replace(/=+$/, '');
  const urlSafe = std.replace(/\+/g, '-').replace(/\//g, '_');
  return [...new Set([std, urlSafe])];
}

/** The redirect target's registrable domain (or host) of a parameter value, or null. */
function redirectTargetKey(value: string): string | null {
  const decoded = decode(value).trim();
  let candidate: string;
  if (/^https?:\/\//i.test(decoded)) candidate = decoded;
  else if (/^\/\/[^/]/.test(decoded)) candidate = `http:${decoded}`;
  else return null;
  const result = normalizeUrl(candidate.slice(0, HEURISTIC_BOUNDS.urlChars));
  if (!result.ok) return null;
  return result.url.registrableDomain ?? result.url.host;
}

/**
 * The heuristic codes of one URL (SA7, SA8), sorted. TLD tiers apply to domain hosts only;
 * `url.heuristics_combined` needs at least two distinct combinable codes.
 */
export function urlHeuristicFlags(
  url: HeuristicUrl,
  context: HeuristicContext,
): UrlHeuristicCode[] {
  const codes = new Set<UrlHeuristicCode>();
  if (url.hostKind === 'domain') {
    const tier = tldTierOf(url.host, context.tlds);
    if (tier === 'high') codes.add('url.tld_high_risk');
    else if (tier === 'elevated') codes.add('url.tld_elevated_risk');
  }

  let parsed: URL | null = null;
  try {
    parsed = new URL(url.redirect.slice(0, HEURISTIC_BOUNDS.urlChars));
  } catch {
    parsed = null;
  }
  if (parsed) {
    const rawPath = parsed.pathname;
    const segments = rawPath.split('/');
    const last = decode(segments[segments.length - 1] ?? '').toLowerCase();
    const dot = last.lastIndexOf('.');
    if (dot > 0 && EXECUTABLE_PATH_EXTENSIONS.has(last.slice(dot + 1))) {
      codes.add('url.path_executable_file');
    }
    if (credentialKeywordsOf(rawPath).length >= 2) codes.add('url.path_credential_keywords');

    const ownKey = url.registrableDomain ?? url.host;
    const params = [...parsed.searchParams.entries()].slice(0, HEURISTIC_BOUNDS.queryParams);
    for (const [name, value] of params) {
      if (!REDIRECT_PARAMETERS.has(name.toLowerCase())) continue;
      const target = redirectTargetKey(value);
      if (target !== null && target !== ownKey) {
        codes.add('url.query_redirect_param');
        break;
      }
    }

    const tail = `${parsed.search}${parsed.hash}`;
    if (tail.length > 1 && context.recipients.length > 0) {
      const plain = tail.toLowerCase();
      const decoded = decode(tail).toLowerCase();
      for (const raw of context.recipients.slice(0, HEURISTIC_BOUNDS.recipients)) {
        const address = raw.trim().toLowerCase();
        if (address.length < 3 || !address.includes('@')) continue;
        if (
          plain.includes(address) ||
          decoded.includes(address) ||
          base64Forms(address).some((form) => tail.includes(form))
        ) {
          codes.add('url.query_recipient_address');
          break;
        }
      }
    }

    const runs = [...segments.map(decode), ...params.map(([, value]) => value)];
    if (
      runs.some(isEncodedRun) ||
      /%25[0-9a-f]{2}/i.test(url.redirect.slice(0, HEURISTIC_BOUNDS.urlChars))
    ) {
      codes.add('url.encoded_payload');
    }
  }

  const combinable = COMBINABLE_HEURISTIC_CODES.filter((code) => codes.has(code));
  if (combinable.length >= 2) codes.add('url.heuristics_combined');
  return [...codes].sort();
}
