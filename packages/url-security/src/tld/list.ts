import type { UrlTldList } from '@email-gateway/security-contracts';
import { parse as parseDomain } from 'tldts';

/**
 * The platform suspicious-TLD list (step ATP-3 SA7, ADR-0114), versioned: a new list is a new
 * `URL_TLD_LIST_VERSION` (part of the url settings version through `UrlPlatformSettings.tldList`).
 *
 * - `high` (→ `url.tld_high_risk`, suspicious): file-extension confusables and former
 *   free-registration TLDs;
 * - `elevated` (→ `url.tld_elevated_risk`, informational; counts toward `url.heuristics_combined`).
 *
 * Tenants add suffixes to `high` and remove suffixes from both tiers (`suspiciousTlds`, contracts
 * `effectiveSuspiciousTlds`).
 */
export const URL_TLD_LIST_VERSION = 'url-tld/1';

export const URL_TLD_HIGH: readonly string[] = Object.freeze([
  'zip',
  'mov',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
]);

export const URL_TLD_ELEVATED: readonly string[] = Object.freeze([
  'top',
  'xyz',
  'click',
  'country',
  'work',
  'rest',
  'cam',
  'cfd',
  'sbs',
  'bond',
  'lol',
  'quest',
  'icu',
  'buzz',
  'monster',
  'mom',
  'kim',
  'gdn',
  'men',
  'loan',
  'win',
  'bid',
  'date',
  'racing',
  'review',
  'stream',
  'download',
  'accountant',
  'science',
  'party',
  'trade',
  'webcam',
  'faith',
  'cricket',
]);

/** The platform list as `UrlPlatformSettings.tldList` carries it. */
export const URL_TLD_LIST: Readonly<UrlTldList> = Object.freeze({
  version: URL_TLD_LIST_VERSION,
  high: URL_TLD_HIGH,
  elevated: URL_TLD_ELEVATED,
});

/** The tier tenants' effective settings give a host (SA7). */
export interface SuspiciousTlds {
  high: readonly string[];
  elevated: readonly string[];
}

/**
 * The ICANN public suffix of an ASCII host (tldts, private suffixes ignored: `x.github.io` → `io`)
 * and its parent suffixes (`co.uk` → `co.uk`, `uk`), longest first; empty for IP literals and
 * hosts without a suffix.
 */
export function icannSuffixesOf(host: string): string[] {
  const parsed = parseDomain(host, { allowPrivateDomains: false });
  if (parsed.isIp) return [];
  const suffix = parsed.publicSuffix;
  if (!suffix) return [];
  const labels = suffix.split('.');
  return labels.map((_, i) => labels.slice(i).join('.'));
}

/** The tier of a host (`high` wins over `elevated`), or null. */
export function tldTierOf(host: string, tlds: SuspiciousTlds): 'high' | 'elevated' | null {
  const suffixes = icannSuffixesOf(host);
  if (suffixes.length === 0) return null;
  if (suffixes.some((s) => tlds.high.includes(s))) return 'high';
  if (suffixes.some((s) => tlds.elevated.includes(s))) return 'elevated';
  return null;
}
