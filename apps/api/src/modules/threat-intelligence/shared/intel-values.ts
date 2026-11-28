import { isProtectedHost } from '@email-gateway/threat-intel';
import { normalizeCidr, normalizeIndicator, normalizeUrl } from '@email-gateway/url-security';

/**
 * Indicator value normalization shared by the platform catalog (`POST /platform/threat-indicators`)
 * and the tenant indicators (`POST /threat-intelligence/indicators`, docs/plan/steps/
 * 39-atp-threat-intelligence.md TI2, TI4): exactly the functions the engines match with —
 * `normalizeIndicator` of `@email-gateway/url-security` (URL identity form, IDNA ASCII domain that
 * is never a public suffix, canonical IP) and `normalizeCidr` (bounded prefixes: IPv4 /16–/31,
 * IPv6 /32–/120 in steps of 8; a /32 or /128 is an `ip` indicator). With `protectedDomains`
 * (`TI_PROTECTED_DOMAINS`, tenant writes) a domain or a URL host equal to, under or above a
 * protected domain is refused (`protected`).
 */

export const INTEL_VALUE_TYPES = ['url', 'domain', 'ip', 'cidr'] as const;
export type IntelValueType = (typeof INTEL_VALUE_TYPES)[number];

export type IntelValueError =
  | 'invalid'
  | 'public_suffix'
  | 'too_long'
  | 'ip_literal'
  | 'single_label'
  | 'unsupported_prefix'
  | 'protected';

export type IntelValueResult =
  | { ok: true; type: IntelValueType; value: string; valueSha256: string }
  | { ok: false; code: IntelValueError };

/** Human text of each refusal (never echoes the value). */
export const INTEL_VALUE_MESSAGES: Readonly<Record<IntelValueError, string>> = Object.freeze({
  invalid: 'Not a valid value for the indicator type',
  public_suffix: 'A public suffix (e.g. co.uk, github.io) is not allowed',
  too_long: 'The normalized URL is longer than 2048 characters',
  ip_literal: 'An IP address is not a domain; use type ip',
  single_label: 'A single label is not a registrable domain',
  unsupported_prefix:
    'Network prefixes are limited to IPv4 /16–/31 and IPv6 /32–/120 in steps of 8',
  protected: 'The value is one of the platform’s protected domains (or under or above one)',
});

export function normalizeIntelValue(
  type: IntelValueType,
  raw: string,
  protectedDomains: readonly string[] = [],
): IntelValueResult {
  if (type === 'cidr') {
    const result = normalizeCidr(raw);
    if (!result.ok) {
      return {
        ok: false,
        code: result.code === 'unsupported_prefix' ? 'unsupported_prefix' : 'invalid',
      };
    }
    return { ok: true, type: result.type, value: result.value, valueSha256: result.valueSha256 };
  }
  const result = normalizeIndicator(type, raw);
  if (!result.ok) {
    const code = result.code as string;
    const known: readonly string[] = ['public_suffix', 'too_long', 'ip_literal', 'single_label'];
    return { ok: false, code: known.includes(code) ? (code as IntelValueError) : 'invalid' };
  }
  if (protectedDomains.length > 0) {
    let host: string | null = null;
    if (type === 'domain') host = result.value;
    if (type === 'url') {
      const url = normalizeUrl(raw.trim());
      if (url.ok && url.url.hostKind === 'domain') host = url.url.host;
    }
    if (host !== null && isProtectedHost(host, protectedDomains)) {
      return { ok: false, code: 'protected' };
    }
  }
  return { ok: true, type, value: result.value, valueSha256: result.valueSha256 };
}
