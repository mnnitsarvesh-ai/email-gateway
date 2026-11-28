import { isIPv4 } from 'node:net';
import { bytesToIpv6, canonicalIp, ipv4ToNumber, ipv6ToBytes, numberToIpv4 } from './ip';
import { sha256Hex } from './url';

/**
 * CIDR indicators (docs/plan/steps/39-atp-threat-intelligence.md TI2): bounded prefix lengths —
 * IPv4 /16–/31, IPv6 /32–/120 in multiples of 8 — so a poisoned `/8` can never mark a whole
 * provider. The canonical value is the network address (host bits zeroed) + `/len`; a `/32` IPv4
 * or `/128` IPv6 entry is an `ip` indicator. Lookup of an IP computes its covering prefixes at the
 * allowed lengths (16 IPv4 values, 12 IPv6 values) and matches them by `value_sha256`: index
 * lookups only, never range scans.
 */

/** Allowed IPv4 prefix lengths (16 values). */
export const CIDR_IPV4_PREFIXES: readonly number[] = Object.freeze(
  Array.from({ length: 16 }, (_, i) => 16 + i),
);
/** Allowed IPv6 prefix lengths (12 values). */
export const CIDR_IPV6_PREFIXES: readonly number[] = Object.freeze(
  Array.from({ length: 12 }, (_, i) => 32 + i * 8),
);

export type CidrResult =
  | { ok: true; type: 'cidr' | 'ip'; value: string; valueSha256: string }
  | { ok: false; code: 'invalid' | 'unsupported_prefix' };

/** The IPv4 network address of `ip` at `prefix` (0–32). */
function ipv4Network(ip: number, prefix: number): number {
  if (prefix === 0) return 0;
  const mask = prefix === 32 ? 0xffffffff : (0xffffffff << (32 - prefix)) >>> 0;
  return (ip & mask) >>> 0;
}

/** The IPv6 network bytes of `bytes` at `prefix` (0–128). */
function ipv6Network(bytes: Uint8Array, prefix: number): Uint8Array {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    const bits = Math.max(0, Math.min(8, prefix - i * 8));
    const mask = bits === 0 ? 0 : (0xff << (8 - bits)) & 0xff;
    out[i] = (bytes[i] ?? 0) & mask;
  }
  return out;
}

/**
 * Normalizes a CIDR (`address/len`) to its canonical form. An address without `/len`, or with
 * `/32` (IPv4) / `/128` (IPv6), is an `ip` indicator. Prefix lengths outside the allowed set are
 * `unsupported_prefix`; anything unparsable is `invalid`. Host bits are zeroed.
 */
export function normalizeCidr(text: string): CidrResult {
  const trimmed = text.trim();
  const slash = trimmed.indexOf('/');
  const addressText = slash < 0 ? trimmed : trimmed.slice(0, slash);
  const prefixText = slash < 0 ? null : trimmed.slice(slash + 1);
  if (addressText.includes('/') || (prefixText !== null && prefixText.includes('/'))) {
    return { ok: false, code: 'invalid' };
  }
  const ip = canonicalIp(addressText);
  if (ip === null) return { ok: false, code: 'invalid' };
  const v4 = isIPv4(ip);
  const max = v4 ? 32 : 128;
  if (prefixText !== null && !/^(0|[1-9][0-9]{0,2})$/.test(prefixText))
    return { ok: false, code: 'invalid' };
  const prefix = prefixText === null ? max : Number(prefixText);
  if (prefix > max) return { ok: false, code: 'invalid' };
  if (prefix === max) return { ok: true, type: 'ip', value: ip, valueSha256: sha256Hex(ip) };
  const allowed = v4 ? CIDR_IPV4_PREFIXES : CIDR_IPV6_PREFIXES;
  if (!allowed.includes(prefix)) return { ok: false, code: 'unsupported_prefix' };
  const network = v4
    ? numberToIpv4(ipv4Network(ipv4ToNumber(ip) ?? 0, prefix))
    : bytesToIpv6(ipv6Network(ipv6ToBytes(ip) ?? new Uint8Array(16), prefix));
  const value = `${network}/${prefix}`;
  return { ok: true, type: 'cidr', value, valueSha256: sha256Hex(value) };
}

/**
 * The canonical CIDR values covering an IP at every allowed prefix length (16 for IPv4, 12 for
 * IPv6), most specific first. Empty for anything that is not an IP literal.
 */
export function cidrCandidates(ipText: string): string[] {
  const ip = canonicalIp(ipText);
  if (ip === null) return [];
  if (isIPv4(ip)) {
    const value = ipv4ToNumber(ip) ?? 0;
    return [...CIDR_IPV4_PREFIXES]
      .reverse()
      .map((prefix) => `${numberToIpv4(ipv4Network(value, prefix))}/${prefix}`);
  }
  const bytes = ipv6ToBytes(ip);
  if (!bytes) return [];
  return [...CIDR_IPV6_PREFIXES]
    .reverse()
    .map((prefix) => `${bytesToIpv6(ipv6Network(bytes, prefix))}/${prefix}`);
}
