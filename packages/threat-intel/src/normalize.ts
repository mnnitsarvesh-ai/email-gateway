import {
  TI_MAX_TAGS,
  TI_RESERVED_TAG_PREFIX,
  TI_TAG_PATTERN,
  type ThreatCategory,
  type TiIndicatorType,
  type TiRejectReason,
  type TiSeverity,
} from '@email-gateway/security-contracts';
import {
  canonicalIp,
  hostMatchesDomain,
  normalizeCidr,
  normalizeDomainInput,
  normalizeUrl,
  sha256Hex,
} from '@email-gateway/url-security';
import type { RawFeedEntry, RawTypeHint, TiSourceDefaults } from './types';

/**
 * Normalization of raw feed entries and tenant submissions (docs/plan/steps/39-atp-threat-
 * intelligence.md TI1, TI2, TI4), pure: URL → identity form (`normalizeUrl`), domain → ASCII host
 * (`normalizeDomainInput`: public suffixes and single labels refused), IP → canonical text, CIDR →
 * the bounded canonical network (`normalizeCidr`; broader prefixes `unsupported_type`), SHA-256 →
 * lower-case hex (MD5 / SHA-1 → `unsupported_hash`), e-mail → lower-case address with a valid
 * domain. `TI_PROTECTED_DOMAINS` and their subdomains — and their parent domains, which a lookup
 * expands to — are never listed (`protected_value`). `value_sha256` = SHA-256 of the normalized
 * value (the existing contract). Severity, category and confidence from the entry, else the source
 * defaults; confidence clamped 0–100 (and to `maxConfidence`); expiry = entry expiry, else now +
 * `ttlDays`, else none; an entry already expired is `expired`; a revoked entry expires now.
 */

/** Longest raw value accepted (the column is VARCHAR(2048)). */
export const TI_MAX_VALUE_LENGTH = 2048;
const MAX_DOMAIN_LENGTH = 253;
const MAX_EMAIL_LENGTH = 254;
const DAY_MS = 86_400_000;

export interface NormalizeContext {
  /** TI_PROTECTED_DOMAINS (ASCII hosts). */
  protectedDomains: readonly string[];
  now: Date;
  defaults: TiSourceDefaults;
  /** Types accepted (tenant submissions: url, domain, ip, cidr). Default: all. */
  allowedTypes?: readonly TiIndicatorType[];
}

export interface NormalizedIndicator {
  /** `malware_signatures` for SHA-256 values, `threat_indicators` otherwise. */
  table: 'threat_indicators' | 'malware_signatures';
  indicatorType: TiIndicatorType;
  value: string;
  valueSha256: string;
  severity: TiSeverity;
  confidence: number;
  category: ThreatCategory | null;
  firstSeenAt: Date | null;
  expiresAt: Date | null;
  /** The expiry came from the source's TTL (sliding; the diff planner refreshes it lazily). */
  ttlMs: number | null;
  externalId: string | null;
  tags: string[];
  revoked: boolean;
}

export type NormalizeOutcome =
  { ok: true; indicator: NormalizedIndicator } | { ok: false; reason: TiRejectReason };

const reject = (reason: TiRejectReason): NormalizeOutcome => ({ ok: false, reason });

/** Detects the type of a value (`auto`): SHA-256, URL, e-mail, IP, CIDR, else domain. */
export function detectIndicatorType(value: string): TiIndicatorType | 'unsupported_hash' {
  const text = value.trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) return 'file_sha256';
  if (/^[0-9a-fA-F]{32}$/.test(text) || /^[0-9a-fA-F]{40}$/.test(text)) return 'unsupported_hash';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text)) return 'url';
  if (text.includes('@') && !text.includes('/')) return 'email';
  if (canonicalIp(text) !== null) return 'ip';
  const slash = text.indexOf('/');
  if (slash > 0 && canonicalIp(text.slice(0, slash)) !== null) return 'cidr';
  return 'domain';
}

/** True when `host` is a protected domain, one of its subdomains or one of its parents. */
export function isProtectedHost(host: string, protectedDomains: readonly string[]): boolean {
  return protectedDomains.some(
    (domain) => hostMatchesDomain(host, domain) || hostMatchesDomain(domain, host),
  );
}

function normalizeDomain(
  raw: string,
): { ok: true; value: string } | { ok: false; reason: TiRejectReason } {
  // A leading wildcard label (`*.evil.test`) lists the domain (subdomains match by expansion).
  const text = raw.trim().replace(/^\*\./, '');
  if (text.length > MAX_DOMAIN_LENGTH + 1) return { ok: false, reason: 'too_long' };
  const result = normalizeDomainInput(text);
  if (!result.ok) {
    return {
      ok: false,
      reason: result.code === 'public_suffix' ? 'public_suffix' : 'invalid_value',
    };
  }
  if (result.domain.length > MAX_DOMAIN_LENGTH) return { ok: false, reason: 'too_long' };
  return { ok: true, value: result.domain };
}

function normalizeValue(
  type: TiIndicatorType,
  raw: string,
  protectedDomains: readonly string[],
): { ok: true; type: TiIndicatorType; value: string } | { ok: false; reason: TiRejectReason } {
  switch (type) {
    case 'url': {
      const result = normalizeUrl(raw.trim());
      if (!result.ok) return { ok: false, reason: 'invalid_value' };
      if (result.url.truncated) return { ok: false, reason: 'too_long' };
      if (result.url.hostKind === 'domain' && isProtectedHost(result.url.host, protectedDomains)) {
        return { ok: false, reason: 'protected_value' };
      }
      return { ok: true, type, value: result.url.identity };
    }
    case 'domain': {
      const domain = normalizeDomain(raw);
      if (!domain.ok) return domain;
      if (isProtectedHost(domain.value, protectedDomains))
        return { ok: false, reason: 'protected_value' };
      return { ok: true, type, value: domain.value };
    }
    case 'ip': {
      const ip = canonicalIp(raw.trim());
      return ip === null ? { ok: false, reason: 'invalid_value' } : { ok: true, type, value: ip };
    }
    case 'cidr': {
      const result = normalizeCidr(raw);
      if (!result.ok) {
        return {
          ok: false,
          reason: result.code === 'unsupported_prefix' ? 'unsupported_type' : 'invalid_value',
        };
      }
      return { ok: true, type: result.type, value: result.value };
    }
    case 'file_sha256': {
      const text = raw.trim();
      if (/^[0-9a-fA-F]{64}$/.test(text)) return { ok: true, type, value: text.toLowerCase() };
      if (/^[0-9a-fA-F]{32}$/.test(text) || /^[0-9a-fA-F]{40}$/.test(text)) {
        return { ok: false, reason: 'unsupported_hash' };
      }
      return { ok: false, reason: 'invalid_value' };
    }
    case 'email': {
      const text = raw.trim().replace(/^mailto:/i, '');
      if (text.length > MAX_EMAIL_LENGTH) return { ok: false, reason: 'too_long' };
      const at = text.lastIndexOf('@');
      const local = text.slice(0, at);
      if (
        at <= 0 ||
        local.length > 64 ||
        /[\s<>()[\],;:"\\]/.test(local) ||
        [...local].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)
      ) {
        return { ok: false, reason: 'invalid_value' };
      }
      const domain = normalizeDomain(text.slice(at + 1));
      if (!domain.ok)
        return { ok: false, reason: domain.reason === 'too_long' ? 'too_long' : 'invalid_value' };
      if (isProtectedHost(domain.value, protectedDomains))
        return { ok: false, reason: 'protected_value' };
      return { ok: true, type, value: `${local.toLowerCase()}@${domain.value}` };
    }
  }
}

/** Tags: lower-case, `TI_TAG_PATTERN`, no reserved prefix, unique, ≤ 20. */
export function normalizeTags(tags: readonly string[] | undefined): string[] {
  const out: string[] = [];
  for (const tag of tags ?? []) {
    const t = tag.trim().toLowerCase();
    if (!TI_TAG_PATTERN.test(t) || t.startsWith(TI_RESERVED_TAG_PREFIX) || out.includes(t))
      continue;
    out.push(t);
    if (out.length >= TI_MAX_TAGS) break;
  }
  return out;
}

const clamp = (n: number): number => Math.min(100, Math.max(0, Math.round(n)));

/** Normalizes one raw entry (TI1); pure. */
export function normalizeFeedEntry(entry: RawFeedEntry, ctx: NormalizeContext): NormalizeOutcome {
  if (typeof entry.value !== 'string' || entry.value.trim() === '') return reject('invalid_value');
  if (entry.value.length > TI_MAX_VALUE_LENGTH) return reject('too_long');
  const hint: RawTypeHint = entry.typeHint ?? 'auto';
  const detected = hint === 'auto' ? detectIndicatorType(entry.value) : hint;
  if (detected === 'unsupported_hash') return reject('unsupported_hash');
  const normalized = normalizeValue(detected, entry.value, ctx.protectedDomains);
  if (!normalized.ok) return reject(normalized.reason);
  if (ctx.allowedTypes && !ctx.allowedTypes.includes(normalized.type))
    return reject('unsupported_type');

  const now = ctx.now.getTime();
  const revoked = entry.revoked === true;
  let expiresAt: Date | null = null;
  let ttlMs: number | null = null;
  if (revoked) {
    expiresAt = new Date(now);
  } else if (entry.expires) {
    if (entry.expires.getTime() <= now) return reject('expired');
    expiresAt = entry.expires;
  } else if (ctx.defaults.ttlDays !== null && ctx.defaults.ttlDays > 0) {
    ttlMs = ctx.defaults.ttlDays * DAY_MS;
    expiresAt = new Date(now + ttlMs);
  }
  let confidence = clamp(entry.confidence ?? ctx.defaults.confidence);
  if (entry.maxConfidence !== undefined)
    confidence = Math.min(confidence, clamp(entry.maxConfidence));
  const externalId = entry.externalId && entry.externalId.length <= 128 ? entry.externalId : null;
  return {
    ok: true,
    indicator: {
      table: normalized.type === 'file_sha256' ? 'malware_signatures' : 'threat_indicators',
      indicatorType: normalized.type,
      value: normalized.value,
      valueSha256: sha256Hex(normalized.value),
      severity: entry.severity ?? ctx.defaults.severity,
      confidence,
      category: entry.category ?? ctx.defaults.category,
      firstSeenAt: entry.firstSeen ?? null,
      expiresAt,
      ttlMs,
      externalId,
      tags: normalizeTags(entry.tags),
      revoked,
    },
  };
}

/**
 * Normalizes the entries of one run: `duplicate` for a value already seen in the run (memory
 * bounded by the run's entry limit: a type letter plus 32 hex characters per value).
 */
export class RunNormalizer {
  private readonly seen = new Set<string>();

  constructor(private readonly ctx: NormalizeContext) {}

  normalize(entry: RawFeedEntry): NormalizeOutcome {
    const outcome = normalizeFeedEntry(entry, this.ctx);
    if (!outcome.ok) return outcome;
    const key = `${outcome.indicator.indicatorType}:${outcome.indicator.valueSha256.slice(0, 32)}`;
    if (this.seen.has(key)) return reject('duplicate');
    this.seen.add(key);
    return outcome;
  }
}
