import {
  THREAT_CATEGORIES,
  TI_INDICATOR_TYPES,
  TI_SEVERITIES,
  type ThreatCategory,
  type TiIndicatorType,
  type TiRejectReason,
  type TiSeverity,
  type TiSyncWarningCode,
} from '@email-gateway/security-contracts';
import type { FeedBatch, FeedLimits, RawFeedEntry, RawTypeHint } from '../types';

/**
 * Field mapping shared by the CSV and JSON adapters (type aliases, value maps, confidence, dates,
 * tags) and the batch builder every adapter uses (batch size, entry limit, rejection counts).
 */

const TYPE_ALIASES: Readonly<Record<string, TiIndicatorType>> = Object.freeze({
  url: 'url',
  uri: 'url',
  link: 'url',
  domain: 'domain',
  'domain-name': 'domain',
  hostname: 'domain',
  host: 'domain',
  fqdn: 'domain',
  ip: 'ip',
  ipv4: 'ip',
  ipv6: 'ip',
  'ipv4-addr': 'ip',
  'ipv6-addr': 'ip',
  'ip-dst': 'ip',
  'ip-src': 'ip',
  cidr: 'cidr',
  network: 'cidr',
  netblock: 'cidr',
  sha256: 'file_sha256',
  'sha-256': 'file_sha256',
  file_sha256: 'file_sha256',
  hash: 'file_sha256',
  email: 'email',
  'email-addr': 'email',
  'email-src': 'email',
});

/** A type cell / field: the source's type map first, then the built-in aliases; else null. */
export function typeFromText(
  text: string | null | undefined,
  typeMap?: Readonly<Record<string, TiIndicatorType>>,
): TiIndicatorType | null {
  if (text === null || text === undefined) return null;
  const key = text.trim();
  if (!key) return null;
  const mapped = typeMap?.[key] ?? typeMap?.[key.toLowerCase()];
  if (mapped) return mapped;
  const lower = key.toLowerCase();
  if ((TI_INDICATOR_TYPES as readonly string[]).includes(lower)) return lower as TiIndicatorType;
  return TYPE_ALIASES[lower] ?? null;
}

/** Severity text through the map, then the enum (case-insensitive); else null (source default). */
export function severityFromText(
  text: unknown,
  map?: Readonly<Record<string, TiSeverity>>,
): TiSeverity | null {
  if (typeof text !== 'string' && typeof text !== 'number') return null;
  const key = String(text).trim();
  if (!key) return null;
  const mapped = map?.[key] ?? map?.[key.toLowerCase()];
  if (mapped) return mapped;
  const lower = key.toLowerCase();
  return (TI_SEVERITIES as readonly string[]).includes(lower) ? (lower as TiSeverity) : null;
}

/** Category text through the map, then the enum; else null (source default). */
export function categoryFromText(
  text: unknown,
  map?: Readonly<Record<string, ThreatCategory>>,
): ThreatCategory | null {
  if (typeof text !== 'string') return null;
  const key = text.trim();
  if (!key) return null;
  const mapped = map?.[key] ?? map?.[key.toLowerCase()];
  if (mapped) return mapped;
  const lower = key.toLowerCase();
  return (THREAT_CATEGORIES as readonly string[]).includes(lower)
    ? (lower as ThreatCategory)
    : null;
}

/** A confidence 0–100 from a number or numeric text; anything else null (source default). */
export function confidenceFrom(value: unknown): number | null {
  const n =
    typeof value === 'number' ? value : typeof value === 'string' ? Number(value.trim()) : NaN;
  if (typeof value === 'string' && value.trim() === '') return null;
  if (!Number.isFinite(n)) return null;
  return Math.min(100, Math.max(0, Math.round(n)));
}

/** ISO-8601 text or epoch seconds/milliseconds (numbers or digits); else null. */
export function dateFrom(value: unknown): Date | null {
  if (typeof value === 'number' || (typeof value === 'string' && /^\d{9,13}$/.test(value.trim()))) {
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return null;
    const ms = n < 1e12 ? n * 1000 : n;
    const date = new Date(ms);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (!text || text.length > 40 || !/^\d{4}-\d{2}-\d{2}/.test(text)) return null;
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** Tags from a list or a separated string (`,`, `;`, `|`, whitespace); normalization filters them. */
export function tagsFrom(value: unknown): string[] {
  const raw =
    typeof value === 'string'
      ? value.split(/[;,|\s]+/)
      : Array.isArray(value)
        ? value.filter((v): v is string => typeof v === 'string')
        : [];
  return raw
    .slice(0, 64)
    .map((t) => t.trim())
    .filter(Boolean);
}

/** A bounded external id (STIX id, MISP uuid, feed id) or null. */
export function externalIdFrom(value: unknown): string | null {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value).trim();
  return text && text.length <= 128 ? text : null;
}

/** The type hint of an entry: a mapped type, else the source's fixed type (default `auto`). */
export const hintOf = (mapped: TiIndicatorType | null, fixed?: RawTypeHint): RawTypeHint =>
  mapped ?? fixed ?? 'auto';

/** Collects entries into batches of `limits.batchSize` and enforces `limits.maxEntries`. */
export class BatchBuilder {
  private entries: RawFeedEntry[] = [];
  private rejected: Partial<Record<TiRejectReason, number>> = {};
  private warnings = new Set<TiSyncWarningCode>();
  /** Entries accepted so far in the run. */
  total = 0;
  limitReached = false;

  constructor(private readonly limits: FeedLimits) {}

  /** Adds an entry; false (and the `entry_limit` warning) once the run's entry limit is reached. */
  add(entry: RawFeedEntry): boolean {
    if (this.total >= this.limits.maxEntries) {
      this.limitReached = true;
      this.warnings.add('entry_limit');
      return false;
    }
    this.entries.push(entry);
    this.total += 1;
    return true;
  }

  reject(reason: TiRejectReason, count = 1): void {
    this.rejected[reason] = (this.rejected[reason] ?? 0) + count;
  }

  warn(code: TiSyncWarningCode): void {
    this.warnings.add(code);
  }

  get full(): boolean {
    return this.entries.length >= this.limits.batchSize;
  }

  get hasContent(): boolean {
    return this.entries.length > 0 || Object.keys(this.rejected).length > 0;
  }

  /** The current batch; resets entries and rejections (warnings, once raised, ride on every later batch). */
  take(extra: Omit<FeedBatch, 'entries' | 'rejected' | 'warnings'>): FeedBatch {
    const batch: FeedBatch = { entries: this.entries, ...extra };
    if (Object.keys(this.rejected).length > 0) batch.rejected = this.rejected;
    if (this.warnings.size > 0) batch.warnings = [...this.warnings];
    this.entries = [];
    this.rejected = {};
    return batch;
  }
}
