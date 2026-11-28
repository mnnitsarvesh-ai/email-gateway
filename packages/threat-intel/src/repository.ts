import { Prisma } from '@email-gateway/database';
import {
  aggregateIntelRows,
  DEFAULT_INTEL_THRESHOLDS,
  TI_SOURCE_ANALYST,
  TI_SOURCE_SANDBOX,
  trustOfSourceKind,
  type IntelThresholds,
  type TiGate,
  type TiLookupKind,
  type TiSourceKind,
  type TiTrustTier,
} from '@email-gateway/security-contracts';
import type { IntelFeedRow } from '@email-gateway/url-security';

/**
 * The indicator lookup repository (docs/plan/steps/39-atp-threat-intelligence.md TI9, ADR-0110):
 * MySQL is authoritative. Raw parameterized SQL through an injected Prisma client (any client or
 * transaction with `$queryRaw`), echo-checked: a row outside the request (kind, hash, scope,
 * status, expiry) throws `InconsistentReadError` (the caller maps it to a provider error, never to
 * `clear`). Chunks of 500 hashes.
 *
 * - `indicatorRows(kind, hashes, organizationId | null, now)`: `org_scope IN (0, :org)` (platform
 *   only for null), `status = 'active'`, unexpired.
 * - `hashRows(sha256s, now)`: the platform hash catalogue (`malware_signatures`), same filters.
 * - Source trust / enabled / status come from a second query selecting **only** `id, trust,
 *   enabled, status` of `threat_intel_sources` (the columns the click account may read), memoized
 *   per platform generation; rows of a disabled, deleting or missing source are dropped.
 *
 * Kinds of rows: tenant rows (`organization_id` set) → `tenant` (not gated); platform rows with a
 * `source_id` → `feed` (their source's trust, at most `high`); `sandbox` → high; `analyst` →
 * authoritative; any other platform source string without a `source_id` (legacy) → `feed` with
 * trust `low` (never malicious on its own).
 */

export const INTEL_LOOKUP_CHUNK = 500;
const SOURCE_MEMO_MAX = 10_000;

/** The subset of a Prisma client (or transaction) used here. */
export interface IntelSqlClient {
  $queryRaw<T = unknown>(query: Prisma.Sql): PromiseLike<T>;
}

/** A row that does not belong to the request (step 4.2 §6 wrong-read mitigation). */
export class InconsistentReadError extends Error {
  override readonly name = 'InconsistentReadError';
  constructor(readonly table: string) {
    super(`inconsistent read of ${table}`);
  }
}

/** One matching indicator row (`local_feed/2` row plus source and expiry). */
export type IntelIndicatorRow = Omit<IntelFeedRow, 'indicatorType'> & {
  indicatorType: TiLookupKind;
  sourceId: bigint | null;
  expiresAt: Date | null;
};

/** One matching hash row of `malware_signatures`. */
export interface IntelHashRow {
  id: bigint;
  sha256: string;
  severity: string;
  confidence: number;
  family: string | null;
  trust: TiTrustTier;
  sourceKind: Exclude<TiSourceKind, 'tenant'>;
  sourceId: bigint | null;
  expiresAt: Date | null;
}

export interface SourceInfo {
  id: bigint;
  trust: TiTrustTier;
  enabled: boolean;
  status: 'active' | 'deleting';
}

export interface IntelLookupOptions {
  /** The platform generation the caller saw (memoizes the source query); null = no memo. */
  platformGeneration?: bigint | null;
}

interface RawIndicator {
  id: bigint;
  organization_id: bigint | null;
  org_scope: bigint | number | null;
  source: string;
  source_id: bigint | null;
  indicator_type: string;
  value_sha256: string;
  severity: string;
  category: string | null;
  confidence: number;
  expires_at: Date | null;
  status: string;
}

interface RawHash {
  id: bigint;
  sha256: string;
  source: string;
  source_id: bigint | null;
  severity: string;
  confidence: number;
  family: string | null;
  expires_at: Date | null;
  status: string;
}

interface RawSource {
  id: bigint;
  trust: string;
  enabled: boolean | number | bigint;
  status: string;
}

const SHA256 = /^[0-9a-f]{64}$/;
const TRUSTS = new Set(['authoritative', 'high', 'medium', 'low']);
const toBigInt = (value: bigint | number | null): bigint | null =>
  value === null ? null : typeof value === 'bigint' ? value : BigInt(value);
const unexpired = (expiresAt: Date | null, now: Date): boolean =>
  expiresAt === null || (expiresAt instanceof Date && expiresAt.getTime() > now.getTime());

export class IntelRepository {
  private sourceMemo: { generation: bigint; sources: Map<string, SourceInfo | null> } | null = null;

  constructor(private readonly prisma: IntelSqlClient) {}

  async indicatorRows(
    kind: TiLookupKind,
    hashes: readonly string[],
    organizationId: bigint | null,
    now: Date,
    options: IntelLookupOptions = {},
  ): Promise<IntelIndicatorRow[]> {
    const unique = [...new Set(hashes)];
    for (const hash of unique)
      if (!SHA256.test(hash)) throw new Error('indicatorRows: invalid hash');
    const scopes = organizationId === null ? [0n] : [0n, organizationId];
    const raw: RawIndicator[] = [];
    for (let i = 0; i < unique.length; i += INTEL_LOOKUP_CHUNK) {
      const chunk = unique.slice(i, i + INTEL_LOOKUP_CHUNK);
      const rows = await this.prisma.$queryRaw<RawIndicator[]>(Prisma.sql`
        SELECT id, organization_id, org_scope, source, source_id, indicator_type, value_sha256,
               severity, category, confidence, expires_at, status
          FROM threat_indicators
         WHERE indicator_type = ${kind}
           AND value_sha256 IN (${Prisma.join(chunk)})
           AND org_scope IN (${Prisma.join(scopes)})
           AND status = 'active'
           AND (expires_at IS NULL OR expires_at > ${now})`);
      const requested = new Set(chunk);
      for (const row of rows) {
        const scope = toBigInt(row.org_scope);
        const org = toBigInt(row.organization_id);
        if (
          row.indicator_type !== kind ||
          !requested.has(row.value_sha256) ||
          scope === null ||
          !scopes.includes(scope) ||
          (scope === 0n ? org !== null : org !== scope) ||
          row.status !== 'active' ||
          !unexpired(row.expires_at, now)
        ) {
          throw new InconsistentReadError('threat_indicators');
        }
        raw.push(row);
      }
    }
    const sources = await this.sources(
      raw.filter((r) => toBigInt(r.org_scope) === 0n).map((r) => r.source_id),
      options.platformGeneration ?? null,
    );
    const out: IntelIndicatorRow[] = [];
    for (const row of raw) {
      const tenant = toBigInt(row.org_scope) !== 0n;
      const resolved = tenant
        ? { kind: 'tenant' as const, trust: null }
        : this.platformKind(row, sources);
      if (resolved === null) continue;
      out.push({
        id: row.id,
        scope: tenant ? 'tenant' : 'platform',
        valueSha256: row.value_sha256,
        indicatorType: kind,
        severity: row.severity,
        category: row.category,
        confidence: Number(row.confidence),
        trust: resolved.trust,
        sourceKind: resolved.kind,
        sourceId: row.source_id,
        expiresAt: row.expires_at,
      });
    }
    return out;
  }

  async hashRows(
    sha256s: readonly string[],
    now: Date,
    options: IntelLookupOptions = {},
  ): Promise<IntelHashRow[]> {
    const unique = [...new Set(sha256s)];
    for (const hash of unique) if (!SHA256.test(hash)) throw new Error('hashRows: invalid hash');
    const raw: RawHash[] = [];
    for (let i = 0; i < unique.length; i += INTEL_LOOKUP_CHUNK) {
      const chunk = unique.slice(i, i + INTEL_LOOKUP_CHUNK);
      const rows = await this.prisma.$queryRaw<RawHash[]>(Prisma.sql`
        SELECT id, sha256, source, source_id, severity, confidence, family, expires_at, status
          FROM malware_signatures
         WHERE sha256 IN (${Prisma.join(chunk)})
           AND status = 'active'
           AND (expires_at IS NULL OR expires_at > ${now})`);
      const requested = new Set(chunk);
      for (const row of rows) {
        if (
          !requested.has(row.sha256) ||
          row.status !== 'active' ||
          !unexpired(row.expires_at, now)
        ) {
          throw new InconsistentReadError('malware_signatures');
        }
        raw.push(row);
      }
    }
    const sources = await this.sources(
      raw.map((r) => r.source_id),
      options.platformGeneration ?? null,
    );
    const out: IntelHashRow[] = [];
    for (const row of raw) {
      const resolved = this.platformKind(row, sources);
      if (resolved === null) continue;
      out.push({
        id: row.id,
        sha256: row.sha256,
        severity: row.severity,
        confidence: Number(row.confidence),
        family: row.family,
        trust: resolved.trust,
        sourceKind: resolved.kind,
        sourceId: row.source_id,
        expiresAt: row.expires_at,
      });
    }
    return out;
  }

  /** Kind and trust of a platform row; null = dropped (disabled, deleting or missing source). */
  private platformKind(
    row: { source: string; source_id: bigint | null },
    sources: ReadonlyMap<string, SourceInfo | null>,
  ): { kind: Exclude<TiSourceKind, 'tenant'>; trust: TiTrustTier } | null {
    if (row.source_id !== null) {
      const source = sources.get(String(row.source_id)) ?? null;
      if (source === null || !source.enabled || source.status !== 'active') return null;
      return { kind: 'feed', trust: trustOfSourceKind('feed', source.trust) as TiTrustTier };
    }
    if (row.source === TI_SOURCE_ANALYST) return { kind: 'analyst', trust: 'authoritative' };
    if (row.source === TI_SOURCE_SANDBOX) return { kind: 'sandbox', trust: 'high' };
    return { kind: 'feed', trust: 'low' };
  }

  /** `SELECT id, trust, enabled, status` of the sources (memoized per platform generation). */
  private async sources(
    ids: ReadonlyArray<bigint | null>,
    generation: bigint | null,
  ): Promise<Map<string, SourceInfo | null>> {
    const wanted = [...new Set(ids.filter((id): id is bigint => id !== null).map(String))];
    const result = new Map<string, SourceInfo | null>();
    if (wanted.length === 0) return result;
    let memo: Map<string, SourceInfo | null> | null = null;
    if (generation !== null) {
      if (this.sourceMemo === null || this.sourceMemo.generation !== generation) {
        this.sourceMemo = { generation, sources: new Map() };
      }
      memo = this.sourceMemo.sources;
    }
    const missing = wanted.filter((id) => {
      if (memo?.has(id)) {
        result.set(id, memo.get(id) ?? null);
        return false;
      }
      return true;
    });
    for (let i = 0; i < missing.length; i += INTEL_LOOKUP_CHUNK) {
      const chunk = missing.slice(i, i + INTEL_LOOKUP_CHUNK);
      const rows = await this.prisma.$queryRaw<RawSource[]>(Prisma.sql`
        SELECT id, trust, enabled, status
          FROM threat_intel_sources
         WHERE id IN (${Prisma.join(chunk.map((id) => BigInt(id)))})`);
      const requested = new Set(chunk);
      for (const row of rows) {
        const id = String(row.id);
        if (
          !requested.has(id) ||
          !TRUSTS.has(row.trust) ||
          (row.status !== 'active' && row.status !== 'deleting')
        ) {
          throw new InconsistentReadError('threat_intel_sources');
        }
        result.set(id, {
          id: row.id,
          trust: row.trust as TiTrustTier,
          enabled: Boolean(Number(row.enabled)),
          status: row.status,
        });
      }
      for (const id of chunk) if (!result.has(id)) result.set(id, null);
    }
    if (memo) {
      if (memo.size > SOURCE_MEMO_MAX) memo.clear();
      for (const id of missing) memo.set(id, result.get(id) ?? null);
    }
    return result;
  }
}

/** The aggregated known-hash result per SHA-256 (TI7 `KnownHashHit` inputs). */
export interface KnownHashAggregate {
  gate: TiGate;
  /** Effective confidence of the deciding row. */
  confidence: number;
  severity: string;
  family: string | null;
  sourceKind: Exclude<TiSourceKind, 'tenant'>;
  /** Distinct sources listing the hash. */
  sources: number;
  reputationScore: number;
}

/** Aggregates hash rows per SHA-256 with the gate (TI5, TI7). */
export function aggregateHashRows(
  rows: readonly IntelHashRow[],
  thresholds: IntelThresholds = DEFAULT_INTEL_THRESHOLDS,
): Map<string, KnownHashAggregate> {
  const bySha = new Map<string, IntelHashRow[]>();
  for (const row of rows) {
    const list = bySha.get(row.sha256);
    if (list) list.push(row);
    else bySha.set(row.sha256, [row]);
  }
  const out = new Map<string, KnownHashAggregate>();
  for (const [sha, list] of bySha) {
    const aggregate = aggregateIntelRows(
      list.map((row) => ({
        row,
        scope: 'platform',
        source: row.sourceId !== null ? `feed:${row.sourceId}` : row.sourceKind,
        severity: (['low', 'medium', 'high', 'critical'].includes(row.severity)
          ? row.severity
          : 'medium') as 'low' | 'medium' | 'high' | 'critical',
        confidence: row.confidence,
        trust: row.trust,
      })),
      thresholds,
    );
    const best = aggregate.best;
    if (!best) continue;
    out.set(sha, {
      gate: best.gate,
      confidence: best.effectiveConfidence,
      severity: best.severity,
      family: best.row.family,
      sourceKind: best.row.sourceKind,
      sources: aggregate.sources,
      reputationScore: aggregate.reputationScore,
    });
  }
  return out;
}
