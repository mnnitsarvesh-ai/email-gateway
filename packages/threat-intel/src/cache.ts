import { createHmac, timingSafeEqual } from 'node:crypto';
import {
  TI_LOOKUP_KINDS,
  TI_SCOPES,
  TI_SOURCE_KINDS,
  TI_TRUST_TIERS,
  type TiLookupKind,
} from '@email-gateway/security-contracts';
import type { IntelFeedQuery, IntelFeedRow, LocalFeedQueryKind } from '@email-gateway/url-security';
import { z } from 'zod';
import type { GenerationSnapshot } from './generations';
import type { IntelHashRow, IntelIndicatorRow, IntelLookupOptions } from './repository';
import type { SightingsRecorder } from './sightings';

/**
 * The generation-invalidated, HMAC-authenticated lookup cache (docs/plan/steps/39-atp-threat-
 * intelligence.md TI9, TI12; ADR-0110). MySQL stays authoritative (TI-I1):
 *
 * - keys `eg:ti:v1:p:<gen>:<kind>:<sha256>` (platform), `eg:ti:v1:o<org>:<gen>:<kind>:<sha256>`
 *   (the organization's own rows: the organization is in the key, TI-I3) and
 *   `eg:ti:v1:h:<gen>:<sha256>` (hashes); a new generation is a new key space, old entries expire;
 * - value `<mac>.<json>`, mac = hex HMAC-SHA256 under `TI_CACHE_HMAC_KEY` over `key \n json`,
 *   verified in constant time, then strictly schema-checked (≤ 20 rows; the rows must belong to
 *   the key); positive TTL `TI_CACHE_POSITIVE_TTL_SECONDS` capped by the earliest row expiry,
 *   negative TTL `TI_CACHE_NEGATIVE_TTL_SECONDS`; values with more than 20 rows are not cached;
 * - a Redis error, timeout, bad MAC or bad shape falls back to MySQL (metric), never a verdict; a
 *   MySQL failure propagates (the provider answers `error`, never `clear`);
 * - an organization without a tenant generation is not queried for tenant rows at all;
 * - every returned row id is recorded as a sighting (best effort).
 */

export const TI_CACHE_MAX_ROWS = 20;
const MAC = /^[0-9a-f]{64}$/;
const SHA256 = /^[0-9a-f]{64}$/;

/** The repository operations the cache wraps (an `IntelRepository`). */
export interface IntelRepositoryLike {
  indicatorRows(
    kind: TiLookupKind,
    hashes: readonly string[],
    organizationId: bigint | null,
    now: Date,
    options?: IntelLookupOptions,
  ): Promise<IntelIndicatorRow[]>;
  hashRows(
    sha256s: readonly string[],
    now: Date,
    options?: IntelLookupOptions,
  ): Promise<IntelHashRow[]>;
}

/** The generation reader (an `IntelGenerations`). */
export interface IntelGenerationsLike {
  get(organizationId: bigint | null): Promise<GenerationSnapshot>;
}

/** The subset of ioredis used by the cache. */
export interface IntelCacheRedisLike {
  mget(...keys: string[]): Promise<Array<string | null>>;
  set(key: string, value: string, mode: 'EX', seconds: number): Promise<unknown>;
}

export type IntelLookupResult = 'hit' | 'miss' | 'bypass' | 'error';

export interface CachedIntelQueryOptions {
  repository: IntelRepositoryLike;
  generations: IntelGenerationsLike;
  /** Null (or `enabled: false`) = always MySQL. */
  redis: IntelCacheRedisLike | null;
  /** TI_CACHE_HMAC_KEY (≥ 32 characters). */
  hmacKey: string;
  /** TI_CACHE_ENABLED. */
  enabled: boolean;
  /** TI_CACHE_POSITIVE_TTL_SECONDS (1..3 600). */
  positiveTtlSeconds: number;
  /** TI_CACHE_NEGATIVE_TTL_SECONDS (1..600). */
  negativeTtlSeconds: number;
  /** Redis call timeout (default 200 ms). */
  timeoutMs?: number;
  sightings?: SightingsRecorder | null;
  now?: () => Date;
  /** `ti_lookup_total{consumer,result}` per key looked up; `error` = MySQL failure. */
  onLookup?: (result: IntelLookupResult, count: number) => void;
}

export const platformCacheKey = (gen: bigint, kind: string, sha256: string): string =>
  `eg:ti:v1:p:${gen}:${kind}:${sha256}`;
export const tenantCacheKey = (org: bigint, gen: bigint, kind: string, sha256: string): string =>
  `eg:ti:v1:o${org}:${gen}:${kind}:${sha256}`;
export const hashCacheKey = (gen: bigint, sha256: string): string => `eg:ti:v1:h:${gen}:${sha256}`;

const idText = z.string().regex(/^[1-9][0-9]{0,19}$/);
const cachedIndicatorSchema = z.strictObject({
  id: idText,
  scope: z.enum(TI_SCOPES),
  severity: z.string().min(1).max(16),
  category: z.string().max(16).nullable(),
  confidence: z.number().int().min(0).max(100),
  trust: z.enum(TI_TRUST_TIERS).nullable(),
  sourceKind: z.enum(TI_SOURCE_KINDS),
  sourceId: idText.nullable(),
  expiresAt: z.iso.datetime().nullable(),
});
const cachedIndicatorValueSchema = z.strictObject({
  kind: z.enum(TI_LOOKUP_KINDS),
  sha: z.string().regex(SHA256),
  rows: z.array(cachedIndicatorSchema).max(TI_CACHE_MAX_ROWS),
});
const cachedHashSchema = z.strictObject({
  id: idText,
  severity: z.string().min(1).max(16),
  confidence: z.number().int().min(0).max(100),
  family: z.string().max(128).nullable(),
  trust: z.enum(TI_TRUST_TIERS),
  sourceKind: z.enum(['analyst', 'sandbox', 'feed']),
  sourceId: idText.nullable(),
  expiresAt: z.iso.datetime().nullable(),
});
const cachedHashValueSchema = z.strictObject({
  sha: z.string().regex(SHA256),
  rows: z.array(cachedHashSchema).max(TI_CACHE_MAX_ROWS),
});

interface Slot<R> {
  key: string;
  sha: string;
  rows: R[] | null;
}

export class CachedIntelQuery {
  private readonly key: Buffer;
  private readonly timeoutMs: number;
  private readonly now: () => Date;

  constructor(private readonly options: CachedIntelQueryOptions) {
    if (options.hmacKey.length < 32)
      throw new Error('TI_CACHE_HMAC_KEY must be at least 32 characters');
    if (
      !Number.isInteger(options.positiveTtlSeconds) ||
      options.positiveTtlSeconds < 1 ||
      options.positiveTtlSeconds > 3600
    ) {
      throw new Error('TI_CACHE_POSITIVE_TTL_SECONDS must be an integer in 1..3600');
    }
    if (
      !Number.isInteger(options.negativeTtlSeconds) ||
      options.negativeTtlSeconds < 1 ||
      options.negativeTtlSeconds > 600
    ) {
      throw new Error('TI_CACHE_NEGATIVE_TTL_SECONDS must be an integer in 1..600');
    }
    this.key = Buffer.from(options.hmacKey, 'utf8');
    this.timeoutMs = options.timeoutMs ?? 200;
    this.now = options.now ?? (() => new Date());
  }

  private get cacheOn(): boolean {
    return this.options.enabled && this.options.redis !== null;
  }

  mac(key: string, json: string): string {
    return createHmac('sha256', this.key).update(key).update('\n').update(json).digest('hex');
  }

  /** `<mac>.<json>` for `key` (exported for tests and tools). */
  seal(key: string, value: unknown): string {
    const json = JSON.stringify(value);
    return `${this.mac(key, json)}.${json}`;
  }

  /** Verifies the MAC (constant time) and the schema; null for anything else. */
  open<T>(key: string, raw: string, schema: z.ZodType<T>): T | null {
    if (raw.indexOf('.') !== 64 || !MAC.test(raw.slice(0, 64))) return null;
    const given = Buffer.from(raw.slice(0, 64), 'utf8');
    const json = raw.slice(65);
    if (!timingSafeEqual(given, Buffer.from(this.mac(key, json), 'utf8'))) return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(json);
    } catch {
      return null;
    }
    const result = schema.safeParse(parsed);
    return result.success ? result.data : null;
  }

  /** The `local_feed/2` query function (injected into `LocalFeedProvider`). */
  feedQuery(): IntelFeedQuery {
    return (kind, hashes, organizationId, signal) =>
      this.indicatorRows(kind, hashes, organizationId, signal);
  }

  /** Indicator rows of one kind for the hashes: platform rows and the organization's own. */
  async indicatorRows(
    kind: LocalFeedQueryKind,
    hashes: readonly string[],
    organizationId: bigint | null,
    signal?: AbortSignal,
  ): Promise<IntelFeedRow[]> {
    return (await this.lookupIndicators(kind, hashes, organizationId, signal)) as IntelFeedRow[];
  }

  /** Same for any lookup kind (e-mail included), with source id and expiry. */
  async lookupIndicators(
    kind: TiLookupKind,
    hashes: readonly string[],
    organizationId: bigint | null,
    signal?: AbortSignal,
  ): Promise<IntelIndicatorRow[]> {
    const unique = [...new Set(hashes)];
    if (unique.length === 0) return [];
    if (signal?.aborted) throw new Error('aborted');
    const gens = await this.generations(organizationId);
    const now = this.now();
    const slots: Array<Slot<IntelIndicatorRow> & { scope: 'platform' | 'tenant' }> = unique.map(
      (sha) => ({
        key: platformCacheKey(gens.platform, kind, sha),
        sha,
        rows: null,
        scope: 'platform' as const,
      }),
    );
    if (organizationId !== null && gens.tenant !== null) {
      for (const sha of unique) {
        slots.push({
          key: tenantCacheKey(organizationId, gens.tenant, kind, sha),
          sha,
          rows: null,
          scope: 'tenant',
        });
      }
    }
    await this.readSlots(slots, cachedIndicatorValueSchema, (value, slot) =>
      value.kind === kind &&
      value.sha === slot.sha &&
      value.rows.every((r) => r.scope === slot.scope)
        ? value.rows
            .map((r) => fromCachedIndicator(r, kind, slot.sha))
            .filter((r) => r.expiresAt === null || r.expiresAt.getTime() > now.getTime())
        : null,
    );
    const missing = slots.filter((s) => s.rows === null);
    if (missing.length > 0) {
      const tenantMissing = missing.some((s) => s.scope === 'tenant');
      let fresh: IntelIndicatorRow[];
      try {
        fresh = await this.options.repository.indicatorRows(
          kind,
          [...new Set(missing.map((s) => s.sha))],
          tenantMissing ? organizationId : null,
          now,
          { platformGeneration: gens.platform },
        );
      } catch (error) {
        this.options.onLookup?.('error', missing.length);
        throw error;
      }
      const writes: Array<{ key: string; value: unknown; ttl: number }> = [];
      for (const slot of missing) {
        slot.rows = fresh.filter((r) => r.valueSha256 === slot.sha && r.scope === slot.scope);
        if (slot.rows.length <= TI_CACHE_MAX_ROWS) {
          writes.push({
            key: slot.key,
            value: { kind, sha: slot.sha, rows: slot.rows.map(toCachedIndicator) },
            ttl: this.ttl(slot.rows, now),
          });
        }
      }
      void this.write(writes);
    }
    const rows = slots.flatMap((s) => s.rows ?? []);
    if (rows.length > 0)
      void this.options.sightings?.record(
        'threat_indicators',
        rows.map((r) => r.id),
      );
    return rows;
  }

  /** Hash rows of the platform catalogue (attachment engine). */
  async hashRows(sha256s: readonly string[], signal?: AbortSignal): Promise<IntelHashRow[]> {
    const unique = [...new Set(sha256s)];
    if (unique.length === 0) return [];
    if (signal?.aborted) throw new Error('aborted');
    const gens = await this.generations(null);
    const now = this.now();
    const slots: Array<Slot<IntelHashRow>> = unique.map((sha) => ({
      key: hashCacheKey(gens.platform, sha),
      sha,
      rows: null,
    }));
    await this.readSlots(slots, cachedHashValueSchema, (value, slot) =>
      value.sha === slot.sha
        ? value.rows
            .map((r) => fromCachedHash(r, slot.sha))
            .filter((r) => r.expiresAt === null || r.expiresAt.getTime() > now.getTime())
        : null,
    );
    const missing = slots.filter((s) => s.rows === null);
    if (missing.length > 0) {
      let fresh: IntelHashRow[];
      try {
        fresh = await this.options.repository.hashRows(
          missing.map((s) => s.sha),
          now,
          { platformGeneration: gens.platform },
        );
      } catch (error) {
        this.options.onLookup?.('error', missing.length);
        throw error;
      }
      const writes: Array<{ key: string; value: unknown; ttl: number }> = [];
      for (const slot of missing) {
        slot.rows = fresh.filter((r) => r.sha256 === slot.sha);
        if (slot.rows.length <= TI_CACHE_MAX_ROWS) {
          writes.push({
            key: slot.key,
            value: { sha: slot.sha, rows: slot.rows.map(toCachedHash) },
            ttl: this.ttl(slot.rows, now),
          });
        }
      }
      void this.write(writes);
    }
    const rows = slots.flatMap((s) => s.rows ?? []);
    if (rows.length > 0)
      void this.options.sightings?.record(
        'malware_signatures',
        rows.map((r) => r.id),
      );
    return rows;
  }

  private async generations(organizationId: bigint | null): Promise<GenerationSnapshot> {
    try {
      return await this.options.generations.get(organizationId);
    } catch (error) {
      this.options.onLookup?.('error', 1);
      throw error;
    }
  }

  /** Positive TTL capped by the earliest row expiry; negative TTL for no rows. */
  private ttl(rows: ReadonlyArray<{ expiresAt: Date | null }>, now: Date): number {
    if (rows.length === 0) return this.options.negativeTtlSeconds;
    let ttl = this.options.positiveTtlSeconds;
    for (const row of rows) {
      if (row.expiresAt === null) continue;
      ttl = Math.min(ttl, Math.floor((row.expiresAt.getTime() - now.getTime()) / 1000));
    }
    return Math.max(1, ttl);
  }

  private withTimeout<T>(promise: Promise<T>): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    return Promise.race([
      promise,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => reject(new Error('cache timeout')), this.timeoutMs);
      }),
    ]).finally(() => clearTimeout(timer));
  }

  /** Fills `slot.rows` for verified hits; counts hit / miss / bypass. */
  private async readSlots<V, R, S extends Slot<R>>(
    slots: S[],
    schema: z.ZodType<V>,
    accept: (value: V, slot: S) => R[] | null,
  ): Promise<void> {
    if (!this.cacheOn) {
      this.options.onLookup?.('bypass', slots.length);
      return;
    }
    let values: Array<string | null>;
    try {
      values = await this.withTimeout(
        (this.options.redis as IntelCacheRedisLike).mget(...slots.map((s) => s.key)),
      );
      if (!Array.isArray(values) || values.length !== slots.length) throw new Error('mget shape');
    } catch {
      this.options.onLookup?.('bypass', slots.length);
      return;
    }
    let hits = 0;
    let misses = 0;
    let rejected = 0;
    slots.forEach((slot, index) => {
      const raw = values[index];
      if (raw === null || raw === undefined) {
        misses += 1;
        return;
      }
      const value = this.open(slot.key, raw, schema);
      const rows = value === null ? null : accept(value, slot);
      if (rows === null) {
        rejected += 1;
        return;
      }
      slot.rows = rows;
      hits += 1;
    });
    if (hits > 0) this.options.onLookup?.('hit', hits);
    if (misses > 0) this.options.onLookup?.('miss', misses);
    if (rejected > 0) this.options.onLookup?.('bypass', rejected);
  }

  private async write(
    writes: ReadonlyArray<{ key: string; value: unknown; ttl: number }>,
  ): Promise<void> {
    if (!this.cacheOn || writes.length === 0) return;
    const redis = this.options.redis as IntelCacheRedisLike;
    try {
      await this.withTimeout(
        Promise.all(writes.map((w) => redis.set(w.key, this.seal(w.key, w.value), 'EX', w.ttl))),
      );
    } catch {
      // A failed write only costs a later miss.
    }
  }
}

function toCachedIndicator(row: IntelIndicatorRow): z.infer<typeof cachedIndicatorSchema> {
  return {
    id: String(row.id),
    scope: row.scope,
    severity: row.severity,
    category: row.category,
    confidence: row.confidence,
    trust: row.trust,
    sourceKind: row.sourceKind,
    sourceId: row.sourceId === null ? null : String(row.sourceId),
    expiresAt: row.expiresAt === null ? null : row.expiresAt.toISOString(),
  };
}

function fromCachedIndicator(
  row: z.infer<typeof cachedIndicatorSchema>,
  kind: TiLookupKind,
  sha: string,
): IntelIndicatorRow {
  return {
    id: BigInt(row.id),
    scope: row.scope,
    valueSha256: sha,
    indicatorType: kind,
    severity: row.severity,
    category: row.category,
    confidence: row.confidence,
    trust: row.trust,
    sourceKind: row.sourceKind,
    sourceId: row.sourceId === null ? null : BigInt(row.sourceId),
    expiresAt: row.expiresAt === null ? null : new Date(row.expiresAt),
  };
}

function toCachedHash(row: IntelHashRow): z.infer<typeof cachedHashSchema> {
  return {
    id: String(row.id),
    severity: row.severity,
    confidence: row.confidence,
    family: row.family,
    trust: row.trust,
    sourceKind: row.sourceKind,
    sourceId: row.sourceId === null ? null : String(row.sourceId),
    expiresAt: row.expiresAt === null ? null : row.expiresAt.toISOString(),
  };
}

function fromCachedHash(row: z.infer<typeof cachedHashSchema>, sha: string): IntelHashRow {
  return {
    id: BigInt(row.id),
    sha256: sha,
    severity: row.severity,
    confidence: row.confidence,
    family: row.family,
    trust: row.trust,
    sourceKind: row.sourceKind,
    sourceId: row.sourceId === null ? null : BigInt(row.sourceId),
    expiresAt: row.expiresAt === null ? null : new Date(row.expiresAt),
  };
}
