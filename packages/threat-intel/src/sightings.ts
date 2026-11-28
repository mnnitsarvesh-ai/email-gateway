import { Prisma } from '@email-gateway/database';
import type { IntelSqlExecutor } from './generations';

/**
 * Sightings (docs/plan/steps/39-atp-threat-intelligence.md TI12, B18.27): consumers count every
 * matched indicator / hash id in hourly Redis hashes — `HINCRBY eg:ti:hits:<table>:<yyyymmddhh>
 * <id> 1`, `EXPIRE` 3 days — best effort (a Redis failure never affects a lookup). The
 * intel-worker leader flushes the closed buckets and the current one into `hit_count` /
 * `last_hit_at` (`flushSightings`): never a per-message MySQL write. A bucket is renamed to a
 * `:flushing` key first, so increments arriving during the flush go to a new bucket; a
 * `:flushing` key left by a crash is flushed first (its counts may be applied twice in that rare
 * case: hit counts are approximate by design).
 */

export const SIGHTING_TABLES = ['threat_indicators', 'malware_signatures'] as const;
export type SightingTable = (typeof SIGHTING_TABLES)[number];
/** Bucket TTL: 3 days (§3.6). */
export const SIGHTINGS_TTL_SECONDS = 259_200;
/** Ids recorded per call (a lookup of one message stays bounded). */
const MAX_IDS_PER_RECORD = 200;
const ID = /^[1-9][0-9]{0,19}$/;

/** `yyyymmddhh` (UTC) of an instant. */
export function sightingHour(at: Date): string {
  const iso = at.toISOString();
  return `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}${iso.slice(11, 13)}`;
}

export const sightingKey = (table: SightingTable, hour: string): string =>
  `eg:ti:hits:${table}:${hour}`;

/** The subset of ioredis used to record sightings. */
export interface SightingsRedisLike {
  hincrby(key: string, field: string, increment: number): Promise<unknown>;
  expire(key: string, seconds: number): Promise<unknown>;
}

export interface SightingsRecorderOptions {
  redis: SightingsRedisLike;
  /** TI_SIGHTINGS_ENABLED. */
  enabled: boolean;
  timeoutMs?: number;
  now?: () => Date;
  onResult?: (result: 'recorded' | 'error') => void;
}

export class SightingsRecorder {
  private readonly now: () => Date;
  private readonly timeoutMs: number;

  constructor(private readonly options: SightingsRecorderOptions) {
    this.now = options.now ?? (() => new Date());
    this.timeoutMs = options.timeoutMs ?? 200;
  }

  /** Counts one sighting per id (ids are unique per call); never throws. */
  async record(table: SightingTable, ids: readonly bigint[]): Promise<void> {
    if (!this.options.enabled || ids.length === 0) return;
    const unique = [...new Set(ids.map(String))]
      .filter((id) => ID.test(id))
      .slice(0, MAX_IDS_PER_RECORD);
    if (unique.length === 0) return;
    const key = sightingKey(table, sightingHour(this.now()));
    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        (async () => {
          await Promise.all(unique.map((id) => this.options.redis.hincrby(key, id, 1)));
          await this.options.redis.expire(key, SIGHTINGS_TTL_SECONDS);
        })(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error('sightings timeout')), this.timeoutMs);
        }),
      ]);
      this.options.onResult?.('recorded');
    } catch {
      this.options.onResult?.('error');
    } finally {
      clearTimeout(timer);
    }
  }
}

/** The subset of ioredis the flush uses. */
export interface SightingsFlushRedisLike {
  exists(key: string): Promise<number>;
  rename(key: string, newKey: string): Promise<unknown>;
  hgetall(key: string): Promise<Record<string, string>>;
  del(key: string): Promise<unknown>;
}

export interface FlushSightingsOptions {
  redis: SightingsFlushRedisLike;
  sql: IntelSqlExecutor;
  now: Date;
  /** Hours looked back (default 72 = the bucket TTL). */
  lookbackHours?: number;
  /** Ids per UPDATE (default 500). */
  batchSize?: number;
}

export interface FlushSightingsResult {
  buckets: number;
  rows: number;
  increments: number;
}

/**
 * Flushes the sighting buckets of the last `lookbackHours` hours (closed ones and the current
 * one) into `hit_count` / `last_hit_at`. `last_hit_at` = the end of the bucket's hour (now for the
 * current hour), never moved backwards. Malformed fields are ignored.
 */
export async function flushSightings(
  options: FlushSightingsOptions,
): Promise<FlushSightingsResult> {
  const lookback = options.lookbackHours ?? 72;
  const batchSize = options.batchSize ?? 500;
  const result: FlushSightingsResult = { buckets: 0, rows: 0, increments: 0 };
  const hourMs = 3_600_000;
  const currentHourStart = Math.floor(options.now.getTime() / hourMs) * hourMs;
  for (const table of SIGHTING_TABLES) {
    for (let h = lookback; h >= 0; h -= 1) {
      const start = currentHourStart - h * hourMs;
      const hour = sightingHour(new Date(start));
      const key = sightingKey(table, hour);
      const flushing = `${key}:flushing`;
      const lastHitAt = new Date(Math.min(start + hourMs - 1, options.now.getTime()));
      // A bucket left by a crashed flush first, then the live bucket.
      for (const source of [flushing, key]) {
        if ((await options.redis.exists(source)) === 0) continue;
        if (source === key) await options.redis.rename(key, flushing);
        const counts = await options.redis.hgetall(flushing);
        const applied = await applyCounts(options.sql, table, counts, lastHitAt, batchSize);
        await options.redis.del(flushing);
        result.buckets += 1;
        result.rows += applied.rows;
        result.increments += applied.increments;
      }
    }
  }
  return result;
}

async function applyCounts(
  sql: IntelSqlExecutor,
  table: SightingTable,
  counts: Record<string, string>,
  lastHitAt: Date,
  batchSize: number,
): Promise<{ rows: number; increments: number }> {
  const byCount = new Map<number, bigint[]>();
  let rows = 0;
  let increments = 0;
  for (const [id, raw] of Object.entries(counts)) {
    const n = Number(raw);
    if (!ID.test(id) || !Number.isInteger(n) || n < 1 || n > 1_000_000_000) continue;
    const list = byCount.get(n);
    if (list) list.push(BigInt(id));
    else byCount.set(n, [BigInt(id)]);
    rows += 1;
    increments += n;
  }
  const target =
    table === 'threat_indicators'
      ? Prisma.raw('threat_indicators')
      : Prisma.raw('malware_signatures');
  for (const [n, ids] of byCount) {
    for (let i = 0; i < ids.length; i += batchSize) {
      const chunk = ids.slice(i, i + batchSize);
      await sql.$executeRaw(Prisma.sql`
        UPDATE ${target}
           SET hit_count = hit_count + ${n},
               last_hit_at = GREATEST(COALESCE(last_hit_at, ${lastHitAt}), ${lastHitAt})
         WHERE id IN (${Prisma.join(chunk)})`);
    }
  }
  return { rows, increments };
}
