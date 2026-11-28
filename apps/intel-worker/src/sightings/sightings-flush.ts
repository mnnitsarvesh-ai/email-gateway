import type { Logger } from '@email-gateway/logger';
import { flushSightings, type SightingsFlushRedisLike } from '@email-gateway/threat-intel';
import type { IntelMetrics } from '../metrics/intel-metrics';
import { errorFields } from '../shared/errors';
import type { IntelSql } from '../sync/sql-repository';

/**
 * The sightings flush of the leader `eg:intel:sightings` (TI12): every
 * `TI_SIGHTINGS_FLUSH_SECONDS` the hour buckets `eg:ti:hits:<table>:<yyyymmddhh>` of the last 72
 * hours (closed ones and the current one) are renamed to a processing key, read (`HGETALL`),
 * applied as batched `UPDATE … SET hit_count = hit_count + n, last_hit_at = GREATEST(…)` and
 * deleted (`flushSightings` of `@email-gateway/threat-intel`). Never a per-message MySQL write.
 */
export class SightingsFlusher {
  constructor(
    private readonly deps: {
      redis: SightingsFlushRedisLike;
      sql: IntelSql;
      metrics: IntelMetrics;
      logger: Logger;
      now?: () => Date;
    },
  ) {}

  async runOnce(): Promise<{ buckets: number; rows: number; increments: number }> {
    try {
      const result = await flushSightings({
        redis: this.deps.redis,
        sql: this.deps.sql,
        now: this.deps.now?.() ?? new Date(),
      });
      this.deps.metrics.sightingsFlush.inc({ result: 'succeeded' });
      if (result.rows > 0) this.deps.metrics.sightingsRows.inc(result.rows);
      if (result.buckets > 0) this.deps.logger.info({ ...result }, 'ti sightings flushed');
      return result;
    } catch (error) {
      this.deps.metrics.sightingsFlush.inc({ result: 'failed' });
      this.deps.logger.warn({ ...errorFields(error) }, 'ti sightings flush failed');
      throw error;
    }
  }
}
