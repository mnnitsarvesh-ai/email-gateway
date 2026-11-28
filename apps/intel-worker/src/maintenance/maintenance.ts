import { Prisma } from '@email-gateway/database';
import type { Logger } from '@email-gateway/logger';
import { bumpGeneration, PLATFORM_SCOPE_KEY } from '@email-gateway/threat-intel';
import type { IntelMetrics } from '../metrics/intel-metrics';
import { errorFields } from '../shared/errors';
import type { SourceLocks } from '../sync/scheduler';
import type { IntelPrisma } from '../sync/sql-repository';

const DAY_MS = 86_400_000;
/** Rows deleted per statement (§3.6: indicators and hashes of a deleting source in batches of 5 000). */
export const MAINTENANCE_BATCH = 5000;
/** Statements per table and pass (a pass stays bounded; the next hour continues). */
const MAX_BATCHES_PER_PASS = 200;

export interface MaintenanceConfig {
  /** TI_EXPIRED_RETENTION_DAYS. */
  expiredRetentionDays: number;
  /** TI_SYNC_RUN_RETENTION_DAYS. */
  syncRunRetentionDays: number;
  /** TI_RUN_STALE_MINUTES. */
  staleMinutes: number;
}

export interface MaintenanceReport {
  staleRuns: number;
  expiredIndicators: number;
  expiredHashes: number;
  syncRuns: number;
  deletedSources: number;
  deletedIndicators: number;
  deletedHashes: number;
  /** Deleting sources skipped because a run held them. */
  skippedSources: number;
}

/**
 * Maintenance of the leader `eg:intel:maintenance` (hourly; docs/plan/steps/39-atp-threat-
 * intelligence.md TI10, §3.6): (1) `running` runs older than `TI_RUN_STALE_MINUTES` → `failed` /
 * `worker_lost`; (2) feed rows (`source_id` set) whose `expires_at` lies more than
 * `TI_EXPIRED_RETENTION_DAYS` in the past are deleted (analyst, sandbox and tenant rows are kept);
 * (3) sync runs older than `TI_SYNC_RUN_RETENTION_DAYS` are deleted; (4) sources in `deleting` lose
 * their indicators and hashes in batches of 5 000, then the source row (its runs cascade) and the
 * platform generation is bumped. A deleting source is purged only under its source lock (never
 * while a run of it is in flight).
 */
export class Maintenance {
  constructor(
    private readonly deps: {
      prisma: IntelPrisma;
      sourceLocks: SourceLocks;
      metrics: IntelMetrics;
      logger: Logger;
      config: MaintenanceConfig;
      now?: () => Date;
      /** Tests: restrict every task to these sources (runs and rows of other sources untouched). */
      sourceIds?: readonly bigint[];
    },
  ) {}

  private now(): Date {
    return this.deps.now?.() ?? new Date();
  }

  private sourceFilter(column: string): Prisma.Sql {
    return this.deps.sourceIds
      ? Prisma.sql`AND ${Prisma.raw(column)} IN (${Prisma.join(this.deps.sourceIds.length > 0 ? this.deps.sourceIds : [0n])})`
      : Prisma.empty;
  }

  async runOnce(): Promise<MaintenanceReport> {
    const { prisma, config, metrics } = this.deps;
    const now = this.now();
    const report: MaintenanceReport = {
      staleRuns: 0,
      expiredIndicators: 0,
      expiredHashes: 0,
      syncRuns: 0,
      deletedSources: 0,
      deletedIndicators: 0,
      deletedHashes: 0,
      skippedSources: 0,
    };

    const staleBefore = new Date(now.getTime() - config.staleMinutes * 60_000);
    report.staleRuns = await prisma.$executeRaw(Prisma.sql`
      UPDATE threat_intel_sync_runs
         SET status = 'failed', error_code = 'worker_lost', finished_at = ${now},
             duration_ms = LEAST(GREATEST(TIMESTAMPDIFF(MICROSECOND, started_at, ${now}) DIV 1000, 0), 4294967295)
       WHERE status = 'running' AND started_at < ${staleBefore} ${this.sourceFilter('source_id')}`);

    const sources = await prisma.$queryRaw<{ id: bigint; status: string }[]>(Prisma.sql`
      SELECT id, status FROM threat_intel_sources WHERE 1 = 1 ${this.sourceFilter('id')} ORDER BY id`);

    const expiredBefore = new Date(now.getTime() - config.expiredRetentionDays * DAY_MS);
    for (const source of sources) {
      const id = BigInt(source.id);
      report.expiredIndicators += await this.deleteBatches(Prisma.sql`
        DELETE FROM threat_indicators
         WHERE source_id = ${id} AND expires_at < ${expiredBefore} ORDER BY id LIMIT ${MAINTENANCE_BATCH}`);
      report.expiredHashes += await this.deleteBatches(Prisma.sql`
        DELETE FROM malware_signatures
         WHERE source_id = ${id} AND expires_at < ${expiredBefore} ORDER BY id LIMIT ${MAINTENANCE_BATCH}`);
    }

    const runsBefore = new Date(now.getTime() - config.syncRunRetentionDays * DAY_MS);
    report.syncRuns = await this.deleteBatches(Prisma.sql`
      DELETE FROM threat_intel_sync_runs
       WHERE started_at < ${runsBefore} AND status <> 'running' ${this.sourceFilter('source_id')}
       ORDER BY started_at LIMIT ${MAINTENANCE_BATCH}`);

    for (const source of sources.filter((s) => s.status === 'deleting')) {
      const id = BigInt(source.id);
      if (!(await this.deps.sourceLocks.tryAcquire(id))) {
        report.skippedSources += 1;
        continue;
      }
      try {
        const indicators = await this.deleteBatches(
          Prisma.sql`DELETE FROM threat_indicators WHERE source_id = ${id} ORDER BY id LIMIT ${MAINTENANCE_BATCH}`,
          Number.MAX_SAFE_INTEGER,
        );
        const hashes = await this.deleteBatches(
          Prisma.sql`DELETE FROM malware_signatures WHERE source_id = ${id} ORDER BY id LIMIT ${MAINTENANCE_BATCH}`,
          Number.MAX_SAFE_INTEGER,
        );
        report.deletedIndicators += indicators;
        report.deletedHashes += hashes;
        const deleted = await prisma.$transaction(async (tx) => {
          const n = await tx.$executeRaw(Prisma.sql`
            DELETE FROM threat_intel_sources WHERE id = ${id} AND status = 'deleting'`);
          if (n > 0 || indicators + hashes > 0) await bumpGeneration(tx, PLATFORM_SCOPE_KEY);
          return n;
        });
        report.deletedSources += deleted;
      } catch (error) {
        // A row written meanwhile (FK RESTRICT) or a database error: the next pass retries.
        this.deps.logger.warn(
          { sourceId: String(id), ...errorFields(error) },
          'ti deleting source not purged yet',
        );
      } finally {
        await this.deps.sourceLocks.release(id);
      }
    }

    const tasks: [string, number][] = [
      ['stale_runs', report.staleRuns],
      ['expired_indicators', report.expiredIndicators],
      ['expired_hashes', report.expiredHashes],
      ['sync_runs', report.syncRuns],
      ['deleted_sources', report.deletedSources],
      ['deleted_indicators', report.deletedIndicators],
      ['deleted_hashes', report.deletedHashes],
    ];
    for (const [task, n] of tasks) if (n > 0) metrics.maintenanceRows.inc({ task }, n);
    this.deps.logger.info({ ...report }, 'ti maintenance pass');
    return report;
  }

  /** Repeats a `DELETE … LIMIT` until it deletes fewer rows than a batch. */
  private async deleteBatches(
    statement: Prisma.Sql,
    maxBatches = MAX_BATCHES_PER_PASS,
  ): Promise<number> {
    let total = 0;
    for (let i = 0; i < maxBatches; i += 1) {
      const n = await this.deps.prisma.$executeRaw(statement);
      total += n;
      if (n < MAINTENANCE_BATCH) break;
    }
    return total;
  }
}
