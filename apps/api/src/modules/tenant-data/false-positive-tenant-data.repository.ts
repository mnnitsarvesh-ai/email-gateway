import { Injectable } from '@nestjs/common';
import { PrismaService } from '@email-gateway/common';
import type { TenantScope } from '../../auth-contracts/tenant-scope';

/**
 * The organization's false-positive review rows in the order the organization purge deletes them
 * (step ATP-9 §3, docs/plan/steps/48-atp-monitoring-acceptance.md): `false_positive_reviews`
 * (FK to organizations RESTRICT, so this purge runs BEFORE the organization row; FK to users SET
 * NULL). No other table references these rows and they reference no other tenant table, so the
 * purge has no ordering constraint against the other areas. The candidates themselves are never
 * stored (computed on read from BEC feedback, quarantine releases and URL clicks, which go with
 * their own purges and partitions).
 */
export const FALSE_POSITIVE_PURGE_ORDER = ['false_positive_reviews'] as const;
export type FalsePositivePurgeTable = (typeof FALSE_POSITIVE_PURGE_ORDER)[number];

/** Rows one purge statement deletes (short statements, no long row locks). */
export const FALSE_POSITIVE_PURGE_BATCH = 500;

export type FalsePositivePurgeCounts = Record<FalsePositivePurgeTable, number>;

/**
 * Deletes an organization's false-positive review decisions for the organization purge. Writer
 * only, `systemScope` of the organization; each statement is its own autocommit `DELETE … WHERE
 * organization_id = ? ORDER BY id LIMIT n`, repeated until fewer than n rows go, so a crash leaves
 * a resumable state and a re-run continues where it stopped (0 once done). Never touches another
 * organization's rows. The rows hold verdicts, codes, ids and the analyst's optional note (no
 * message content, no secret, no S3 object).
 */
@Injectable()
export class FalsePositiveTenantDataRepository {
  constructor(private readonly prisma: PrismaService) {}

  async purgeOrganization(
    scope: TenantScope,
    batch: number = FALSE_POSITIVE_PURGE_BATCH,
  ): Promise<FalsePositivePurgeCounts> {
    if (!Number.isSafeInteger(batch) || batch < 1) throw new Error('batch must be positive');
    const counts = Object.fromEntries(
      FALSE_POSITIVE_PURGE_ORDER.map((t) => [t, 0]),
    ) as FalsePositivePurgeCounts;
    for (const table of FALSE_POSITIVE_PURGE_ORDER) {
      for (;;) {
        const deleted = await this.deleteBatch(table, scope.organizationId, batch);
        counts[table] += deleted;
        if (deleted < batch) break;
      }
    }
    return counts;
  }

  /** One batch; the table name comes from the fixed purge order, never from input. */
  private deleteBatch(
    table: FalsePositivePurgeTable,
    organizationId: bigint,
    batch: number,
  ): Promise<number> {
    switch (table) {
      case 'false_positive_reviews':
        // Index (organization_id, reviewed_at, id).
        return this.prisma.$executeRaw`DELETE FROM false_positive_reviews
          WHERE organization_id = ${organizationId} ORDER BY id LIMIT ${batch}`;
    }
  }
}
