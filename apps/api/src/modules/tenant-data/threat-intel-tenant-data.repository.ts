import { Injectable } from '@nestjs/common';
import { PrismaService } from '@email-gateway/common';
import type { TenantScope } from '../../auth-contracts/tenant-scope';

/**
 * The organization's threat-intelligence rows in the order the organization purge deletes them
 * (step ATP-1 §3.6, docs/plan/steps/39-atp-threat-intelligence.md): its own tenant indicators
 * (`threat_indicators` rows with its `organization_id`; FK to organizations RESTRICT, so this
 * purge runs BEFORE the organization row) and its cache-generation row
 * (`threat_intel_generations`, scope `org:<id>`, plain column without FK). Platform rows
 * (`organization_id` NULL), sources, sync runs and the platform generation are never touched.
 */
export const THREAT_INTEL_PURGE_ORDER = ['threat_indicators', 'threat_intel_generations'] as const;
export type ThreatIntelPurgeTable = (typeof THREAT_INTEL_PURGE_ORDER)[number];

/** Rows one purge statement deletes (short statements, no long row locks). */
export const THREAT_INTEL_PURGE_BATCH = 500;

export type ThreatIntelPurgeCounts = Record<ThreatIntelPurgeTable, number>;

/**
 * Deletes an organization's threat-intelligence rows for the organization purge. Writer only,
 * `systemScope` of the organization; each statement is its own autocommit `DELETE … WHERE
 * organization_id = ? ORDER BY … LIMIT n`, repeated until fewer than n rows go, so a crash leaves
 * a resumable state and a re-run continues where it stopped (0 everywhere once done). Never
 * touches another organization's rows or platform rows. The rows hold indicator values the
 * organization entered, hashes and counters (no message content, no secret).
 */
@Injectable()
export class ThreatIntelTenantDataRepository {
  constructor(private readonly prisma: PrismaService) {}

  async purgeOrganization(
    scope: TenantScope,
    batch: number = THREAT_INTEL_PURGE_BATCH,
  ): Promise<ThreatIntelPurgeCounts> {
    if (!Number.isSafeInteger(batch) || batch < 1) throw new Error('batch must be positive');
    const counts = Object.fromEntries(
      THREAT_INTEL_PURGE_ORDER.map((t) => [t, 0]),
    ) as ThreatIntelPurgeCounts;
    for (const table of THREAT_INTEL_PURGE_ORDER) {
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
    table: ThreatIntelPurgeTable,
    organizationId: bigint,
    batch: number,
  ): Promise<number> {
    switch (table) {
      case 'threat_indicators':
        // Index (organization_id, indicator_type); org_scope = organization_id for tenant rows.
        return this.prisma.$executeRaw`DELETE FROM threat_indicators
          WHERE organization_id = ${organizationId} ORDER BY id LIMIT ${batch}`;
      case 'threat_intel_generations':
        // Primary key scope_key; index (organization_id).
        return this.prisma.$executeRaw`DELETE FROM threat_intel_generations
          WHERE organization_id = ${organizationId} AND scope_key = ${`org:${organizationId}`}
          ORDER BY scope_key LIMIT ${batch}`;
    }
  }
}
