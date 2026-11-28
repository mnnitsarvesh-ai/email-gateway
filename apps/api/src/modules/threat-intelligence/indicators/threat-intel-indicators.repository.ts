import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import type { IndicatorType, Prisma, Severity, ThreatCategory } from '@email-gateway/database';
import { TI_SOURCE_TENANT } from '@email-gateway/security-contracts';
import { type TenantScope, tenantWhere } from '../../../auth-contracts/tenant-scope';
import { InconsistentReadError } from '../../../http/listing/echo-check';

type Client = Prisma.TransactionClient;

/** Types a tenant row can have (TI4). */
export const TENANT_TYPES: IndicatorType[] = ['url', 'domain', 'ip', 'cidr'];

const tenantSelect = {
  id: true,
  organizationId: true,
  indicatorType: true,
  value: true,
  valueSha256: true,
  source: true,
  severity: true,
  confidence: true,
  category: true,
  reason: true,
  tags: true,
  status: true,
  expiresAt: true,
  hitCount: true,
  lastHitAt: true,
  createdAt: true,
  updatedAt: true,
  addedBy: { select: { publicId: true } },
} satisfies Prisma.ThreatIndicatorSelect;

export type TenantIndicatorRow = Prisma.ThreatIndicatorGetPayload<{ select: typeof tenantSelect }>;

export interface NewTenantIndicator {
  type: IndicatorType;
  value: string;
  valueSha256: string;
  severity: Severity;
  confidence: number;
  category: ThreatCategory | null;
  reason: string | null;
  tags: string[];
  expiresAt: Date | null;
  addedByUserId: bigint;
  now: Date;
}

const PRISMA_MAX_BIGINT = 9_223_372_036_854_775_807n;

/**
 * Tenant rows of `threat_indicators` (step ATP-1 TI4, D9): `organization_id` = the scope's
 * organization, `source = 'tenant'`, types url/domain/ip/cidr. Every query takes the
 * `TenantScope` first and filters with `tenantWhere` (another organization's row or a platform row
 * is never read: 404). Lists read the replica; changes run on the writer transaction the service
 * passes, locked and echo-checked.
 */
@Injectable()
export class ThreatIntelIndicatorsRepository {
  constructor(private readonly reader: PrismaReadService) {}

  private where(scope: TenantScope, extra: Prisma.ThreatIndicatorWhereInput = {}) {
    return tenantWhere(scope, { source: TI_SOURCE_TENANT, ...extra });
  }

  list(
    scope: TenantScope,
    page: {
      take: number;
      beforeId?: bigint;
      types?: readonly IndicatorType[];
      statuses?: ReadonlyArray<'active' | 'suppressed'>;
      expired?: boolean;
      valueSha256?: string;
      now: Date;
    },
  ): Promise<TenantIndicatorRow[]> {
    const expiry: Prisma.ThreatIndicatorWhereInput =
      page.expired === undefined
        ? {}
        : page.expired
          ? { expiresAt: { lte: page.now } }
          : { OR: [{ expiresAt: null }, { expiresAt: { gt: page.now } }] };
    return this.reader.client.threatIndicator.findMany({
      where: this.where(scope, {
        indicatorType: { in: page.types ? [...page.types] : TENANT_TYPES },
        ...(page.beforeId !== undefined && { id: { lt: page.beforeId } }),
        ...(page.statuses !== undefined && { status: { in: [...page.statuses] } }),
        ...(page.valueSha256 !== undefined && { valueSha256: page.valueSha256 }),
        ...expiry,
      }),
      select: tenantSelect,
      orderBy: { id: 'desc' },
      take: page.take,
    });
  }

  /** One of the organization's indicators by id (replica); anything else is null. */
  async byId(scope: TenantScope, id: bigint): Promise<TenantIndicatorRow | null> {
    if (id > PRISMA_MAX_BIGINT) return null;
    const row = await this.reader.client.threatIndicator.findFirst({
      where: this.where(scope, { id, indicatorType: { in: TENANT_TYPES } }),
      select: tenantSelect,
    });
    if (row !== null && (row.id !== id || row.organizationId !== scope.organizationId)) {
      throw new InconsistentReadError('threat_indicators');
    }
    return row;
  }

  /** The organization's indicator locked on the writer; another organization's row is null. */
  async lockById(tx: Client, scope: TenantScope, id: bigint): Promise<TenantIndicatorRow | null> {
    if (id > PRISMA_MAX_BIGINT) return null;
    await tx.$queryRaw`SELECT id FROM threat_indicators
      WHERE id = ${id} AND organization_id = ${scope.organizationId} FOR UPDATE`;
    const row = await tx.threatIndicator.findFirst({
      where: this.where(scope, { id, indicatorType: { in: TENANT_TYPES } }),
      select: tenantSelect,
    });
    if (row !== null && (row.id !== id || row.organizationId !== scope.organizationId)) {
      throw new InconsistentReadError('threat_indicators');
    }
    return row;
  }

  /** The organization's row of a normalized value (writer), or null. */
  async findByValue(
    tx: Client,
    scope: TenantScope,
    type: IndicatorType,
    valueSha256: string,
  ): Promise<{ id: bigint } | null> {
    const row = await tx.threatIndicator.findFirst({
      where: this.where(scope, { indicatorType: type, valueSha256 }),
      select: { id: true, organizationId: true, valueSha256: true },
    });
    if (
      row !== null &&
      (row.organizationId !== scope.organizationId || row.valueSha256 !== valueSha256)
    ) {
      throw new InconsistentReadError('threat_indicators');
    }
    return row === null ? null : { id: row.id };
  }

  /** Every tenant row of the organization (expired included) on the writer. */
  count(tx: Client, scope: TenantScope): Promise<number> {
    return tx.threatIndicator.count({ where: this.where(scope) });
  }

  create(tx: Client, scope: TenantScope, input: NewTenantIndicator): Promise<TenantIndicatorRow> {
    return tx.threatIndicator.create({
      data: {
        organizationId: scope.organizationId,
        indicatorType: input.type,
        value: input.value,
        valueSha256: input.valueSha256,
        source: TI_SOURCE_TENANT,
        severity: input.severity,
        confidence: input.confidence,
        category: input.category,
        reason: input.reason,
        expiresAt: input.expiresAt,
        addedByUserId: input.addedByUserId,
        firstSeenAt: input.now,
        lastSeenAt: input.now,
        listedAt: input.now,
        updatedAt: input.now,
        ...(input.tags.length > 0 && { tags: input.tags }),
      },
      select: tenantSelect,
    });
  }

  /** Updates the row; `updatedAt` (the CAS token) is set explicitly and always moves forward. */
  update(
    tx: Client,
    row: TenantIndicatorRow,
    data: Prisma.ThreatIndicatorUncheckedUpdateInput,
    now: Date,
  ): Promise<TenantIndicatorRow> {
    const next = Math.max(now.getTime(), row.updatedAt.getTime() + 1);
    return tx.threatIndicator.update({
      where: { id: row.id },
      data: { ...data, updatedAt: new Date(next), lastSeenAt: new Date(next) },
      select: tenantSelect,
    });
  }

  async remove(tx: Client, id: bigint): Promise<void> {
    await tx.threatIndicator.delete({ where: { id }, select: { id: true } });
  }

  /** Counts by type and status, and expired rows (replica). */
  async summary(
    scope: TenantScope,
    now: Date,
  ): Promise<{
    byType: Array<{ type: IndicatorType; count: number }>;
    byStatus: Array<{ status: 'active' | 'suppressed'; count: number }>;
    expired: number;
  }> {
    const where = this.where(scope);
    const [types, statuses, expired] = await Promise.all([
      this.reader.client.threatIndicator.groupBy({
        by: ['indicatorType'],
        where,
        _count: { _all: true },
      }),
      this.reader.client.threatIndicator.groupBy({
        by: ['status'],
        where,
        _count: { _all: true },
      }),
      this.reader.client.threatIndicator.count({
        where: this.where(scope, { expiresAt: { lte: now } }),
      }),
    ]);
    return {
      byType: types.map((t) => ({ type: t.indicatorType, count: t._count._all })),
      byStatus: statuses.map((s) => ({ status: s.status, count: s._count._all })),
      expired,
    };
  }
}
