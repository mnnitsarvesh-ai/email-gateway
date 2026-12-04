import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import type { Prisma } from '@email-gateway/database';
import { tenantWhere, type TenantScope } from '../../../auth-contracts/tenant-scope';
import { InconsistentBecReadError } from '../bec.errors';
import { lockOrganizationRow } from './bec-profiles.repository';

type Client = Prisma.TransactionClient;

const brandSelect = {
  id: true,
  publicId: true,
  organizationId: true,
  name: true,
  normalizedName: true,
  aliases: true,
  domains: true,
  enabled: true,
  version: true,
  createdAt: true,
  updatedAt: true,
  createdBy: { select: { publicId: true } },
  updatedBy: { select: { publicId: true } },
} satisfies Prisma.TenantProtectedBrandSelect;

export type ProtectedBrandRow = Prisma.TenantProtectedBrandGetPayload<{
  select: typeof brandSelect;
}>;

const relationshipSelect = {
  id: true,
  publicId: true,
  organizationId: true,
  senderKind: true,
  senderValue: true,
  recipientAddress: true,
  reason: true,
  expiresAt: true,
  version: true,
  createdAt: true,
  updatedAt: true,
  createdBy: { select: { publicId: true } },
} satisfies Prisma.BecTrustedRelationshipSelect;

export type TrustedRelationshipRow = Prisma.BecTrustedRelationshipGetPayload<{
  select: typeof relationshipSelect;
}>;

export interface ProtectedBrandData {
  name: string;
  normalizedName: string;
  aliases: string[];
  domains: string[];
  enabled: boolean;
}

export interface TrustedRelationshipData {
  senderKind: 'address' | 'domain';
  senderValue: string;
  recipientAddress: string;
  reason: string;
  expiresAt: Date;
}

/** Throws when a writer read returned a row of another organization or key (4.2 §6). */
function echo<T extends { organizationId: bigint }>(
  row: T | null,
  scope: TenantScope,
  read: string,
  matches: (row: T) => boolean,
): T | null {
  if (row !== null && (row.organizationId !== scope.organizationId || !matches(row))) {
    throw new InconsistentBecReadError(read);
  }
  return row;
}

/**
 * Tenant-scoped access to the protected brands and trusted relationships (step ATP-7 G1, G2,
 * ADR-0118). Lists and single reads use the replica (`PrismaReadService`); every read that
 * decides a write runs on the writer transaction the service passes, is locked (`FOR UPDATE`)
 * and echo-checked (organization and key); every query matches the scope's organization, so
 * another tenant's rows are never read or written.
 */
@Injectable()
export class BecBrandsRepository {
  constructor(private readonly reader: PrismaReadService) {}

  private get db() {
    return this.reader.client;
  }

  lockOrganization(tx: Client, scope: TenantScope): Promise<void> {
    return lockOrganizationRow(tx, scope);
  }

  // --------------------------------------------------------------------------- protected brands

  listBrands(
    scope: TenantScope,
    page: { take: number; beforeId?: bigint; enabled?: boolean },
  ): Promise<ProtectedBrandRow[]> {
    return this.db.tenantProtectedBrand.findMany({
      where: tenantWhere(scope, {
        ...(page.beforeId !== undefined && { id: { lt: page.beforeId } }),
        ...(page.enabled !== undefined && { enabled: page.enabled }),
      }),
      select: brandSelect,
      orderBy: { id: 'desc' },
      take: page.take,
    });
  }

  findBrand(scope: TenantScope, publicId: string): Promise<ProtectedBrandRow | null> {
    return this.db.tenantProtectedBrand.findFirst({
      where: tenantWhere(scope, { publicId }),
      select: brandSelect,
    });
  }

  async findBrandForUpdate(
    tx: Client,
    scope: TenantScope,
    publicId: string,
  ): Promise<ProtectedBrandRow | null> {
    await tx.$queryRaw`SELECT id FROM tenant_protected_brands
      WHERE organization_id = ${scope.organizationId} AND public_id = ${publicId} FOR UPDATE`;
    const row = await tx.tenantProtectedBrand.findFirst({
      where: tenantWhere(scope, { publicId }),
      select: brandSelect,
    });
    return echo(row, scope, 'protected_brand', (r) => r.publicId === publicId);
  }

  async findBrandByName(
    tx: Client,
    scope: TenantScope,
    normalizedName: string,
  ): Promise<ProtectedBrandRow | null> {
    const row = await tx.tenantProtectedBrand.findFirst({
      where: tenantWhere(scope, { normalizedName }),
      select: brandSelect,
    });
    return echo(row, scope, 'protected_brand_name', (r) => r.normalizedName === normalizedName);
  }

  countBrands(tx: Client, scope: TenantScope): Promise<number> {
    return tx.tenantProtectedBrand.count({ where: tenantWhere(scope) });
  }

  createBrand(
    tx: Client,
    scope: TenantScope,
    publicId: string,
    data: ProtectedBrandData,
    userId: bigint | null,
  ): Promise<ProtectedBrandRow> {
    return tx.tenantProtectedBrand.create({
      data: {
        ...data,
        publicId,
        organizationId: scope.organizationId,
        createdByUserId: userId,
        updatedByUserId: userId,
      },
      select: brandSelect,
    });
  }

  /** Compare-and-set on `version`; false when the version moved. */
  async updateBrand(
    tx: Client,
    scope: TenantScope,
    id: bigint,
    expectedVersion: number,
    data: ProtectedBrandData,
    userId: bigint | null,
  ): Promise<boolean> {
    const { count } = await tx.tenantProtectedBrand.updateMany({
      where: tenantWhere(scope, { id, version: expectedVersion }),
      data: { ...data, updatedByUserId: userId, version: { increment: 1 } },
    });
    return count === 1;
  }

  async deleteBrand(tx: Client, scope: TenantScope, id: bigint): Promise<void> {
    await tx.tenantProtectedBrand.deleteMany({ where: tenantWhere(scope, { id }) });
  }

  async brandById(tx: Client, scope: TenantScope, id: bigint): Promise<ProtectedBrandRow> {
    const row = await tx.tenantProtectedBrand.findFirst({
      where: tenantWhere(scope, { id }),
      select: brandSelect,
    });
    const checked = echo(row, scope, 'protected_brand_id', (r) => r.id === id);
    if (checked === null) throw new InconsistentBecReadError('protected_brand_id');
    return checked;
  }

  // ---------------------------------------------------------------------- trusted relationships

  listRelationships(
    scope: TenantScope,
    page: { take: number; beforeId?: bigint; senderKind?: 'address' | 'domain' },
  ): Promise<TrustedRelationshipRow[]> {
    return this.db.becTrustedRelationship.findMany({
      where: tenantWhere(scope, {
        ...(page.beforeId !== undefined && { id: { lt: page.beforeId } }),
        ...(page.senderKind !== undefined && { senderKind: page.senderKind }),
      }),
      select: relationshipSelect,
      orderBy: { id: 'desc' },
      take: page.take,
    });
  }

  findRelationship(scope: TenantScope, publicId: string): Promise<TrustedRelationshipRow | null> {
    return this.db.becTrustedRelationship.findFirst({
      where: tenantWhere(scope, { publicId }),
      select: relationshipSelect,
    });
  }

  async findRelationshipForUpdate(
    tx: Client,
    scope: TenantScope,
    publicId: string,
  ): Promise<TrustedRelationshipRow | null> {
    await tx.$queryRaw`SELECT id FROM bec_trusted_relationships
      WHERE organization_id = ${scope.organizationId} AND public_id = ${publicId} FOR UPDATE`;
    const row = await tx.becTrustedRelationship.findFirst({
      where: tenantWhere(scope, { publicId }),
      select: relationshipSelect,
    });
    return echo(row, scope, 'trusted_relationship', (r) => r.publicId === publicId);
  }

  async findRelationshipByKey(
    tx: Client,
    scope: TenantScope,
    key: Pick<TrustedRelationshipData, 'senderKind' | 'senderValue' | 'recipientAddress'>,
  ): Promise<TrustedRelationshipRow | null> {
    const row = await tx.becTrustedRelationship.findFirst({
      where: tenantWhere(scope, key),
      select: relationshipSelect,
    });
    return echo(
      row,
      scope,
      'trusted_relationship_key',
      (r) =>
        r.senderKind === key.senderKind &&
        r.senderValue === key.senderValue &&
        r.recipientAddress === key.recipientAddress,
    );
  }

  countRelationships(tx: Client, scope: TenantScope): Promise<number> {
    return tx.becTrustedRelationship.count({ where: tenantWhere(scope) });
  }

  /**
   * Whether `domain` is an active (not deleted) domain of the scope's organization, on the
   * writer transaction (echo-checked).
   */
  async isActiveTenantDomain(tx: Client, scope: TenantScope, domain: string): Promise<boolean> {
    const row = await tx.domain.findFirst({
      where: tenantWhere(scope, { name: domain, status: 'active' as const, deletedAt: null }),
      select: { organizationId: true, name: true },
    });
    if (row !== null && (row.organizationId !== scope.organizationId || row.name !== domain)) {
      throw new InconsistentBecReadError('tenant_domain');
    }
    return row !== null;
  }

  createRelationship(
    tx: Client,
    scope: TenantScope,
    publicId: string,
    data: TrustedRelationshipData,
    userId: bigint | null,
  ): Promise<TrustedRelationshipRow> {
    return tx.becTrustedRelationship.create({
      data: {
        ...data,
        publicId,
        organizationId: scope.organizationId,
        createdByUserId: userId,
      },
      select: relationshipSelect,
    });
  }

  async updateRelationship(
    tx: Client,
    scope: TenantScope,
    id: bigint,
    expectedVersion: number,
    data: { reason: string; expiresAt: Date },
  ): Promise<boolean> {
    const { count } = await tx.becTrustedRelationship.updateMany({
      where: tenantWhere(scope, { id, version: expectedVersion }),
      data: { ...data, version: { increment: 1 } },
    });
    return count === 1;
  }

  async deleteRelationship(tx: Client, scope: TenantScope, id: bigint): Promise<void> {
    await tx.becTrustedRelationship.deleteMany({ where: tenantWhere(scope, { id }) });
  }

  async relationshipById(
    tx: Client,
    scope: TenantScope,
    id: bigint,
  ): Promise<TrustedRelationshipRow> {
    const row = await tx.becTrustedRelationship.findFirst({
      where: tenantWhere(scope, { id }),
      select: relationshipSelect,
    });
    const checked = echo(row, scope, 'trusted_relationship_id', (r) => r.id === id);
    if (checked === null) throw new InconsistentBecReadError('trusted_relationship_id');
    return checked;
  }
}
