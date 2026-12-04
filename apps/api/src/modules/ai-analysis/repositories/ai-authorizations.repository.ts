import { Injectable } from '@nestjs/common';
import { PrismaService } from '@email-gateway/common';
import { Prisma } from '@email-gateway/database';
import {
  type AiAnalysisProvider,
  type AiAuthorizationBasis,
  type AiProviderRetention,
  type AnalysisFeature,
  DATA_CATEGORIES,
  type DataCategory,
} from '@email-gateway/assistant';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { aiAuthorizationExists } from '../ai-analysis.errors';

type Tx = Prisma.TransactionClient;

/** History rows returned next to the active ones (A10). */
export const AUTHORIZATION_HISTORY_LIMIT = 50;

const select = {
  id: true,
  publicId: true,
  feature: true,
  status: true,
  basis: true,
  reference: true,
  provider: true,
  region: true,
  dataCategories: true,
  providerRetention: true,
  attested: true,
  grantedAt: true,
  reviewDueAt: true,
  revokedAt: true,
  revokeReason: true,
  grantedBy: { select: { publicId: true } },
  revokedBy: { select: { publicId: true } },
} satisfies Prisma.AiFeatureAuthorizationSelect;

type RawRow = Prisma.AiFeatureAuthorizationGetPayload<{ select: typeof select }>;

export interface AuthorizationRow {
  id: bigint;
  publicId: string;
  feature: AnalysisFeature;
  status: 'active' | 'revoked';
  basis: AiAuthorizationBasis;
  reference: string;
  provider: AiAnalysisProvider;
  region: string;
  dataCategories: DataCategory[];
  providerRetention: AiProviderRetention;
  attested: boolean;
  grantedAt: Date;
  reviewDueAt: Date;
  revokedAt: Date | null;
  revokeReason: string | null;
  grantedByPublicId: string | null;
  revokedByPublicId: string | null;
}

export interface AuthorizationCreate {
  feature: AnalysisFeature;
  basis: AiAuthorizationBasis;
  reference: string;
  provider: AiAnalysisProvider;
  region: string;
  dataCategories: readonly DataCategory[];
  providerRetention: AiProviderRetention;
  grantedByUserId: bigint;
  grantedAt: Date;
  reviewDueAt: Date;
}

/** The stored JSON array, reduced to known categories (never trusts the column blindly). */
function categoriesOf(value: Prisma.JsonValue): DataCategory[] {
  if (!Array.isArray(value)) return [];
  return DATA_CATEGORIES.filter((c) => value.includes(c));
}

function toRow(raw: RawRow): AuthorizationRow {
  return {
    id: raw.id,
    publicId: raw.publicId,
    feature: raw.feature,
    status: raw.status,
    basis: raw.basis,
    reference: raw.reference,
    provider: raw.provider,
    region: raw.region,
    dataCategories: categoriesOf(raw.dataCategories),
    providerRetention: raw.providerRetention,
    attested: raw.attested,
    grantedAt: raw.grantedAt,
    reviewDueAt: raw.reviewDueAt,
    revokedAt: raw.revokedAt,
    revokeReason: raw.revokeReason,
    grantedByPublicId: raw.grantedBy?.publicId ?? null,
    revokedByPublicId: raw.revokedBy?.publicId ?? null,
  };
}

/**
 * `ai_feature_authorizations` (step ATP-8 A4, §3): history rows, one active per organization and
 * feature (unique key over the generated `active_marker`, never written). Every query filters by
 * the scope's organization; another organization's id is simply not found. Reads use the writer
 * (a just granted or revoked authorization must gate the next analysis at once).
 */
@Injectable()
export class AiAuthorizationsRepository {
  constructor(private readonly prisma: PrismaService) {}

  /** Inserts an active authorization; a second active one of the feature → `409`. */
  async create(scope: TenantScope, data: AuthorizationCreate, tx: Tx): Promise<AuthorizationRow> {
    try {
      const raw = await tx.aiFeatureAuthorization.create({
        data: {
          organizationId: scope.organizationId,
          feature: data.feature,
          status: 'active',
          basis: data.basis,
          reference: data.reference,
          provider: data.provider,
          region: data.region,
          dataCategories: [...data.dataCategories],
          providerRetention: data.providerRetention,
          attested: true,
          grantedByUserId: data.grantedByUserId,
          grantedAt: data.grantedAt,
          reviewDueAt: data.reviewDueAt,
        },
        select,
      });
      return toRow(raw);
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        throw aiAuthorizationExists(data.feature);
      }
      throw error;
    }
  }

  /** One authorization of the scope's organization by public id (any status). */
  async findByPublicId(
    scope: TenantScope,
    publicId: string,
    tx?: Tx,
  ): Promise<AuthorizationRow | null> {
    const raw = await (tx ?? this.prisma).aiFeatureAuthorization.findFirst({
      where: { organizationId: scope.organizationId, publicId },
      select,
    });
    return raw ? toRow(raw) : null;
  }

  /** Revokes an active row (compare-and-set on the status); false when it was not active. */
  async revoke(
    scope: TenantScope,
    id: bigint,
    revoke: { byUserId: bigint; at: Date; reason: string },
    tx: Tx,
  ): Promise<boolean> {
    const { count } = await tx.aiFeatureAuthorization.updateMany({
      where: { id, organizationId: scope.organizationId, status: 'active' },
      data: {
        status: 'revoked',
        revokedByUserId: revoke.byUserId,
        revokedAt: revoke.at,
        revokeReason: revoke.reason,
      },
    });
    return count === 1;
  }

  /** The active authorization of a feature, if any (expiry is evaluated by the caller). */
  async activeByFeature(
    scope: TenantScope,
    feature: AnalysisFeature,
    tx?: Tx,
  ): Promise<AuthorizationRow | null> {
    const raw = await (tx ?? this.prisma).aiFeatureAuthorization.findFirst({
      where: { organizationId: scope.organizationId, feature, status: 'active' },
      select,
    });
    return raw ? toRow(raw) : null;
  }

  /** Every active authorization of the organization (at most one per feature). */
  async active(scope: TenantScope): Promise<AuthorizationRow[]> {
    const rows = await this.prisma.aiFeatureAuthorization.findMany({
      where: { organizationId: scope.organizationId, status: 'active' },
      orderBy: [{ feature: 'asc' }],
      select,
    });
    return rows.map(toRow);
  }

  /** The newest `limit` rows of any status (history), newest first. */
  async history(
    scope: TenantScope,
    limit: number = AUTHORIZATION_HISTORY_LIMIT,
  ): Promise<AuthorizationRow[]> {
    const rows = await this.prisma.aiFeatureAuthorization.findMany({
      where: { organizationId: scope.organizationId },
      orderBy: [{ grantedAt: 'desc' }, { id: 'desc' }],
      take: limit,
      select,
    });
    return rows.map(toRow);
  }
}
