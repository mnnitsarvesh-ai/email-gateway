import { Inject, Injectable, Logger } from '@nestjs/common';
import { uuidv7 } from '@email-gateway/common';
import { brandPolicyKey } from '@email-gateway/policy-dsl';
import { API_CONFIG } from '../../../api-config.token';
import { AuditService } from '../../../audit/audit.service';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { pageWindow, toPage } from '../../../http/pagination';
import type { ClientContext } from '../../auth/services/session.service';
import { isUniqueViolation } from '../../domains/repositories/domains.repository';
import {
  becExists,
  becLimitReached,
  becNotFound,
  becVersionConflict,
  brandDomainFreemail,
} from '../bec.errors';
import {
  normalizeBrandAliases,
  normalizeBrandDomains,
  normalizedBrandName,
} from '../domain/bec-inputs';
import type {
  BecProfileListQuery,
  BecProtectedBrandCreate,
  BecProtectedBrandPage,
  BecProtectedBrandUpdate,
  BecProtectedBrandView,
} from '../dto/bec.schemas';
import {
  BecBrandsRepository,
  type ProtectedBrandData,
  type ProtectedBrandRow,
} from '../repositories/bec-brands.repository';
import { BEC_AUDIT, BEC_RESOURCE, BecWriter, stringList, userIdOf } from './bec-writer';

/** The `brand.targets` key of a tenant brand (`tenant.<public id without dashes>`). */
export function tenantBrandPolicyKey(publicId: string): string {
  return brandPolicyKey('tenant', publicId) ?? `tenant.${publicId.replace(/-/g, '')}`;
}

export function protectedBrandView(row: ProtectedBrandRow): BecProtectedBrandView {
  return {
    id: row.publicId,
    name: row.name,
    normalizedName: row.normalizedName,
    aliases: stringList(row.aliases),
    domains: stringList(row.domains),
    enabled: row.enabled,
    policyKey: tenantBrandPolicyKey(row.publicId),
    version: row.version,
    createdByUserId: row.createdBy?.publicId ?? null,
    updatedByUserId: row.updatedBy?.publicId ?? null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

const image = (row: ProtectedBrandRow) => ({
  name: row.name,
  aliases: stringList(row.aliases),
  domains: stringList(row.domains),
  enabled: row.enabled,
  version: row.version,
});

/** Validates and normalizes a brand (G1): name/alias FP guard, domains, free-mail refusal. */
export function protectedBrandData(input: {
  name: string;
  aliases: readonly string[];
  domains: readonly string[];
  enabled: boolean;
}): ProtectedBrandData {
  const normalizedName = normalizedBrandName('name', input.name);
  const aliases = normalizeBrandAliases(input.aliases, normalizedName);
  const { domains, freemailIndex } = normalizeBrandDomains(input.domains);
  if (freemailIndex !== null) throw brandDomainFreemail(freemailIndex);
  return { name: input.name.trim(), normalizedName, aliases, domains, enabled: input.enabled };
}

/**
 * Protected brands of the caller's organization (step ATP-7 G1, ADR-0118): a brand name with
 * aliases (one-word names ≥ 4 characters) and its official registrable domains (free-mail
 * domains refused with `422 brand_domain_freemail`), unique per normalized name
 * (`409 protected_brand_exists`), at most `BEC_MAX_PROTECTED_BRANDS` per organization. The BEC
 * engine matches enabled brands in display names (D2) and the url/BEC engines use brands with
 * domains as lookalike targets (L3/R3, URL L-rules). Writes on the writer with their audit row
 * in the same transaction; lists on the replica.
 */
@Injectable()
export class BecProtectedBrandsService {
  private readonly logger = new Logger(BecProtectedBrandsService.name);

  constructor(
    @Inject(API_CONFIG) private readonly limits: { BEC_MAX_PROTECTED_BRANDS: number },
    private readonly repository: BecBrandsRepository,
    private readonly writer: BecWriter,
    private readonly audit: AuditService,
  ) {}

  async list(scope: TenantScope, query: BecProfileListQuery): Promise<BecProtectedBrandPage> {
    const rows = await this.repository.listBrands(scope, {
      ...pageWindow(query),
      ...(query.enabled !== undefined && { enabled: query.enabled }),
    });
    return toPage(rows, query.limit, protectedBrandView);
  }

  async get(scope: TenantScope, id: string): Promise<BecProtectedBrandView> {
    const row = await this.repository.findBrand(scope, id);
    if (!row) throw becNotFound('protected_brand');
    return protectedBrandView(row);
  }

  async create(
    principal: Principal,
    scope: TenantScope,
    body: BecProtectedBrandCreate,
    client: ClientContext,
  ): Promise<BecProtectedBrandView> {
    const data = protectedBrandData(body);
    try {
      const view = await this.writer.run(async (tx) => {
        await this.repository.lockOrganization(tx, scope);
        const existing = await this.repository.findBrandByName(tx, scope, data.normalizedName);
        if (existing) throw becExists('protected_brand', existing.publicId);
        const count = await this.repository.countBrands(tx, scope);
        if (count >= this.limits.BEC_MAX_PROTECTED_BRANDS) {
          throw becLimitReached('protected_brands', this.limits.BEC_MAX_PROTECTED_BRANDS);
        }
        const row = await this.repository.createBrand(
          tx,
          scope,
          uuidv7(),
          data,
          userIdOf(principal),
        );
        await this.record(
          principal,
          scope,
          client,
          BEC_AUDIT.brandCreated,
          row.publicId,
          { after: image(row) },
          tx,
        );
        return protectedBrandView(row);
      });
      this.logChange('created', scope, view.id);
      return view;
    } catch (error) {
      if (isUniqueViolation(error)) throw becExists('protected_brand', null);
      throw error;
    }
  }

  async update(
    principal: Principal,
    scope: TenantScope,
    id: string,
    body: BecProtectedBrandUpdate,
    client: ClientContext,
  ): Promise<BecProtectedBrandView> {
    try {
      const view = await this.writer.run(async (tx) => {
        const current = await this.repository.findBrandForUpdate(tx, scope, id);
        if (!current) throw becNotFound('protected_brand');
        if (current.version !== body.version) throw becVersionConflict(current.version);
        const data = protectedBrandData({
          name: body.name ?? current.name,
          aliases: body.aliases ?? stringList(current.aliases),
          domains: body.domains ?? stringList(current.domains),
          enabled: body.enabled ?? current.enabled,
        });
        if (data.normalizedName !== current.normalizedName) {
          const other = await this.repository.findBrandByName(tx, scope, data.normalizedName);
          if (other && other.id !== current.id) throw becExists('protected_brand', other.publicId);
        }
        const updated = await this.repository.updateBrand(
          tx,
          scope,
          current.id,
          body.version,
          data,
          userIdOf(principal),
        );
        if (!updated) throw becVersionConflict(current.version);
        const row = await this.repository.brandById(tx, scope, current.id);
        await this.record(
          principal,
          scope,
          client,
          BEC_AUDIT.brandUpdated,
          row.publicId,
          { before: image(current), after: image(row) },
          tx,
        );
        return protectedBrandView(row);
      });
      this.logChange('updated', scope, view.id);
      return view;
    } catch (error) {
      if (isUniqueViolation(error)) throw becExists('protected_brand', null);
      throw error;
    }
  }

  async remove(
    principal: Principal,
    scope: TenantScope,
    id: string,
    version: number | undefined,
    client: ClientContext,
  ): Promise<void> {
    await this.writer.run(async (tx) => {
      const current = await this.repository.findBrandForUpdate(tx, scope, id);
      if (!current) throw becNotFound('protected_brand');
      if (version !== undefined && current.version !== version) {
        throw becVersionConflict(current.version);
      }
      await this.repository.deleteBrand(tx, scope, current.id);
      await this.record(
        principal,
        scope,
        client,
        BEC_AUDIT.brandDeleted,
        current.publicId,
        { before: image(current) },
        tx,
      );
    });
    this.logChange('deleted', scope, id);
  }

  private record(
    principal: Principal,
    scope: TenantScope,
    client: ClientContext,
    action: string,
    resourceId: string,
    metadata: Record<string, unknown>,
    tx: Parameters<AuditService['record']>[1],
  ): Promise<void> {
    return this.audit.record(
      {
        organizationId: scope.organizationId,
        actor: this.audit.actorFrom(principal),
        action,
        resourceType: BEC_RESOURCE.brand,
        resourceId,
        sourceIp: client.ip,
        metadata,
      },
      tx,
    );
  }

  /** Ids only: brand names and domains are never logged. */
  private logChange(change: string, scope: TenantScope, id: string): void {
    this.logger.log({
      message: `bec protected brand ${change}`,
      organizationId: scope.organizationId.toString(),
      id,
    });
  }
}
