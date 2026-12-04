import { Inject, Injectable, Logger } from '@nestjs/common';
import type { Prisma } from '@email-gateway/database';
import {
  AI_ANALYSIS_PROVIDERS,
  type AiAnalysisProvider,
  type AiAuthorizationBasis,
  type AiProviderRetention,
  type AnalysisFeature,
  type DataCategory,
  REGION_PATTERN,
  UNSPECIFIED_REGION,
} from '@email-gateway/assistant';
import { API_CONFIG } from '../../../api-config.token';
import { AuditService } from '../../../audit/audit.service';
import type { Principal, UserPrincipal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { TransactionRunner } from '../../../database/transaction-runner';
import type { ClientContext } from '../../auth/services/session.service';
import { assertNotOverride } from '../../assistant/assistant-own-organization.guard';
import { AssistantProviderService } from '../../assistant/services/assistant-provider.service';
import {
  AI_ANALYSIS_AUDIT,
  AI_ANALYSIS_RESOURCE,
  type AiAnalysisConfig,
} from '../ai-analysis.constants';
import {
  aiAnalysisMfaRequired,
  aiAnalysisUserRequired,
  aiAttestationRequired,
  aiAuthorizationNotActive,
  aiAuthorizationNotFound,
  aiDataCategoryNotAllowed,
  aiProviderNotOffered,
  aiReviewDateInvalid,
} from '../ai-analysis.errors';
import {
  AiAuthorizationsRepository,
  type AuthorizationRow,
} from '../repositories/ai-authorizations.repository';

const DAY_MS = 86_400_000;

/** One provider and region the platform offers now (A4, A10 `status`). */
export interface PlatformOffer {
  provider: AiAnalysisProvider;
  region: string;
  model: string;
  role: 'primary' | 'fallback';
}

/** The grant request (validated for shape by the controller's DTO, for rules here). */
export interface GrantAuthorizationInput {
  feature: AnalysisFeature;
  basis: AiAuthorizationBasis;
  reference: string;
  provider: AiAnalysisProvider;
  region: string;
  dataCategories: readonly DataCategory[];
  providerRetention: AiProviderRetention;
  attested: boolean;
  reviewDueAt: Date;
}

/** An authorization as the API shows it (public ids only). */
export interface AuthorizationView {
  id: string;
  feature: AnalysisFeature;
  status: 'active' | 'revoked';
  /** Active but past its review date (expiry is evaluated at use; nothing auto-revokes). */
  expired: boolean;
  basis: AiAuthorizationBasis;
  reference: string;
  provider: AiAnalysisProvider;
  region: string;
  dataCategories: DataCategory[];
  providerRetention: AiProviderRetention;
  attested: boolean;
  grantedBy: string | null;
  grantedAt: string;
  reviewDueAt: string;
  revokedBy: string | null;
  revokedAt: string | null;
  revokeReason: string | null;
}

export interface AuthorizationListView {
  active: AuthorizationView[];
  history: AuthorizationView[];
}

export function authorizationView(row: AuthorizationRow, now: Date): AuthorizationView {
  return {
    id: row.publicId,
    feature: row.feature,
    status: row.status,
    expired: row.status === 'active' && row.reviewDueAt.getTime() <= now.getTime(),
    basis: row.basis,
    reference: row.reference,
    provider: row.provider,
    region: row.region,
    dataCategories: [...row.dataCategories],
    providerRetention: row.providerRetention,
    attested: row.attested,
    grantedBy: row.grantedByPublicId,
    grantedAt: row.grantedAt.toISOString(),
    reviewDueAt: row.reviewDueAt.toISOString(),
    revokedBy: row.revokedByPublicId,
    revokedAt: row.revokedAt?.toISOString() ?? null,
    revokeReason: row.revokeReason,
  };
}

/** Audit metadata of an authorization (ids, feature, provider, region, categories, basis). */
function auditImage(row: AuthorizationRow): Record<string, unknown> {
  return {
    authorizationId: row.publicId,
    feature: row.feature,
    provider: row.provider,
    region: row.region,
    dataCategories: [...row.dataCategories],
    basis: row.basis,
    providerRetention: row.providerRetention,
    reviewDueAt: row.reviewDueAt.toISOString(),
  };
}

/**
 * The per-feature authorization of external AI processing (step ATP-8 A4, B13.10; modelled on the
 * DLP compliance record, ADR-0038 decision 5). Grant and revoke are user actions with
 * `ai_analysis:authorize` (route), an MFA-authenticated session (route decorator; asserted here
 * too) and never under a platform override (`403 assistant_own_organization_only`). A grant must
 * name a provider and region the platform offers now (`422 ai_provider_not_offered`), categories
 * within AI_ANALYSIS_DATA_CATEGORIES that contain `security_facts`
 * (`422 ai_data_category_not_allowed`), the attestation and a review date in the future and at
 * most AI_ANALYSIS_AUTHORIZATION_MAX_DAYS away; one active row per feature
 * (`409 ai_authorization_exists`). Revoke: `404` for another organization's id, `409
 * ai_authorization_not_active` when already revoked. Each change writes its audit row in the same
 * transaction (never the reference text or the revoke reason).
 */
@Injectable()
export class AiAuthorizationService {
  private readonly logger = new Logger(AiAuthorizationService.name);

  constructor(
    @Inject(API_CONFIG) private readonly config: AiAnalysisConfig,
    private readonly repository: AiAuthorizationsRepository,
    private readonly router: AssistantProviderService,
    private readonly transactions: TransactionRunner,
    private readonly audit: AuditService,
  ) {}

  /** The provider/region pairs the platform offers now (configured candidates, labelled). */
  offer(): PlatformOffer[] {
    const out: PlatformOffer[] = [];
    for (const spec of this.router.platformSpecs()) {
      const region =
        spec.role === 'primary'
          ? this.config.ASSISTANT_PROVIDER_REGION
          : this.config.ASSISTANT_FALLBACK_PROVIDER_REGION;
      if (region === UNSPECIFIED_REGION || !REGION_PATTERN.test(region)) continue;
      if (!(AI_ANALYSIS_PROVIDERS as readonly string[]).includes(spec.providerId)) continue;
      // The fake is refused in production (ADR-0092); it is never offered there.
      if (spec.providerId === 'fake' && this.config.NODE_ENV === 'production') continue;
      out.push({
        provider: spec.providerId as AiAnalysisProvider,
        region,
        model: spec.model,
        role: spec.role,
      });
    }
    return out;
  }

  async list(scope: TenantScope, now: Date = new Date()): Promise<AuthorizationListView> {
    const [active, history] = await Promise.all([
      this.repository.active(scope),
      this.repository.history(scope),
    ]);
    return {
      active: active.map((row) => authorizationView(row, now)),
      history: history.map((row) => authorizationView(row, now)),
    };
  }

  async grant(
    principal: Principal,
    scope: TenantScope,
    input: GrantAuthorizationInput,
    client: ClientContext,
    now: Date = new Date(),
  ): Promise<AuthorizationView> {
    const user = this.assertWriter(principal);
    if (!input.attested) throw aiAttestationRequired();
    const allowed = this.config.AI_ANALYSIS_DATA_CATEGORIES;
    const categories = [...new Set(input.dataCategories)];
    if (!categories.includes('security_facts') || !categories.every((c) => allowed.includes(c)))
      throw aiDataCategoryNotAllowed();
    if (!this.offer().some((o) => o.provider === input.provider && o.region === input.region))
      throw aiProviderNotOffered();
    const maxDays = this.config.AI_ANALYSIS_AUTHORIZATION_MAX_DAYS;
    const due = input.reviewDueAt.getTime();
    if (!Number.isFinite(due) || due <= now.getTime() || due > now.getTime() + maxDays * DAY_MS)
      throw aiReviewDateInvalid(maxDays);
    const row = await this.transactions.run(async (tx) => {
      const created = await this.repository.create(
        scope,
        {
          feature: input.feature,
          basis: input.basis,
          reference: input.reference,
          provider: input.provider,
          region: input.region,
          dataCategories: categories,
          providerRetention: input.providerRetention,
          grantedByUserId: user.userId,
          grantedAt: now,
          reviewDueAt: input.reviewDueAt,
        },
        tx,
      );
      await this.record(tx, user, scope, client, AI_ANALYSIS_AUDIT.granted, created);
      return created;
    });
    this.logger.log({
      message: 'ai analysis authorization granted',
      organizationId: scope.organizationId.toString(),
      authorizationId: row.publicId,
      feature: row.feature,
    });
    return authorizationView(row, now);
  }

  async revoke(
    principal: Principal,
    scope: TenantScope,
    authorizationId: string,
    reason: string,
    client: ClientContext,
    now: Date = new Date(),
  ): Promise<AuthorizationView> {
    const user = this.assertWriter(principal);
    const row = await this.transactions.run(async (tx) => {
      const current = await this.repository.findByPublicId(scope, authorizationId, tx);
      if (!current) throw aiAuthorizationNotFound();
      if (current.status !== 'active') throw aiAuthorizationNotActive();
      const done = await this.repository.revoke(
        scope,
        current.id,
        { byUserId: user.userId, at: now, reason },
        tx,
      );
      if (!done) throw aiAuthorizationNotActive();
      const revoked = (await this.repository.findByPublicId(scope, authorizationId, tx))!;
      await this.record(tx, user, scope, client, AI_ANALYSIS_AUDIT.revoked, revoked);
      return revoked;
    });
    this.logger.log({
      message: 'ai analysis authorization revoked',
      organizationId: scope.organizationId.toString(),
      authorizationId: row.publicId,
      feature: row.feature,
    });
    return authorizationView(row, now);
  }

  /** User principal, MFA-authenticated session, not under a platform override (A4). */
  private assertWriter(principal: Principal): UserPrincipal {
    if (principal.kind !== 'user') throw aiAnalysisUserRequired();
    assertNotOverride(principal);
    if (!principal.mfaAuthenticated) throw aiAnalysisMfaRequired();
    return principal;
  }

  private record(
    tx: Prisma.TransactionClient,
    principal: UserPrincipal,
    scope: TenantScope,
    client: ClientContext,
    action: string,
    row: AuthorizationRow,
  ): Promise<void> {
    return this.audit.record(
      {
        organizationId: scope.organizationId,
        actor: this.audit.actorFrom(principal),
        action,
        resourceType: AI_ANALYSIS_RESOURCE.authorization,
        resourceId: row.publicId,
        sourceIp: client.ip,
        metadata: auditImage(row),
      },
      tx,
    );
  }
}
