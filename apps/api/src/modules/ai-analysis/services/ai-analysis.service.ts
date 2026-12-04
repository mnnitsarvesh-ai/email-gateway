import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import {
  ANALYSIS_FEATURES,
  ANALYSIS_PROMPT_VERSION,
  ANALYSIS_SYSTEM_PROMPT_SHA256,
  type AiAnalysisView,
  type AnalysisFacts,
  analysisSha256,
  type AnalysisFeature,
  type AnalysisOutput,
  type AnalysisTargetType,
  buildAnalysisInput,
  buildAnalysisRequest,
  buildAnalysisView,
  buildTemplateAnalysis,
  costMicros,
  type DataCategory,
  FEATURE_OF_TARGET,
  type FallbackReason,
  type LlmResponse,
  newCanary,
  type RandomBytes,
  UNSPECIFIED_REGION,
  validateAnalysisOutput,
  type ValidationDrops,
} from '@email-gateway/assistant';
import { API_CONFIG } from '../../../api-config.token';
import { AuditService } from '../../../audit/audit.service';
import type { Principal, UserPrincipal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { TransactionRunner } from '../../../database/transaction-runner';
import { KeyValueStore } from '../../../kv/key-value-store';
import { OrganizationFeaturesService } from '../../../tenancy/organization-features.service';
import { isOverridePrincipal } from '../../assistant/assistant-own-organization.guard';
import { ASSISTANT_FEATURE, utcDayStart } from '../../assistant/assistant.constants';
import { AssistantSettingsRepository } from '../../assistant/repositories/assistant-settings.repository';
import { budgetTokens, UsageRepository } from '../../assistant/repositories/usage.repository';
import { AssistantLimitsService } from '../../assistant/services/assistant-limits.service';
import {
  AssistantProviderService,
  type TurnRoute,
} from '../../assistant/services/assistant-provider.service';
import {
  AI_ANALYSIS_AUDIT,
  AI_ANALYSIS_RESOURCE,
  AI_ANALYSIS_USE,
  type AiAnalysisConfig,
  analysisUserWindowKey,
} from '../ai-analysis.constants';
import { aiAnalysisRateLimited } from '../ai-analysis.errors';
import { CampaignFactsSource } from '../domain/campaign-facts';
import { IncidentFactsSource } from '../domain/incident-facts';
import { type AnalysisCaller, MessageFactsSource } from '../domain/message-facts';
import {
  AiAuthorizationsRepository,
  type AuthorizationRow,
} from '../repositories/ai-authorizations.repository';
import { AiAnalysisMetrics } from './ai-analysis-metrics';
import { AiAuthorizationService, type PlatformOffer } from './ai-authorization.service';

/** Injection token of the canary's random source (tests). */
export const AI_ANALYSIS_RANDOM = Symbol('AI_ANALYSIS_RANDOM');

export type AnalysisMode = 'auto' | 'template';

export interface AnalysisTarget {
  type: AnalysisTargetType;
  id: string;
}

/** The platform candidate an analysis runs on (matches the authorization's provider + region). */
interface ChosenCandidate {
  role: 'primary' | 'fallback';
  providerId: string;
  model: string;
}

/** Result of the gates of A3 (first failure wins). */
export type GateResult =
  | { ok: false; reason: FallbackReason; authorization: AuthorizationRow | null }
  | {
      ok: true;
      authorization: AuthorizationRow;
      candidate: ChosenCandidate;
      dailyTokenBudget: number | null;
      userDailyTokenBudget: number | null;
    };

export interface FeatureStatusView {
  feature: AnalysisFeature;
  aiAvailable: boolean;
  reason: FallbackReason | null;
  authorization: {
    id: string;
    provider: string;
    region: string;
    dataCategories: DataCategory[];
    reviewDueAt: string;
    expired: boolean;
  } | null;
}

export interface AnalysisStatusView {
  features: FeatureStatusView[];
  offer: PlatformOffer[];
}

/**
 * The AI-assisted analysis (step ATP-8 A3–A9; ADR-0119). `analyze` collects the target's facts
 * through the existing read services with the caller's principal and scope (their permission and
 * tenant checks and 404s stay the authority), builds the evidence, and then either answers the
 * deterministic template (`mode: 'template'` or the first failing gate of A3 as
 * `fallbackReason`) or runs the model: per-user window (`429 ai_analysis_rate_limited`), the
 * assistant's concurrency slot (`503 assistant_busy`), the platform candidate whose provider and
 * region equal the authorization's (never another one), the request with the per-request canary,
 * no tools and the `atp_analysis` structured output, the server-side validator (A7) and the
 * `ai-analysis/1` view. One audit row `ai_analysis.generated` (metadata and hashes only) and one
 * usage upsert per model call, in one transaction, then the daily token counters. Outputs are
 * not stored. Nothing executes any recommendation.
 */
@Injectable()
export class AiAnalysisService {
  private readonly logger = new Logger(AiAnalysisService.name);
  private readonly random: RandomBytes | undefined;

  constructor(
    @Inject(API_CONFIG) private readonly config: AiAnalysisConfig,
    private readonly authorizations: AiAuthorizationsRepository,
    private readonly authorizationService: AiAuthorizationService,
    private readonly router: AssistantProviderService,
    private readonly limits: AssistantLimitsService,
    private readonly settings: AssistantSettingsRepository,
    private readonly usage: UsageRepository,
    private readonly features: OrganizationFeaturesService,
    private readonly kv: KeyValueStore,
    private readonly transactions: TransactionRunner,
    private readonly audit: AuditService,
    private readonly metrics: AiAnalysisMetrics,
    private readonly messages: MessageFactsSource,
    private readonly incidents: IncidentFactsSource,
    private readonly campaigns: CampaignFactsSource,
    @Optional() @Inject(AI_ANALYSIS_RANDOM) random?: RandomBytes,
  ) {
    this.random = random;
  }

  /** The facts of a target (the source's own 404 / 422 propagate). */
  collect(caller: AnalysisCaller, target: AnalysisTarget): Promise<AnalysisFacts> {
    switch (target.type) {
      case 'message':
        return this.messages.collect(caller, target.id);
      case 'incident':
        return this.incidents.collect(caller, target.id);
      case 'campaign':
        return this.campaigns.collect(caller, target.id);
    }
  }

  /** The gates of A3 in their order; the first failure is the fallback reason. */
  async evaluateGates(
    principal: Principal,
    scope: TenantScope,
    feature: AnalysisFeature,
    now: Date,
  ): Promise<GateResult> {
    const fail = (reason: FallbackReason, authorization: AuthorizationRow | null = null) =>
      ({ ok: false, reason, authorization }) as const;
    if (isOverridePrincipal(principal)) return fail('platform_override');
    if (
      !this.config.ASSISTANT_ENABLED ||
      !this.config.AI_ANALYSIS_ENABLED ||
      !this.config.AI_ANALYSIS_FEATURES.includes(feature)
    )
      return fail('ai_disabled');
    if (!(await this.features.isEffectivelyEnabled(scope.organizationId, ASSISTANT_FEATURE)))
      return fail('ai_disabled');
    if (principal.kind !== 'user' || !principal.permissions.has(AI_ANALYSIS_USE))
      return fail('no_permission');
    const authorization = await this.authorizations.activeByFeature(scope, feature);
    if (!authorization) return fail('not_authorized');
    if (authorization.reviewDueAt.getTime() <= now.getTime())
      return fail('authorization_expired', authorization);
    const matching = this.authorizationService
      .offer()
      .filter((o) => o.provider === authorization.provider && o.region === authorization.region);
    if (matching.length === 0 || authorization.region === UNSPECIFIED_REGION)
      return fail('provider_not_authorized', authorization);
    let candidate: ChosenCandidate | null = null;
    const specs = this.router.platformSpecs();
    for (const offer of matching) {
      const spec = specs.find((s) => s.role === offer.role);
      if (!spec) continue;
      if (await this.router.isCandidateOpen(spec)) continue;
      candidate = { role: spec.role, providerId: spec.providerId, model: spec.model };
      break;
    }
    if (!candidate) return fail('provider_unavailable', authorization);
    const settings = await this.settings.get(scope);
    const dailyTokenBudget = settings?.dailyTokenBudget ?? null;
    const userDailyTokenBudget = settings?.userDailyTokenBudget ?? null;
    const exhausted = await this.limits.exhaustedScope(
      scope.organizationId,
      dailyTokenBudget,
      now,
      {
        keySource: 'platform',
        user:
          userDailyTokenBudget !== null
            ? {
                userId: principal.userId,
                userPublicId: principal.userPublicId,
                budget: userDailyTokenBudget,
              }
            : null,
      },
    );
    if (exhausted) return fail('budget_exhausted', authorization);
    return { ok: true, authorization, candidate, dailyTokenBudget, userDailyTokenBudget };
  }

  /** `GET /ai-analysis/status` (A10): per feature availability, authorization summary, offer. */
  async status(
    principal: Principal,
    scope: TenantScope,
    now: Date = new Date(),
  ): Promise<AnalysisStatusView> {
    const features: FeatureStatusView[] = [];
    for (const feature of ANALYSIS_FEATURES) {
      const gate = await this.evaluateGates(principal, scope, feature, now);
      const authorization =
        gate.authorization ??
        (gate.ok || isOverridePrincipal(principal)
          ? null
          : await this.authorizations.activeByFeature(scope, feature));
      features.push({
        feature,
        aiAvailable: gate.ok,
        reason: gate.ok ? null : gate.reason,
        authorization: authorization
          ? {
              id: authorization.publicId,
              provider: authorization.provider,
              region: authorization.region,
              dataCategories: [...authorization.dataCategories],
              reviewDueAt: authorization.reviewDueAt.toISOString(),
              expired: authorization.reviewDueAt.getTime() <= now.getTime(),
            }
          : null,
      });
    }
    return { features, offer: this.authorizationService.offer() };
  }

  /** `POST /ai-analysis/{messages|incidents|campaigns}/{id}` (A3, A9, A10). */
  async analyze(
    principal: Principal,
    scope: TenantScope,
    target: AnalysisTarget,
    mode: AnalysisMode = 'auto',
    now: Date = new Date(),
  ): Promise<AiAnalysisView> {
    const feature = FEATURE_OF_TARGET[target.type];
    const facts = await this.collect({ principal, scope }, target);
    const gate: GateResult =
      mode === 'template'
        ? { ok: false, reason: 'template_requested', authorization: null }
        : await this.evaluateGates(principal, scope, feature, now);
    if (!gate.ok) return this.template(feature, target, facts, gate.reason, now);
    const user = principal as UserPrincipal;
    await this.consumeWindow(feature, user.userPublicId, now);
    let release: () => void;
    try {
      release = this.limits.acquireSlot();
    } catch (error) {
      this.metrics.requests.inc({ feature, generated_by: 'template', outcome: 'busy' });
      throw error;
    }
    try {
      return await this.runModel(user, scope, feature, target, facts, gate, now);
    } finally {
      release();
    }
  }

  private async consumeWindow(feature: AnalysisFeature, userPublicId: string, now: Date) {
    const minute = Math.floor(now.getTime() / 60_000);
    const count = await this.kv.incrWithTtl(analysisUserWindowKey(userPublicId, minute), 60);
    if (count > this.config.AI_ANALYSIS_PER_USER_PER_MINUTE) {
      this.metrics.requests.inc({ feature, generated_by: 'template', outcome: 'rate_limited' });
      throw aiAnalysisRateLimited(Math.max(1, 60 - Math.floor((now.getTime() % 60_000) / 1000)));
    }
  }

  private template(
    feature: AnalysisFeature,
    target: AnalysisTarget,
    facts: AnalysisFacts,
    reason: FallbackReason,
    now: Date,
  ): AiAnalysisView {
    const built = buildAnalysisInput(facts, {
      categories: ['security_facts'],
      maxEvidence: this.config.AI_ANALYSIS_MAX_EVIDENCE,
    });
    this.metrics.requests.inc({ feature, generated_by: 'template', outcome: reason });
    return buildAnalysisView({
      feature,
      target,
      generatedAt: now,
      output: buildTemplateAnalysis(built.evidence, built.context),
      evidence: built.evidence,
      ai: null,
      fallbackReason: reason,
    });
  }

  private async runModel(
    user: UserPrincipal,
    scope: TenantScope,
    feature: AnalysisFeature,
    target: AnalysisTarget,
    facts: AnalysisFacts,
    gate: Extract<GateResult, { ok: true }>,
    now: Date,
  ): Promise<AiAnalysisView> {
    const categories = gate.authorization.dataCategories.filter((c) =>
      this.config.AI_ANALYSIS_DATA_CATEGORIES.includes(c),
    );
    const built = buildAnalysisInput(facts, {
      categories: categories.includes('security_facts') ? categories : ['security_facts'],
      maxEvidence: this.config.AI_ANALYSIS_MAX_EVIDENCE,
    });
    const templateOutput = (): AnalysisOutput =>
      buildTemplateAnalysis(built.evidence, built.context);
    let route: TurnRoute | null = null;
    let response: LlmResponse | null = null;
    const canary = newCanary(this.random);
    try {
      route = this.router.platformRoute(gate.candidate.role);
      if (!route) throw new Error('the authorized candidate is no longer configured');
      const request = buildAnalysisRequest(
        route.current.provider,
        built,
        canary,
        this.config.AI_ANALYSIS_MAX_OUTPUT_TOKENS,
      );
      response = await this.router.complete(
        route,
        request,
        AbortSignal.timeout(this.config.AI_ANALYSIS_TIMEOUT_MS),
        () => undefined,
      );
    } catch (error) {
      const reasonCode =
        error instanceof Error && 'reason' in error ? String(error.reason) : 'unexpected';
      this.logger.warn({
        message: 'ai analysis provider call failed',
        organizationId: scope.organizationId.toString(),
        feature,
        provider: gate.candidate.providerId,
        reason: reasonCode,
      });
      await this.record(user, scope, feature, target, gate, built, {
        outcome: 'provider_error',
        response: null,
        outputSha256: null,
        drops: null,
        now,
      });
      this.metrics.requests.inc({ feature, generated_by: 'template', outcome: 'provider_error' });
      return buildAnalysisView({
        feature,
        target,
        generatedAt: now,
        output: templateOutput(),
        evidence: built.evidence,
        ai: null,
        fallbackReason: 'provider_error',
      });
    }
    const validation = validateAnalysisOutput({
      rawText: response.text,
      canary,
      evidenceIds: new Set(built.evidence.map((e) => e.id)),
      context: built.context,
    });
    for (const [reason, count] of Object.entries(validation.drops.reasons))
      if (count > 0) this.metrics.drops.inc({ reason }, count);
    if (!validation.ok) this.metrics.drops.inc({ reason: `rejected_${validation.reason}` });
    await this.record(user, scope, feature, target, gate, built, {
      outcome: validation.ok ? 'accepted' : 'output_rejected',
      rejectReason: validation.ok ? undefined : validation.reason,
      response,
      outputSha256: analysisSha256(response.text),
      drops: validation.drops,
      now,
    });
    if (!validation.ok) {
      this.metrics.requests.inc({ feature, generated_by: 'template', outcome: 'output_rejected' });
      return buildAnalysisView({
        feature,
        target,
        generatedAt: now,
        output: templateOutput(),
        evidence: built.evidence,
        ai: null,
        fallbackReason: 'output_rejected',
      });
    }
    this.metrics.requests.inc({ feature, generated_by: 'ai', outcome: 'ok' });
    return buildAnalysisView({
      feature,
      target,
      generatedAt: now,
      output: validation.output,
      evidence: built.evidence,
      ai: {
        provider: gate.candidate.providerId,
        model: response.responseModel || gate.candidate.model,
        promptVersion: ANALYSIS_PROMPT_VERSION,
        droppedSentences: validation.drops.sentences,
        droppedRecommendations: validation.drops.recommendations,
      },
      fallbackReason: null,
    });
  }

  /**
   * The audit row of one model call and (when tokens were used) its usage upsert, in one
   * transaction; then the daily token counters (A9). Metadata and hashes only, never text.
   */
  private async record(
    user: UserPrincipal,
    scope: TenantScope,
    feature: AnalysisFeature,
    target: AnalysisTarget,
    gate: Extract<GateResult, { ok: true }>,
    built: { inputSha256: string; evidence: readonly unknown[] },
    result: {
      outcome: 'accepted' | 'output_rejected' | 'provider_error';
      rejectReason?: string;
      response: LlmResponse | null;
      outputSha256: string | null;
      drops: ValidationDrops | null;
      now: Date;
    },
  ): Promise<void> {
    const usage = result.response?.usage ?? null;
    const tokens = usage ? budgetTokens(usage) : 0;
    const model = result.response?.responseModel || gate.candidate.model;
    const cost = usage ? costMicros(model, usage, this.router.prices) : null;
    await this.transactions.run(async (tx) => {
      if (usage && tokens > 0) {
        await this.usage.add(
          scope,
          {
            day: utcDayStart(result.now),
            provider: gate.candidate.providerId,
            model: gate.candidate.model,
            inputTokens: usage.inputTokens,
            outputTokens: usage.outputTokens,
            cacheReadTokens: usage.cacheReadTokens,
            cacheWriteTokens: usage.cacheWriteTokens,
            costMicros: cost ?? 0,
            user: { userId: user.userId, keySource: 'platform', priced: cost !== null },
          },
          tx,
        );
      }
      await this.audit.record(
        {
          organizationId: scope.organizationId,
          actor: this.audit.actorFrom(user),
          action: AI_ANALYSIS_AUDIT.generated,
          resourceType: AI_ANALYSIS_RESOURCE.analysis,
          resourceId: target.id,
          metadata: {
            feature,
            targetType: target.type,
            targetId: target.id,
            authorizationId: gate.authorization.publicId,
            provider: gate.candidate.providerId,
            region: gate.authorization.region,
            model,
            promptVersion: ANALYSIS_PROMPT_VERSION,
            promptSha256: ANALYSIS_SYSTEM_PROMPT_SHA256,
            inputSha256: built.inputSha256,
            outputSha256: result.outputSha256,
            usage: usage
              ? {
                  input: usage.inputTokens,
                  output: usage.outputTokens,
                  cacheRead: usage.cacheReadTokens,
                  cacheWrite: usage.cacheWriteTokens,
                }
              : null,
            evidenceCount: built.evidence.length,
            droppedSentences: result.drops?.sentences ?? 0,
            droppedRecommendations: result.drops?.recommendations ?? 0,
            outcome: result.outcome,
            ...(result.rejectReason !== undefined && { rejectReason: result.rejectReason }),
          },
        },
        tx,
      );
    });
    if (tokens > 0) {
      await this.limits
        .recordTokens(scope.organizationId, tokens, result.now, {
          userPublicId: user.userPublicId,
          keySource: 'platform',
        })
        .catch(() => undefined);
    }
  }
}
