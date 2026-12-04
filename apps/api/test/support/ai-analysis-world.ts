import {
  type AnalysisFacts,
  FakeProvider,
  type IncidentFacts,
  type LlmProvider,
  type LlmRequest,
  type LlmResponse,
  type MessageFacts,
} from '@email-gateway/assistant';
import { MetricsService } from '@email-gateway/common';
import { stubbedApiEnv } from './api-test-app';
import { testUser } from './assistant-fixtures';
import { InMemoryKeyValueStore } from './in-memory-key-value-store';
import type { AuditEntry, AuditService } from '../../src/audit/audit.service';
import type { UserPrincipal } from '../../src/auth-contracts/principal';
import { scopeFromPrincipal } from '../../src/auth-contracts/tenant-scope';
import { loadApiConfig } from '../../src/config';
import type { TransactionRunner } from '../../src/database/transaction-runner';
import type { OrganizationFeaturesService } from '../../src/tenancy/organization-features.service';
import type { AssistantSettingsRepository } from '../../src/modules/assistant/repositories/assistant-settings.repository';
import type {
  UsageDelta,
  UsageRepository,
} from '../../src/modules/assistant/repositories/usage.repository';
import { AssistantLimitsService } from '../../src/modules/assistant/services/assistant-limits.service';
import { AssistantMetrics } from '../../src/modules/assistant/services/assistant-metrics';
import { AssistantProviderService } from '../../src/modules/assistant/services/assistant-provider.service';
import type { CampaignFactsSource } from '../../src/modules/ai-analysis/domain/campaign-facts';
import type { IncidentFactsSource } from '../../src/modules/ai-analysis/domain/incident-facts';
import type { MessageFactsSource } from '../../src/modules/ai-analysis/domain/message-facts';
import type {
  AiAuthorizationsRepository,
  AuthorizationCreate,
  AuthorizationRow,
} from '../../src/modules/ai-analysis/repositories/ai-authorizations.repository';
import { aiAuthorizationExists } from '../../src/modules/ai-analysis/ai-analysis.errors';
import { AiAnalysisMetrics } from '../../src/modules/ai-analysis/services/ai-analysis-metrics';
import { AiAnalysisService } from '../../src/modules/ai-analysis/services/ai-analysis.service';
import { AiAuthorizationService } from '../../src/modules/ai-analysis/services/ai-authorization.service';

/** Unit-test world of the AI-assisted analysis (doubles; the real router, limits and package). */

export const MESSAGE_ID = '0193b000-0000-7000-8000-00000000a001';
export const INCIDENT_ID = '0193b000-0000-7000-8000-00000000a002';
export const NOW = new Date('2026-12-04T10:00:00.000Z');

export const analyst = (over: Partial<UserPrincipal> = {}) =>
  testUser({ permissions: new Set(['message:read', 'ai_analysis:use']), ...over });
export const admin = (over: Partial<UserPrincipal> = {}) =>
  testUser({
    permissions: new Set(['message:read', 'ai_analysis:use', 'ai_analysis:authorize']),
    ...over,
  });

export function messageFacts(over: Partial<MessageFacts> = {}): MessageFacts {
  return {
    targetType: 'message',
    links: {
      message: { type: 'message', id: MESSAGE_ID },
      scans: { type: 'message_scans', id: MESSAGE_ID },
    },
    direction: 'inbound',
    status: 'quarantined',
    finalVerdict: 'phishing',
    finalAction: 'quarantine',
    atp: { score: 88, severity: 'critical', confidence: 'high' },
    risk: {
      level: 'critical',
      verdict: 'phishing',
      recommendedAction: 'quarantine',
      hardBlocks: [],
      signals: [
        { signal: 'url_malicious', group: 'url', applied: 400, confidence: 'high', codes: [] },
      ],
    },
    auth: { spf: 'fail', dkim: null, dmarc: 'fail', dmarcPolicy: 'reject', arc: null },
    bec: null,
    urls: [
      {
        verdict: 'malicious',
        reasonCodes: ['reputation.listed'],
        domain: 'evil-login.example',
        listedCategories: ['phishing'],
        lookalikeRules: [],
      },
    ],
    attachments: [],
    qr: [],
    policyActions: ['quarantine'],
    counts: { recipients: 2, attachments: 0, urls: 1 },
    held: true,
    metadata: {
      subject: null,
      fromDisplayName: 'Billing MARKER-DISPLAY',
      fromAddress: 'billing@evil-login.example',
      fromDomain: 'evil-login.example',
    },
    ...over,
  };
}

export function incidentFacts(): IncidentFacts {
  return {
    targetType: 'incident',
    link: { type: 'incident', id: INCIDENT_ID },
    category: 'email_threat',
    status: 'open',
    severity: 'high',
    titleCode: 'email_threat.phishing',
    reasonCodes: [],
    evidenceCount: 1,
    evidence: { message: 1 },
    resolutionCode: null,
    messages: [],
    timeline: [],
  };
}

export function authorization(over: Partial<AuthorizationRow> = {}): AuthorizationRow {
  return {
    id: 1n,
    publicId: '0193b000-0000-7000-8000-00000000b001',
    feature: 'message_analysis',
    status: 'active',
    basis: 'contract',
    reference: 'DPA-2026-17 MARKER-REFERENCE',
    provider: 'fake',
    region: 'test-local',
    dataCategories: ['security_facts', 'message_metadata'],
    providerRetention: 'zero_retention',
    attested: true,
    grantedAt: new Date('2026-12-01T00:00:00Z'),
    reviewDueAt: new Date('2027-06-01T00:00:00Z'),
    revokedAt: null,
    revokeReason: null,
    grantedByPublicId: '0193b000-0000-7000-8000-000000000501',
    revokedByPublicId: null,
    ...over,
  };
}

/** A provider that records every request and answers with the fake's analysis mode. */
export class CapturingProvider implements LlmProvider {
  readonly id = 'fake' as const;
  readonly model = 'fake';
  readonly requests: LlmRequest[] = [];
  private readonly inner: FakeProvider;
  answer: ((request: LlmRequest) => Promise<LlmResponse>) | null = null;

  constructor(obedient = false) {
    this.inner = new FakeProvider({ nodeEnv: 'test', obedient });
  }

  complete(request: LlmRequest, signal: AbortSignal, onDelta: (t: string) => void) {
    this.requests.push(request);
    return this.answer ? this.answer(request) : this.inner.complete(request, signal, onDelta);
  }

  userEntry(text: string): unknown[] {
    return this.inner.userEntry(text);
  }

  toolResultEntries(): unknown[] {
    return [];
  }
}

export interface WorldOptions {
  env?: Record<string, string>;
  featureEnabled?: boolean;
  obedient?: boolean;
  facts?: AnalysisFacts;
  /** Per-target facts (e.g. a 404 for unknown ids); default: `facts` for every id. */
  collect?: (type: string, id: string) => Promise<AnalysisFacts>;
}

export function analysisWorld(options: WorldOptions = {}) {
  const config = loadApiConfig(
    stubbedApiEnv({
      ASSISTANT_ENABLED: 'true',
      ASSISTANT_PROVIDER: 'fake',
      ASSISTANT_PROVIDER_REGION: 'test-local',
      AI_ANALYSIS_ENABLED: 'true',
      ...options.env,
    }),
  );
  const kv = new InMemoryKeyValueStore();
  const registry = new MetricsService({ service: 'api-test' });
  const assistantMetrics = new AssistantMetrics(registry);
  const provider = new CapturingProvider(options.obedient ?? false);
  const router = new AssistantProviderService(config, () => provider, kv, assistantMetrics);
  const usageRows: UsageDelta[] = [];
  const usage = {
    add: (_scope: unknown, delta: UsageDelta) => {
      usageRows.push(delta);
      return Promise.resolve();
    },
    tenantDayTokens: () => Promise.resolve(0),
    platformDayTokens: () => Promise.resolve(0),
    userDayTokens: () => Promise.resolve(0),
  } as unknown as UsageRepository;
  const limits = new AssistantLimitsService(config, kv, usage, assistantMetrics);
  const settingsRow: { dailyTokenBudget: number | null; userDailyTokenBudget: number | null } = {
    dailyTokenBudget: null,
    userDailyTokenBudget: null,
  };
  const settings = {
    get: () => Promise.resolve(settingsRow),
  } as unknown as AssistantSettingsRepository;
  const features = {
    isEffectivelyEnabled: () => Promise.resolve(options.featureEnabled ?? true),
  } as unknown as OrganizationFeaturesService;
  const audits: AuditEntry[] = [];
  const audit = {
    actorFrom: (p: UserPrincipal) => ({ type: 'user', id: p.userPublicId }),
    record: (entry: AuditEntry) => {
      audits.push(entry);
      return Promise.resolve();
    },
  } as unknown as AuditService;
  const transactions = {
    run: <T>(fn: (tx: unknown) => Promise<T>) => fn({}),
  } as unknown as TransactionRunner;
  const store: AuthorizationRow[] = [];
  const repository = {
    activeByFeature: (_s: unknown, feature: string) =>
      Promise.resolve(store.find((r) => r.feature === feature && r.status === 'active') ?? null),
    active: () => Promise.resolve(store.filter((r) => r.status === 'active')),
    history: () => Promise.resolve([...store].reverse()),
    findByPublicId: (_s: unknown, id: string) =>
      Promise.resolve(store.find((r) => r.publicId === id) ?? null),
    create: (_s: unknown, data: AuthorizationCreate) => {
      // The unique key over the generated active marker (one active row per feature).
      if (store.some((r) => r.feature === data.feature && r.status === 'active'))
        return Promise.reject(aiAuthorizationExists(data.feature));
      const row = authorization({
        id: BigInt(store.length + 1),
        publicId: `0193b000-0000-7000-8000-0000000c${String(store.length + 1).padStart(4, '0')}`,
        ...data,
        dataCategories: [...data.dataCategories],
      });
      store.push(row);
      return Promise.resolve(row);
    },
    revoke: (_s: unknown, id: bigint, r: { at: Date; reason: string }) => {
      const row = store.find((x) => x.id === id && x.status === 'active');
      if (!row) return Promise.resolve(false);
      Object.assign(row, { status: 'revoked', revokedAt: r.at, revokeReason: r.reason });
      return Promise.resolve(true);
    },
  } as unknown as AiAuthorizationsRepository;
  const authorizationService = new AiAuthorizationService(
    config,
    repository,
    router,
    transactions,
    audit,
  );
  const facts = { current: options.facts ?? messageFacts() };
  const source = (type: string) => ({
    targetType: type,
    collect: (_caller: unknown, id: string) =>
      options.collect ? options.collect(type, id) : Promise.resolve(facts.current),
  });
  const metrics = new AiAnalysisMetrics(registry);
  let seed = 0;
  const service = new AiAnalysisService(
    config,
    repository,
    authorizationService,
    router,
    limits,
    settings,
    usage,
    features,
    kv,
    transactions,
    audit,
    metrics,
    source('message') as unknown as MessageFactsSource,
    source('incident') as unknown as IncidentFactsSource,
    source('campaign') as unknown as CampaignFactsSource,
    () => {
      seed += 1;
      return Uint8Array.from({ length: 8 }, (_, i) => (seed + i) & 0xff);
    },
  );
  const series = async (name: string) =>
    (await registry.metrics()).split('\n').filter((l) => l.startsWith(name));
  return {
    config,
    kv,
    provider,
    router,
    limits,
    store,
    audits,
    usageRows,
    settingsRow,
    facts,
    service,
    authorizationService,
    series,
    scopeOf: (p: UserPrincipal) => scopeFromPrincipal(p),
  };
}
