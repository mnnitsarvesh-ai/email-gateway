import {
  FakeProvider,
  type LlmProvider,
  type LlmRequest,
  type LlmResponse,
} from '@email-gateway/assistant';
import {
  LLM_PROVIDER_FACTORY,
  type LlmProviderFactory,
} from '../../src/modules/assistant/services/assistant-provider.service';
import { createIntegrationApp, type IntegrationApp } from './app';
import { assistantEnv, call, type Member } from './assistant';

/**
 * Step ATP-8 integration support (docs/plan/steps/47-atp-ai-assisted-analysis.md §5): an api
 * with the assistant and the AI-assisted analysis on, whose only provider is a capturing fake
 * (the package's deterministic `FakeProvider` in its analysis mode) built through
 * `LLM_PROVIDER_FACTORY`; anything other than the fake platform primary is refused, so no suite
 * reaches a real LLM or the internet. Every request the api sends is kept for assertions on the
 * serialized `LlmRequest`.
 */

export const AA = '/api/v1/ai-analysis';
export const TEST_REGION = 'test-local';

/** The fake that records every request (the analysis view never shows the request). */
export class CapturingFakeProvider implements LlmProvider {
  readonly id = 'fake' as const;
  readonly model = 'fake';
  readonly requests: LlmRequest[] = [];
  private readonly inner = new FakeProvider({ nodeEnv: 'test' });
  /** Scripted answer (e.g. a failure); null = the fake's analysis mode. */
  answer: ((request: LlmRequest) => Promise<LlmResponse>) | null = null;

  complete(request: LlmRequest, signal: AbortSignal, onDelta: (text: string) => void) {
    this.requests.push(request);
    return this.answer ? this.answer(request) : this.inner.complete(request, signal, onDelta);
  }

  userEntry(text: string): unknown[] {
    return this.inner.userEntry(text);
  }

  toolResultEntries(): unknown[] {
    return [];
  }

  probe(): Promise<void> {
    return Promise.resolve();
  }
}

export interface AnalysisApp {
  ctx: IntegrationApp;
  provider: CapturingFakeProvider;
}

export async function createAnalysisApp(env: Record<string, string> = {}): Promise<AnalysisApp> {
  const provider = new CapturingFakeProvider();
  const factory: LlmProviderFactory = (spec) => {
    if (spec.role !== 'primary' || spec.ASSISTANT_PROVIDER !== 'fake' || spec.provider !== 'fake')
      throw new Error('the AI analysis suites run the fake platform primary only');
    return provider;
  };
  const ctx = await createIntegrationApp(
    assistantEnv({
      AI_ANALYSIS_ENABLED: 'true',
      ASSISTANT_PROVIDER_REGION: TEST_REGION,
      AI_ANALYSIS_PER_USER_PER_MINUTE: '120',
      ...env,
    }),
    { override: (builder) => builder.overrideProvider(LLM_PROVIDER_FACTORY).useValue(factory) },
  );
  return { ctx, provider };
}

export const grantBody = (over: Record<string, unknown> = {}) => ({
  feature: 'message_analysis',
  basis: 'contract',
  reference: 'DPA-IT-ATP8',
  provider: 'fake',
  region: TEST_REGION,
  dataCategories: ['security_facts', 'message_metadata'],
  providerRetention: 'zero_retention',
  attested: true,
  reviewDueAt: new Date(Date.now() + 60 * 86_400_000).toISOString(),
  ...over,
});

/** Grants through the route (an MFA member with `ai_analysis:authorize`); must succeed. */
export async function grant(
  ctx: IntegrationApp,
  admin: Member,
  over: Record<string, unknown> = {},
): Promise<string> {
  const res = await call(ctx, admin.headers, 'post', `${AA}/authorizations`, grantBody(over));
  if (res.status !== 201)
    throw new Error(`grant failed: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body.id as string;
}

/** Revokes every active authorization of the member's organization through the route. */
export async function revokeAll(ctx: IntegrationApp, admin: Member): Promise<void> {
  const list = await call(ctx, admin.headers, 'get', `${AA}/authorizations`);
  for (const row of (list.body.active ?? []) as Array<{ id: string }>) {
    await call(ctx, admin.headers, 'post', `${AA}/authorizations/${row.id}/revoke`, {
      reason: 'suite reset',
    });
  }
}

export const analyze = (
  ctx: IntegrationApp,
  who: Member,
  type: 'messages' | 'incidents' | 'campaigns',
  id: string,
  body: object = {},
) => call(ctx, who.headers, 'post', `${AA}/${type}/${id}`, body);

/** The serialized `atp-analysis-input/1` of a captured request (the fake's user entry). */
export function inputOf(request: LlmRequest): string {
  const entry = request.transcript.at(-1) as { text?: unknown } | undefined;
  if (typeof entry?.text !== 'string') throw new Error('no analysis input in the request');
  return entry.text;
}

/** Every `untrusted_text` string of a serialized input. */
export function untrustedStrings(serialized: string): string[] {
  const out: string[] = [];
  JSON.parse(serialized, (key: string, value: unknown) => {
    if (key === 'untrusted_text' && typeof value === 'string') out.push(value);
    return value;
  });
  return out;
}

/** How often `marker` occurs in `text`. */
export const occurrences = (text: string, marker: string): number => text.split(marker).length - 1;
