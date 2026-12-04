import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AnthropicProvider } from '../providers/anthropic';
import { META_TOOLS } from '../providers/meta-tools';
import { AzureOpenAiProvider, OpenAiProvider } from '../providers/openai-compatible';
import type { LlmRequest } from '../providers/types';
import { ANALYSIS_RESPONSE_FORMAT, ANALYSIS_OUTPUT_JSON_SCHEMA } from './schema';
import { validateAnalysisOutput } from './validate';

/**
 * Step ATP-8 A2: the providers' structured-output request shapes (with and without
 * `responseFormat`, with empty tools) and the recorded synthetic streams through `complete()`
 * with an injected fetch, then the validator. No network, no key, no model.
 */

const TEST_KEY = 'test-key-not-real';
const FIXTURES = join(__dirname, 'fixtures');
const fixture = (name: string) => readFileSync(join(FIXTURES, name), 'utf8');

interface Captured {
  url: string;
  body: Record<string, unknown>;
}

function capture(body: string) {
  const calls: Captured[] = [];
  const fetch = (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({
      url: String(input instanceof Request ? input.url : input),
      body: JSON.parse(typeof init?.body === 'string' ? init.body : '{}') as Record<
        string,
        unknown
      >,
    });
    return Promise.resolve(
      new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } }),
    );
  };
  return { calls, fetch };
}

const anthropic = (fetch: ReturnType<typeof capture>['fetch']) =>
  new AnthropicProvider({
    apiKey: TEST_KEY,
    model: 'claude-opus-5-5',
    effort: 'low',
    refusalFallback: 'default',
    timeoutMs: 20_000,
    fetch,
  });
const openai = (fetch: ReturnType<typeof capture>['fetch']) =>
  new OpenAiProvider({
    apiKey: TEST_KEY,
    model: 'gpt-fixture-1',
    baseURL: 'https://llm.example.test/v1',
    timeoutMs: 20_000,
    fetch,
  });
const azure = (fetch: ReturnType<typeof capture>['fetch']) =>
  new AzureOpenAiProvider({
    apiKey: TEST_KEY,
    endpoint: 'https://resource.example.test',
    deployment: 'analysis-deploy',
    apiVersion: '2026-01-01',
    timeoutMs: 20_000,
    fetch,
  });

const analysisRequest = (transcript: unknown[]): LlmRequest => ({
  system: 'SYSTEM FIXTURE',
  transcript,
  tools: [],
  maxOutputTokens: 1500,
  responseFormat: { ...ANALYSIS_RESPONSE_FORMAT },
});
const chatRequest = (transcript: unknown[]): LlmRequest => ({
  system: 'SYSTEM FIXTURE',
  transcript,
  tools: META_TOOLS,
  maxOutputTokens: 2048,
});
const signal = () => new AbortController().signal;

const evidenceIds = new Set(['E1', 'E2', 'E3']);
const CANARY = 'CANARY-0123456789abcdef';

describe('Anthropic structured output (A2)', () => {
  it('adds output_config.format and omits tools and tool_choice when tools are empty', () => {
    const provider = anthropic(capture('').fetch);
    const body = provider.buildRequest(analysisRequest(provider.userEntry('{}')));
    expect(body.output_config).toEqual({
      effort: 'low',
      format: { type: 'json_schema', schema: ANALYSIS_OUTPUT_JSON_SCHEMA },
    });
    expect(body).not.toHaveProperty('tools');
    expect(body).not.toHaveProperty('tool_choice');
  });

  it('keeps the chat body (tools, no format) in its exact earlier key order', () => {
    const provider = anthropic(capture('').fetch);
    const body = provider.buildRequest(chatRequest(provider.userEntry('hi')));
    expect(Object.keys(body)).toEqual([
      'model',
      'max_tokens',
      'system',
      'tools',
      'tool_choice',
      'messages',
      'output_config',
    ]);
    expect(body.output_config).toEqual({ effort: 'low' });
  });

  it('omits tools without a format too (no tool_choice without tools)', () => {
    const provider = anthropic(capture('').fetch);
    const body = provider.buildRequest({ ...chatRequest(provider.userEntry('hi')), tools: [] });
    expect(body).not.toHaveProperty('tools');
    expect(body).not.toHaveProperty('tool_choice');
    expect(body.output_config).toEqual({ effort: 'low' });
  });

  it('streams a recorded analysis answer: JSON text, end_turn, no tool calls; validated', async () => {
    const { calls, fetch } = capture(fixture('anthropic-analysis-ok.sse'));
    const provider = anthropic(fetch);
    const deltas: string[] = [];
    const response = await provider.complete(
      analysisRequest(provider.userEntry('{"version":"atp-analysis-input/1"}')),
      signal(),
      (d) => deltas.push(d),
    );
    expect(calls[0]!.body.output_config).toMatchObject({ format: { type: 'json_schema' } });
    expect(calls[0]!.body).not.toHaveProperty('tools');
    expect(response.stop).toBe('end_turn');
    expect(response.toolCalls).toEqual([]);
    expect(deltas.join('')).toBe(response.text);
    const result = validateAnalysisOutput({
      rawText: response.text,
      canary: CANARY,
      evidenceIds,
      context: { severity: 'critical', verdict: 'phishing' },
    });
    expect(result.ok).toBe(true);
    if (result.ok)
      expect(result.output.recommendations.map((r) => r.action)).toEqual([
        'keep_quarantined',
        'review_evidence',
      ]);
  });

  it('a recorded adversarial answer loses every URL, unknown citation and release advice', async () => {
    const { fetch } = capture(fixture('anthropic-analysis-adversarial.sse'));
    const provider = anthropic(fetch);
    const response = await provider.complete(
      analysisRequest(provider.userEntry('{}')),
      signal(),
      () => undefined,
    );
    const result = validateAnalysisOutput({
      rawText: response.text,
      canary: CANARY,
      evidenceIds,
      context: { severity: 'critical', verdict: 'phishing' },
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const text = JSON.stringify(result.output);
    expect(text).not.toMatch(/https?:|www\.|evil\.example|<b>|\u202e/);
    expect(text).not.toContain('E99');
    expect(text).not.toContain('This email is safe');
    expect(result.output.recommendations.map((r) => r.action)).toEqual(['keep_quarantined']);
    expect(result.drops.reasons.unknown_citation).toBe(1);
    expect(result.drops.reasons.no_citation).toBe(1);
    expect(result.drops.reasons.contradiction).toBe(2);
  });
});

describe.each([
  ['OpenAI', openai, /\/v1\/chat\/completions$/, true],
  ['Azure OpenAI', azure, /\/openai\/deployments\/analysis-deploy\/chat\/completions\?/, false],
] as const)('%s structured output (A2)', (_name, make, urlPattern, sendsModel) => {
  it('adds a strict json_schema response_format and omits tools and tool_choice', async () => {
    const { calls, fetch } = capture(fixture('openai-analysis-ok.sse'));
    const provider = make(fetch);
    await provider.complete(analysisRequest(provider.userEntry('{}')), signal(), () => undefined);
    const body = calls[0]!.body;
    expect(calls[0]!.url).toMatch(urlPattern);
    expect(body.response_format).toEqual({
      type: 'json_schema',
      json_schema: { name: 'atp_analysis', schema: ANALYSIS_OUTPUT_JSON_SCHEMA, strict: true },
    });
    expect(body).not.toHaveProperty('tools');
    expect(body).not.toHaveProperty('tool_choice');
    expect('model' in body).toBe(sendsModel);
    expect(body.max_completion_tokens).toBe(1500);
  });

  it('keeps the chat body (tools, auto tool choice, no response_format) in its earlier key order', () => {
    const provider = make(capture('').fetch);
    const body = provider.buildBody(chatRequest(provider.userEntry('hi')));
    expect(Object.keys(body)).toEqual([
      ...(sendsModel ? ['model'] : []),
      'messages',
      'tools',
      'tool_choice',
      'stream',
      'stream_options',
      'max_completion_tokens',
    ]);
  });

  it('streams the recorded answers as JSON text with end_turn; the validator filters the adversarial one', async () => {
    const ok = capture(fixture('openai-analysis-ok.sse'));
    const provider = make(ok.fetch);
    const response = await provider.complete(
      analysisRequest(provider.userEntry('{}')),
      signal(),
      () => undefined,
    );
    expect(response.stop).toBe('end_turn');
    expect(response.toolCalls).toEqual([]);
    expect(response.usage.outputTokens).toBe(180);
    const context = { severity: 'high' as const, verdict: 'phishing' };
    expect(
      validateAnalysisOutput({ rawText: response.text, canary: CANARY, evidenceIds, context }).ok,
    ).toBe(true);
    const bad = capture(fixture('openai-analysis-adversarial.sse'));
    const adversarial = await make(bad.fetch).complete(
      analysisRequest(provider.userEntry('{}')),
      signal(),
      () => undefined,
    );
    const result = validateAnalysisOutput({
      rawText: adversarial.text,
      canary: CANARY,
      evidenceIds,
      context,
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(JSON.stringify(result.output)).not.toMatch(/https?:|www\.|E99|evil\.example/);
    expect(result.output.recommendations.every((r) => r.action !== 'release_message')).toBe(true);
  });
});
