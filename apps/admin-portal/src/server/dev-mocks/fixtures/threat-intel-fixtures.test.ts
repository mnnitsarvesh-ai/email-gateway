// @vitest-environment node
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import { beforeEach, describe, expect, it } from 'vitest';
import { operations } from '@/lib/api/operations.gen';
import type { OperationId } from '@/lib/api/types';
import { createMockFetch, mergedFixtures } from '@/server/dev-mocks';
import { toJsonSchema } from '@/test/contract';
import { resetThreatIntelFixtures } from './threat-intel';

/**
 * Dev fixtures of page 15 (step ATP-1 WP6): every threat-intelligence operation of the OpenAPI
 * document has a handler and answers with OpenAPI-valid bodies; the licence gate, the
 * write-only credential, CAS and the MFA rule of tenant writes behave like the api.
 */

const API = 'http://api.test:3000';
const fetchImpl = createMockFetch(mergedFixtures());
const REPO = join(__dirname, '../../../../../..');
const spec = JSON.parse(readFileSync(join(REPO, 'docs/api/openapi.json'), 'utf8')) as {
  paths: Record<
    string,
    Record<string, { responses: Record<string, { content?: Record<string, { schema: unknown }> }> }>
  >;
};
const ajv = new Ajv({ allErrors: true, strict: false });
addFormats(ajv);

function responseErrors(operationId: OperationId, status: number, body: unknown): string[] {
  const op = operations[operationId];
  const schema =
    spec.paths[op.path]?.[op.method.toLowerCase()]?.responses[String(status)]?.content?.[
      'application/json'
    ]?.schema;
  if (!schema) return [`no ${status} schema for ${operationId}`];
  const validate = ajv.compile(toJsonSchema(schema) as object);
  return validate(body)
    ? []
    : (validate.errors ?? []).map((e) => `${e.instancePath || '(root)'} ${e.message ?? ''}`);
}

async function login(email: string): Promise<string> {
  const response = await fetchImpl(`${API}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password: 'any' }),
  });
  const first = (await response.json()) as { accessToken?: string; mfaToken?: string };
  if (first.accessToken) return first.accessToken;
  const verified = await fetchImpl(`${API}/api/v1/auth/mfa/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ mfaToken: first.mfaToken, code: '000000' }),
  });
  return ((await verified.json()) as { accessToken: string }).accessToken;
}

let key = 0;
async function call(token: string, method: string, path: string, body?: unknown) {
  const response = await fetchImpl(`${API}/api/v1${path}`, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      ...(method === 'GET' ? {} : { 'idempotency-key': `ti-${(key += 1)}` }),
    },
    body: body === undefined ? null : JSON.stringify(body),
  });
  const text = await response.text();
  return {
    status: response.status,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- loose JSON in a test
    body: (text ? JSON.parse(text) : null) as Record<string, any>,
  };
}

const check = (op: OperationId, res: { status: number; body: unknown }) =>
  expect(responseErrors(op, res.status, res.body), op).toEqual([]);

beforeEach(() => resetThreatIntelFixtures());

describe('threat-intelligence dev fixtures (step ATP-1 WP6)', () => {
  it('cover every threat-intelligence operation of the OpenAPI document', () => {
    const handlers = mergedFixtures();
    const ops = Object.keys(operations).filter((id) =>
      /^(ThreatIntel|ThreatIndicators|ThreatHashes)/.test(id),
    ) as OperationId[];
    expect(ops.length).toBe(33);
    for (const op of ops) expect(handlers[op], op).toBeDefined();
  });

  it('platform: sources with the licence gate, credential, sync and runs; catalogue, suppression, search', async () => {
    const t = await login('platform_admin@example.com');
    const list = await call(t, 'GET', '/platform/threat-intel/sources?limit=25');
    check('ThreatIntelSourcesController_list_v1', list);
    const created = await call(t, 'POST', '/platform/threat-intel/sources', {
      sourceKey: 'dev-list',
      displayName: 'Dev list',
      format: 'plain_list',
      url: 'https://feeds.example.test/dev.txt',
      config: { indicatorType: 'domain' },
      authKind: 'bearer',
      licenceName: 'Example licence',
    });
    expect(created.status).toBe(201);
    check('ThreatIntelSourcesController_create_v1', created);
    expect(created.body.enabled).toBe(false);
    const id = created.body.id as string;
    expect((await call(t, 'POST', `/platform/threat-intel/sources/${id}/enable`)).body.code).toBe(
      'ti_source_licence_unconfirmed',
    );
    const confirmed = await call(
      t,
      'POST',
      `/platform/threat-intel/sources/${id}/licence-confirmation`,
      {
        confirm: true,
        termsSha256: created.body.licence.termsSha256,
      },
    );
    check('ThreatIntelSourcesController_confirmLicence_v1', confirmed);
    expect((await call(t, 'POST', `/platform/threat-intel/sources/${id}/enable`)).body.code).toBe(
      'ti_source_credential_missing',
    );
    const cred = await call(t, 'PUT', `/platform/threat-intel/sources/${id}/credential`, {
      credential: { kind: 'bearer', value: 'fixture-token-one' },
    });
    check('ThreatIntelSourcesController_setCredential_v1', cred);
    expect(JSON.stringify(cred.body)).not.toContain('fixture-token-one');
    check(
      'ThreatIntelSourcesController_enable_v1',
      await call(t, 'POST', `/platform/threat-intel/sources/${id}/enable`),
    );
    const sync = await call(t, 'POST', `/platform/threat-intel/sources/${id}/sync`);
    expect(sync.status).toBe(202);
    check('ThreatIntelSourcesController_requestSync_v1', sync);
    const runs = await call(t, 'GET', `/platform/threat-intel/sources/${id}/sync-runs?limit=10`);
    check('ThreatIntelSourcesController_listRuns_v1', runs);
    check(
      'ThreatIntelSourcesController_getRun_v1',
      await call(t, 'GET', `/platform/threat-intel/sync-runs/${runs.body.data[0].id}`),
    );
    const fresh = await call(t, 'GET', `/platform/threat-intel/sources/${id}`);
    check('ThreatIntelSourcesController_get_v1', fresh);
    const patched = await call(t, 'PATCH', `/platform/threat-intel/sources/${id}`, {
      version: fresh.body.version,
      termsNote: 'changed',
    });
    check('ThreatIntelSourcesController_update_v1', patched);
    expect(patched.body.enabled).toBe(false);
    expect(patched.body.licence.confirmed).toBe(false);
    expect(
      (await call(t, 'DELETE', `/platform/threat-intel/sources/${id}/credential`)).status,
    ).toBe(204);
    check(
      'ThreatIntelSourcesController_remove_v1',
      await call(t, 'DELETE', `/platform/threat-intel/sources/${id}`),
    );

    const indicators = await call(
      t,
      'GET',
      '/platform/threat-indicators?limit=25&minConfidence=80',
    );
    check('ThreatIndicatorsController_list_v1', indicators);
    const feedRow = indicators.body.data.find(
      (r: { sourceKind: string }) => r.sourceKind === 'feed',
    );
    expect(
      (await call(t, 'DELETE', `/platform/threat-indicators/${feedRow.id}?reason=x`)).body.code,
    ).toBe('ti_indicator_feed_managed');
    check(
      'ThreatIndicatorsController_suppress_v1',
      await call(t, 'POST', `/platform/threat-indicators/${feedRow.id}/suppress`, { reason: 'FP' }),
    );
    check(
      'ThreatIndicatorsController_get_v1',
      await call(t, 'GET', `/platform/threat-indicators/${feedRow.id}`),
    );
    const hashes = await call(t, 'GET', '/platform/threat-hashes?limit=25');
    check('ThreatHashesController_list_v1', hashes);
    const h = hashes.body.data[0];
    check(
      'ThreatHashesController_suppress_v1',
      await call(
        t,
        'POST',
        `/platform/threat-hashes/${h.sha256}/sources/${encodeURIComponent(h.source)}/suppress`,
        { reason: 'FP' },
      ),
    );
    const search = await call(
      t,
      'GET',
      '/platform/threat-intel/search?type=domain&value=login.evil-example.test',
    );
    check('ThreatIntelSearchController_search_v1', search);
    expect(search.body.rows.length).toBeGreaterThan(0);
  });

  it('tenant: own indicators (MFA for writes), bulk results, CAS, summary and the extended lookup', async () => {
    const plain = await login('organization_admin@example.com');
    const refused = await call(plain, 'POST', '/threat-intelligence/indicators', {
      type: 'domain',
      value: 'x.example.test',
      severity: 'high',
    });
    expect(refused.body.code).toBe('mfa_required');
    const t = await login('mfa.organization_admin@example.com');
    check(
      'ThreatIntelIndicatorsController_list_v1',
      await call(t, 'GET', '/threat-intelligence/indicators?limit=25'),
    );
    check(
      'ThreatIntelIndicatorsController_summary_v1',
      await call(t, 'GET', '/threat-intelligence/summary'),
    );
    const added = await call(t, 'POST', '/threat-intelligence/indicators', {
      type: 'domain',
      value: 'new.example.test',
      severity: 'high',
      confidence: 90,
    });
    expect(added.status).toBe(201);
    check('ThreatIntelIndicatorsController_add_v1', added);
    check(
      'ThreatIntelIndicatorsController_get_v1',
      await call(t, 'GET', `/threat-intelligence/indicators/${added.body.id}`),
    );
    expect(
      (
        await call(t, 'PATCH', `/threat-intelligence/indicators/${added.body.id}`, {
          version: 1,
          severity: 'low',
        })
      ).body.code,
    ).toBe('ti_indicator_conflict');
    check(
      'ThreatIntelIndicatorsController_update_v1',
      await call(t, 'PATCH', `/threat-intelligence/indicators/${added.body.id}`, {
        version: added.body.version,
        severity: 'low',
      }),
    );
    const bulk = await call(t, 'POST', '/threat-intelligence/indicators/bulk', {
      entries: [
        { type: 'domain', value: 'b1.example.test', severity: 'high' },
        { type: 'domain', value: 'new.example.test', severity: 'high' },
        { type: 'domain', value: 'co.uk', severity: 'high' },
      ],
    });
    check('ThreatIntelIndicatorsController_bulkAdd_v1', bulk);
    expect(bulk.body.results.map((r: { result: string }) => r.result)).toEqual([
      'created',
      'exists',
      'invalid:public_suffix',
    ]);
    expect(
      (await call(t, 'DELETE', `/threat-intelligence/indicators/${added.body.id}`)).status,
    ).toBe(204);
    const lookup = await call(
      t,
      'GET',
      '/threat-intelligence/lookup?type=domain&value=tenant-only.example.test',
    );
    check('ThreatIntelligenceController_lookup_v1', lookup);
    expect(lookup.body.matches[0].source).toBe('tenant_indicator');
    expect(JSON.stringify(lookup.body)).not.toMatch(/Synthetic phishing feed|sourceName/);
    const platform = await call(
      t,
      'GET',
      '/threat-intelligence/lookup?type=domain&value=a.login.evil-example.test',
    );
    check('ThreatIntelligenceController_lookup_v1', platform);
    expect(platform.body.gate).toBe('malicious');
  });
});
