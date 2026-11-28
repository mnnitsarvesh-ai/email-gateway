/**
 * Step ATP-1 tenant threat indicators over HTTP with MySQL and Redis stubbed
 * (docs/plan/steps/39-atp-threat-intelligence.md TI4, §6.2): reads with `threat_intel:read`
 * (users and API keys), writes with `threat_intel:manage`, MFA and user principals only (a
 * read-only user and an API key get 403), keyed writes (missing key, replay), normalization and
 * the 422/409 codes, the per-organization limit and bulk bound, version CAS, the organization from
 * the authenticated scope only (another organization's id → 404), v1 cursors, the summary, the
 * write and bulk rate limits and the cache-generation bump of the organization. The same routes
 * against the real MySQL run in integration/threat-intel-tenant.test.ts.
 */
// ---- Route coverage (step 6.1 §3.8, test/route-coverage/threat-intel.ts) ----
// @covers get /api/v1/threat-intelligence/indicators
// @covers post /api/v1/threat-intelligence/indicators
// @covers post /api/v1/threat-intelligence/indicators/bulk
// @covers get /api/v1/threat-intelligence/indicators/:id
// @covers patch /api/v1/threat-intelligence/indicators/:id
// @covers delete /api/v1/threat-intelligence/indicators/:id
// @covers get /api/v1/threat-intelligence/summary
// ---- end of route coverage ----
import { createHash } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { buildOpenApiDocument } from '../src/http/openapi';
import { createThreatIntelApp, key, type ThreatIntelApp } from './support/threat-intel-fixtures';

const BASE = '/api/v1/threat-intelligence';
const READ = 'threat_intel:read';
const MANAGE = 'threat_intel:manage';
const sha = (v: string) => createHash('sha256').update(v).digest('hex');

let t: ThreatIntelApp;

beforeAll(async () => {
  t = await createThreatIntelApp({ TI_TENANT_MAX_INDICATORS: '6', TI_TENANT_BULK_MAX: '3' });
});
afterAll(async () => {
  await t?.close();
});
beforeEach(() => {
  t.principals.user([READ, MANAGE], { mfaAuthenticated: true });
  t.principals.apiKeyWith([READ, MANAGE]);
  t.audits.length = 0;
  t.tenant.rows.length = 0;
  t.kv.entries.clear();
  t.bumps.organizations.length = 0;
});

const auth = () => t.principals.bearer();
const add = async (body: Record<string, unknown>, headers = key()) =>
  t
    .http()
    .post(`${BASE}/indicators`)
    .set(await auth())
    .set(headers)
    .send({ severity: 'high', ...body });

describe('tenant threat indicators (step ATP-1 TI4)', () => {
  it('reads with threat_intel:read (users and API keys); writes need manage, MFA and a user', async () => {
    expect((await t.http().get(`${BASE}/indicators`).set(t.principals.apiKeyHeaders)).status).toBe(
      200,
    );
    expect((await t.http().get(`${BASE}/summary`).set(t.principals.apiKeyHeaders)).status).toBe(
      200,
    );
    const apiKeyWrite = await t
      .http()
      .post(`${BASE}/indicators`)
      .set(t.principals.apiKeyHeaders)
      .set(key())
      .send({ type: 'domain', value: 'evil.example', severity: 'high' });
    expect(apiKeyWrite.status).toBe(403);
    t.principals.user([READ], { mfaAuthenticated: true });
    expect((await add({ type: 'domain', value: 'evil.example' })).status).toBe(403);
    expect(
      (
        await t
          .http()
          .get(`${BASE}/indicators`)
          .set(await auth())
      ).status,
    ).toBe(200);
    t.principals.user([READ, MANAGE], { mfaAuthenticated: false });
    expect((await add({ type: 'domain', value: 'evil.example' })).status).toBe(403);
    t.principals.user([MANAGE], { mfaAuthenticated: true });
    expect(
      (
        await t
          .http()
          .get(`${BASE}/indicators`)
          .set(await auth())
      ).status,
    ).toBe(403);
    expect(t.tenant.rows).toHaveLength(0);
  });

  it('adds a normalized indicator for the caller’s organization, keyed and replayable', async () => {
    const headers = key();
    const res = await add({ type: 'domain', value: 'Evil.Example.', tags: ['tlp:amber'] }, headers);
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({
      type: 'domain',
      value: 'evil.example',
      valueSha256: sha('evil.example'),
      confidence: 100,
    });
    expect(t.tenant.rows[0]!.organizationId).toBe(t.principals.organizationId);
    expect(t.bumps.organizations).toEqual([t.principals.organizationId]);
    expect(t.audits.at(-1)).toMatchObject({
      organizationId: t.principals.organizationId,
      action: 'threat_indicator.tenant_added',
    });
    const replay = await add(
      { type: 'domain', value: 'Evil.Example.', tags: ['tlp:amber'] },
      headers,
    );
    expect(replay.status).toBe(201);
    expect(replay.headers['idempotency-replayed']).toBe('true');
    expect(t.tenant.rows).toHaveLength(1);
    const noKey = await t
      .http()
      .post(`${BASE}/indicators`)
      .set(await auth())
      .send({ type: 'ip', value: '192.0.2.1', severity: 'low' });
    expect(noKey.body.code).toBe('idempotency_key_required');
    const exists = await add({ type: 'domain', value: 'EVIL.example' });
    expect([exists.status, exists.body.code, exists.body.id]).toEqual([
      409,
      'indicator_exists',
      res.body.id,
    ]);
  });

  it('refuses other types, protected domains, public suffixes and broad networks', async () => {
    const cases: Array<[Record<string, unknown>, number, string]> = [
      [{ type: 'email', value: 'a@evil.example' }, 422, 'ti_type_not_allowed'],
      [{ type: 'domain', value: 'login.mail-gateway.test' }, 422, 'ti_value_protected'],
      [{ type: 'domain', value: 'co.uk' }, 422, 'ti_value_invalid'],
      [{ type: 'cidr', value: '10.0.0.0/8' }, 422, 'ti_value_invalid'],
      [
        { type: 'ip', value: '192.0.2.1', expiresAt: '2030-01-01T00:00:00.000Z' },
        400,
        'validation_failed',
      ],
      [{ type: 'ip', value: '192.0.2.1', organizationId: '2' }, 400, 'validation_failed'],
    ];
    for (const [body, status, code] of cases) {
      const res = await add(body);
      expect([res.status, res.body.code], JSON.stringify(body)).toEqual([status, code]);
    }
    expect(t.tenant.rows).toHaveLength(0);
  });

  it('enforces the organization limit and the bulk bound; bulk answers per entry', async () => {
    const bulk = await t
      .http()
      .post(`${BASE}/indicators/bulk`)
      .set(await auth())
      .set(key())
      .send({
        entries: [
          { type: 'domain', value: 'one.example', severity: 'high' },
          { type: 'cidr', value: '198.51.100.9/24', severity: 'medium' },
          { type: 'domain', value: 'co.uk', severity: 'high' },
        ],
      });
    expect(bulk.status).toBe(200);
    expect(bulk.body.results.map((r: { result: string }) => r.result)).toEqual([
      'created',
      'created',
      'invalid:public_suffix',
    ]);
    expect(t.tenant.rows.map((r) => r.value)).toEqual(['one.example', '198.51.100.0/24']);
    expect(t.audits.filter((a) => a.action === 'threat_indicator.tenant_bulk_added')).toHaveLength(
      1,
    );
    const tooMany = await t
      .http()
      .post(`${BASE}/indicators/bulk`)
      .set(await auth())
      .set(key())
      .send({
        entries: Array.from({ length: 4 }, (_, i) => ({
          type: 'domain',
          value: `x${i}.example`,
          severity: 'low',
        })),
      });
    expect([tooMany.status, tooMany.body.code]).toEqual([422, 'ti_bulk_too_large']);
    for (let i = 0; i < 4; i += 1)
      expect((await add({ type: 'domain', value: `n${i}.example` })).status).toBe(201);
    const limited = await add({ type: 'domain', value: 'last.example' });
    expect([limited.status, limited.body.code, limited.body.limit]).toEqual([
      409,
      'ti_tenant_limit',
      6,
    ]);
  });

  it('gets, updates (version CAS) and deletes; another organization’s id answers 404', async () => {
    const created = (await add({ type: 'url', value: 'https://Files.Example/x?y=1' })).body;
    const foreign = t.tenant.insert(t.principals.organizationId + 1n, {
      type: 'domain',
      value: 'b.example',
    });
    for (const id of [String(foreign.id), '999999']) {
      expect(
        (
          await t
            .http()
            .get(`${BASE}/indicators/${id}`)
            .set(await auth())
        ).body.code,
      ).toBe('threat_indicator_not_found');
      const patch = await t
        .http()
        .patch(`${BASE}/indicators/${id}`)
        .set(await auth())
        .set(key())
        .send({ version: 1, severity: 'low' });
      expect(patch.body.code).toBe('threat_indicator_not_found');
      expect(
        (
          await t
            .http()
            .delete(`${BASE}/indicators/${id}`)
            .set(await auth())
            .set(key())
        ).body.code,
      ).toBe('threat_indicator_not_found');
    }
    const one = await t
      .http()
      .get(`${BASE}/indicators/${created.id}`)
      .set(t.principals.apiKeyHeaders);
    expect(one.body).toMatchObject({ id: created.id, value: 'https://files.example/x?y=1' });
    const conflict = await t
      .http()
      .patch(`${BASE}/indicators/${created.id}`)
      .set(await auth())
      .set(key())
      .send({ version: created.version - 1, severity: 'low' });
    expect([conflict.status, conflict.body.code, conflict.body.currentVersion]).toEqual([
      409,
      'ti_indicator_conflict',
      created.version,
    ]);
    const updated = await t
      .http()
      .patch(`${BASE}/indicators/${created.id}`)
      .set(await auth())
      .set(key())
      .send({ version: created.version, severity: 'low', expiresAt: null, reason: 'downgraded' });
    expect(updated.status).toBe(200);
    expect(updated.body.severity).toBe('low');
    expect(updated.body.version).toBeGreaterThan(created.version);
    await t
      .http()
      .delete(`${BASE}/indicators/${created.id}`)
      .set(await auth())
      .set(key())
      .expect(204);
    expect(t.tenant.rows.map((r) => r.id)).toEqual([foreign.id]);
    expect(t.audits.map((a) => a.action)).toEqual([
      'threat_indicator.tenant_added',
      'threat_indicator.tenant_updated',
      'threat_indicator.tenant_removed',
    ]);
  });

  it('lists only the caller’s organization with a signed v1 cursor; summary without source names', async () => {
    await add({ type: 'domain', value: 'a.example' });
    await add({ type: 'ip', value: '192.0.2.10' });
    t.tenant.insert(t.principals.organizationId + 1n, { type: 'domain', value: 'other.example' });
    const first = await t
      .http()
      .get(`${BASE}/indicators?limit=1`)
      .set(await auth());
    expect(first.body.data).toHaveLength(1);
    const second = await t
      .http()
      .get(`${BASE}/indicators?limit=1&cursor=${encodeURIComponent(first.body.nextCursor)}`)
      .set(await auth());
    expect(second.body.data).toHaveLength(1);
    expect(second.body.nextCursor).toBeNull();
    const values = [...first.body.data, ...second.body.data].map((r: { value: string }) => r.value);
    expect(values.sort()).toEqual(['192.0.2.10', 'a.example']);
    // A cursor bound to other filters is refused.
    const mismatch = await t
      .http()
      .get(`${BASE}/indicators?type=ip&cursor=${encodeURIComponent(first.body.nextCursor)}`)
      .set(await auth());
    expect(mismatch.body.code).toBe('cursor_invalid');
    const summary = await t
      .http()
      .get(`${BASE}/summary`)
      .set(await auth());
    expect(summary.body).toMatchObject({
      total: 2,
      limit: 6,
      byType: { domain: 1, ip: 1, url: 0, cidr: 0 },
    });
    expect(JSON.stringify(summary.body)).not.toMatch(/sourceKey|displayName|feed:/);
  });

  it('limits writes to 30 per minute and bulk requests to 5 per minute per caller', async () => {
    for (let i = 0; i < 5; i += 1) {
      const res = await t
        .http()
        .post(`${BASE}/indicators/bulk`)
        .set(await auth())
        .set(key())
        .send({ entries: [{ type: 'domain', value: `bulk${i}.example`, severity: 'low' }] });
      expect(res.status).toBe(200);
    }
    const sixth = await t
      .http()
      .post(`${BASE}/indicators/bulk`)
      .set(await auth())
      .set(key())
      .send({ entries: [{ type: 'domain', value: 'bulk6.example', severity: 'low' }] });
    expect([sixth.status, sixth.body.code]).toEqual([429, 'rate_limited']);
    t.kv.entries.clear();
    let status = 0;
    for (let i = 0; i < 31; i += 1) {
      status = (
        await t
          .http()
          .delete(`${BASE}/indicators/${1000 + i}`)
          .set(await auth())
          .set(key())
      ).status;
    }
    expect(status).toBe(429);
  });

  it('is documented with the tenant tag, permissions, keys and v1 cursor', () => {
    const doc = buildOpenApiDocument(t.app);
    const paths = doc.paths as Record<string, Record<string, Record<string, unknown>>>;
    expect(paths[`${BASE}/indicators`]!.get!['x-eg-permissions']).toEqual({
      mode: 'all',
      permissions: [READ],
    });
    expect(paths[`${BASE}/indicators`]!.get!['x-eg-cursor']).toBe('v1');
    expect(paths[`${BASE}/indicators`]!.post!['x-eg-idempotency']).toBe('required');
    expect(paths[`${BASE}/indicators`]!.post!.tags).toEqual(['threat-intelligence']);
    expect(paths[`${BASE}/indicators/bulk`]!.post!['x-eg-permissions']).toEqual({
      mode: 'all',
      permissions: [MANAGE],
    });
  });
});
