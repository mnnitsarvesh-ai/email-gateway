/**
 * Step ATP-1 platform threat-intelligence routes over HTTP with MySQL and Redis stubbed
 * (docs/plan/steps/39-atp-threat-intelligence.md §6.2, TI5, TI11, TI13, D2): platform users only
 * (tenant users, API keys and sessions without MFA refused), the licence gate, version CAS,
 * write-only credentials with the redacted idempotent replay (ADR-0057: no credential in a
 * response, the stored idempotency row or an audit row), keyed mutations (missing key, replay,
 * key reuse), v1 cursors, the per-source sync limit and the shared platform bucket, the sync-run
 * history, the cross-source search and the suppression routes. The same routes against the real
 * MySQL run in integration/threat-intel-platform.test.ts.
 */
// ---- Route coverage (step 6.1 §3.8, test/route-coverage/threat-intel.ts) ----
// @covers get /api/v1/platform/threat-intel/sources
// @covers post /api/v1/platform/threat-intel/sources
// @covers get /api/v1/platform/threat-intel/sources/:publicId
// @covers patch /api/v1/platform/threat-intel/sources/:publicId
// @covers delete /api/v1/platform/threat-intel/sources/:publicId
// @covers put /api/v1/platform/threat-intel/sources/:publicId/credential
// @covers delete /api/v1/platform/threat-intel/sources/:publicId/credential
// @covers post /api/v1/platform/threat-intel/sources/:publicId/licence-confirmation
// @covers post /api/v1/platform/threat-intel/sources/:publicId/enable
// @covers post /api/v1/platform/threat-intel/sources/:publicId/disable
// @covers post /api/v1/platform/threat-intel/sources/:publicId/sync
// @covers get /api/v1/platform/threat-intel/sources/:publicId/sync-runs
// @covers get /api/v1/platform/threat-intel/sync-runs/:id
// @covers get /api/v1/platform/threat-intel/search
// @covers post /api/v1/platform/threat-indicators/:id/suppress
// @covers post /api/v1/platform/threat-indicators/:id/unsuppress
// @covers post /api/v1/platform/threat-hashes/:sha256/sources/:source/suppress
// @covers post /api/v1/platform/threat-hashes/:sha256/sources/:source/unsuppress
// ---- end of route coverage ----
import { createHash, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { buildOpenApiDocument } from '../src/http/openapi';
import { licenceTermsSha256 } from '../src/modules/threat-intel-sources/domain/source-rules';
import {
  createThreatIntelApp,
  jsonOf,
  key,
  type ThreatIntelApp,
} from './support/threat-intel-fixtures';

const BASE = '/api/v1/platform/threat-intel';
const P = 'platform:threat_intel_manage';
const SECRET = 'fixture-token-one';
const sha = (v: string) => createHash('sha256').update(v).digest('hex');

let t: ThreatIntelApp;

beforeAll(async () => {
  t = await createThreatIntelApp();
});
afterAll(async () => {
  await t?.close();
});
beforeEach(() => {
  t.principals.user([P], { orgKind: 'platform', mfaAuthenticated: true });
  t.principals.apiKeyWith([P]);
  t.audits.length = 0;
  // Route limits restart per test (the 60/min platform bucket is asserted on its own app).
  t.kv.entries.clear();
});

const auth = () => t.principals.bearer();
const create = async (body: Record<string, unknown> = {}, headers = key()) =>
  t
    .http()
    .post(`${BASE}/sources`)
    .set(await auth())
    .set(headers)
    .send({
      sourceKey: `src-${randomUUID().slice(0, 8)}`,
      displayName: 'Fixture feed',
      format: 'plain_list',
      url: 'https://feeds.example.test/list.txt',
      config: { indicatorType: 'domain' },
      licenceName: 'Fixture Licence',
      termsNote: 'Internal use only.',
      ...body,
    });

describe('platform threat-intelligence sources (step ATP-1 §6.2)', () => {
  it('refuses tenant users, API keys and sessions without MFA', async () => {
    t.principals.user([P], { orgKind: 'customer', mfaAuthenticated: true });
    expect(
      (
        await t
          .http()
          .get(`${BASE}/sources`)
          .set(await auth())
      ).status,
    ).toBe(403);
    t.principals.user([P], { orgKind: 'platform', mfaAuthenticated: false });
    expect(
      (
        await t
          .http()
          .get(`${BASE}/sources`)
          .set(await auth())
      ).status,
    ).toBe(403);
    expect((await t.http().get(`${BASE}/sources`).set(t.principals.apiKeyHeaders)).status).toBe(
      403,
    );
    t.principals.user(['threat_intel:read'], { orgKind: 'platform', mfaAuthenticated: true });
    expect(
      (
        await t
          .http()
          .get(`${BASE}/sources`)
          .set(await auth())
      ).status,
    ).toBe(403);
    expect((await t.http().get(`${BASE}/sources`)).status).toBe(401);
  });

  it('creates a disabled source; a credential is never returned, stored in the replay or audited (ADR-0057)', async () => {
    const headers = key();
    const res = await create(
      { credential: { kind: 'header', value: SECRET }, authHeaderName: 'X-Api-Key' },
      headers,
    );
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ enabled: false, hasCredential: true, authKind: 'header' });
    expect(jsonOf(res.body)).not.toContain(SECRET);
    const replay = await create(
      {
        credential: { kind: 'header', value: SECRET },
        authHeaderName: 'X-Api-Key',
        displayName: 'Other',
      },
      headers,
    );
    // Same key + different body → key reuse; same body → replay.
    expect(replay.status).toBe(422);
    expect(replay.body.code).toBe('idempotency_key_reused');
    expect(jsonOf([...t.store.rows.values()])).not.toContain(SECRET);
    expect(jsonOf(t.audits)).not.toContain(SECRET);
    expect(jsonOf(t.audits)).not.toContain('Internal use only.');
    const stored = t.sources.rows.find((r) => r.publicId === res.body.id)!;
    expect(t.sources.ciphertexts.get(stored.id)).toMatch(/^v1\.k[0-9a-f]{7}\./);
  });

  it('replays an identical create with the stored response (Idempotency-Replayed)', async () => {
    const headers = key();
    const body = { sourceKey: `replay-${randomUUID().slice(0, 6)}` };
    const first = await create(body, headers);
    const second = await create(body, headers);
    expect(second.status).toBe(201);
    expect(second.headers['idempotency-replayed']).toBe('true');
    expect(second.body).toEqual(first.body);
    expect(t.sources.rows.filter((r) => r.sourceKey === body.sourceKey)).toHaveLength(1);
  });

  it('requires the Idempotency-Key and validates the body strictly', async () => {
    const res = await t
      .http()
      .post(`${BASE}/sources`)
      .set(await auth())
      .send({
        sourceKey: 'no-key',
        displayName: 'x',
        format: 'csv',
        url: 'https://a.test/',
        config: {},
      });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('idempotency_key_required');
    expect((await create({ unknownField: 1 })).status).toBe(400);
    expect((await create({ trust: 'authoritative' })).status).toBe(400);
    expect((await create({ scheduleMinutes: 5 })).status).toBe(400);
    const url = await create({ url: 'https://user:pw@feeds.example.test/x' });
    expect([url.status, url.body.code]).toEqual([422, 'ti_source_url_invalid']);
    const config = await create({ format: 'csv', config: { header: true } });
    expect([config.status, config.body.code]).toEqual([422, 'ti_source_config_invalid']);
  });

  it('lists with a signed v1 cursor and gets one source (never the credential)', async () => {
    await create();
    await create();
    const first = await t
      .http()
      .get(`${BASE}/sources?limit=1`)
      .set(await auth());
    expect(first.status).toBe(200);
    expect(first.body.data).toHaveLength(1);
    expect(first.body.nextCursor).toEqual(expect.any(String));
    const second = await t
      .http()
      .get(`${BASE}/sources?limit=1&cursor=${encodeURIComponent(first.body.nextCursor)}`)
      .set(await auth());
    expect(second.body.data[0].id).not.toBe(first.body.data[0].id);
    const bad = await t
      .http()
      .get(`${BASE}/sources?cursor=bogus`)
      .set(await auth());
    expect([bad.status, bad.body.code]).toEqual([400, 'cursor_invalid']);
    const one = await t
      .http()
      .get(`${BASE}/sources/${first.body.data[0].id}`)
      .set(await auth());
    expect(one.status).toBe(200);
    expect(one.body.licence.termsSha256).toEqual(expect.stringMatching(/^[0-9a-f]{64}$/));
    expect(one.body).not.toHaveProperty('credentialCiphertext');
    expect(
      (
        await t
          .http()
          .get(`${BASE}/sources/${randomUUID()}`)
          .set(await auth())
      ).body.code,
    ).toBe('ti_source_not_found');
  });

  it('PATCH uses version CAS; a licence change revokes the confirmation and disables', async () => {
    const created = (await create()).body;
    const conflict = await t
      .http()
      .patch(`${BASE}/sources/${created.id}`)
      .set(await auth())
      .set(key())
      .send({ version: created.version + 5, trust: 'high' });
    expect(conflict.status).toBe(409);
    expect(conflict.body).toMatchObject({
      code: 'ti_source_conflict',
      currentVersion: created.version,
    });
    // Confirm, enable, then change the terms: disabled in the same update, generation bumped.
    await t
      .http()
      .post(`${BASE}/sources/${created.id}/licence-confirmation`)
      .set(await auth())
      .set(key())
      .send({ confirm: true, termsSha256: created.licence.termsSha256 })
      .expect(200);
    const enabled = await t
      .http()
      .post(`${BASE}/sources/${created.id}/enable`)
      .set(await auth())
      .set(key());
    expect(enabled.body.enabled).toBe(true);
    const bumps = t.bumps.platform;
    const changed = await t
      .http()
      .patch(`${BASE}/sources/${created.id}`)
      .set(await auth())
      .set(key())
      .send({ version: enabled.body.version, termsNote: 'New terms.' });
    expect(changed.status).toBe(200);
    expect(changed.body).toMatchObject({ enabled: false, licence: { confirmed: false } });
    expect(t.bumps.platform).toBe(bumps + 1);
    const audit = t.audits.find((a) => a.action === 'threat_intel_source.updated')!;
    expect(audit.metadata).toMatchObject({ changed: ['termsNote'], licenceRevoked: true });
    expect(jsonOf(audit)).not.toContain('New terms.');
  });

  it('enable needs a licence confirmation of the current fields', async () => {
    const created = (await create()).body;
    const unconfirmed = await t
      .http()
      .post(`${BASE}/sources/${created.id}/enable`)
      .set(await auth())
      .set(key());
    expect([unconfirmed.status, unconfirmed.body.code]).toEqual([
      409,
      'ti_source_licence_unconfirmed',
    ]);
    const stale = await t
      .http()
      .post(`${BASE}/sources/${created.id}/licence-confirmation`)
      .set(await auth())
      .set(key())
      .send({ confirm: true, termsSha256: sha('other') });
    expect([stale.status, stale.body.code]).toEqual([409, 'ti_source_licence_changed']);
    const terms = licenceTermsSha256({
      licenceName: 'Fixture Licence',
      licenceUrl: null,
      termsNote: 'Internal use only.',
      url: created.url,
    });
    expect(terms).toBe(created.licence.termsSha256);
  });

  it('sync: 202 for an enabled source, 409 when disabled, at most 10 per source per hour', async () => {
    const created = (await create()).body;
    const disabled = await t
      .http()
      .post(`${BASE}/sources/${created.id}/sync`)
      .set(await auth())
      .set(key());
    expect([disabled.status, disabled.body.code]).toEqual([409, 'ti_source_disabled']);
    const row = t.sources.rows.find((r) => r.publicId === created.id)!;
    row.enabled = true;
    for (let i = 0; i < 9; i += 1) {
      const res = await t
        .http()
        .post(`${BASE}/sources/${created.id}/sync`)
        .set(await auth())
        .set(key());
      expect(res.status).toBe(202);
    }
    const limited = await t
      .http()
      .post(`${BASE}/sources/${created.id}/sync`)
      .set(await auth())
      .set(key());
    expect(limited.status).toBe(429);
    expect(limited.body).toMatchObject({ code: 'rate_limited', scope: 'route' });
    expect(t.audits.filter((a) => a.action === 'threat_intel_source.sync_requested')).toHaveLength(
      9,
    );
  });

  it('disable bumps the generation; delete needs a disabled source and answers 202 deleting', async () => {
    const created = (await create()).body;
    const row = t.sources.rows.find((r) => r.publicId === created.id)!;
    row.enabled = true;
    const enabledDelete = await t
      .http()
      .delete(`${BASE}/sources/${created.id}`)
      .set(await auth())
      .set(key());
    expect([enabledDelete.status, enabledDelete.body.code]).toEqual([409, 'ti_source_enabled']);
    const bumps = t.bumps.platform;
    await t
      .http()
      .post(`${BASE}/sources/${created.id}/disable`)
      .set(await auth())
      .set(key())
      .expect(200);
    expect(t.bumps.platform).toBe(bumps + 1);
    const deleted = await t
      .http()
      .delete(`${BASE}/sources/${created.id}`)
      .set(await auth())
      .set(key());
    expect(deleted.status).toBe(202);
    expect(deleted.body.status).toBe('deleting');
    const afterwards = await t
      .http()
      .patch(`${BASE}/sources/${created.id}`)
      .set(await auth())
      .set(key())
      .send({ version: deleted.body.version, displayName: 'x' });
    expect(afterwards.body.code).toBe('ti_source_deleting');
  });

  it('PUT credential: write-only, version incremented, redacted replay; DELETE clears it', async () => {
    const created = (await create()).body;
    const headers = key();
    const body = { credential: { kind: 'bearer', value: SECRET } };
    const put = await t
      .http()
      .put(`${BASE}/sources/${created.id}/credential`)
      .set(await auth())
      .set(headers)
      .send(body);
    expect(put.status).toBe(200);
    expect(put.body).toMatchObject({ authKind: 'bearer', hasCredential: true });
    expect(jsonOf(put.body)).not.toContain(SECRET);
    const replay = await t
      .http()
      .put(`${BASE}/sources/${created.id}/credential`)
      .set(await auth())
      .set(headers)
      .send(body);
    expect(replay.status).toBe(200);
    expect(replay.headers['idempotency-replayed']).toBe('true');
    expect(jsonOf(replay.body)).not.toContain(SECRET);
    expect(jsonOf([...t.store.rows.values()])).not.toContain(SECRET);
    expect(jsonOf(t.audits)).not.toContain(SECRET);
    const row = t.sources.rows.find((r) => r.publicId === created.id)!;
    expect(row.credentialVersion).toBe(1);
    const invalid = await t
      .http()
      .put(`${BASE}/sources/${created.id}/credential`)
      .set(await auth())
      .set(key())
      .send({ credential: { kind: 'header', value: SECRET } });
    expect([invalid.status, invalid.body.code]).toEqual([422, 'ti_source_auth_invalid']);
    await t
      .http()
      .delete(`${BASE}/sources/${created.id}/credential`)
      .set(await auth())
      .set(key())
      .expect(204);
    expect(row.credentialSetAt).toBeNull();
    expect(t.sources.ciphertexts.get(row.id)).toBeNull();
  });

  it('lists the sync runs of a source (v1) and gets one run', async () => {
    const created = (await create()).body;
    const row = t.sources.rows.find((r) => r.publicId === created.id)!;
    t.sources.addRun(row, 9001n);
    t.sources.addRun(row, 9002n, 'failed');
    const page = await t
      .http()
      .get(`${BASE}/sources/${created.id}/sync-runs?limit=1`)
      .set(await auth());
    expect(page.status).toBe(200);
    expect(page.body.data[0]).toMatchObject({ id: '9002', status: 'failed', sourceId: created.id });
    expect(page.body.nextCursor).toEqual(expect.any(String));
    const filtered = await t
      .http()
      .get(`${BASE}/sources/${created.id}/sync-runs?status=succeeded`)
      .set(await auth());
    expect(filtered.body.data.map((r: { id: string }) => r.id)).toEqual(['9001']);
    const run = await t
      .http()
      .get(`${BASE}/sync-runs/9001`)
      .set(await auth());
    expect(run.body).toMatchObject({ id: '9001', rejectedByReason: { public_suffix: 1 } });
    expect(
      (
        await t
          .http()
          .get(`${BASE}/sync-runs/123456`)
          .set(await auth())
      ).body.code,
    ).toBe('ti_sync_run_not_found');
    expect(
      (
        await t
          .http()
          .get(`${BASE}/sync-runs/abc`)
          .set(await auth())
      ).status,
    ).toBe(400);
  });

  it('search: platform rows with gate, audited with the value hash only', async () => {
    t.searchRows.indicators = [];
    const res = await t
      .http()
      .get(`${BASE}/search?type=domain&value=Evil.Example`)
      .set(await auth());
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ type: 'domain', gate: null, rows: [], sources: 0 });
    const audit = t.audits.find((a) => a.action === 'threat_intel.searched')!;
    expect(audit.metadata).toMatchObject({ valueSha256: sha('evil.example') });
    expect(jsonOf(audit)).not.toContain('evil.example');
    expect(
      (
        await t
          .http()
          .get(`${BASE}/search?type=domain`)
          .set(await auth())
      ).status,
    ).toBe(400);
    expect(
      (
        await t
          .http()
          .get(`${BASE}/search?type=domain&value=x.example&extra=1`)
          .set(await auth())
      ).status,
    ).toBe(400);
  });

  it('is documented: tag, permission, keys, the write-only credential body without an example', () => {
    const doc = buildOpenApiDocument(t.app);
    const put = (
      doc.paths[`${BASE}/sources/{publicId}/credential`] as Record<string, Record<string, unknown>>
    ).put!;
    expect(put['x-eg-idempotency']).toBe('required');
    expect(JSON.stringify(put)).not.toContain(SECRET);
    const body = put.requestBody as { content: Record<string, Record<string, unknown>> };
    expect(body.content['application/json']!.example).toBeUndefined();
    const list = (doc.paths[`${BASE}/sources`] as Record<string, Record<string, unknown>>).get!;
    expect(list['x-eg-permissions']).toEqual({ mode: 'all', permissions: [P] });
    expect(list['x-eg-cursor']).toBe('v1');
  });
});

describe('platform catalog suppression (step ATP-1 TI13)', () => {
  const now = new Date('2026-11-28T09:00:00.000Z');
  beforeAll(() => {
    t.catalog.indicators.push({
      id: 501n,
      organizationId: null,
      indicatorType: 'domain',
      value: 'evil.example',
      valueSha256: sha('evil.example'),
      severity: 'high',
      category: 'phishing',
      source: 'feed:fixture',
      reason: null,
      expiresAt: null,
      firstSeenAt: now,
      lastSeenAt: now,
      createdAt: now,
      updatedAt: now,
      addedBy: null,
      confidence: 90,
      sourceId: 1n,
      status: 'active',
      suppressedAt: null,
      suppressionReason: null,
      tags: null,
      listedAt: now,
      hitCount: 0,
      lastHitAt: null,
      intelSource: { publicId: randomUUID(), trust: 'high' },
    });
    t.catalog.hashes.push({
      id: 601n,
      sha256: 'a'.repeat(64),
      md5: null,
      severity: 'high',
      family: null,
      source: 'feed:fixture',
      reason: null,
      expiresAt: null,
      firstSeenAt: now,
      lastSeenAt: now,
      createdAt: now,
      updatedAt: now,
      addedBy: null,
      confidence: 60,
      sourceId: 1n,
      status: 'active',
      suppressedAt: null,
      suppressionReason: null,
      tags: null,
      listedAt: now,
      hitCount: 0,
      lastHitAt: null,
      intelSource: { publicId: randomUUID(), trust: 'medium' },
    });
  });

  it('suppresses and unsuppresses a feed indicator (key required, audited, generation bumped)', async () => {
    const url = '/api/v1/platform/threat-indicators/501';
    const noKey = await t
      .http()
      .post(`${url}/suppress`)
      .set(await auth())
      .send({ reason: 'benign' });
    expect([noKey.status, noKey.body.code]).toEqual([400, 'idempotency_key_required']);
    const bumps = t.bumps.platform;
    const res = await t
      .http()
      .post(`${url}/suppress`)
      .set(await auth())
      .set(key())
      .send({ reason: 'benign' });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ status: 'suppressed', gate: 'malicious', trust: 'high' });
    expect(t.bumps.platform).toBe(bumps + 1);
    expect(t.audits.at(-1)).toMatchObject({
      action: 'threat_indicator.suppressed',
      resourceId: '501',
    });
    const back = await t
      .http()
      .post(`${url}/unsuppress`)
      .set(await auth())
      .set(key())
      .send({ reason: 'ok' });
    expect(back.body.status).toBe('active');
    expect(
      (
        await t
          .http()
          .post(`${url}/suppress`)
          .set(await auth())
          .set(key())
          .send({})
      ).status,
    ).toBe(400);
    const missing = await t
      .http()
      .post('/api/v1/platform/threat-indicators/9999/suppress')
      .set(await auth())
      .set(key())
      .send({ reason: 'x' });
    expect(missing.body.code).toBe('threat_indicator_not_found');
  });

  it('suppresses one (hash, source) row with a URL-encoded source', async () => {
    const base = `/api/v1/platform/threat-hashes/${'a'.repeat(64)}/sources/${encodeURIComponent('feed:fixture')}`;
    const res = await t
      .http()
      .post(`${base}/suppress`)
      .set(await auth())
      .set(key())
      .send({ reason: 'benign' });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      status: 'suppressed',
      source: 'feed:fixture',
      gate: 'suspicious',
    });
    expect(t.audits.at(-1)).toMatchObject({ action: 'threat_hash.suppressed' });
    const back = await t
      .http()
      .post(`${base}/unsuppress`)
      .set(await auth())
      .set(key())
      .send({ reason: 'ok' });
    expect(back.body.status).toBe('active');
    const unknown = await t
      .http()
      .post(
        `/api/v1/platform/threat-hashes/${'a'.repeat(64)}/sources/${encodeURIComponent('feed:none')}/suppress`,
      )
      .set(await auth())
      .set(key())
      .send({ reason: 'x' });
    expect(unknown.body.code).toBe('threat_hash_not_found');
    const badSource = await t
      .http()
      .post(`/api/v1/platform/threat-hashes/${'a'.repeat(64)}/sources/tenant/suppress`)
      .set(await auth())
      .set(key())
      .send({ reason: 'x' });
    expect(badSource.status).toBe(400);
  });

  it('shares the 60/min platform bucket across sources and search (429)', async () => {
    const limited = await createThreatIntelApp();
    try {
      limited.principals.user([P], { orgKind: 'platform', mfaAuthenticated: true });
      const headers = await limited.principals.bearer();
      for (let i = 0; i < 30; i += 1) {
        expect((await limited.http().get(`${BASE}/sources`).set(headers)).status).toBe(200);
        expect(
          (await limited.http().get(`${BASE}/search?type=ip&value=192.0.2.1`).set(headers)).status,
        ).toBe(200);
      }
      const res = await limited.http().get(`${BASE}/sources`).set(headers);
      expect(res.status).toBe(429);
      expect(res.body).toMatchObject({ code: 'rate_limited', scope: 'route' });
    } finally {
      await limited.close();
    }
  });
});
