/**
 * Step ATP-1 platform threat-intelligence routes against the real MySQL writer and replica
 * (docs/plan/steps/39-atp-threat-intelligence.md §3.1, §6.2, TI5, TI9, TI11, TI13, D2): sources
 * created disabled with the credential stored only as AES-256-GCM ciphertext bound to the source
 * (decryptable with the configured key and the row's AAD, absent from responses, idempotency rows
 * and audit rows), the licence confirmation gate, enable / disable / trust changes bumping the
 * platform cache generation in the same transaction, "sync now", deletion, the sync-run history,
 * the cross-source search, the extended catalog list and adds (cidr, tags), feed rows refused on
 * delete and suppressed instead (generation bumped, `listed_at` renewed on unsuppress), and
 * tenants refused everywhere. Synthetic `it-ti-*` sources and `.test` values only; everything is
 * removed afterwards.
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
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { ThreatIntelCredentialCipher } from '@email-gateway/threat-intel';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import {
  createFixtures,
  type FixtureOrganization,
  type Fixtures,
  type FixtureUser,
} from './support/fixtures';
import { bearer, loginWithMfa, uniqueIp } from './support/http';

const BASE = '/api/v1/platform/threat-intel';
const SECRET = 'fixture-token-one';
const POLL = { timeout: 15_000, interval: 200 };
const run = randomBytes(4).toString('hex');
const sha = (v: string) => createHash('sha256').update(v).digest('hex');
const json = (value: unknown): string =>
  JSON.stringify(value, (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v));

let ctx: IntegrationApp;
let fx: Fixtures;
let platform: FixtureOrganization;
let adminUser: FixtureUser;
let admin: Record<string, string>;
let tenantAdmin: Record<string, string>;
const keys: string[] = [];
const sourceIds = new Set<string>();
const analystValues = new Set<string>();
const hashes = new Set<string>();

const idem = (value: string = `it-ti-${randomUUID()}`): Record<string, string> => {
  keys.push(value);
  return { 'Idempotency-Key': value };
};
const as = (auth: Record<string, string>) => ({ ...auth, 'X-Forwarded-For': uniqueIp() });
const generation = async (): Promise<bigint> =>
  (
    await ctx.prisma.threatIntelGeneration.findUniqueOrThrow({
      where: { scopeKey: 'platform' },
      select: { generation: true },
    })
  ).generation;

async function createSource(body: Record<string, unknown> = {}) {
  const res = await ctx.http
    .post(`${BASE}/sources`)
    .set(as(admin))
    .set(idem())
    .send({
      sourceKey: `it-ti-${run}-${randomBytes(2).toString('hex')}`,
      displayName: 'Integration fixture feed',
      format: 'plain_list',
      url: 'https://feeds.it-ti.test/list.txt',
      config: { indicatorType: 'domain' },
      licenceName: 'Integration Fixture Licence',
      termsNote: 'Integration terms note.',
      ...body,
    });
  expect(res.status, JSON.stringify(res.body)).toBe(201);
  sourceIds.add(res.body.id as string);
  return res.body as { id: string; version: number; licence: { termsSha256: string } };
}

const sourceRow = (publicId: string) =>
  ctx.prisma.threatIntelSource.findUniqueOrThrow({ where: { publicId } });

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  platform = await fx.platformOrg();
  adminUser = await fx.createPlatformUser(['platform_admin']);
  admin = bearer((await loginWithMfa(ctx, fx, adminUser)).accessToken);
  const tenant = await fx.createOrganization({ slugPrefix: 'ti-platform' });
  const tenantUser = await fx.createUser(tenant, { roles: ['organization_admin'], mfa: true });
  tenantAdmin = bearer((await loginWithMfa(ctx, fx, tenantUser)).accessToken);
  fx.registerCleanup(async () => {
    const sources = await ctx.prisma.threatIntelSource.findMany({
      where: { publicId: { in: [...sourceIds] } },
      select: { id: true },
    });
    const ids = sources.map((s) => s.id);
    await ctx.prisma.threatIndicator.deleteMany({
      where: {
        OR: [
          { sourceId: { in: ids } },
          { organizationId: null, source: 'analyst', value: { in: [...analystValues] } },
        ],
      },
    });
    await ctx.prisma.malwareSignature.deleteMany({
      where: { OR: [{ sourceId: { in: ids } }, { sha256: { in: [...hashes] } }] },
    });
    await ctx.prisma.threatIntelSource.deleteMany({ where: { id: { in: ids } } });
    await ctx.prisma.auditLog.deleteMany({
      where: {
        OR: [
          { resourceType: 'threat_intel_source', resourceId: { in: [...sourceIds] } },
          { actorId: adminUser.publicId, organizationId: null },
        ],
      },
    });
    await ctx.prisma.apiIdempotencyKey.deleteMany({
      where: { organizationId: platform.id, idempotencyKey: { in: keys } },
    });
  });
});

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
});

describe('platform sources against MySQL (§3.1, D2, TI11)', () => {
  it('refuses tenant administrators on every platform route', async () => {
    for (const [method, path] of [
      ['get', `${BASE}/sources`],
      ['post', `${BASE}/sources`],
      ['get', `${BASE}/search?type=domain&value=x.example`],
      ['get', `${BASE}/sync-runs/1`],
    ] as const) {
      const res = await ctx.http[method](path).set(as(tenantAdmin)).set(idem()).send({});
      expect(res.status, path).toBe(403);
    }
  });

  it('creates a disabled source whose credential exists only as ciphertext bound to the row', async () => {
    const created = await createSource({
      credential: { kind: 'header', value: SECRET },
      authHeaderName: 'X-Api-Key',
    });
    const row = await sourceRow(created.id);
    expect(row).toMatchObject({
      enabled: false,
      authKind: 'header',
      credentialVersion: 1,
      trust: 'low',
    });
    expect(row.credentialCiphertext).not.toContain(SECRET);
    const cipher = ThreatIntelCredentialCipher.fromConfig(ctx.config);
    expect(
      cipher.decryptCredential(row.credentialCiphertext!, {
        sourcePublicId: row.publicId,
        credentialVersion: 1,
      }).credential,
    ).toEqual({ kind: 'header', value: SECRET });
    const stored = await ctx.prisma.apiIdempotencyKey.findMany({
      where: { organizationId: platform.id, idempotencyKey: { in: keys } },
    });
    expect(stored.length).toBeGreaterThan(0);
    expect(JSON.stringify(stored.map((s) => s.response))).not.toContain(SECRET);
    const audits = await ctx.prisma.auditLog.findMany({
      where: { resourceType: 'threat_intel_source', resourceId: created.id },
    });
    expect(audits.map((a) => a.action)).toEqual(['threat_intel_source.created']);
    expect(json(audits)).not.toContain(SECRET);
    expect(json(audits)).not.toContain('Integration terms note.');
    const view = await ctx.http.get(`${BASE}/sources/${created.id}`).set(as(admin)).expect(200);
    expect(view.body).toMatchObject({ hasCredential: true, enabled: false });
    expect(JSON.stringify(view.body)).not.toContain(row.credentialCiphertext!);
  });

  it('licence gate, enable/disable and trust changes bump the platform generation', async () => {
    const created = await createSource();
    const refused = await ctx.http
      .post(`${BASE}/sources/${created.id}/enable`)
      .set(as(admin))
      .set(idem());
    expect(refused.body.code).toBe('ti_source_licence_unconfirmed');
    await ctx.http
      .post(`${BASE}/sources/${created.id}/licence-confirmation`)
      .set(as(admin))
      .set(idem())
      .send({ confirm: true, termsSha256: created.licence.termsSha256 })
      .expect(200);
    expect(await sourceRow(created.id)).toMatchObject({
      licenceConfirmedByUserId: adminUser.id,
      licenceTermsSha256: created.licence.termsSha256,
    });
    const g0 = await generation();
    const enabled = await ctx.http
      .post(`${BASE}/sources/${created.id}/enable`)
      .set(as(admin))
      .set(idem());
    expect(enabled.status).toBe(200);
    expect(await generation()).toBe(g0 + 1n);
    const raised = await ctx.http
      .patch(`${BASE}/sources/${created.id}`)
      .set(as(admin))
      .set(idem())
      .send({ version: enabled.body.version, trust: 'high' });
    expect(raised.body.trust).toBe('high');
    expect(await generation()).toBe(g0 + 2n);
    const sync = await ctx.http
      .post(`${BASE}/sources/${created.id}/sync`)
      .set(as(admin))
      .set(idem());
    expect(sync.status).toBe(202);
    expect((await sourceRow(created.id)).syncRequestedAt).not.toBeNull();
    // A licence change revokes the confirmation and disables in the same update.
    const revoked = await ctx.http
      .patch(`${BASE}/sources/${created.id}`)
      .set(as(admin))
      .set(idem())
      .send({ version: raised.body.version, licenceName: 'Changed Licence' });
    expect(revoked.body).toMatchObject({ enabled: false, licence: { confirmed: false } });
    expect(await sourceRow(created.id)).toMatchObject({
      enabled: false,
      licenceConfirmedAt: null,
      licenceTermsSha256: null,
    });
    expect(await generation()).toBe(g0 + 3n);
    const update = await ctx.prisma.auditLog.findFirst({
      where: { resourceId: created.id, action: 'threat_intel_source.updated' },
      orderBy: { id: 'desc' },
    });
    expect(update!.metadata).toMatchObject({ changed: ['licenceName'], licenceRevoked: true });
    expect(json(update)).not.toContain('Changed Licence');
  });

  it('credential set/replace/clear, CAS conflict, delete only when disabled (deleting)', async () => {
    const created = await createSource();
    await ctx.http
      .put(`${BASE}/sources/${created.id}/credential`)
      .set(as(admin))
      .set(idem())
      .send({
        credential: { kind: 'basic', username: 'fixture-user', password: 'fixture-pass-two' },
      })
      .expect(200);
    const row = await sourceRow(created.id);
    expect(row).toMatchObject({ authKind: 'basic', credentialVersion: 1 });
    expect(row.credentialCiphertext).not.toContain('fixture-pass-two');
    await ctx.http
      .delete(`${BASE}/sources/${created.id}/credential`)
      .set(as(admin))
      .set(idem())
      .expect(204);
    expect(await sourceRow(created.id)).toMatchObject({
      credentialCiphertext: null,
      credentialSetAt: null,
    });
    const conflict = await ctx.http
      .patch(`${BASE}/sources/${created.id}`)
      .set(as(admin))
      .set(idem())
      .send({ version: 1, displayName: 'stale' });
    expect([conflict.status, conflict.body.code]).toEqual([409, 'ti_source_conflict']);
    const deleted = await ctx.http
      .delete(`${BASE}/sources/${created.id}`)
      .set(as(admin))
      .set(idem());
    expect([deleted.status, deleted.body.status]).toEqual([202, 'deleting']);
    expect((await sourceRow(created.id)).status).toBe('deleting');
    const audits = await ctx.prisma.auditLog.findMany({
      where: { resourceType: 'threat_intel_source', resourceId: created.id },
      orderBy: { id: 'asc' },
    });
    expect(audits.map((a) => a.action)).toEqual([
      'threat_intel_source.created',
      'threat_intel_source.credential_set',
      'threat_intel_source.credential_cleared',
      'threat_intel_source.deletion_requested',
    ]);
    expect(json(audits)).not.toContain('fixture-pass-two');
  });

  it('lists sources (v1) and the sync runs of a source (v1, newest first) through the replica', async () => {
    const created = await createSource();
    const row = await sourceRow(created.id);
    const started = new Date(Date.now() - 60_000);
    const first = await ctx.prisma.threatIntelSyncRun.create({
      data: {
        sourceId: row.id,
        trigger: 'schedule',
        status: 'succeeded',
        startedAt: started,
        entriesTotal: 3,
      },
    });
    const second = await ctx.prisma.threatIntelSyncRun.create({
      data: {
        sourceId: row.id,
        trigger: 'manual',
        status: 'failed',
        startedAt: new Date(),
        errorCode: 'http_status',
        warnings: ['cursor_reset'],
      },
    });
    await expect
      .poll(
        async (): Promise<string | undefined> =>
          (
            (await ctx.http.get(`${BASE}/sources/${created.id}/sync-runs?limit=1`).set(as(admin)))
              .body as { data?: Array<{ id: string }> }
          ).data?.[0]?.id,
        POLL,
      )
      .toBe(second.id.toString());
    const page2 = await ctx.http
      .get(`${BASE}/sources/${created.id}/sync-runs?limit=1`)
      .set(as(admin));
    const next = await ctx.http
      .get(
        `${BASE}/sources/${created.id}/sync-runs?limit=1&cursor=${encodeURIComponent(page2.body.nextCursor)}`,
      )
      .set(as(admin));
    expect(next.body.data[0]).toMatchObject({ id: first.id.toString(), entriesTotal: 3 });
    const one = await ctx.http.get(`${BASE}/sync-runs/${second.id}`).set(as(admin)).expect(200);
    expect(one.body).toMatchObject({
      errorCode: 'http_status',
      warnings: ['cursor_reset'],
      sourceId: created.id,
    });
    const list = await ctx.http.get(`${BASE}/sources?limit=100`).set(as(admin)).expect(200);
    expect(list.body.data.map((s: { id: string }) => s.id)).toContain(created.id);
  });
});

describe('licence binding and re-listing on trust raise / enable (D2, TI14)', () => {
  const day = 86_400_000;
  const yesterday = () => new Date(Date.now() - day);

  async function confirmAndEnable(created: { id: string; licence: { termsSha256: string } }) {
    await ctx.http
      .post(`${BASE}/sources/${created.id}/licence-confirmation`)
      .set(as(admin))
      .set(idem())
      .send({ confirm: true, termsSha256: created.licence.termsSha256 })
      .expect(200);
    return ctx.http
      .post(`${BASE}/sources/${created.id}/enable`)
      .set(as(admin))
      .set(idem())
      .expect(200);
  }

  it('a feed URL change revokes the licence confirmation and disables the source', async () => {
    const created = await createSource();
    const enabled = await confirmAndEnable(created);
    const g0 = await generation();
    const moved = await ctx.http
      .patch(`${BASE}/sources/${created.id}`)
      .set(as(admin))
      .set(idem())
      .send({ version: enabled.body.version, url: 'https://other-feeds.it-ti.test/list.txt' })
      .expect(200);
    expect(moved.body).toMatchObject({ enabled: false, licence: { confirmed: false } });
    expect(moved.body.licence.termsSha256).not.toBe(created.licence.termsSha256);
    expect(await sourceRow(created.id)).toMatchObject({
      enabled: false,
      licenceConfirmedAt: null,
      licenceTermsSha256: null,
    });
    expect(await generation()).toBe(g0 + 1n);
    const audit = await ctx.prisma.auditLog.findFirstOrThrow({
      where: { resourceId: created.id, action: 'threat_intel_source.updated' },
      orderBy: { id: 'desc' },
    });
    expect(audit.metadata).toMatchObject({
      changed: ['url'],
      licenceRevoked: true,
      disabled: true,
    });
    // Enabling again needs a confirmation of the new terms hash (licence fields + URL).
    const refused = await ctx.http
      .post(`${BASE}/sources/${created.id}/enable`)
      .set(as(admin))
      .set(idem());
    expect(refused.body.code).toBe('ti_source_licence_unconfirmed');
    await confirmAndEnable({ id: created.id, licence: moved.body.licence });
  });

  it('a trust raise to high and a re-enable re-list exactly the gated rows of the source', async () => {
    const created = await createSource({ trust: 'medium' });
    const source = await sourceRow(created.id);
    const now = new Date();
    const feedSource = `feed:${source.sourceKey}`;
    const indicator = (value: string, extra: Record<string, unknown> = {}) =>
      ctx.prisma.threatIndicator.create({
        data: {
          organizationId: null,
          indicatorType: 'domain',
          value,
          valueSha256: sha(value),
          source: feedSource,
          sourceId: source.id,
          severity: 'critical',
          confidence: 95,
          firstSeenAt: now,
          lastSeenAt: now,
          listedAt: yesterday(),
          ...extra,
        },
        select: { id: true },
      });
    const gated = await indicator(`gated-${run}.it-ti.test`);
    const others = await Promise.all([
      indicator(`lowconf-${run}.it-ti.test`, { confidence: 60 }),
      indicator(`medium-${run}.it-ti.test`, { severity: 'medium' }),
      indicator(`expired-${run}.it-ti.test`, { expiresAt: new Date(now.getTime() - 60_000) }),
      indicator(`suppressed-${run}.it-ti.test`, { status: 'suppressed' }),
      indicator('192.0.2.77', { indicatorType: 'ip' }),
    ]);
    const signatureHash = sha(`it-ti-relist-${run}`);
    hashes.add(signatureHash);
    await ctx.prisma.malwareSignature.create({
      data: {
        sha256: signatureHash,
        severity: 'high',
        source: feedSource,
        sourceId: source.id,
        confidence: 90,
        firstSeenAt: now,
        lastSeenAt: now,
        listedAt: yesterday(),
      },
    });
    const listed = async () => {
      const rows = await ctx.prisma.threatIndicator.findMany({
        where: { sourceId: source.id },
        select: { id: true, listedAt: true },
      });
      const signature = await ctx.prisma.malwareSignature.findUniqueOrThrow({
        where: { sha256_source: { sha256: signatureHash, source: feedSource } },
        select: { listedAt: true },
      });
      const fresh = (d: Date) => Date.now() - d.getTime() < day / 2;
      return {
        indicators: rows.filter((r) => fresh(r.listedAt)).map((r) => r.id),
        signature: fresh(signature.listedAt),
      };
    };
    const backdate = async () => {
      await ctx.prisma.threatIndicator.updateMany({
        where: { sourceId: source.id },
        data: { listedAt: yesterday() },
      });
      await ctx.prisma.malwareSignature.updateMany({
        where: { sourceId: source.id },
        data: { listedAt: yesterday() },
      });
    };

    // Enabling a medium-trust source re-lists nothing (its rows can never be malicious).
    const enabled = await confirmAndEnable(created);
    expect(await listed()).toEqual({ indicators: [], signature: false });

    // medium → high on an enabled source: only the gated rows are re-listed, in the same update.
    const raised = await ctx.http
      .patch(`${BASE}/sources/${created.id}`)
      .set(as(admin))
      .set(idem())
      .send({ version: enabled.body.version, trust: 'high' })
      .expect(200);
    expect(await listed()).toEqual({ indicators: [gated.id], signature: true });
    expect(others.map((o) => o.id)).not.toContain(gated.id);
    const audit = await ctx.prisma.auditLog.findFirstOrThrow({
      where: { resourceId: created.id, action: 'threat_intel_source.updated' },
      orderBy: { id: 'desc' },
    });
    expect(audit.metadata).toMatchObject({ relisted: { indicators: 1, signatures: 1 } });

    // Disable, then enable again: rows the sweep passed while disabled are re-listed.
    await ctx.http
      .post(`${BASE}/sources/${created.id}/disable`)
      .set(as(admin))
      .set(idem())
      .expect(200);
    await backdate();
    await ctx.http
      .post(`${BASE}/sources/${created.id}/enable`)
      .set(as(admin))
      .set(idem())
      .expect(200);
    expect(await listed()).toEqual({ indicators: [gated.id], signature: true });
    expect(raised.body.trust).toBe('high');
  });
});

describe('catalog, search and suppression against MySQL (TI5, TI13)', () => {
  let feed: { id: string };
  let feedRowId: bigint;
  const domain = `phish-${run}.it-ti.test`;
  const hash = sha(`it-ti-hash-${run}`);

  beforeAll(async () => {
    feed = await createSource({ trust: 'high' });
    const source = await sourceRow(feed.id);
    await ctx.prisma.threatIntelSource.update({
      where: { id: source.id },
      data: { enabled: true },
    });
    const now = new Date();
    const row = await ctx.prisma.threatIndicator.create({
      data: {
        organizationId: null,
        indicatorType: 'domain',
        value: domain,
        valueSha256: sha(domain),
        source: `feed:${source.sourceKey}`,
        sourceId: source.id,
        severity: 'critical',
        confidence: 95,
        category: 'phishing',
        firstSeenAt: now,
        lastSeenAt: now,
        listedAt: new Date(now.getTime() - 86_400_000),
        tags: ['tlp:green'],
      },
    });
    feedRowId = row.id;
    hashes.add(hash);
    await ctx.prisma.malwareSignature.create({
      data: {
        sha256: hash,
        severity: 'high',
        source: `feed:${source.sourceKey}`,
        sourceId: source.id,
        confidence: 60,
        firstSeenAt: now,
        lastSeenAt: now,
      },
    });
  });

  it('adds an analyst cidr indicator (network address, tags) and bumps the generation', async () => {
    const g0 = await generation();
    const res = await ctx.http
      .post('/api/v1/platform/threat-indicators')
      .set(as(admin))
      .set(idem())
      .send({
        type: 'cidr',
        value: '198.51.100.77/24',
        severity: 'high',
        category: 'c2',
        reason: 'integration run',
        tags: ['tlp:amber'],
      })
      .expect(201);
    analystValues.add('198.51.100.0/24');
    expect(res.body).toMatchObject({
      type: 'cidr',
      value: '198.51.100.0/24',
      gate: 'malicious',
      trust: 'authoritative',
      tags: ['tlp:amber'],
    });
    expect(await generation()).toBe(g0 + 1n);
  });

  it('lists platform rows with the new filters and the gate of their source', async () => {
    await expect
      .poll(
        async (): Promise<number | undefined> =>
          (
            (
              await ctx.http
                .get(
                  `/api/v1/platform/threat-indicators?sourceId=${feed.id}&minConfidence=90&status=active`,
                )
                .set(as(admin))
            ).body as { data?: unknown[] }
          ).data?.length,
        POLL,
      )
      .toBe(1);
    const res = await ctx.http
      .get(`/api/v1/platform/threat-indicators?sourceId=${feed.id}`)
      .set(as(admin));
    expect(res.body.data[0]).toMatchObject({
      id: feedRowId.toString(),
      sourceKind: 'feed',
      sourcePublicId: feed.id,
      trust: 'high',
      effectiveConfidence: 90,
      gate: 'malicious',
      tags: ['tlp:green'],
    });
    const none = await ctx.http
      .get(`/api/v1/platform/threat-indicators?sourceId=${feed.id}&minConfidence=99`)
      .set(as(admin));
    expect(none.body.data).toEqual([]);
  });

  it('search returns every platform row with source names and the aggregate; audited by hash', async () => {
    const res = await ctx.http
      .get(`${BASE}/search?type=domain&value=${encodeURIComponent(`www.${domain}`)}`)
      .set(as(admin))
      .expect(200);
    expect(res.body).toMatchObject({ gate: 'malicious', sources: 1, reputationScore: 90 });
    expect(res.body.rows).toEqual([
      expect.objectContaining({
        table: 'indicator',
        value: domain,
        sourceName: 'Integration fixture feed',
        sourceId: feed.id,
        matching: true,
        gate: 'malicious',
      }),
    ]);
    const hashRes = await ctx.http.get(`${BASE}/search?type=sha256&value=${hash}`).set(as(admin));
    expect(hashRes.body.rows[0]).toMatchObject({
      table: 'hash',
      trust: 'high',
      gate: 'suspicious',
    });
    await expect
      .poll(
        () =>
          ctx.prisma.auditLog.count({
            where: { action: 'threat_intel.searched', actorId: adminUser.publicId },
          }),
        POLL,
      )
      .toBeGreaterThanOrEqual(2);
    const audits = await ctx.prisma.auditLog.findMany({
      where: { action: 'threat_intel.searched', actorId: adminUser.publicId },
    });
    expect(json(audits)).not.toContain(domain);
  });

  it('refuses to delete a feed row; suppress/unsuppress bump the generation and renew listed_at', async () => {
    const del = await ctx.http
      .delete(`/api/v1/platform/threat-indicators/${feedRowId}?reason=x`)
      .set(as(admin));
    expect([del.status, del.body.code]).toEqual([409, 'ti_indicator_feed_managed']);
    const g0 = await generation();
    await ctx.http
      .post(`/api/v1/platform/threat-indicators/${feedRowId}/suppress`)
      .set(as(admin))
      .set(idem())
      .send({ reason: 'integration false positive' })
      .expect(200);
    expect(
      await ctx.prisma.threatIndicator.findUniqueOrThrow({ where: { id: feedRowId } }),
    ).toMatchObject({
      status: 'suppressed',
      suppressedByUserId: adminUser.id,
      suppressionReason: 'integration false positive',
    });
    expect(await generation()).toBe(g0 + 1n);
    const before = (
      await ctx.prisma.threatIndicator.findUniqueOrThrow({ where: { id: feedRowId } })
    ).listedAt;
    await ctx.http
      .post(`/api/v1/platform/threat-indicators/${feedRowId}/unsuppress`)
      .set(as(admin))
      .set(idem())
      .send({ reason: 'resolved' })
      .expect(200);
    const after = await ctx.prisma.threatIndicator.findUniqueOrThrow({ where: { id: feedRowId } });
    expect(after.status).toBe('active');
    expect(after.listedAt.getTime()).toBeGreaterThan(before.getTime());
    expect(await generation()).toBe(g0 + 2n);
  });

  it('suppresses one (hash, source) row; a hash without an analyst row is not deleted', async () => {
    const source = (await sourceRow(feed.id)).sourceKey;
    const url = `/api/v1/platform/threat-hashes/${hash}/sources/${encodeURIComponent(`feed:${source}`)}`;
    await ctx.http
      .post(`${url}/suppress`)
      .set(as(admin))
      .set(idem())
      .send({ reason: 'benign' })
      .expect(200);
    expect(
      (
        await ctx.prisma.malwareSignature.findUniqueOrThrow({
          where: { sha256_source: { sha256: hash, source: `feed:${source}` } },
        })
      ).status,
    ).toBe('suppressed');
    await ctx.http
      .post(`${url}/unsuppress`)
      .set(as(admin))
      .set(idem())
      .send({ reason: 'ok' })
      .expect(200);
    const del = await ctx.http
      .delete(`/api/v1/platform/threat-hashes/${hash}?reason=x`)
      .set(as(admin));
    expect([del.status, del.body.code]).toEqual([409, 'ti_hash_feed_managed']);
    const audits = await ctx.prisma.auditLog.findMany({
      where: { resourceType: 'malware_signature', resourceId: hash },
      orderBy: { id: 'asc' },
    });
    expect(audits.map((a) => a.action)).toEqual([
      'threat_hash.suppressed',
      'threat_hash.unsuppressed',
    ]);
  });
});
