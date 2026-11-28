/**
 * Step ATP-1 tenant threat indicators against the real MySQL writer and replica
 * (docs/plan/steps/39-atp-threat-intelligence.md TI4, TI9, §3.6, §6.2): rows written for the
 * authenticated organization with `source = 'tenant'`, normalized like platform rows; the
 * organization's cache generation row created by the first write and bumped by every write in the
 * same transaction; keyed writes and replays; protected domains, other types, duplicates; bulk
 * results with one audit row; version CAS; reads with an API key through the replica; the summary;
 * the lookup showing the organization's own match; writes refused to users without
 * `threat_intel:manage`, sessions without MFA and API keys; and the organization purge repository
 * (§3.6). Synthetic `it-ti-*` organizations and `.test`/documentation values only.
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
import { createHash, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { ThreatIntelTenantDataRepository } from '../src/modules/tenant-data/threat-intel-tenant-data.repository';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { apiKeyHeader, bearer, idem, loginWithMfa, uniqueIp } from './support/http';

const BASE = '/api/v1/threat-intelligence';
const POLL = { timeout: 15_000, interval: 200 };
const run = randomBytes(4).toString('hex');
const sha = (v: string) => createHash('sha256').update(v).digest('hex');

let ctx: IntegrationApp;
let fx: Fixtures;
let org: FixtureOrganization;
let admin: Record<string, string>;
let noMfa: Record<string, string>;
let domainAdmin: Record<string, string>;
let reader: Record<string, string>;

const as = (auth: Record<string, string>) => ({ ...auth, 'X-Forwarded-For': uniqueIp() });
const generation = async (organizationId: bigint): Promise<bigint | null> =>
  (
    await ctx.prisma.threatIntelGeneration.findUnique({
      where: { scopeKey: `org:${organizationId}` },
      select: { generation: true },
    })
  )?.generation ?? null;
const add = (body: Record<string, unknown>, headers: Record<string, string> = idem()) =>
  ctx.http
    .post(`${BASE}/indicators`)
    .set(as(admin))
    .set(headers)
    .send({ severity: 'high', ...body });

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  org = await fx.createOrganization({ slugPrefix: 'ti-tenant' });
  const purge = ctx.get(ThreatIntelTenantDataRepository);
  fx.registerCleanup(async () => {
    await purge.purgeOrganization(systemScope(org.id));
    await ctx.prisma.auditLog.deleteMany({ where: { organizationId: org.id } });
  });
  const adminUser = await fx.createUser(org, { roles: ['organization_admin'], mfa: true });
  admin = bearer((await loginWithMfa(ctx, fx, adminUser)).accessToken);
  const plain = await fx.createUser(org, { roles: ['security_analyst'] });
  noMfa = bearer((await loginWithMfa(ctx, fx, plain)).accessToken);
  const dom = await fx.createUser(org, { roles: ['domain_admin'], mfa: true });
  domainAdmin = bearer((await loginWithMfa(ctx, fx, dom)).accessToken);
  reader = apiKeyHeader(await fx.createApiKey(org, ['threat_intel:read']));
});

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
});

describe('tenant threat indicators against MySQL (TI4)', () => {
  it('adds for the authenticated organization; the first write creates its generation row', async () => {
    expect(await generation(org.id)).toBeNull();
    const headers = idem();
    const res = await add(
      { type: 'domain', value: `Evil-${run}.Example.`, tags: ['tlp:amber'] },
      headers,
    );
    expect(res.status, JSON.stringify(res.body)).toBe(201);
    const row = await ctx.prisma.threatIndicator.findUniqueOrThrow({
      where: { id: BigInt(res.body.id) },
    });
    expect(row).toMatchObject({
      organizationId: org.id,
      orgScope: org.id,
      source: 'tenant',
      indicatorType: 'domain',
      value: `evil-${run}.example`,
      valueSha256: sha(`evil-${run}.example`),
      confidence: 100,
      status: 'active',
    });
    expect(await generation(org.id)).toBe(1n);
    const replay = await add(
      { type: 'domain', value: `Evil-${run}.Example.`, tags: ['tlp:amber'] },
      headers,
    );
    expect(replay.headers['idempotency-replayed']).toBe('true');
    expect(replay.body.id).toBe(res.body.id);
    expect(await generation(org.id)).toBe(1n);
    const exists = await add({ type: 'domain', value: `EVIL-${run}.example` });
    expect([exists.status, exists.body.code, exists.body.id]).toEqual([
      409,
      'indicator_exists',
      res.body.id,
    ]);
    const audit = await ctx.prisma.auditLog.findFirstOrThrow({
      where: { organizationId: org.id, action: 'threat_indicator.tenant_added' },
    });
    expect(audit.metadata).toMatchObject({ value: `evil-${run}.example` });
  });

  it('refuses protected domains, other types, broad networks and public suffixes', async () => {
    const before = await ctx.prisma.threatIndicator.count({ where: { organizationId: org.id } });
    const protectedDomain = ctx.config.TI_PROTECTED_DOMAINS[0]!;
    for (const [body, code] of [
      [{ type: 'domain', value: `login.${protectedDomain}` }, 'ti_value_protected'],
      [{ type: 'email', value: 'a@evil.example' }, 'ti_type_not_allowed'],
      [{ type: 'cidr', value: '10.0.0.0/8' }, 'ti_value_invalid'],
      [{ type: 'domain', value: 'co.uk' }, 'ti_value_invalid'],
    ] as const) {
      const res = await add(body);
      expect([res.status, res.body.code], JSON.stringify(body)).toEqual([422, code]);
    }
    expect(await ctx.prisma.threatIndicator.count({ where: { organizationId: org.id } })).toBe(
      before,
    );
  });

  it('bulk adds with per-entry results and one audit row; the generation is bumped once', async () => {
    const g0 = (await generation(org.id))!;
    const res = await ctx.http
      .post(`${BASE}/indicators/bulk`)
      .set(as(admin))
      .set(idem())
      .send({
        entries: [
          { type: 'cidr', value: '198.51.100.77/24', severity: 'medium', category: 'spam' },
          { type: 'url', value: `https://files-${run}.example/x?y=1`, severity: 'critical' },
          { type: 'domain', value: `evil-${run}.example`, severity: 'high' },
          { type: 'ip', value: '203.0.113.300', severity: 'low' },
        ],
      })
      .expect(200);
    expect(res.body.results.map((r: { result: string }) => r.result)).toEqual([
      'created',
      'created',
      'exists',
      'invalid:invalid_value',
    ]);
    expect(await generation(org.id)).toBe(g0 + 1n);
    const rows = await ctx.prisma.threatIndicator.findMany({
      where: { organizationId: org.id, source: 'tenant' },
      select: { value: true, indicatorType: true },
    });
    expect(rows.map((r) => r.value)).toContain('198.51.100.0/24');
    expect(
      await ctx.prisma.auditLog.count({
        where: { organizationId: org.id, action: 'threat_indicator.tenant_bulk_added' },
      }),
    ).toBe(1);
  });

  it('updates with version CAS and deletes; each write bumps the organization generation', async () => {
    const created = (await add({ type: 'ip', value: '192.0.2.44', severity: 'low' })).body;
    const g0 = (await generation(org.id))!;
    const conflict = await ctx.http
      .patch(`${BASE}/indicators/${created.id}`)
      .set(as(admin))
      .set(idem())
      .send({ version: created.version - 1, severity: 'high' });
    expect([conflict.status, conflict.body.code]).toEqual([409, 'ti_indicator_conflict']);
    const updated = await ctx.http
      .patch(`${BASE}/indicators/${created.id}`)
      .set(as(admin))
      .set(idem())
      .send({ version: created.version, severity: 'high', reason: 'escalated' })
      .expect(200);
    expect(updated.body).toMatchObject({ severity: 'high', reason: 'escalated' });
    expect(updated.body.version).toBeGreaterThan(created.version);
    expect(await generation(org.id)).toBe(g0 + 1n);
    await ctx.http
      .delete(`${BASE}/indicators/${created.id}`)
      .set(as(admin))
      .set(idem())
      .expect(204);
    expect(
      await ctx.prisma.threatIndicator.findUnique({ where: { id: BigInt(created.id) } }),
    ).toBeNull();
    expect(await generation(org.id)).toBe(g0 + 2n);
  });

  it('re-lists (listed_at = now) on a severity/confidence rise or an expired row made current (TI14)', async () => {
    const created = (
      await add({ type: 'domain', value: `relist-${run}.example`, severity: 'medium' })
    ).body;
    const id = BigInt(created.id);
    const yesterday = new Date(Date.now() - 86_400_000);
    const backdate = async (data: { expiresAt?: Date }) =>
      ctx.prisma.threatIndicator.update({ where: { id }, data: { listedAt: yesterday, ...data } });
    const version = async () =>
      (await ctx.prisma.threatIndicator.findUniqueOrThrow({ where: { id } })).updatedAt.getTime();
    const patch = async (body: Record<string, unknown>) =>
      ctx.http
        .patch(`${BASE}/indicators/${created.id}`)
        .set(as(admin))
        .set(idem())
        .send({ version: await version(), ...body })
        .expect(200);
    const listedAt = async () =>
      (await ctx.prisma.threatIndicator.findUniqueOrThrow({ where: { id } })).listedAt.getTime();

    await backdate({});
    await patch({ reason: 'note only' });
    expect(await listedAt()).toBe(yesterday.getTime());
    await patch({ severity: 'high' });
    expect(await listedAt()).toBeGreaterThan(yesterday.getTime());

    await backdate({});
    await patch({ confidence: 60 });
    expect(await listedAt()).toBe(yesterday.getTime());
    await patch({ confidence: 90 });
    expect(await listedAt()).toBeGreaterThan(yesterday.getTime());

    await backdate({ expiresAt: new Date(Date.now() - 60_000) });
    await patch({ expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString() });
    expect(await listedAt()).toBeGreaterThan(yesterday.getTime());
  });

  it('reads with an API key through the replica; summary; the lookup shows the own match', async () => {
    await expect
      .poll(
        async (): Promise<number | undefined> =>
          (
            (await ctx.http.get(`${BASE}/indicators?type=domain`).set(as(reader))).body as {
              data?: unknown[];
            }
          ).data?.length,
        POLL,
      )
      .toBeGreaterThanOrEqual(1);
    const filtered = await ctx.http
      .get(`${BASE}/indicators?type=domain&value=${encodeURIComponent(`EVIL-${run}.example`)}`)
      .set(as(reader))
      .expect(200);
    expect(filtered.body.data).toHaveLength(1);
    const one = await ctx.http
      .get(`${BASE}/indicators/${filtered.body.data[0].id}`)
      .set(as(reader));
    expect(one.body.value).toBe(`evil-${run}.example`);
    const summary = await ctx.http.get(`${BASE}/summary`).set(as(reader)).expect(200);
    expect(summary.body.total).toBeGreaterThanOrEqual(3);
    expect(summary.body.byType.cidr).toBe(1);
    expect(JSON.stringify(summary.body)).not.toMatch(/sourceKey|displayName/);
    const lookup = await ctx.http
      .get(`${BASE}/lookup?type=ip&value=198.51.100.9`)
      .set(as(reader))
      .expect(200);
    expect(lookup.body).toMatchObject({
      known: true,
      gate: 'suspicious',
      matches: [{ source: 'tenant_indicator', scope: 'tenant', sourceKind: 'tenant' }],
    });
  });

  it('refuses writes without threat_intel:manage, without MFA and with API keys', async () => {
    const body = { type: 'domain', value: `refused-${run}.example`, severity: 'high' };
    for (const auth of [domainAdmin, noMfa, reader]) {
      const res = await ctx.http.post(`${BASE}/indicators`).set(as(auth)).set(idem()).send(body);
      expect(res.status).toBe(403);
    }
    expect(
      await ctx.prisma.threatIndicator.count({ where: { value: `refused-${run}.example` } }),
    ).toBe(0);
  });

  it('the organization purge deletes its indicators and generation row only (§3.6)', async () => {
    const other = await fx.createOrganization({ slugPrefix: 'ti-tenant' });
    const otherAdmin = await fx.createUser(other, { roles: ['organization_admin'], mfa: true });
    const otherToken = bearer((await loginWithMfa(ctx, fx, otherAdmin)).accessToken);
    await ctx.http
      .post(`${BASE}/indicators`)
      .set(as(otherToken))
      .set(idem())
      .send({ type: 'domain', value: `kept-${run}.example`, severity: 'low' })
      .expect(201);
    const purge = ctx.get(ThreatIntelTenantDataRepository);
    const count = await ctx.prisma.threatIndicator.count({ where: { organizationId: org.id } });
    const counts = await purge.purgeOrganization(systemScope(org.id), 2);
    expect(counts).toEqual({ threat_indicators: count, threat_intel_generations: 1 });
    expect(await ctx.prisma.threatIndicator.count({ where: { organizationId: org.id } })).toBe(0);
    expect(await generation(org.id)).toBeNull();
    expect(await ctx.prisma.threatIndicator.count({ where: { organizationId: other.id } })).toBe(1);
    expect(await generation(other.id)).toBe(1n);
    expect(
      await ctx.prisma.threatIntelGeneration.findUnique({ where: { scopeKey: 'platform' } }),
    ).not.toBeNull();
    expect(await purge.purgeOrganization(systemScope(org.id))).toEqual({
      threat_indicators: 0,
      threat_intel_generations: 0,
    });
    await purge.purgeOrganization(systemScope(other.id));
    await ctx.prisma.auditLog.deleteMany({ where: { organizationId: other.id } });
  });
});
