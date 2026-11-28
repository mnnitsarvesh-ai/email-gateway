/**
 * Step ATP-1 cross-tenant suite (docs/plan/steps/39-atp-threat-intelligence.md TI-I3, TI-I7,
 * §10.4) against the real MySQL writer and replica: organization A's threat indicators are
 * invisible to organization B and without effect for it on every route — list, get, update,
 * delete (404, row unchanged), summary, lookup — and B's writes never touch A's cache generation;
 * a list cursor of A presented by B is refused; platform routes (catalog list and get, the
 * cross-source search) never return tenant rows. The organization always comes from the
 * authenticated principal. Synthetic `it-ti-*` organizations and `.test` values only.
 */
// ---- Route coverage (step 6.1 §3.8, test/route-coverage/threat-intel.ts, insights.ts) ----
// @covers get /api/v1/threat-intelligence/indicators
// @covers post /api/v1/threat-intelligence/indicators
// @covers post /api/v1/threat-intelligence/indicators/bulk
// @covers get /api/v1/threat-intelligence/indicators/:id
// @covers patch /api/v1/threat-intelligence/indicators/:id
// @covers delete /api/v1/threat-intelligence/indicators/:id
// @covers get /api/v1/threat-intelligence/summary
// @covers get /api/v1/threat-intelligence/lookup
// ---- end of route coverage ----
import { createHash, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { ThreatIntelTenantDataRepository } from '../src/modules/tenant-data/threat-intel-tenant-data.repository';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import {
  createFixtures,
  type FixtureOrganization,
  type Fixtures,
  type FixtureUser,
} from './support/fixtures';
import { apiKeyHeader, bearer, idem, loginWithMfa, uniqueIp } from './support/http';

const BASE = '/api/v1/threat-intelligence';
const POLL = { timeout: 15_000, interval: 200 };
const run = randomBytes(4).toString('hex');
const sha = (v: string) => createHash('sha256').update(v).digest('hex');
const valueA = `only-a-${run}.example`;

let ctx: IntegrationApp;
let fx: Fixtures;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let adminA: Record<string, string>;
let adminB: Record<string, string>;
let readerA: Record<string, string>;
let readerB: Record<string, string>;
let platformAdminUser: FixtureUser;
let platformAdmin: Record<string, string>;
let idA: string;
let versionA: number;

const as = (auth: Record<string, string>) => ({ ...auth, 'X-Forwarded-For': uniqueIp() });
const generation = async (organizationId: bigint): Promise<bigint | null> =>
  (
    await ctx.prisma.threatIntelGeneration.findUnique({
      where: { scopeKey: `org:${organizationId}` },
      select: { generation: true },
    })
  )?.generation ?? null;

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  orgA = await fx.createOrganization({ slugPrefix: 'ti-iso' });
  orgB = await fx.createOrganization({ slugPrefix: 'ti-iso' });
  const purge = ctx.get(ThreatIntelTenantDataRepository);
  fx.registerCleanup(async () => {
    for (const org of [orgA, orgB]) {
      await purge.purgeOrganization(systemScope(org.id));
      await ctx.prisma.auditLog.deleteMany({ where: { organizationId: org.id } });
    }
    await ctx.prisma.auditLog.deleteMany({
      where: { actorId: platformAdminUser.publicId, organizationId: null },
    });
  });
  const a = await fx.createUser(orgA, { roles: ['security_analyst'], mfa: true });
  const b = await fx.createUser(orgB, { roles: ['security_analyst'], mfa: true });
  adminA = bearer((await loginWithMfa(ctx, fx, a)).accessToken);
  adminB = bearer((await loginWithMfa(ctx, fx, b)).accessToken);
  readerA = apiKeyHeader(await fx.createApiKey(orgA, ['threat_intel:read']));
  readerB = apiKeyHeader(await fx.createApiKey(orgB, ['threat_intel:read']));
  platformAdminUser = await fx.createPlatformUser(['platform_admin']);
  platformAdmin = bearer((await loginWithMfa(ctx, fx, platformAdminUser)).accessToken);

  const created = await ctx.http
    .post(`${BASE}/indicators`)
    .set(as(adminA))
    .set(idem())
    .send({ type: 'domain', value: valueA, severity: 'critical', reason: 'tenant A only' })
    .expect(201);
  idA = created.body.id as string;
  versionA = created.body.version as number;
  await ctx.http
    .post(`${BASE}/indicators/bulk`)
    .set(as(adminA))
    .set(idem())
    .send({ entries: [{ type: 'ip', value: '198.51.100.201', severity: 'high' }] })
    .expect(200);
  // The lists read the replica: wait until A's two rows are visible there.
  const deadline = Date.now() + POLL.timeout;
  while (Date.now() < deadline) {
    const seen = (await ctx.http.get(`${BASE}/indicators`).set(as(readerA))).body.data?.length;
    if (seen === 2) break;
    await new Promise((resolve) => setTimeout(resolve, POLL.interval));
  }
});

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
});

describe('tenant threat indicators never cross organizations (TI-I3)', () => {
  it('B lists, gets and summarizes none of A’s indicators', async () => {
    const list = await ctx.http.get(`${BASE}/indicators`).set(as(readerB)).expect(200);
    expect(list.body.data).toEqual([]);
    const byValue = await ctx.http
      .get(`${BASE}/indicators?type=domain&value=${encodeURIComponent(valueA)}`)
      .set(as(readerB));
    expect(byValue.body.data).toEqual([]);
    const get = await ctx.http.get(`${BASE}/indicators/${idA}`).set(as(readerB));
    expect([get.status, get.body.code]).toEqual([404, 'threat_indicator_not_found']);
    const summary = await ctx.http.get(`${BASE}/summary`).set(as(readerB)).expect(200);
    expect(summary.body).toMatchObject({ total: 0, byType: { domain: 0, ip: 0, url: 0, cidr: 0 } });
    // A sees its own (the same route, the same id).
    expect((await ctx.http.get(`${BASE}/indicators/${idA}`).set(as(readerA))).body.value).toBe(
      valueA,
    );
  });

  it('B cannot update or delete A’s indicator (404; row and A’s generation unchanged)', async () => {
    const generationA = await generation(orgA.id);
    const patch = await ctx.http
      .patch(`${BASE}/indicators/${idA}`)
      .set(as(adminB))
      .set(idem())
      .send({ version: versionA, severity: 'low' });
    expect([patch.status, patch.body.code]).toEqual([404, 'threat_indicator_not_found']);
    const del = await ctx.http.delete(`${BASE}/indicators/${idA}`).set(as(adminB)).set(idem());
    expect([del.status, del.body.code]).toEqual([404, 'threat_indicator_not_found']);
    expect(
      await ctx.prisma.threatIndicator.findUniqueOrThrow({ where: { id: BigInt(idA) } }),
    ).toMatchObject({
      organizationId: orgA.id,
      severity: 'critical',
    });
    expect(await generation(orgA.id)).toBe(generationA);
    // B adding the same value creates B's own row and bumps only B's generation.
    const own = await ctx.http
      .post(`${BASE}/indicators`)
      .set(as(adminB))
      .set(idem())
      .send({ type: 'domain', value: valueA, severity: 'low' })
      .expect(201);
    expect(own.body.id).not.toBe(idA);
    expect(await generation(orgB.id)).toBe(1n);
    expect(await generation(orgA.id)).toBe(generationA);
    await ctx.http
      .delete(`${BASE}/indicators/${own.body.id}`)
      .set(as(adminB))
      .set(idem())
      .expect(204);
  });

  it('a list cursor of A is refused for B', async () => {
    const page = await ctx.http.get(`${BASE}/indicators?limit=1`).set(as(readerA)).expect(200);
    expect(page.body.nextCursor).toEqual(expect.any(String));
    const res = await ctx.http
      .get(`${BASE}/indicators?limit=1&cursor=${encodeURIComponent(page.body.nextCursor)}`)
      .set(as(readerB));
    expect([res.status, res.body.code]).toEqual([400, 'cursor_invalid']);
  });

  it('B’s lookup never shows A’s indicators (domain, subdomain, covering network)', async () => {
    for (const [type, value] of [
      ['domain', valueA],
      ['domain', `mail.${valueA}`],
      ['ip', '198.51.100.201'],
    ] as const) {
      const b = await ctx.http
        .get(`${BASE}/lookup?${new URLSearchParams({ type, value }).toString()}`)
        .set(as(readerB))
        .expect(200);
      expect(b.body, `${type} ${value}`).toMatchObject({ known: false, matches: [], gate: null });
      const a = await ctx.http
        .get(`${BASE}/lookup?${new URLSearchParams({ type, value }).toString()}`)
        .set(as(readerA))
        .expect(200);
      expect(a.body, `${type} ${value}`).toMatchObject({
        known: true,
        gate: 'malicious',
        matches: [{ source: 'tenant_indicator', scope: 'tenant' }],
      });
    }
    // Each lookup is audited for the caller's own organization only.
    const audits = await ctx.prisma.auditLog.findMany({
      where: { organizationId: orgB.id, action: 'threat_intel.looked_up' },
    });
    expect(audits.length).toBeGreaterThanOrEqual(3);
    expect(JSON.stringify(audits.map((x) => x.metadata))).not.toContain(valueA);
  });

  it('platform routes never return tenant rows (TI-I7)', async () => {
    const list = await ctx.http
      .get(`/api/v1/platform/threat-indicators?type=domain&value=${encodeURIComponent(valueA)}`)
      .set(as(platformAdmin))
      .expect(200);
    expect(list.body.data).toEqual([]);
    const get = await ctx.http
      .get(`/api/v1/platform/threat-indicators/${idA}`)
      .set(as(platformAdmin));
    expect(get.status).toBe(404);
    const search = await ctx.http
      .get(`/api/v1/platform/threat-intel/search?type=domain&value=${encodeURIComponent(valueA)}`)
      .set(as(platformAdmin))
      .expect(200);
    expect(search.body).toMatchObject({ rows: [], gate: null, sources: 0 });
    const ip = await ctx.http
      .get('/api/v1/platform/threat-intel/search?type=ip&value=198.51.100.201')
      .set(as(platformAdmin))
      .expect(200);
    expect(ip.body.rows).toEqual([]);
    expect(JSON.stringify([list.body, search.body])).not.toContain(valueA);
    expect(sha(valueA)).toMatch(/^[0-9a-f]{64}$/);
  });
});
