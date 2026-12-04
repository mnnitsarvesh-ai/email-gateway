/**
 * Tenant isolation of the step ATP-7 protected brands and trusted relationships against the real
 * writer and replica (docs/plan/steps/46-atp-bec-impersonation-ato.md G11, §6; ADR-0118):
 * organization A's users and API keys calling every route with organization B's brand or
 * relationship id get 404 (like an unknown id) and nothing of B changes; A's lists never show
 * B's rows; a relationship cannot name a recipient on B's domain; Email Details resolves tenant
 * brand names inside the caller's organization only (a stored evidence id of B's brand never
 * reveals B's brand name) and shows the account-risk snapshot of the round.
 */
// @covers get /api/v1/bec/protected-brands
// @covers post /api/v1/bec/protected-brands
// @covers get /api/v1/bec/protected-brands/:id
// @covers patch /api/v1/bec/protected-brands/:id
// @covers delete /api/v1/bec/protected-brands/:id
// @covers get /api/v1/bec/trusted-relationships
// @covers get /api/v1/bec/trusted-relationships/:id
// @covers patch /api/v1/bec/trusted-relationships/:id
// @covers delete /api/v1/bec/trusted-relationships/:id
// @covers post /api/v1/bec/trusted-relationships
import { randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { BecTenantDataRepository } from '../src/modules/tenant-data/bec-tenant-data.repository';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { apiKeyHeader, bearer, loginWithMfa, uniqueIp } from './support/http';
import { waitFor } from './support/insights';
import {
  deleteLifecycleFixtures,
  insertLifecycleMessage,
  type LifecycleMessage,
} from './support/lifecycle';

const POLL = { timeout: 15_000, interval: 200 };
const run = randomBytes(4).toString('hex');
const BRANDS = '/api/v1/bec/protected-brands';
const RELATIONSHIPS = '/api/v1/bec/trusted-relationships';

let ctx: IntegrationApp;
let fx: Fixtures;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let adminA: Record<string, string>;
let keyA: Record<string, string>;
let adminB: Record<string, string>;
let brandA: string;
let brandB: string;
let relationshipB: string;

const headers = (auth: Record<string, string>) => ({ ...auth, 'X-Forwarded-For': uniqueIp() });
const B_BRAND_NAME = `Bravo Secret ${run}`;

async function purge(orgIds: bigint[]): Promise<void> {
  const repo = ctx.get(BecTenantDataRepository);
  for (const id of orgIds) await repo.purgeOrganization(systemScope(id));
  const where = { organizationId: { in: orgIds } };
  await ctx.prisma.scanEngineResult.deleteMany({ where });
  await ctx.prisma.emailScan.deleteMany({ where });
}

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  orgA = await fx.createOrganization();
  orgB = await fx.createOrganization();
  fx.registerCleanup(() => deleteLifecycleFixtures(ctx, [orgA.id, orgB.id]));
  fx.registerCleanup(() => purge([orgA.id, orgB.id]));
  const tokenOf = async (org: FixtureOrganization) =>
    bearer(
      (
        await loginWithMfa(
          ctx,
          fx,
          await fx.createUser(org, { roles: ['organization_admin'], mfa: true }),
        )
      ).accessToken,
    );
  adminA = await tokenOf(orgA);
  adminB = await tokenOf(orgB);
  keyA = apiKeyHeader(await fx.createApiKey(orgA, ['bec:read', 'bec:manage', 'message:read']));
  await ctx.prisma.domain.create({
    data: { organizationId: orgA.id, name: `alpha-${run}.example`, status: 'active' },
  });
  await ctx.prisma.domain.create({
    data: { organizationId: orgB.id, name: `bravo-${run}.example`, status: 'active' },
  });
  brandA = (
    await ctx.http
      .post(BRANDS)
      .set(headers(adminA))
      .send({ name: `Alpha Brand ${run}` })
      .expect(201)
  ).body.id as string;
  brandB = (
    await ctx.http
      .post(BRANDS)
      .set(headers(adminB))
      .send({ name: B_BRAND_NAME, domains: [`bravo-pay-${run}.example`] })
      .expect(201)
  ).body.id as string;
  relationshipB = (
    await ctx.http
      .post(RELATIONSHIPS)
      .set(headers(adminB))
      .send({
        senderKind: 'domain',
        senderValue: 'partner.example',
        recipientAddress: `finance@bravo-${run}.example`,
        reason: 'B partner',
        expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
      })
      .expect(201)
  ).body.id as string;
  // B's rows are visible to B on the replica (so A's 404 is not replica lag).
  await waitFor(
    async () => (await ctx.http.get(`${BRANDS}/${brandB}`).set(headers(adminB))).status,
    200,
  );
  await waitFor(
    async () =>
      (await ctx.http.get(`${RELATIONSHIPS}/${relationshipB}`).set(headers(adminB))).status,
    200,
  );
}, 180_000);

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
}, 180_000);

const snapshotB = async () =>
  JSON.stringify(
    {
      brands: await ctx.prisma.tenantProtectedBrand.findMany({
        where: { organizationId: orgB.id },
        orderBy: { id: 'asc' },
      }),
      relationships: await ctx.prisma.becTrustedRelationship.findMany({
        where: { organizationId: orgB.id },
        orderBy: { id: 'asc' },
      }),
    },
    (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v),
  );

describe('organization A never reaches organization B’s brands and relationships', () => {
  it('every route with B’s ids answers 404 like an unknown id; nothing of B changes', async () => {
    const before = await snapshotB();
    for (const auth of [adminA, keyA]) {
      for (const [base, id, code, patch] of [
        [BRANDS, brandB, 'bec_protected_brand_not_found', { version: 1, enabled: false }],
        [RELATIONSHIPS, relationshipB, 'bec_trusted_relationship_not_found', { version: 1 }],
      ] as const) {
        const get = await ctx.http.get(`${base}/${id}`).set(headers(auth)).expect(404);
        expect(get.body.code).toBe(code);
        const unknown = await ctx.http.get(`${base}/${randomUUID()}`).set(headers(auth));
        expect(unknown.status).toBe(404);
        expect(unknown.body.code).toBe(code);
        await ctx.http.patch(`${base}/${id}`).set(headers(auth)).send(patch).expect(404);
        await ctx.http.delete(`${base}/${id}`).set(headers(auth)).expect(404);
        await ctx.http.delete(`${base}/${id}?version=1`).set(headers(auth)).expect(404);
      }
    }
    expect(await snapshotB()).toBe(before);
  });

  it('A’s lists never include B’s rows; a relationship cannot target B’s domain', async () => {
    for (const auth of [adminA, keyA]) {
      const brands = await ctx.http.get(`${BRANDS}?limit=100`).set(headers(auth)).expect(200);
      const ids = (brands.body.data as { id: string }[]).map((b) => b.id);
      expect(ids).not.toContain(brandB);
      expect(JSON.stringify(brands.body)).not.toContain(B_BRAND_NAME);
      const rels = await ctx.http.get(`${RELATIONSHIPS}?limit=100`).set(headers(auth)).expect(200);
      expect((rels.body.data as { id: string }[]).map((r) => r.id)).not.toContain(relationshipB);
    }
    await expect
      .poll(
        async () =>
          (
            (await ctx.http.get(`${BRANDS}?limit=100`).set(headers(adminA))).body.data as {
              id: string;
            }[]
          ).map((b) => b.id),
        POLL,
      )
      .toContain(brandA);
    const res = await ctx.http
      .post(RELATIONSHIPS)
      .set(headers(adminA))
      .send({
        senderKind: 'domain',
        senderValue: 'partner.example',
        recipientAddress: `finance@bravo-${run}.example`,
        reason: 'x',
        expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      })
      .expect(422);
    expect(res.body.code).toBe('recipient_not_tenant');
    // The same normalized name may exist in both organizations (unique per organization only).
    await ctx.http.post(BRANDS).set(headers(adminA)).send({ name: B_BRAND_NAME }).expect(201);
  });
});

describe('Email Details brand evidence (G11)', () => {
  let message: LifecycleMessage;

  beforeAll(async () => {
    message = await insertLifecycleMessage(ctx, orgA, { state: 'scanned' });
    const base = {
      receivedAt: message.receivedAt,
      messageId: message.id,
      organizationId: orgA.id,
    };
    const startedAt = new Date(message.receivedAt.getTime() + 1_000);
    const scan = await ctx.prisma.emailScan.create({
      data: {
        ...base,
        scanKind: 'initial',
        status: 'completed',
        lifecycleRound: 0,
        scanVerdict: 'suspicious',
        requiredEngines: ['bec'],
        reasonCodes: ['bec.display_name.brand_mismatch'],
        startedAt,
        completedAt: startedAt,
        deadlineAt: new Date(startedAt.getTime() + 1_800_000),
      },
      select: { id: true },
    });
    await ctx.prisma.scanEngineResult.create({
      data: {
        ...base,
        scanId: scan.id,
        engine: 'bec',
        engineVersion: 'bec/1',
        outcome: 'suspicious',
        score: 60,
        requiredScore: 40,
        durationMs: 10,
        attempt: 1,
        isFinal: true,
        reasonCodes: ['bec.display_name.brand_mismatch'],
        settingsVersion: 'bec-map/3;p=0123456789ab;t=none',
        evidence: { signals: [], thresholds: { suspicious: 40, malicious: 80 } },
        completedAt: startedAt,
      },
    });
    const d2 = (id: string) => ({
      header: 'From',
      displayName: 'Brand Support',
      domain: 'mailer.example',
      brand: { source: 'tenant', id },
    });
    await ctx.prisma.becScanResult.create({
      data: {
        ...base,
        scanId: scan.id,
        lifecycleRound: 0,
        engineVersion: 'bec/1',
        rulesVersion: 'bec-map/3',
        settingsVersion: 'bec-map/3;p=0123456789ab;t=none',
        lexiconVersion: '2876a3ab',
        textVersion: 'bec-text/1',
        deterministicScore: 60,
        score: 60,
        deterministicVerdict: 'suspicious',
        verdict: 'suspicious',
        inputs: { auth: 'available', url: 'available', text: 'complete', history: 'disabled' },
        // A's brand, and (a forged/foreign id) B's brand: only A's resolves to a name.
        rules: [
          {
            id: 'D2',
            code: 'bec.display_name.brand_mismatch',
            category: 'identity',
            severity: 'high',
            weight: 30,
            suppressed: null,
            evidence: [d2(brandA), d2(brandB)],
          },
        ],
        features: {},
        identity: {},
        ai: [],
        aiShadow: [],
        accountRisk: {
          version: 'bec-account-risk/1',
          accountKnown: true,
          riskScore: 70,
          riskLevel: 'high',
          incidentActive: false,
        },
        durationMs: 10,
      },
    });
  }, 60_000);

  it('resolves A’s brand name, never B’s; shows the account-risk snapshot', async () => {
    const path = `/api/v1/messages/${message.publicId}/scans`;
    type Bec = {
      brands: { source: string; id: string; name: string | null; policyKey: string | null }[];
      accountRisk: { riskLevel: string } | null;
    };
    let bec: Bec | undefined;
    await expect
      .poll(async () => {
        const res = await ctx.http.get(path).set(headers(keyA));
        bec = (res.body.data?.[0]?.engines as { engine: string; bec?: Bec }[] | undefined)?.find(
          (e) => e.engine === 'bec',
        )?.bec;
        return bec?.brands.length;
      }, POLL)
      .toBe(2);
    expect(bec!.brands).toEqual([
      {
        source: 'tenant',
        id: brandA,
        name: `Alpha Brand ${run}`,
        policyKey: `tenant.${brandA.replace(/-/g, '')}`,
      },
      {
        source: 'tenant',
        id: brandB,
        name: null,
        policyKey: `tenant.${brandB.replace(/-/g, '')}`,
      },
    ]);
    expect(bec!.accountRisk).toMatchObject({ riskLevel: 'high' });
    const res = await ctx.http.get(path).set(headers(keyA)).expect(200);
    expect(JSON.stringify(res.body)).not.toContain(B_BRAND_NAME);
    // B never sees A's message.
    await ctx.http.get(path).set(headers(adminB)).expect(404);
  });
});
