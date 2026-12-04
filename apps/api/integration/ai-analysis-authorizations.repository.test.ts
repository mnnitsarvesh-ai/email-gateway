/**
 * Step ATP-8 A4, §3 (docs/plan/steps/47-atp-ai-assisted-analysis.md) against the real MySQL
 * writer: `ai_feature_authorizations` holds one active row per organization and feature (the
 * generated `active_marker` with its unique key refuses a second one, `409
 * ai_authorization_exists`), keeps history rows after a revoke (compare-and-set on the status),
 * lets a new grant follow a revoke, and filters every read and write by the scope's organization.
 * Synthetic organizations and users, removed afterwards. The route-level suites are WP2's.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { TransactionRunner } from '../src/database/transaction-runner';
import {
  AiAuthorizationsRepository,
  type AuthorizationCreate,
} from '../src/modules/ai-analysis/repositories/ai-authorizations.repository';
import { createIntegrationApp, type IntegrationApp } from './support/app';
import {
  createFixtures,
  type FixtureOrganization,
  type Fixtures,
  type FixtureUser,
} from './support/fixtures';

let ctx: IntegrationApp;
let fx: Fixtures;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let userA: FixtureUser;
let userB: FixtureUser;
let repo: AiAuthorizationsRepository;
let runner: TransactionRunner;

const grant = (userId: bigint, over: Partial<AuthorizationCreate> = {}): AuthorizationCreate => ({
  feature: 'message_analysis',
  basis: 'contract',
  reference: 'DPA-IT-1',
  provider: 'anthropic',
  region: 'eu-west-1',
  dataCategories: ['security_facts', 'message_metadata'],
  providerRetention: 'zero_retention',
  grantedByUserId: userId,
  grantedAt: new Date(),
  reviewDueAt: new Date(Date.now() + 30 * 86_400_000),
  ...over,
});

beforeAll(async () => {
  ctx = await createIntegrationApp();
  fx = createFixtures(ctx);
  orgA = await fx.createOrganization();
  orgB = await fx.createOrganization();
  userA = await fx.createUser(orgA, { roles: ['organization_admin'] });
  userB = await fx.createUser(orgB, { roles: ['organization_admin'] });
  repo = ctx.get(AiAuthorizationsRepository);
  runner = ctx.get(TransactionRunner);
}, 120_000);

afterAll(async () => {
  await fx?.cleanup();
  await ctx?.close();
}, 120_000);

describe('ai_feature_authorizations (A4)', () => {
  it('allows one active row per organization and feature; history survives a revoke', async () => {
    const scopeA = systemScope(orgA.id);
    const first = await runner.run((tx) => repo.create(scopeA, grant(userA.id), tx));
    expect(first).toMatchObject({
      status: 'active',
      feature: 'message_analysis',
      dataCategories: ['security_facts', 'message_metadata'],
      grantedByPublicId: userA.publicId,
      attested: true,
    });
    const stored = await ctx.prisma.aiFeatureAuthorization.findUniqueOrThrow({
      where: { publicId: first.publicId },
      select: { activeMarker: true },
    });
    expect(stored.activeMarker).toBe(1);

    await expect(
      runner.run((tx) => repo.create(scopeA, grant(userA.id), tx)),
    ).rejects.toMatchObject({ code: 'ai_authorization_exists' });
    // Another feature of the same organization is independent.
    const incident = await runner.run((tx) =>
      repo.create(scopeA, grant(userA.id, { feature: 'incident_analysis' }), tx),
    );
    expect((await repo.active(scopeA)).map((r) => r.feature).sort()).toEqual([
      'incident_analysis',
      'message_analysis',
    ]);

    const revoked = await runner.run((tx) =>
      repo.revoke(scopeA, first.id, { byUserId: userA.id, at: new Date(), reason: 'ended' }, tx),
    );
    expect(revoked).toBe(true);
    // Compare-and-set: a second revoke changes nothing.
    expect(
      await runner.run((tx) =>
        repo.revoke(scopeA, first.id, { byUserId: userA.id, at: new Date(), reason: 'x' }, tx),
      ),
    ).toBe(false);
    const after = await repo.findByPublicId(scopeA, first.publicId);
    expect(after).toMatchObject({
      status: 'revoked',
      revokeReason: 'ended',
      revokedByPublicId: userA.publicId,
    });
    const marker = await ctx.prisma.aiFeatureAuthorization.findUniqueOrThrow({
      where: { publicId: first.publicId },
      select: { activeMarker: true },
    });
    expect(marker.activeMarker).toBeNull();

    // A new grant after the revoke; the revoked row stays in the history.
    const second = await runner.run((tx) =>
      repo.create(scopeA, grant(userA.id, { region: 'eu-central-1' }), tx),
    );
    expect((await repo.activeByFeature(scopeA, 'message_analysis'))?.publicId).toBe(
      second.publicId,
    );
    const history = await repo.history(scopeA);
    expect(history.map((r) => r.publicId)).toEqual(
      expect.arrayContaining([first.publicId, second.publicId, incident.publicId]),
    );
    expect(history).toHaveLength(3);
  });

  it('filters every read and write by the organization', async () => {
    const scopeA = systemScope(orgA.id);
    const scopeB = systemScope(orgB.id);
    const b = await runner.run((tx) => repo.create(scopeB, grant(userB.id), tx));
    // Organization A never sees, finds or revokes B's row.
    expect(await repo.findByPublicId(scopeA, b.publicId)).toBeNull();
    expect((await repo.history(scopeA)).map((r) => r.publicId)).not.toContain(b.publicId);
    expect((await repo.active(scopeA)).map((r) => r.publicId)).not.toContain(b.publicId);
    expect(
      await runner.run((tx) =>
        repo.revoke(scopeA, b.id, { byUserId: userA.id, at: new Date(), reason: 'x' }, tx),
      ),
    ).toBe(false);
    expect((await repo.findByPublicId(scopeB, b.publicId))?.status).toBe('active');
    // B's active message_analysis row coexists with A's (the unique key includes the org).
    expect((await repo.activeByFeature(scopeB, 'message_analysis'))?.publicId).toBe(b.publicId);
    expect((await repo.history(scopeB)).map((r) => r.publicId)).toEqual([b.publicId]);
  });
});
