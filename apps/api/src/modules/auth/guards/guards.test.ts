import { randomBytes, randomUUID } from 'node:crypto';
import {
  type ExecutionContext,
  ForbiddenException,
  Logger,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { MetricsService } from '@email-gateway/common';
import { getContext, runWithContext } from '@email-gateway/logger';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AllowDuringMfaEnrollment,
  AuthenticatedOnly,
  Public,
  RequireAnyPermission,
  RequireMfa,
  RequirePermissions,
  UserOnly,
} from '../../../auth-contracts/decorators';
import type {
  ApiKeyPrincipal,
  OverrideContext,
  Principal,
} from '../../../auth-contracts/principal';
import type { AuthenticatedRequest } from '../../../auth-contracts/request';
import { AccessTokenPrincipalResolver } from '../services/access-token-principal-resolver.service';
import type { ApiKeyAuthenticatorService } from '../services/api-key-authenticator.service';
import type { OverrideRequestAuditor } from '../services/override-request-auditor.service';
import type { PlatformOverrideService } from '../services/platform-override.service';
import type { PrincipalSnapshot } from '../services/principal-cache.service';
import type { PrincipalLoaderService } from '../services/principal-loader.service';
import type { SessionService } from '../services/session.service';
import { TokenService } from '../services/token.service';
import { AuthGuard } from './auth.guard';
import { PermissionsGuard } from './permissions.guard';

class Routes {
  @Public()
  open(): void {}

  unannotated(): void {}

  @RequirePermissions('user:read', 'user:manage')
  all(): void {}

  @RequireAnyPermission('organization:read', 'platform:organizations')
  any(): void {}

  @AuthenticatedOnly()
  @UserOnly()
  userOnly(): void {}

  @AuthenticatedOnly()
  @RequireMfa()
  stepUp(): void {}

  @AuthenticatedOnly()
  @AllowDuringMfaEnrollment()
  enrollment(): void {}
}

function contextFor(handler: () => void, req: Partial<AuthenticatedRequest>): ExecutionContext {
  const res = { once: vi.fn() };
  return {
    getType: () => 'http',
    getHandler: () => handler,
    getClass: () => Routes,
    switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }),
  } as unknown as ExecutionContext;
}

const ids = {
  user: randomUUID(),
  org: randomUUID(),
  platform: randomUUID(),
  target: randomUUID(),
};

function snapshot(overrides: Partial<PrincipalSnapshot> = {}): PrincipalSnapshot {
  return {
    orgVersion: 0,
    userVersion: '',
    user: { id: '10', publicId: ids.user, status: 'active', deleted: false, mfaEnabled: true },
    org: {
      id: '2',
      publicId: ids.org,
      kind: 'customer',
      status: 'active',
      deleted: false,
      mfaRequired: false,
    },
    permissions: ['user:read', 'organization:read'],
    ...overrides,
  };
}

describe('AuthGuard', () => {
  let tokens: TokenService;
  let snap: PrincipalSnapshot | null;
  let revoked: Set<string>;
  let live: boolean;
  let override: OverrideContext | null;
  let apiKeyPrincipal: ApiKeyPrincipal | null;
  let failing: boolean;
  let attach: ReturnType<typeof vi.fn>;
  let guard: AuthGuard;
  let metrics: MetricsService;

  beforeEach(() => {
    tokens = new TokenService({
      AUTH_JWT_SECRET: randomBytes(32).toString('hex'),
      AUTH_JWT_ISSUER: 'iss',
      AUTH_JWT_AUDIENCE: 'aud',
      AUTH_ACCESS_TOKEN_TTL_SECONDS: 600,
    });
    snap = snapshot();
    revoked = new Set();
    live = true;
    override = null;
    apiKeyPrincipal = null;
    failing = false;
    attach = vi.fn();
    const fail = () => {
      if (failing) throw new Error('redis down');
    };
    metrics = new MetricsService({ service: 'api-test' });
    guard = new AuthGuard(
      new Reflector(),
      new AccessTokenPrincipalResolver(
        tokens,
        {
          isRevoked: (sid: string) => Promise.resolve().then(() => (fail(), revoked.has(sid))),
          isLive: () => Promise.resolve(live),
        } as unknown as SessionService,
        {
          load: () => Promise.resolve().then(() => (fail(), snap)),
        } as unknown as PrincipalLoaderService,
        { resolve: () => Promise.resolve(override) } as unknown as PlatformOverrideService,
      ),
      {
        authenticate: () => Promise.resolve(apiKeyPrincipal),
      } as unknown as ApiKeyAuthenticatorService,
      { attach } as unknown as OverrideRequestAuditor,
      metrics,
    );
    vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => vi.restoreAllMocks());

  const access = async (
    extra: { amr?: Array<'pwd' | 'otp'>; overrideId?: string; org?: string } = {},
  ) =>
    (
      await tokens.issue({
        userPublicId: ids.user,
        organizationPublicId: extra.org ?? snap?.org.publicId ?? ids.org,
        sessionId: 'b5f2c4a8-1111-4222-8333-444455556666',
        amr: extra.amr ?? ['pwd'],
        ...(extra.overrideId && { overrideId: extra.overrideId }),
      })
    ).token;

  const run = async (headers: Record<string, string>, handler = Routes.prototype.all) => {
    const req = { headers } as unknown as AuthenticatedRequest;
    await guard.canActivate(contextFor(handler, req));
    return req;
  };

  it('lets public routes through without credentials', async () => {
    await expect(
      guard.canActivate(contextFor(Routes.prototype.open, { headers: {} })),
    ).resolves.toBe(true);
  });

  it('requires exactly one well-formed credential', async () => {
    await expect(run({})).rejects.toThrow(UnauthorizedException);
    await expect(run({ authorization: 'Basic abc' })).rejects.toThrow(UnauthorizedException);
    await expect(run({ authorization: 'Bearer not-a-jwt' })).rejects.toThrow(UnauthorizedException);
    await expect(
      run({ authorization: `Bearer ${await access()}`, 'x-api-key': 'egk_x' }),
    ).rejects.toThrow(UnauthorizedException);
  });

  it('attaches the user principal, the member scope and the log tenant', async () => {
    await runWithContext({ correlationId: 'corr-guard-test' }, async () => {
      const req = await run({ authorization: `Bearer ${await access({ amr: ['pwd', 'otp'] })}` });
      expect(req.principal).toMatchObject({
        kind: 'user',
        userId: 10n,
        organizationId: 2n,
        mfaAuthenticated: true,
        mfaEnrollmentRequired: false,
      });
      expect(req.tenantScope).toMatchObject({ organizationId: 2n, via: 'member' });
      expect(getContext()?.tenantId).toBe('2');
    });
    expect(attach).not.toHaveBeenCalled();
  });

  it('rejects deny-listed sessions, org mismatches and inactive users or organizations', async () => {
    const token = await access();
    revoked.add('b5f2c4a8-1111-4222-8333-444455556666');
    await expect(run({ authorization: `Bearer ${token}` })).rejects.toThrow(UnauthorizedException);
    revoked.clear();
    await expect(
      run({ authorization: `Bearer ${await access({ org: randomUUID() })}` }),
    ).rejects.toThrow(UnauthorizedException);
    snap = snapshot({ user: { ...snapshot().user, status: 'disabled' } });
    await expect(run({ authorization: `Bearer ${token}` })).rejects.toThrow(UnauthorizedException);
    snap = snapshot({ org: { ...snapshot().org, status: 'suspended' } });
    await expect(run({ authorization: `Bearer ${token}` })).rejects.toThrow(UnauthorizedException);
    snap = null;
    await expect(run({ authorization: `Bearer ${token}` })).rejects.toThrow(UnauthorizedException);
  });

  it('derives the enrollment restriction from the current organization policy', async () => {
    snap = snapshot({
      user: { ...snapshot().user, mfaEnabled: false },
      org: { ...snapshot().org, mfaRequired: true },
    });
    const req = await run({ authorization: `Bearer ${await access()}` });
    expect(req.principal).toMatchObject({ mfaEnrollmentRequired: true });
  });

  describe('platform override', () => {
    const overrideId = randomUUID();
    beforeEach(() => {
      snap = snapshot({
        org: { ...snapshot().org, publicId: ids.platform, kind: 'platform' },
        permissions: [
          'platform:tenant_override',
          'platform:organizations',
          'user:read',
          'audit:read',
        ],
      });
      override = {
        id: overrideId,
        reason: 'Customer ticket 4711',
        targetOrganizationId: 42n,
        targetOrganizationPublicId: ids.target,
        expiresAt: new Date(Date.now() + 600_000),
      };
    });

    it('scopes to the target, intersects permissions with tenant permissions and audits', async () => {
      const req = await run({
        authorization: `Bearer ${await access({ amr: ['pwd', 'otp'], overrideId })}`,
      });
      const principal = req.principal as Principal & { kind: 'user' };
      expect([...principal.permissions].sort()).toEqual(['audit:read', 'user:read']);
      expect(principal.override?.id).toBe(overrideId);
      expect(req.tenantScope).toMatchObject({ organizationId: 42n, via: 'platform_override' });
      expect(attach).toHaveBeenCalledTimes(1);
    });

    it('rejects ended overrides, non-MFA tokens, revoked sessions and lost permissions', async () => {
      const mfaToken = await access({ amr: ['pwd', 'otp'], overrideId });
      override = null;
      await expect(run({ authorization: `Bearer ${mfaToken}` })).rejects.toThrow(
        UnauthorizedException,
      );
      override = {
        id: overrideId,
        reason: 'r',
        targetOrganizationId: 42n,
        targetOrganizationPublicId: ids.target,
        expiresAt: new Date(Date.now() + 1000),
      };
      await expect(
        run({ authorization: `Bearer ${await access({ overrideId })}` }),
      ).rejects.toThrow(UnauthorizedException);
      live = false;
      await expect(run({ authorization: `Bearer ${mfaToken}` })).rejects.toThrow(
        UnauthorizedException,
      );
      live = true;
      snap = snapshot({ org: snap!.org, permissions: ['user:read'] });
      await expect(run({ authorization: `Bearer ${mfaToken}` })).rejects.toThrow(
        UnauthorizedException,
      );
    });
  });

  it('authenticates API keys through the API-key path', async () => {
    apiKeyPrincipal = {
      kind: 'api_key',
      apiKeyId: 5n,
      apiKeyPublicId: randomUUID(),
      organizationId: 7n,
      organizationPublicId: randomUUID(),
      permissions: new Set(['user:read']),
    };
    const req = await run({ 'x-api-key': 'egk_anything' });
    expect(req.tenantScope).toMatchObject({ organizationId: 7n, via: 'api_key' });
    apiKeyPrincipal = null;
    await expect(run({ 'x-api-key': 'egk_anything' })).rejects.toThrow(UnauthorizedException);
  });

  describe('assistant report job tokens (step AI-6 D5, I26)', () => {
    const jobId = '0193d000-0000-7000-8000-00000000a0b1';
    const job = async (extra: { amr?: Array<'pwd' | 'otp'> } = {}, now?: Date) =>
      (
        await tokens.issueAssistantJobAccess(
          {
            userPublicId: ids.user,
            organizationPublicId: ids.org,
            sessionId: 'b5f2c4a8-1111-4222-8333-444455556666',
            amr: extra.amr ?? ['pwd'],
            jobId,
          },
          now,
        )
      ).token;
    const request = async (
      token: string,
      method: string,
      path: string,
    ): Promise<AuthenticatedRequest> => {
      const req = {
        headers: { authorization: `Bearer ${token}` },
        method,
        baseUrl: '',
        route: { path },
      } as unknown as AuthenticatedRequest;
      await guard.canActivate(contextFor(Routes.prototype.all, req));
      return req;
    };
    const refusals = async () =>
      (await metrics.metrics())
        .split('\n')
        .find((line) => line.startsWith('api_assistant_job_token_refusals_total'));

    it('accepts GET on every report source route and marks the principal', async () => {
      const token = await job();
      for (const path of [
        '/api/v1/reports/traffic',
        '/api/v1/reports/threats',
        '/api/v1/reports/url-clicks',
        '/api/v1/reports/delivery',
        '/api/v1/reports/processing',
        '/api/v1/reports/top-domains',
        '/api/v1/quarantine/summary',
        '/api/v1/ato/overview',
        '/api/v1/ato/accounts',
      ]) {
        const req = await request(token, 'GET', path);
        expect(req.principal).toMatchObject({ kind: 'user', assistantJobId: jobId });
      }
    });

    it('refuses other methods and other GET routes with 401, counted and logged without the token', async () => {
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const token = await job();
      await expect(request(token, 'POST', '/api/v1/reports/traffic')).rejects.toThrow(
        UnauthorizedException,
      );
      await expect(request(token, 'GET', '/api/v1/users')).rejects.toThrow(UnauthorizedException);
      await expect(request(token, 'GET', '/api/v1/assistant/reports/:reportId')).rejects.toThrow(
        UnauthorizedException,
      );
      expect(await refusals()).toMatch(/ 3$/);
      expect(warn).toHaveBeenCalledWith({
        message: 'Assistant job token refused outside its routes',
        route: '/api/v1/users',
        jobId,
      });
      expect(JSON.stringify(warn.mock.calls)).not.toContain(token);
    });

    it('refuses a job token of a revoked or ended session and an expired one', async () => {
      const token = await job();
      revoked.add('b5f2c4a8-1111-4222-8333-444455556666');
      await expect(request(token, 'GET', '/api/v1/reports/traffic')).rejects.toThrow(
        UnauthorizedException,
      );
      revoked.clear();
      live = false;
      await expect(request(token, 'GET', '/api/v1/reports/traffic')).rejects.toThrow(
        UnauthorizedException,
      );
      live = true;
      const old = await job({}, new Date(Date.now() - 10 * 60_000));
      await expect(request(old, 'GET', '/api/v1/reports/traffic')).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('leaves ordinary access tokens unrestricted', async () => {
      const req = await request(await access(), 'POST', '/api/v1/users');
      expect(req.principal).not.toHaveProperty('assistantJobId');
    });
  });

  describe('assistant-originated requests (step AI-7a D2, I29, I30)', () => {
    const marker = { 'x-eg-assistant-loopback': '1' };
    const platformPermissions = [
      'platform:organizations',
      'platform:tenant_override',
      'platform:scan_training',
      'platform:scan_rescan',
      'platform:dead_letter_replay',
      'platform:operations',
      'platform:threat_intel_manage',
      'audit:read',
      'user:read',
    ];
    const refusals = async () =>
      (await metrics.metrics())
        .split('\n')
        .find((line) => line.startsWith('api_assistant_origin_refusals_total{'));

    beforeEach(() => {
      snap = snapshot({
        org: { ...snapshot().org, publicId: ids.platform, kind: 'platform' },
        permissions: platformPermissions,
      });
    });

    it('leaves a request without the marker unchanged', async () => {
      const req = await run({ authorization: `Bearer ${await access()}` });
      expect([...req.principal!.permissions].sort()).toEqual([...platformPermissions].sort());
      expect(req.principal).not.toHaveProperty('assistantOrigin');
    });

    it('removes exactly the five excluded permissions when the marker is present (any value)', async () => {
      for (const value of ['1', '', 'anything']) {
        const req = await run({
          authorization: `Bearer ${await access()}`,
          'x-eg-assistant-loopback': value,
        });
        expect([...req.principal!.permissions].sort()).toEqual([
          'audit:read',
          'platform:operations',
          'platform:threat_intel_manage',
          'user:read',
        ]);
        expect(req.principal).toMatchObject({ kind: 'user', assistantOrigin: true });
        expect(Object.isFrozen(req.principal)).toBe(true);
        expect(req.tenantScope).toMatchObject({ via: 'member' });
      }
    });

    it('narrows API-key principals that send the marker', async () => {
      apiKeyPrincipal = {
        kind: 'api_key',
        apiKeyId: 5n,
        apiKeyPublicId: randomUUID(),
        organizationId: 7n,
        organizationPublicId: randomUUID(),
        permissions: new Set(['user:read', 'platform:organizations']),
      };
      const req = await run({ 'x-api-key': 'egk_anything', ...marker });
      expect([...req.principal!.permissions]).toEqual(['user:read']);
      expect(req.principal).toMatchObject({ kind: 'api_key', assistantOrigin: true });
    });

    it('narrows report job tokens without the marker', async () => {
      const token = (
        await tokens.issueAssistantJobAccess({
          userPublicId: ids.user,
          organizationPublicId: ids.platform,
          sessionId: 'b5f2c4a8-1111-4222-8333-444455556666',
          amr: ['pwd'],
          jobId: '0193d000-0000-7000-8000-00000000a0b2',
        })
      ).token;
      const req = {
        headers: { authorization: `Bearer ${token}` },
        method: 'GET',
        baseUrl: '',
        route: { path: '/api/v1/reports/traffic' },
      } as unknown as AuthenticatedRequest;
      await guard.canActivate(contextFor(Routes.prototype.all, req));
      expect(req.principal).toMatchObject({ assistantOrigin: true });
      expect(req.principal!.permissions.has('platform:organizations')).toBe(false);
      expect(req.principal!.permissions.has('platform:operations')).toBe(true);
    });

    it('refuses the marker under a platform override with 403, counted, logged and audited', async () => {
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const overrideId = randomUUID();
      override = {
        id: overrideId,
        reason: 'Customer ticket 4711',
        targetOrganizationId: 42n,
        targetOrganizationPublicId: ids.target,
        expiresAt: new Date(Date.now() + 600_000),
      };
      const token = await access({ amr: ['pwd', 'otp'], overrideId });
      const req = {
        headers: { authorization: `Bearer ${token}`, ...marker },
        method: 'GET',
        baseUrl: '',
        route: { path: '/api/v1/organizations' },
      } as unknown as AuthenticatedRequest;
      const refusal = await guard
        .canActivate(contextFor(Routes.prototype.all, req))
        .catch((err: unknown) => err);
      expect(refusal).toBeInstanceOf(ForbiddenException);
      expect((refusal as ForbiddenException).getResponse()).toMatchObject({
        code: 'assistant_own_organization_only',
      });
      expect(await refusals()).toMatch(
        /^api_assistant_origin_refusals_total{reason="override".* 1$/,
      );
      expect(warn).toHaveBeenCalledWith({
        message: 'Assistant-originated request refused under a platform override',
        route: '/api/v1/organizations',
      });
      expect(JSON.stringify(warn.mock.calls)).not.toContain(token);
      expect(attach).toHaveBeenCalledTimes(1);
      expect(req.tenantScope).toBeUndefined();
      // Without the marker the same override request is the portal's and passes.
      const portal = await run({ authorization: `Bearer ${token}` });
      expect(portal.tenantScope).toMatchObject({ via: 'platform_override' });
      expect(portal.principal).not.toHaveProperty('assistantOrigin');
    });
  });

  it('fails closed with 503 when the key-value store is unavailable', async () => {
    const token = await access();
    failing = true;
    await expect(run({ authorization: `Bearer ${token}` })).rejects.toThrow(
      ServiceUnavailableException,
    );
  });
});

describe('PermissionsGuard', () => {
  const guard = new PermissionsGuard(new Reflector());
  const user = (overrides: Partial<Principal & { kind: 'user' }> = {}): Principal => ({
    kind: 'user',
    userId: 1n,
    userPublicId: ids.user,
    organizationId: 2n,
    organizationPublicId: ids.org,
    organizationKind: 'customer',
    sessionId: randomUUID(),
    mfaAuthenticated: false,
    mfaEnrollmentRequired: false,
    permissions: new Set(['user:read', 'organization:read']),
    ...overrides,
  });
  const apiKey: Principal = {
    kind: 'api_key',
    apiKeyId: 1n,
    apiKeyPublicId: randomUUID(),
    organizationId: 2n,
    organizationPublicId: ids.org,
    permissions: new Set(['user:read', 'user:manage']),
  };
  const check = (handler: () => void, principal?: Principal) =>
    guard.canActivate(contextFor(handler, { principal } as Partial<AuthenticatedRequest>));

  beforeEach(() => {
    vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => vi.restoreAllMocks());

  it('passes public routes', () => {
    expect(check(Routes.prototype.open)).toBe(true);
  });

  it('denies and logs a route without a requirement (fail closed)', () => {
    expect(() => check(Routes.prototype.unannotated, user())).toThrow(ForbiddenException);
    expect(Logger.prototype.error).toHaveBeenCalledWith(
      expect.objectContaining({ handler: 'unannotated' }),
    );
  });

  it('checks all / any permission requirements', () => {
    expect(() => check(Routes.prototype.all, user())).toThrow(ForbiddenException);
    expect(check(Routes.prototype.all, apiKey)).toBe(true);
    expect(check(Routes.prototype.any, user())).toBe(true);
    expect(() => check(Routes.prototype.any, apiKey)).toThrow(ForbiddenException);
  });

  it('refuses API keys on user-only routes', () => {
    expect(check(Routes.prototype.userOnly, user())).toBe(true);
    expect(() => check(Routes.prototype.userOnly, apiKey)).toThrow(
      'This operation requires a user',
    );
  });

  it('requires an MFA session for step-up routes', () => {
    expect(() => check(Routes.prototype.stepUp, user())).toThrow('MFA required');
    expect(() => check(Routes.prototype.stepUp, apiKey)).toThrow('MFA required');
    expect(check(Routes.prototype.stepUp, user({ mfaAuthenticated: true }))).toBe(true);
  });

  it('restricts principals that must enroll in MFA to enrollment routes', () => {
    const enrolling = user({ mfaEnrollmentRequired: true });
    expect(check(Routes.prototype.enrollment, enrolling)).toBe(true);
    expect(() => check(Routes.prototype.any, enrolling)).toThrow('MFA enrollment required');
  });

  it('401 when no principal was attached', () => {
    expect(() => check(Routes.prototype.any)).toThrow(UnauthorizedException);
  });
});
