import type { ExecutionContext } from '@nestjs/common';
import { GUARDS_METADATA, METHOD_METADATA, MODULE_METADATA } from '@nestjs/common/constants';
import { describe, expect, it } from 'vitest';
import { type AuthzRequirement, AUTHZ_KEY } from '../../auth-contracts/decorators';
import type { ApiKeyPrincipal, UserPrincipal } from '../../auth-contracts/principal';
import { CodedForbiddenException } from '../../http/coded-exception';
import { AssistantInsightsModule } from '../assistant-insights/assistant-insights.module';
import { AssistantOwnOrganizationGuard } from './assistant-own-organization.guard';
import { AssistantModule } from './assistant.module';
import {
  ASSISTANT_OWN_ORGANIZATION_ONLY,
  ASSISTANT_OWN_ORGANIZATION_ONLY_MESSAGE,
} from './assistant.errors';

type Controller = abstract new (...args: never[]) => unknown;

/** Every routed handler of the two modules, with its permission requirement. */
function routes(): Array<{ controller: Controller; handler: string; requirement: unknown }> {
  const controllers = [AssistantModule, AssistantInsightsModule].flatMap(
    (module) => (Reflect.getMetadata(MODULE_METADATA.CONTROLLERS, module) ?? []) as Controller[],
  );
  return controllers.flatMap((controller) =>
    Object.getOwnPropertyNames(controller.prototype)
      .filter((name) => name !== 'constructor')
      .map((handler) => ({
        controller,
        handler,
        fn: (controller.prototype as Record<string, unknown>)[handler] as object,
      }))
      .filter(({ fn }) => Reflect.getMetadata(METHOD_METADATA, fn) !== undefined)
      .map(({ controller: c, handler, fn }) => ({
        controller: c,
        handler,
        requirement: Reflect.getMetadata(AUTHZ_KEY, fn) as unknown,
      })),
  );
}

const needsUse = (requirement: unknown): boolean => {
  const r = requirement as AuthzRequirement | undefined;
  return r !== undefined && 'permissions' in r && r.permissions.includes('assistant:use');
};

const guarded = (controller: Controller): boolean =>
  ((Reflect.getMetadata(GUARDS_METADATA, controller) ?? []) as unknown[]).includes(
    AssistantOwnOrganizationGuard,
  );

const name = (c: Controller): string => (c as { name: string }).name;

describe('AssistantOwnOrganizationGuard (step AI-7a D1, I29)', () => {
  it('guards every assistant:use route of the assistant modules except the status', () => {
    const all = routes();
    const chat = all.filter((r) => needsUse(r.requirement));
    expect(chat.length).toBeGreaterThanOrEqual(19);
    const missing = chat
      .filter((r) => !(name(r.controller) === 'AssistantStatusController' && r.handler === 'get'))
      .filter((r) => !guarded(r.controller))
      .map((r) => `${name(r.controller)}.${r.handler}`);
    expect(missing).toEqual([]);
    // The status explains the refusal (`platform_override`) instead of refusing.
    expect(
      guarded(all.find((r) => name(r.controller) === 'AssistantStatusController')!.controller),
    ).toBe(false);
    // Administration routes keep working under an override (AI7A-1).
    const unguarded = [
      ...new Set(all.filter((r) => guarded(r.controller) === false).map((r) => name(r.controller))),
    ].sort();
    expect(unguarded).toEqual([
      'AssistantAdminAuditController',
      'AssistantAdminController',
      'AssistantProviderKeyController',
      'AssistantSettingsController',
      'AssistantStatusController',
      'AssistantUsageController',
    ]);
    // A guarded controller has only assistant:use routes.
    for (const r of all.filter((x) => guarded(x.controller))) {
      expect(needsUse(r.requirement), `${name(r.controller)}.${r.handler}`).toBe(true);
    }
  });

  const user: UserPrincipal = {
    kind: 'user',
    userId: 10n,
    userPublicId: '0190a0b0-0000-7000-8000-000000000010',
    organizationId: 1n,
    organizationPublicId: '0190a0b0-0000-7000-8000-000000000001',
    organizationKind: 'platform',
    sessionId: 'b5f2c4a8-1111-4222-8333-444455556666',
    mfaAuthenticated: true,
    mfaEnrollmentRequired: false,
    permissions: new Set(['assistant:use']),
  };
  const apiKey: ApiKeyPrincipal = {
    kind: 'api_key',
    apiKeyId: 5n,
    apiKeyPublicId: '0190a0b0-0000-7000-8000-000000000005',
    organizationId: 7n,
    organizationPublicId: '0190a0b0-0000-7000-8000-000000000007',
    permissions: new Set(['assistant:use']),
  };
  const contextOf = (principal: unknown): ExecutionContext =>
    ({
      switchToHttp: () => ({ getRequest: () => ({ principal }) }),
    }) as unknown as ExecutionContext;

  it('refuses an override principal with the coded 403 and lets everything else through', () => {
    const guard = new AssistantOwnOrganizationGuard();
    expect(guard.canActivate(contextOf(user))).toBe(true);
    expect(guard.canActivate(contextOf(apiKey))).toBe(true);
    const refusal = (() => {
      try {
        guard.canActivate(
          contextOf({
            ...user,
            override: {
              id: 'o',
              reason: 'ticket',
              targetOrganizationId: 9n,
              targetOrganizationPublicId: 'org-9',
              expiresAt: new Date(),
            },
          }),
        );
        return null;
      } catch (err) {
        return err;
      }
    })();
    expect(refusal).toBeInstanceOf(CodedForbiddenException);
    expect((refusal as CodedForbiddenException).code).toBe(ASSISTANT_OWN_ORGANIZATION_ONLY);
    expect((refusal as CodedForbiddenException).message).toBe(
      ASSISTANT_OWN_ORGANIZATION_ONLY_MESSAGE,
    );
  });
});
