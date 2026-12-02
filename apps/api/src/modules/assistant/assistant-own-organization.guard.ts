import { type CanActivate, type ExecutionContext, Injectable } from '@nestjs/common';
import {
  ASSISTANT_OWN_ORGANIZATION_ONLY,
  ASSISTANT_OWN_ORGANIZATION_ONLY_MESSAGE,
} from '../../auth-contracts/assistant-origin';
import type { Principal } from '../../auth-contracts/principal';
import type { AuthenticatedRequest } from '../../auth-contracts/request';
import { CodedForbiddenException } from '../../http/coded-exception';

/** True when the principal is a user acting under a platform override (step AI-7a D1). */
export function isOverridePrincipal(principal: Principal | undefined): boolean {
  return principal?.kind === 'user' && principal.override !== undefined;
}

/** The coded `403 assistant_own_organization_only` (step AI-7a D1, I29). */
export function assistantOwnOrganizationOnly(): CodedForbiddenException {
  return new CodedForbiddenException(
    ASSISTANT_OWN_ORGANIZATION_ONLY,
    ASSISTANT_OWN_ORGANIZATION_ONLY_MESSAGE,
  );
}

/** Throws `403 assistant_own_organization_only` for a principal under a platform override. */
export function assertNotOverride(principal: Principal): void {
  if (isOverridePrincipal(principal)) throw assistantOwnOrganizationOnly();
}

/**
 * Step AI-7a D1 (ADR-0111 decision 1, I29): the assistant works only with the caller's own
 * organization, so every chat route (every route needing `assistant:use` except
 * `GET /assistant/status`) refuses a user acting under a platform override with
 * `403 assistant_own_organization_only`. Applied at class level after the global authentication
 * and permission guards. The administration routes (settings, provider key, usage, the metadata
 * audit view) are not guarded: they never run the assistant.
 */
@Injectable()
export class AssistantOwnOrganizationGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    assertNotOverride(req.principal as Principal);
    return true;
  }
}
