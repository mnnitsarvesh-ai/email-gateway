import { ASSISTANT_LOOPBACK_HEADER, narrowPermissionsForAssistant } from '@email-gateway/assistant';
import type { Request } from 'express';
import type { Principal } from './principal';

/**
 * Step AI-7a (docs/plan/steps/40-assistant-own-org-scope.md D1, D2; ADR-0111): the assistant
 * works only with the caller's own (home) organization and is blocked under a platform override.
 *
 * The coded `403` of every chat route of the assistant (`AssistantOwnOrganizationGuard`) and of
 * any assistant-originated api request (`AuthGuard`) made with a platform override.
 */
export const ASSISTANT_OWN_ORGANIZATION_ONLY = 'assistant_own_organization_only';

/** The fixed message of `ASSISTANT_OWN_ORGANIZATION_ONLY` (it never suggests an override). */
export const ASSISTANT_OWN_ORGANIZATION_ONLY_MESSAGE =
  "The AI assistant works only with your own organization's data and is not available during a platform override. End the override to use it.";

/**
 * Whether a request was made by the assistant (I30): it carries the loopback marker header
 * `x-eg-assistant-loopback` (any value; the marker only ever removes access, so it needs no
 * authentication), or it was authenticated with a report job token (claim `ajb`).
 */
export function isAssistantOrigin(req: Pick<Request, 'headers'>, principal: Principal): boolean {
  if (req.headers[ASSISTANT_LOOPBACK_HEADER] !== undefined) return true;
  return principal.kind === 'user' && principal.assistantJobId !== undefined;
}

/**
 * The principal an assistant-originated request runs with (D2): a frozen copy whose permissions
 * lack `ASSISTANT_EXCLUDED_PERMISSIONS` (the organization catalog, platform overrides, scan
 * training, attachment rescans, dead-letter replay) and that is marked `assistantOrigin`.
 * Idempotent; the input is unchanged.
 */
export function narrowForAssistant<P extends Principal>(principal: P): P {
  const narrowed: P = {
    ...principal,
    permissions: narrowPermissionsForAssistant(principal.permissions),
    assistantOrigin: true,
  };
  return Object.freeze(narrowed);
}
