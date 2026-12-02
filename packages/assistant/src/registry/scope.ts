/**
 * Own-organization scope of the assistant (step AI-7a, docs/plan/steps/40-assistant-own-org-scope.md
 * D2 and D5, ADR-0111): the constants the api uses to recognise and narrow assistant-originated
 * requests, and the refusal of a foreign organization id. The assistant acts only on the signed-in
 * user's own (home) organization, for every role, platform staff and super administrators
 * included.
 */

/**
 * Request header the assistant's loopback client always sends (any value; the client sends `1`).
 * It is a restriction-only marker: the api's `AuthGuard` refuses an assistant-originated request
 * under a platform override and otherwise removes `ASSISTANT_EXCLUDED_PERMISSIONS` from the
 * principal. A client that adds it only restricts itself, so it needs no authentication.
 */
export const ASSISTANT_LOOPBACK_HEADER = 'x-eg-assistant-loopback';

/**
 * The permissions removed from every assistant-originated request (loopback marker or report job
 * token), ADR-0111 decision 2: each grants access to another organization's data or acts on
 * another organization (the organization catalog, platform overrides, scan training on a tenant
 * message, attachment rescans, dead-letter replay). `platform:operations` and
 * `platform:threat_intel_manage` are kept (dead-letter depth, the platform threat catalogue).
 *
 * Rule for later steps: extend this list when a new platform permission grants cross-organization
 * access; the registry consistency check then refuses an enabled tool that depends on it.
 */
export const ASSISTANT_EXCLUDED_PERMISSIONS = [
  'platform:organizations',
  'platform:tenant_override',
  'platform:scan_training',
  'platform:scan_rescan',
  'platform:dead_letter_replay',
] as const;

export type AssistantExcludedPermission = (typeof ASSISTANT_EXCLUDED_PERMISSIONS)[number];

const EXCLUDED: ReadonlySet<string> = new Set(ASSISTANT_EXCLUDED_PERMISSIONS);

/** True when `permission` is removed from assistant-originated requests. */
export function isAssistantExcludedPermission(permission: string): boolean {
  return EXCLUDED.has(permission);
}

/** A new set with every `ASSISTANT_EXCLUDED_PERMISSIONS` entry removed (the input is unchanged). */
export function narrowPermissionsForAssistant(
  permissions: ReadonlySet<string>,
): ReadonlySet<string> {
  const out = new Set<string>();
  for (const permission of permissions) if (!EXCLUDED.has(permission)) out.add(permission);
  return out;
}

/**
 * Execution refusal code (D5): a `self_organization` argument named another organization, or a
 * forced call named a `crossOrganization` not-applicable operation.
 */
export const ASSISTANT_FOREIGN_ORGANIZATION_CODE = 'assistant_foreign_organization';

/** The fixed refusal text of `ASSISTANT_FOREIGN_ORGANIZATION_CODE` (D5). */
export const ASSISTANT_FOREIGN_ORGANIZATION_MESSAGE =
  'The assistant works only with your own organization; it cannot read or change another organization.';
