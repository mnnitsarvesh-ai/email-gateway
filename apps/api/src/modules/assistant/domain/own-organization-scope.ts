import { CROSS_ORGANIZATION_OPERATIONS } from '@email-gateway/assistant';

/**
 * Step AI-7a (I28): the boundary between assistant history written before the own-organization
 * scope and history written under it. Before `assistant-system/8` a platform user without an
 * override could list and read other organizations through the assistant (the organization
 * catalog, the cross-organization audit search, attachment rescans); those results sit verbatim in
 * the turns' provider transcripts, the assistant messages and the execution cards of conversations
 * in the platform organization. They must never reach the model again (the turn engine opens a new
 * segment from the recap) and are purged by the retention job (design 40 §11, review R1).
 */

/** The first prompt version written under the own-organization scope. */
export const OWN_ORGANIZATION_PROMPT_GENERATION = 8;

const PROMPT_VERSION_PATTERN = /^assistant-system\/(\d+)$/;

/**
 * True when a turn's `prompt_version` predates the own-organization scope
 * (`assistant-system/1` … `/7`). An unknown format counts as older: it cannot prove the scope.
 */
export function predatesOwnOrganizationScope(promptVersion: string | null | undefined): boolean {
  if (typeof promptVersion !== 'string') return true;
  const match = PROMPT_VERSION_PATTERN.exec(promptVersion);
  if (!match) return true;
  return Number(match[1]) < OWN_ORGANIZATION_PROMPT_GENERATION;
}

/** The stored `prompt_version` values that predate the scope (the purge's SQL filter). */
export const PRE_OWN_ORGANIZATION_PROMPT_VERSIONS: readonly string[] = Object.freeze(
  Array.from(
    { length: OWN_ORGANIZATION_PROMPT_GENERATION - 1 },
    (_unused, index) => `assistant-system/${index + 1}`,
  ),
);

/**
 * The operations whose results could name another organization before the scope: the
 * `crossOrganization` set plus the organization catalog reads (pre-scope they listed every
 * organization; now the server narrows them to the own organization). The purge clears only
 * pre-scope turns that ran one of these; the rest of a platform user's history is their own
 * organization's data and keeps its content (owner decision 2026-12-02).
 */
export const PRE_SCOPE_CROSS_ORGANIZATION_OPERATIONS: readonly string[] = Object.freeze([
  ...CROSS_ORGANIZATION_OPERATIONS,
  'OrganizationsController_list_v1',
  'OrganizationsController_get_v1',
]);
