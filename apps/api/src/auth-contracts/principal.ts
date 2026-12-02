/**
 * Who is calling (D9). Built by the authentication guard from a verified credential and the
 * database, never from client-supplied tenant identifiers.
 */

/** An active, audited platform override into a customer organization (D9). */
export interface OverrideContext {
  id: string; // UUID
  reason: string;
  targetOrganizationId: bigint;
  targetOrganizationPublicId: string;
  expiresAt: Date;
}

export interface UserPrincipal {
  kind: 'user';
  userId: bigint;
  userPublicId: string;
  organizationId: bigint; // the user's home organization
  organizationPublicId: string;
  organizationKind: 'customer' | 'platform';
  sessionId: string; // family_id
  mfaAuthenticated: boolean;
  mfaEnrollmentRequired: boolean;
  permissions: ReadonlySet<string>; // effective (already intersected under override)
  override?: OverrideContext;
  /**
   * Step AI-6 D5 (informational): the assistant report job whose GET-only token authenticated
   * this request (claim `ajb`; the guard limits such tokens to `ASSISTANT_JOB_ROUTES`).
   */
  assistantJobId?: string;
  /**
   * Step AI-7a D2 (informational): set by the authentication guard on an assistant-originated
   * request (loopback marker header or report job token), whose permissions were narrowed by
   * `narrowForAssistant` (no cross-organization permission). The platform audit search refuses it.
   */
  assistantOrigin?: true;
}

export interface ApiKeyPrincipal {
  kind: 'api_key';
  apiKeyId: bigint;
  apiKeyPublicId: string;
  organizationId: bigint;
  organizationPublicId: string;
  permissions: ReadonlySet<string>;
  /** Step AI-7a D2: see `UserPrincipal.assistantOrigin`. */
  assistantOrigin?: true;
}

export type Principal = UserPrincipal | ApiKeyPrincipal;
