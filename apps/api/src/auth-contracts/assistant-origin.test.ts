import {
  ASSISTANT_EXCLUDED_PERMISSIONS,
  ASSISTANT_LOOPBACK_HEADER,
} from '@email-gateway/assistant';
import { describe, expect, it } from 'vitest';
import {
  ASSISTANT_OWN_ORGANIZATION_ONLY,
  ASSISTANT_OWN_ORGANIZATION_ONLY_MESSAGE,
  isAssistantOrigin,
  narrowForAssistant,
} from './assistant-origin';
import type { ApiKeyPrincipal, UserPrincipal } from './principal';
import { scopeFromPrincipal } from './tenant-scope';

const kept = ['user:read', 'audit:read', 'platform:operations', 'platform:threat_intel_manage'];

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
  permissions: new Set([...kept, ...ASSISTANT_EXCLUDED_PERMISSIONS]),
};

const apiKey: ApiKeyPrincipal = {
  kind: 'api_key',
  apiKeyId: 5n,
  apiKeyPublicId: '0190a0b0-0000-7000-8000-000000000005',
  organizationId: 7n,
  organizationPublicId: '0190a0b0-0000-7000-8000-000000000007',
  permissions: new Set(['user:read', 'platform:organizations']),
};

describe('assistant origin (step AI-7a D2)', () => {
  it('has the fixed code and a message that never suggests an override', () => {
    expect(ASSISTANT_OWN_ORGANIZATION_ONLY).toBe('assistant_own_organization_only');
    expect(ASSISTANT_OWN_ORGANIZATION_ONLY_MESSAGE).toBe(
      "The AI assistant works only with your own organization's data and is not available during a platform override. End the override to use it.",
    );
  });

  it('recognises the loopback marker (any value) and report job tokens only', () => {
    expect(isAssistantOrigin({ headers: { [ASSISTANT_LOOPBACK_HEADER]: '1' } }, user)).toBe(true);
    expect(isAssistantOrigin({ headers: { [ASSISTANT_LOOPBACK_HEADER]: '' } }, user)).toBe(true);
    expect(isAssistantOrigin({ headers: { [ASSISTANT_LOOPBACK_HEADER]: 'no' } }, apiKey)).toBe(
      true,
    );
    expect(isAssistantOrigin({ headers: {} }, user)).toBe(false);
    expect(isAssistantOrigin({ headers: {} }, apiKey)).toBe(false);
    expect(isAssistantOrigin({ headers: {} }, { ...user, assistantJobId: 'job-1' })).toBe(true);
  });

  it('removes exactly the excluded permissions and marks the copy', () => {
    const narrowed = narrowForAssistant(user);
    expect([...narrowed.permissions].sort()).toEqual([...kept].sort());
    expect(narrowed.assistantOrigin).toBe(true);
    expect(Object.isFrozen(narrowed)).toBe(true);
    expect(narrowed).toMatchObject({
      kind: 'user',
      userId: 10n,
      organizationId: 1n,
      organizationKind: 'platform',
    });
    // The input is unchanged and narrowing is idempotent.
    expect(user.permissions.size).toBe(kept.length + ASSISTANT_EXCLUDED_PERMISSIONS.length);
    expect(user).not.toHaveProperty('assistantOrigin');
    expect([...narrowForAssistant(narrowed).permissions].sort()).toEqual([...kept].sort());
  });

  it('narrows API-key principals and keeps the tenant scope', () => {
    const narrowed = narrowForAssistant(apiKey);
    expect([...narrowed.permissions]).toEqual(['user:read']);
    expect(scopeFromPrincipal(narrowed)).toMatchObject({ organizationId: 7n, via: 'api_key' });
    expect(scopeFromPrincipal(narrowForAssistant(user))).toMatchObject({
      organizationId: 1n,
      via: 'member',
    });
  });
});
