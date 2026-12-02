import { findTool } from '@email-gateway/assistant';
import { describe, expect, it } from 'vitest';
import { testUser } from '../../../../test/support/assistant-fixtures';
import {
  availableTools,
  bindOwnOrganization,
  ownOrganizationPublicId,
  scopeOrganizationPublicId,
  toolAvailability,
} from './tool-catalog';

const OVERRIDE = {
  id: '0193b000-0000-7000-8000-0000000000f1',
  reason: 'ticket',
  targetOrganizationId: 7002n,
  targetOrganizationPublicId: '0193b000-0000-7000-8000-000000007002',
  expiresAt: new Date('2099-01-01T00:00:00.000Z'),
};

describe('tool catalogue own-organization view (step AI-7a D1, D2, D5)', () => {
  it('evaluates the requirement on the narrowed principal (no cross-organization permission)', () => {
    const tool = findTool('organizations_list')!;
    const catalogOnly = testUser({
      organizationKind: 'platform',
      permissions: new Set(['assistant:use', 'platform:organizations']),
    });
    expect(toolAvailability(catalogOnly, tool)).toEqual({
      available: false,
      reason: 'permission',
    });
    const member = testUser({ permissions: new Set(['assistant:use', 'organization:read']) });
    expect(toolAvailability(member, tool)).toEqual({ available: true });
  });

  it('offers nothing under a platform override', () => {
    const operator = testUser({
      organizationKind: 'platform',
      permissions: new Set(['assistant:use', 'policy:read', 'organization:read']),
      override: OVERRIDE,
    });
    expect(availableTools(operator)).toEqual([]);
    expect(availableTools({ ...operator, override: undefined }).length).toBeGreaterThan(0);
  });

  it('binds self_organization to the own organization and refuses another one', () => {
    const user = testUser();
    const tool = findTool('organizations_get')!;
    expect(bindOwnOrganization(tool, {}, user)).toEqual({
      ok: true,
      args: { id: user.organizationPublicId },
    });
    const upper = user.organizationPublicId.toUpperCase();
    expect(bindOwnOrganization(tool, { id: upper }, user)).toEqual({
      ok: true,
      args: { id: upper },
    });
    for (const id of [OVERRIDE.targetOrganizationPublicId, 7002, null]) {
      expect(bindOwnOrganization(tool, { id }, user)).toEqual({
        ok: false,
        code: 'assistant_foreign_organization',
        params: ['id'],
      });
    }
    // A tool without bindings is unchanged.
    expect(bindOwnOrganization(findTool('policy_management_list')!, { a: 1 }, user)).toEqual({
      ok: true,
      args: { a: 1 },
    });
  });

  it('own organization never follows an override; the administration scope still does', () => {
    const operator = testUser({ organizationKind: 'platform', override: OVERRIDE });
    expect(() => ownOrganizationPublicId(operator)).toThrow(/platform override/);
    expect(scopeOrganizationPublicId(operator)).toBe(OVERRIDE.targetOrganizationPublicId);
    expect(ownOrganizationPublicId(testUser())).toBe(testUser().organizationPublicId);
  });
});
