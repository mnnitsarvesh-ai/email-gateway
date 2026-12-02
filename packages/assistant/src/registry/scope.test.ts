import { describe, expect, it } from 'vitest';
import {
  ASSISTANT_EXCLUDED_PERMISSIONS,
  ASSISTANT_FOREIGN_ORGANIZATION_CODE,
  ASSISTANT_FOREIGN_ORGANIZATION_MESSAGE,
  ASSISTANT_LOOPBACK_HEADER,
  isAssistantExcludedPermission,
  narrowPermissionsForAssistant,
} from './scope';
import * as packageIndex from '../index';

describe('assistant own-organization scope (step AI-7a D2, D5)', () => {
  it('names the loopback marker header and the five excluded permissions', () => {
    expect(ASSISTANT_LOOPBACK_HEADER).toBe('x-eg-assistant-loopback');
    expect(ASSISTANT_LOOPBACK_HEADER).toBe(ASSISTANT_LOOPBACK_HEADER.toLowerCase());
    expect([...ASSISTANT_EXCLUDED_PERMISSIONS]).toEqual([
      'platform:organizations',
      'platform:tenant_override',
      'platform:scan_training',
      'platform:scan_rescan',
      'platform:dead_letter_replay',
    ]);
  });

  it('narrowPermissionsForAssistant removes exactly the excluded permissions into a new set', () => {
    const input = new Set([
      'policy:read',
      'organization:read',
      'platform:organizations',
      'platform:tenant_override',
      'platform:scan_training',
      'platform:scan_rescan',
      'platform:dead_letter_replay',
      'platform:operations',
      'platform:threat_intel_manage',
      'audit:read',
    ]);
    const before = [...input];
    const narrowed = narrowPermissionsForAssistant(input);
    expect([...narrowed].sort()).toEqual([
      'audit:read',
      'organization:read',
      'platform:operations',
      'platform:threat_intel_manage',
      'policy:read',
    ]);
    expect(narrowed).not.toBe(input);
    expect([...input]).toEqual(before); // the input is unchanged
    expect(narrowPermissionsForAssistant(new Set()).size).toBe(0);
    const plain = new Set(['policy:read']);
    const copy = narrowPermissionsForAssistant(plain);
    expect(copy).not.toBe(plain);
    expect([...copy]).toEqual(['policy:read']);
  });

  it('isAssistantExcludedPermission matches only the listed keys', () => {
    for (const permission of ASSISTANT_EXCLUDED_PERMISSIONS)
      expect(isAssistantExcludedPermission(permission), permission).toBe(true);
    for (const permission of ['platform:operations', 'platform:threat_intel_manage', 'policy:read'])
      expect(isAssistantExcludedPermission(permission), permission).toBe(false);
  });

  it('has the fixed foreign-organization refusal code and message, no override wording', () => {
    expect(ASSISTANT_FOREIGN_ORGANIZATION_CODE).toBe('assistant_foreign_organization');
    expect(ASSISTANT_FOREIGN_ORGANIZATION_MESSAGE).toBe(
      'The assistant works only with your own organization; it cannot read or change another organization.',
    );
    expect(ASSISTANT_FOREIGN_ORGANIZATION_MESSAGE).not.toMatch(/override/i);
  });

  it('is exported from the package index', () => {
    expect(packageIndex.ASSISTANT_LOOPBACK_HEADER).toBe(ASSISTANT_LOOPBACK_HEADER);
    expect(packageIndex.ASSISTANT_EXCLUDED_PERMISSIONS).toBe(ASSISTANT_EXCLUDED_PERMISSIONS);
    expect(packageIndex.narrowPermissionsForAssistant).toBe(narrowPermissionsForAssistant);
    expect(packageIndex.ASSISTANT_FOREIGN_ORGANIZATION_CODE).toBe(
      ASSISTANT_FOREIGN_ORGANIZATION_CODE,
    );
    expect(packageIndex.ASSISTANT_FOREIGN_ORGANIZATION_MESSAGE).toBe(
      ASSISTANT_FOREIGN_ORGANIZATION_MESSAGE,
    );
  });
});
