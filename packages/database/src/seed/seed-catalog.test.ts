import { describe, expect, it } from 'vitest';
import {
  ARCHIVE_ACCESS_PERMISSIONS,
  DEMO,
  DEMO_POLICY_DSL_VERSION,
  FEATURE_KEYS,
  LIMIT_KEYS,
  MAIL_DESTINATION_PRESETS,
  OPERATOR_ENABLED_FEATURE_KEYS,
  PERMISSIONS,
  PLANS,
  PLATFORM_ORGANIZATION,
  PLATFORM_ORGANIZATION_SLUG,
  PLATFORM_PERMISSIONS,
  PLATFORM_ROLE_KEYS,
  RETIRED_ROLE_KEYS,
  SYSTEM_ROLE_KEYS,
  SYSTEM_ROLES,
  SYSTEM_SETTINGS,
  TENANT_PERMISSIONS,
  TENANT_READ_PERMISSIONS,
  permissionCategoryOf,
  type PermissionKey,
  type SystemRoleKey,
} from './catalog';
import { decideSeed } from './guard';

describe('seed guard', () => {
  const base = { catalogOnly: false, allowProduction: false };

  it('runs catalog and demo locally, in dev and in CI', () => {
    for (const appEnv of ['local', 'ci', undefined]) {
      expect(decideSeed({ ...base, appEnv, nodeEnv: 'development' })).toEqual({
        allowed: true,
        catalog: true,
        demo: true,
      });
    }
    expect(decideSeed({ ...base, catalogOnly: true, appEnv: 'local', nodeEnv: 'test' })).toEqual({
      allowed: true,
      catalog: true,
      demo: false,
    });
  });

  it('refuses a plain seed in staging, production or NODE_ENV=production', () => {
    for (const [appEnv, nodeEnv] of [
      ['staging', 'development'],
      ['production', 'production'],
      ['local', 'production'],
    ]) {
      expect(decideSeed({ ...base, appEnv, nodeEnv })).toMatchObject({ allowed: false });
      expect(decideSeed({ ...base, catalogOnly: true, appEnv, nodeEnv })).toMatchObject({
        allowed: false,
      });
      expect(decideSeed({ ...base, allowProduction: true, appEnv, nodeEnv })).toMatchObject({
        allowed: false,
      });
    }
  });

  it('allows only the catalog with --catalog-only --allow-production there', () => {
    expect(
      decideSeed({
        appEnv: 'production',
        nodeEnv: 'production',
        catalogOnly: true,
        allowProduction: true,
      }),
    ).toEqual({ allowed: true, catalog: true, demo: false });
  });
});

describe('seed catalog', () => {
  const keys: string[] = PERMISSIONS.map((p) => p.key);
  const sorted = (list: readonly string[]) => [...list].sort();
  const role = (key: string) => SYSTEM_ROLES.find((r) => r.key === key)!.permissions;

  it('contains the 78 permissions of D7, D8, steps 2.1 D14, 2.2, 2.3, 3.2, 3.3, 4.1, 4.2, 4.4, 4.5, 5.3, 6.1, 6.2, 7.2, 8.1, 8.4, 8.2, 8.6, AI-1, API-1, API-3 and ATP-1, without duplicates', () => {
    expect(new Set(keys).size).toBe(keys.length);
    expect(sorted(keys)).toEqual(
      sorted([
        'organization:read',
        'organization:manage',
        'user:read',
        'user:manage',
        'role:read',
        'role:manage',
        'apikey:read',
        'apikey:manage',
        'session:manage',
        'domain:read',
        'domain:manage',
        'policy:read',
        'policy:manage',
        'policy:publish',
        'message:read',
        'message:read_content',
        'message:rescan',
        'quarantine:read',
        'quarantine:release',
        'quarantine:delete',
        'quarantine:request_release',
        'report:read',
        'audit:read',
        'archive:read',
        'archive:export',
        'archive:legal_hold',
        'webhook:manage',
        'settings:manage',
        'platform:organizations',
        'platform:operations',
        'platform:tenant_override',
        'domain:dkim_rotate',
        'connector:read',
        'connector:manage',
        'domain:routing_manage',
        'delivery:read',
        'platform:dead_letter_replay',
        'scan:settings_manage',
        'platform:scan_training',
        'platform:threat_intel_manage',
        'platform:scan_rescan',
        'bec:read',
        'bec:manage',
        'bec:feedback',
        'bec:feedback_export',
        'dlp:read',
        'dlp:manage',
        'dlp:evidence_read',
        'dlp:compliance_manage',
        'quarantine:preview',
        'quarantine:approve',
        'quarantine:reject',
        'quarantine:manage',
        'quarantine:download',
        'quarantine:self',
        'threat_intel:read',
        'billing:read',
        'delivery:suppression_manage',
        'webhook:read',
        'message:reveal',
        'archive:search',
        'archive:retrieve',
        'archive:manage',
        'ediscovery:manage',
        'ato:read',
        'ato:manage',
        'ato:respond',
        'ato:configure',
        'integration:read',
        'integration:manage',
        'journal:read',
        'journal:manage',
        'assistant:use',
        'assistant:configure',
        'remediation:read',
        'remediation:write',
        'remediation:purge',
        'threat_intel:manage',
        'threat_incidents:read',
        'threat_incidents:manage',
        'threat_campaigns:read',
        'ai_analysis:use',
        'ai_analysis:authorize',
        'false_positives:read',
        'false_positives:review',
      ]),
    );
    expect(keys).toHaveLength(85);
    // Step 3.3 placed message:rescan next to the other message permissions (design §3.3); the
    // seed upserts by key, so on an existing database it simply gets the next id.
    expect(keys.indexOf('message:rescan')).toBe(keys.indexOf('message:read_content') + 1);
    // Otherwise appended in catalog order (permission ids follow it on a fresh database).
    expect(keys.slice(-53)).toEqual([
      'connector:read',
      'connector:manage',
      'domain:routing_manage',
      'delivery:read',
      'platform:dead_letter_replay',
      'scan:settings_manage',
      'platform:scan_training',
      'platform:threat_intel_manage',
      'platform:scan_rescan',
      'bec:read',
      'bec:manage',
      'bec:feedback',
      'bec:feedback_export',
      'dlp:read',
      'dlp:manage',
      'dlp:evidence_read',
      'dlp:compliance_manage',
      'quarantine:preview',
      'quarantine:approve',
      'quarantine:reject',
      'quarantine:manage',
      'quarantine:download',
      'quarantine:self',
      'threat_intel:read',
      'billing:read',
      'delivery:suppression_manage',
      'webhook:read',
      'message:reveal',
      'archive:search',
      'archive:retrieve',
      'archive:manage',
      'ediscovery:manage',
      'ato:read',
      'ato:manage',
      'ato:respond',
      'ato:configure',
      'integration:read',
      'integration:manage',
      'journal:read',
      'journal:manage',
      'assistant:use',
      'assistant:configure',
      'remediation:read',
      'remediation:write',
      'remediation:purge',
      'threat_intel:manage',
      'threat_incidents:read',
      'threat_incidents:manage',
      'threat_campaigns:read',
      'ai_analysis:use',
      'ai_analysis:authorize',
      'false_positives:read',
      'false_positives:review',
    ]);
    // `resource:action`; the resource may contain underscores since step 6.1 (`threat_intel`).
    for (const key of keys) expect(key).toMatch(/^[a-z]+(?:_[a-z]+)*:[a-z_]+$/);
    for (const p of PERMISSIONS) expect(p.description.length, p.key).toBeGreaterThan(0);
  });

  it('splits the catalog into platform and tenant permissions', () => {
    expect(sorted(PLATFORM_PERMISSIONS)).toEqual([
      'platform:dead_letter_replay',
      'platform:operations',
      'platform:organizations',
      'platform:scan_rescan',
      'platform:scan_training',
      'platform:tenant_override',
      'platform:threat_intel_manage',
    ]);
    expect(TENANT_PERMISSIONS.some((p) => p.startsWith('platform:'))).toBe(false);
    expect(sorted([...TENANT_PERMISSIONS, ...PLATFORM_PERMISSIONS])).toEqual(sorted(keys));
    expect(TENANT_PERMISSIONS).toHaveLength(keys.length - PLATFORM_PERMISSIONS.length);
    for (const p of TENANT_READ_PERMISSIONS) expect(TENANT_PERMISSIONS).toContain(p);
    expect(sorted(TENANT_READ_PERMISSIONS)).toEqual(
      sorted([
        'organization:read',
        'user:read',
        'role:read',
        'apikey:read',
        'domain:read',
        'policy:read',
        'message:read',
        'quarantine:read',
        'report:read',
        'archive:read',
        'connector:read',
        'delivery:read',
        'integration:read',
        'journal:read',
        'remediation:read',
      ]),
    );
  });

  it('grants the step 6.1 permissions exactly as §3.6 says', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    expect(holders('threat_intel:read')).toEqual(
      ['organization_admin', 'platform_admin', 'security_analyst', 'super_admin'].sort(),
    );
    expect(holders('billing:read')).toEqual(
      ['compliance_auditor', 'organization_admin', 'super_admin'].sort(),
    );
    expect(holders('delivery:suppression_manage')).toEqual(
      ['domain_admin', 'organization_admin', 'super_admin'].sort(),
    );
    for (const key of ['threat_intel:read', 'billing:read', 'delivery:suppression_manage']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
    }
  });

  it('grants webhook:read (step 6.2 §2 D) to the admin roles, security_analyst and compliance_auditor only', () => {
    const holders = SYSTEM_ROLES.filter((r) =>
      (r.permissions as readonly string[]).includes('webhook:read'),
    )
      .map((r) => r.key)
      .sort();
    expect(holders).toEqual(
      ['compliance_auditor', 'organization_admin', 'security_analyst', 'super_admin'].sort(),
    );
    expect(TENANT_PERMISSIONS).toContain('webhook:read');
    expect(TENANT_READ_PERMISSIONS).not.toContain('webhook:read');
    // webhook:manage stays with the admin roles.
    expect(
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes('webhook:manage'))
        .map((r) => r.key)
        .sort(),
    ).toEqual(['organization_admin', 'super_admin']);
  });

  it('grants message:reveal (step 7.2 §2 E5, §3.5, ADR-0062) exactly as the 7.2 matrix says', () => {
    const permission = PERMISSIONS.find((p) => p.key === 'message:reveal');
    expect(permission?.description).toBe(
      'Reveal masked message metadata (subjects, recipient addresses, To/Cc/Subject header ' +
        'values) through the audited reveal action (step 7.2)',
    );
    expect(permission!.description.length).toBeLessThanOrEqual(255);
    // Appended after webhook:read (append-only catalog order: permission ids follow it on a
    // fresh database; step 8.1 appended its four keys after it).
    expect(keys.indexOf('message:reveal')).toBe(keys.indexOf('webhook:read') + 1);
    const matrix: Record<SystemRoleKey, boolean> = {
      super_admin: true,
      platform_admin: false,
      organization_admin: true,
      domain_admin: false,
      security_analyst: true,
      quarantine_reviewer: false,
      compliance_auditor: true,
      read_only_user: false,
      mailbox_user: false,
      // Step 8.6 (D12): the archive's record views are masked like the explorer's.
      compliance_officer: true,
    };
    for (const key of SYSTEM_ROLE_KEYS) {
      expect((role(key) as readonly string[]).includes('message:reveal'), key).toBe(matrix[key]);
    }
    // Through every tenant permission (organization_admin) and every permission (super_admin);
    // granted explicitly to the two investigating roles; never part of the read-only set.
    expect(TENANT_PERMISSIONS).toContain('message:reveal');
    expect(PLATFORM_PERMISSIONS).not.toContain('message:reveal');
    expect(TENANT_READ_PERMISSIONS).not.toContain('message:reveal');
    // message:read_content keeps its holders (not reused for the reveal, §4).
    expect(
      SYSTEM_ROLES.filter((r) =>
        (r.permissions as readonly string[]).includes('message:read_content'),
      )
        .map((r) => r.key)
        .sort(),
    ).toEqual(['organization_admin', 'security_analyst', 'super_admin']);
  });

  it('grants the step 8.1 archive and eDiscovery permissions as A20 says, re-scoped by step 8.6 D12', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const description = (key: string) => PERMISSIONS.find((p) => p.key === key)?.description;
    // Step 8.6 (D12): re-scoped descriptions of archive:read, archive:search and archive:manage.
    expect(description('archive:read')).toBe(
      'View archive configuration, retention policies, key versions and status (no records)',
    );
    expect(description('archive:search')).toBe(
      'Search archived messages and view their metadata, journal and security views (masked)',
    );
    expect(description('archive:retrieve')).toBe(
      'View the sanitized preview and download original archived messages (audited)',
    );
    expect(description('archive:manage')).toBe(
      'Manage retention policies, immutability, encryption keys, access settings and disposal ' +
        'of reviewed records',
    );
    expect(description('ediscovery:manage')).toBe(
      'Manage eDiscovery cases, custodians, searches, review and exports',
    );
    // Archive settings need archive:manage from step 8.1 on.
    expect(description('settings:manage')).toBe('Change notification and quarantine settings');
    // Step 8.6 (D12): organization_admin no longer holds archive access; compliance_officer does.
    expect(holders('archive:search')).toEqual(
      ['compliance_auditor', 'compliance_officer', 'security_analyst', 'super_admin'].sort(),
    );
    expect(holders('archive:retrieve')).toEqual(
      ['compliance_auditor', 'compliance_officer', 'super_admin'].sort(),
    );
    expect(holders('archive:manage')).toEqual(['compliance_officer', 'super_admin']);
    expect(holders('ediscovery:manage')).toEqual(
      ['compliance_auditor', 'compliance_officer', 'super_admin'].sort(),
    );
    for (const key of [
      'archive:search',
      'archive:retrieve',
      'archive:manage',
      'ediscovery:manage',
    ]) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
      expect(PERMISSIONS.find((p) => p.key === key)!.description.length).toBeLessThanOrEqual(255);
    }
    // The existing archive permissions keep their holders.
    expect(holders('archive:read')).toEqual(
      [
        'compliance_auditor',
        'compliance_officer',
        'organization_admin',
        'platform_admin',
        'read_only_user',
        'security_analyst',
        'super_admin',
      ].sort(),
    );
    expect(holders('archive:export')).toEqual(
      ['compliance_auditor', 'compliance_officer', 'super_admin'].sort(),
    );
    expect(holders('archive:legal_hold')).toEqual(['compliance_officer', 'super_admin'].sort());
  });

  it('splits Journaling from Archive access as step 8.6 D12 says (ADR-0089)', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    expect(def('journal:read').description).toBe(
      'View journaling settings, journal intake sources and their health',
    );
    expect(def('journal:manage').description).toBe(
      'Manage journaling capture settings and journal intake sources',
    );
    // The migration `journal_intake` writes the same categories (seed is a no-op afterwards).
    expect(permissionCategoryOf(def('journal:read'))).toBe('journaling');
    expect(permissionCategoryOf(def('journal:manage'))).toBe('journaling');
    expect(permissionCategoryOf(def('archive:read'))).toBe('archive');
    expect([...ARCHIVE_ACCESS_PERMISSIONS]).toEqual([
      'archive:search',
      'archive:retrieve',
      'archive:export',
      'archive:legal_hold',
      'archive:manage',
      'ediscovery:manage',
    ]);
    for (const key of ARCHIVE_ACCESS_PERMISSIONS) {
      expect(role('organization_admin'), key).not.toContain(key);
      expect(role('compliance_officer'), key).toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
    }
    expect(sorted(role('organization_admin'))).toEqual(
      sorted(TENANT_PERMISSIONS.filter((key) => !ARCHIVE_ACCESS_PERMISSIONS.includes(key))),
    );
    expect(holders('journal:read')).toEqual(
      [
        'compliance_auditor',
        'compliance_officer',
        'domain_admin',
        'organization_admin',
        'platform_admin',
        'read_only_user',
        'security_analyst',
        'super_admin',
      ].sort(),
    );
    expect(holders('journal:manage')).toEqual(
      ['domain_admin', 'organization_admin', 'super_admin'].sort(),
    );
    expect(TENANT_READ_PERMISSIONS).toContain('journal:read');
    expect(TENANT_READ_PERMISSIONS).not.toContain('journal:manage');
    for (const key of ['journal:read', 'journal:manage']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
    }
    expect(sorted(role('compliance_officer'))).toEqual(
      sorted([
        'organization:read',
        'user:read',
        'domain:read',
        'journal:read',
        'archive:read',
        ...ARCHIVE_ACCESS_PERMISSIONS,
        'message:reveal',
        'audit:read',
        'report:read',
        'assistant:use',
      ]),
    );
    const officer = SYSTEM_ROLES.find((r) => r.key === 'compliance_officer')!;
    expect(officer.name).toBe('Compliance Officer');
    expect(officer.description).toBe(
      'Searches and views archived mail, runs eDiscovery, manages legal holds, retention and ' +
        'archive access; reads the access audit',
    );
    // The migration writes the same organization_admin description.
    expect(SYSTEM_ROLES.find((r) => r.key === 'organization_admin')!.description).toBe(
      'Every tenant permission within the organization except archive access (search, ' +
        'retrieval, export, legal holds, archive management, eDiscovery: the compliance_officer ' +
        'role)',
    );
    for (const p of PERMISSIONS) expect(p.description.length, p.key).toBeLessThanOrEqual(255);
    for (const r of SYSTEM_ROLES) expect(r.description.length, r.key).toBeLessThanOrEqual(512);
  });

  it('grants the step 8.4 account takeover permissions exactly as §3.3 says', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const description = (key: string) => PERMISSIONS.find((p) => p.key === key)?.description;
    expect(description('ato:read')).toBe(
      'View account takeover dashboards, accounts, signals and incidents (step 8.4)',
    );
    expect(description('ato:manage')).toBe(
      'Triage account takeover incidents, notes, overrides and trusted contexts (step 8.4)',
    );
    expect(description('ato:respond')).toBe(
      'Request, approve and roll back account takeover responses (step 8.4)',
    );
    expect(description('ato:configure')).toBe(
      'Configure account takeover detection, scoring, notifications and automation (step 8.4)',
    );
    expect(holders('ato:read')).toEqual(
      [
        'compliance_auditor',
        'organization_admin',
        'platform_admin',
        'security_analyst',
        'super_admin',
      ].sort(),
    );
    for (const key of ['ato:manage', 'ato:respond']) {
      expect(holders(key), key).toEqual(
        ['organization_admin', 'security_analyst', 'super_admin'].sort(),
      );
    }
    expect(holders('ato:configure')).toEqual(['organization_admin', 'super_admin']);
    for (const key of ['ato:read', 'ato:manage', 'ato:respond', 'ato:configure']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
      expect(PERMISSIONS.find((p) => p.key === key)!.description.length).toBeLessThanOrEqual(255);
    }
    // D24 / ADR-0075: no generic incident permission; access is per category.
    expect(keys.filter((key) => key.startsWith('incident'))).toEqual([]);
  });

  it('keeps ato_detection off in every plan (step 8.4 D21, PO1)', () => {
    expect(FEATURE_KEYS.at(-4)).toBe('ato_detection');
    expect([...OPERATOR_ENABLED_FEATURE_KEYS]).toEqual(['ato_detection', 'ai_assistant']);
    for (const plan of PLANS) expect(plan.features.ato_detection, plan.code).toBe(false);
    // The full plans still enable every other feature.
    for (const code of ['enterprise', 'dedicated']) {
      const plan = PLANS.find((p) => p.code === code)!;
      for (const key of FEATURE_KEYS.filter((k) => !OPERATOR_ENABLED_FEATURE_KEYS.includes(k))) {
        expect(plan.features[key], `${code} ${key}`).toBe(true);
      }
    }
  });

  it('grants the step AI-1 assistant permissions and keeps ai_assistant operator-enabled (D13, PO Q3)', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    expect(def('assistant:use').description).toBe(
      "Use the AI assistant; tools are limited to the user's own permissions",
    );
    expect(def('assistant:configure').description).toBe(
      'Enable the AI assistant for the organization, set its budget and retention, view its usage',
    );
    // The migration `ai_assistant` writes the same descriptions and category.
    expect(permissionCategoryOf(def('assistant:use'))).toBe('assistant');
    expect(permissionCategoryOf(def('assistant:configure'))).toBe('assistant');
    // Appended in catalog order (append-only), before the step API-1 / API-3 remediation
    // permissions and the step ATP-1 threat_intel:manage.
    expect(keys.slice(-13, -11)).toEqual(['assistant:use', 'assistant:configure']);
    // Every system role except mailbox_user may chat; tools stay bounded by its own permissions.
    expect(holders('assistant:use')).toEqual(
      SYSTEM_ROLE_KEYS.filter((k) => k !== 'mailbox_user').sort(),
    );
    expect(role('mailbox_user')).not.toContain('assistant:use');
    expect(holders('assistant:configure')).toEqual(['organization_admin', 'super_admin']);
    for (const key of ['assistant:use', 'assistant:configure']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
      expect(ARCHIVE_ACCESS_PERMISSIONS, key).not.toContain(key);
    }
    // The feature is appended (before api_mode_protection) and never enabled by a plan (a
    // platform operator enables it).
    expect(FEATURE_KEYS.at(-2)).toBe('ai_assistant');
    expect(OPERATOR_ENABLED_FEATURE_KEYS).toContain('ai_assistant');
    for (const plan of PLANS) expect(plan.features.ai_assistant, plan.code).toBe(false);
  });

  it('grants the step API-1 remediation permissions and the api_mode_protection feature (§3.3)', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    expect(def('remediation:read').description).toBe(
      'View API-mode protection: mailbox coverage, connection health, intake lag, throttling ' +
        'and detections (and, from API-2, remediation history)',
    );
    expect(def('remediation:write').description).toBe(
      'Manage API-mode protection: change feeds, mailbox inventory and resync (and, from API-2, ' +
        'remediation and restore actions)',
    );
    // The migration `api_mode_protection` writes the same descriptions and category.
    expect(permissionCategoryOf(def('remediation:read'))).toBe('remediation');
    expect(permissionCategoryOf(def('remediation:write'))).toBe('remediation');
    expect(keys.slice(-11, -9)).toEqual(['remediation:read', 'remediation:write']);
    expect(TENANT_READ_PERMISSIONS).toContain('remediation:read');
    expect(TENANT_READ_PERMISSIONS).not.toContain('remediation:write');
    expect(holders('remediation:read')).toEqual(
      [
        'compliance_auditor',
        'domain_admin',
        'organization_admin',
        'platform_admin',
        'read_only_user',
        'security_analyst',
        'super_admin',
      ].sort(),
    );
    expect(holders('remediation:write')).toEqual(
      ['organization_admin', 'security_analyst', 'super_admin'].sort(),
    );
    for (const key of ['remediation:read', 'remediation:write']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(ARCHIVE_ACCESS_PERMISSIONS, key).not.toContain(key);
      expect(def(key).description.length).toBeLessThanOrEqual(255);
    }
    // Feature: appended last, plan-enabled in enterprise and dedicated only.
    expect(FEATURE_KEYS.at(-1)).toBe('api_mode_protection');
    expect(OPERATOR_ENABLED_FEATURE_KEYS).not.toContain('api_mode_protection');
    expect(Object.fromEntries(PLANS.map((p) => [p.code, p.features.api_mode_protection]))).toEqual({
      trial: false,
      standard: false,
      enterprise: true,
      dedicated: true,
      archive_only: false,
    });
  });

  it('grants the step API-3 remediation:purge permission (§3.3) and no new feature', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    // The migration `api_mode_clawback_reporting` writes the same description and category.
    expect(def('remediation:purge').description).toBe(
      'Search API-mode mailbox copies and purge or claw back messages across mailboxes; ' +
        "approve another administrator's purge",
    );
    expect(permissionCategoryOf(def('remediation:purge'))).toBe('remediation');
    expect(def('remediation:purge').description.length).toBeLessThanOrEqual(255);
    // Appended (append-only); step ATP-1 appended threat_intel:manage after it (ATP-4 then two).
    expect(keys.at(-9)).toBe('remediation:purge');
    // The holders of remediation:write, nobody else.
    expect(holders('remediation:purge')).toEqual(holders('remediation:write'));
    expect(holders('remediation:purge')).toEqual(
      ['organization_admin', 'security_analyst', 'super_admin'].sort(),
    );
    expect(TENANT_PERMISSIONS).toContain('remediation:purge');
    expect(PLATFORM_PERMISSIONS).not.toContain('remediation:purge');
    expect(TENANT_READ_PERMISSIONS).not.toContain('remediation:purge');
    expect(ARCHIVE_ACCESS_PERMISSIONS).not.toContain('remediation:purge');
    // No new feature key: API-3 stays under api_mode_protection.
    expect(FEATURE_KEYS.at(-1)).toBe('api_mode_protection');
  });

  it('grants the step ATP-1 threat_intel:manage permission (§3.4) and no new feature', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    // The migration `threat_intelligence_platform` writes the same descriptions and categories.
    expect(def('threat_intel:manage').description).toBe(
      "Add, change and remove the organization's own threat indicators (step ATP-1)",
    );
    expect(permissionCategoryOf(def('threat_intel:manage'))).toBe('threat_intel');
    expect(permissionCategoryOf(def('platform:threat_intel_manage'))).toBe('platform');
    for (const key of ['threat_intel:manage', 'platform:threat_intel_manage']) {
      expect(def(key).description.length, key).toBeLessThanOrEqual(255);
    }
    // Appended (append-only); step ATP-4 appended its two incident permissions after it.
    expect(keys.at(-8)).toBe('threat_intel:manage');
    expect(holders('threat_intel:manage')).toEqual(
      ['organization_admin', 'security_analyst', 'super_admin'].sort(),
    );
    // platform_admin reads platform intelligence only; nobody else gains a permission.
    expect(holders('threat_intel:read')).toEqual(
      ['organization_admin', 'platform_admin', 'security_analyst', 'super_admin'].sort(),
    );
    expect(TENANT_PERMISSIONS).toContain('threat_intel:manage');
    expect(PLATFORM_PERMISSIONS).not.toContain('threat_intel:manage');
    expect(TENANT_READ_PERMISSIONS).not.toContain('threat_intel:manage');
    expect(ARCHIVE_ACCESS_PERMISSIONS).not.toContain('threat_intel:manage');
    expect(FEATURE_KEYS.at(-1)).toBe('api_mode_protection');
  });

  it('grants the step ATP-4 threat_incidents permissions (A6) like ato:read / ato:manage', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    // The migration `atp_score_response_incidents` writes the same descriptions and category.
    expect(def('threat_incidents:read').description).toBe(
      'View advanced threat protection security incidents (step ATP-4)',
    );
    expect(def('threat_incidents:manage').description).toBe(
      'Triage, assign, annotate and open advanced threat protection security incidents ' +
        '(step ATP-4)',
    );
    for (const key of ['threat_incidents:read', 'threat_incidents:manage']) {
      expect(permissionCategoryOf(def(key))).toBe('threat_incidents');
      expect(def(key).description.length, key).toBeLessThanOrEqual(255);
      expect(TENANT_PERMISSIONS).toContain(key);
      expect(PLATFORM_PERMISSIONS).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS).not.toContain(key);
      expect(ARCHIVE_ACCESS_PERMISSIONS).not.toContain(key);
    }
    expect(keys.slice(-7, -5)).toEqual(['threat_incidents:read', 'threat_incidents:manage']);
    // manage: the holders of ato:manage plus organization_admin and super_admin.
    expect(holders('threat_incidents:manage')).toEqual(
      ['organization_admin', 'security_analyst', 'super_admin'].sort(),
    );
    expect(holders('threat_incidents:manage')).toEqual(holders('ato:manage'));
    // read: the holders of ato:read (compliance_auditor, platform_admin read only).
    expect(holders('threat_incidents:read')).toEqual(holders('ato:read'));
    expect(holders('threat_incidents:read')).not.toContain('read_only_user');
    expect(FEATURE_KEYS.at(-1)).toBe('api_mode_protection');
  });

  it('grants the step ATP-5 threat_campaigns:read permission (C11) to every threat_incidents:read holder', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = PERMISSIONS.find((p) => p.key === 'threat_campaigns:read')!;
    // The migration `atp_campaign_correlation` writes the same description and category.
    expect(def.description).toBe('View advanced threat protection campaigns (step ATP-5)');
    expect(permissionCategoryOf(def)).toBe('threat_incidents');
    expect(keys.at(-5)).toBe('threat_campaigns:read');
    expect(TENANT_PERMISSIONS).toContain('threat_campaigns:read');
    expect(TENANT_READ_PERMISSIONS).not.toContain('threat_campaigns:read');
    expect(ARCHIVE_ACCESS_PERMISSIONS).not.toContain('threat_campaigns:read');
    expect(holders('threat_campaigns:read')).toEqual(holders('threat_incidents:read'));
  });

  it('grants the step ATP-8 ai_analysis permissions (A11): admins both, security_analyst use only', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    // The migration `atp_ai_analysis` writes the same descriptions and category.
    expect(def('ai_analysis:use').description).toBe(
      'Request AI-assisted analysis of messages, incidents and campaigns you can read',
    );
    expect(def('ai_analysis:authorize').description).toBe(
      'Authorize or revoke external AI processing per analysis feature; MFA',
    );
    expect(permissionCategoryOf(def('ai_analysis:use'))).toBe('assistant');
    expect(permissionCategoryOf(def('ai_analysis:authorize'))).toBe('assistant');
    expect(keys.slice(-4, -2)).toEqual(['ai_analysis:use', 'ai_analysis:authorize']);
    expect(holders('ai_analysis:use')).toEqual(
      ['organization_admin', 'security_analyst', 'super_admin'].sort(),
    );
    expect(holders('ai_analysis:authorize')).toEqual(['organization_admin', 'super_admin'].sort());
    for (const key of ['ai_analysis:use', 'ai_analysis:authorize']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
      expect(ARCHIVE_ACCESS_PERMISSIONS, key).not.toContain(key);
    }
  });

  it('grants the step ATP-9 false_positives permissions (M6): analysts review, auditors read', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const def = (key: string) => PERMISSIONS.find((p) => p.key === key)!;
    // The migration `atp_false_positive_reviews` writes the same descriptions and category.
    expect(def('false_positives:read').description).toBe(
      'View false-positive signals and reviews (step ATP-9)',
    );
    expect(def('false_positives:review').description).toBe(
      'Record false-positive review decisions (step ATP-9)',
    );
    expect(permissionCategoryOf(def('false_positives:read'))).toBe('threat_incidents');
    expect(permissionCategoryOf(def('false_positives:review'))).toBe('threat_incidents');
    expect(keys.slice(-2)).toEqual(['false_positives:read', 'false_positives:review']);
    expect(holders('false_positives:read')).toEqual(
      [
        'compliance_auditor',
        'organization_admin',
        'platform_admin',
        'security_analyst',
        'super_admin',
      ].sort(),
    );
    expect(holders('false_positives:review')).toEqual(
      ['organization_admin', 'security_analyst', 'super_admin'].sort(),
    );
    for (const key of ['false_positives:read', 'false_positives:review']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
      expect(ARCHIVE_ACCESS_PERMISSIONS, key).not.toContain(key);
    }
  });

  it('grants the step 8.2 integration permissions exactly as D16 says', () => {
    const holders = (permission: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(permission))
        .map((r) => r.key)
        .sort();
    const description = (key: string) => PERMISSIONS.find((p) => p.key === key)?.description;
    expect(description('integration:read')).toBe(
      'View Microsoft 365 and Google Workspace connections, their health, validations and setup ' +
        'guides (step 8.2; never credentials)',
    );
    expect(description('integration:manage')).toBe(
      'Connect, consent, upload credentials, validate and change Microsoft 365 and Google ' +
        'Workspace connections (step 8.2)',
    );
    expect(holders('integration:read')).toEqual(
      [
        'compliance_auditor',
        'domain_admin',
        'organization_admin',
        'platform_admin',
        'read_only_user',
        'security_analyst',
        'super_admin',
      ].sort(),
    );
    expect(holders('integration:manage')).toEqual(
      ['domain_admin', 'organization_admin', 'super_admin'].sort(),
    );
    expect(TENANT_READ_PERMISSIONS).toContain('integration:read');
    expect(TENANT_READ_PERMISSIONS).not.toContain('integration:manage');
    for (const key of ['integration:read', 'integration:manage']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(PERMISSIONS.find((p) => p.key === key)!.description.length).toBeLessThanOrEqual(255);
    }
    // Neither quarantine_reviewer nor mailbox_user sees integrations.
    expect(role('quarantine_reviewer')).not.toContain('integration:read');
    expect(role('mailbox_user')).not.toContain('integration:read');
  });

  it('has exactly the 8 system roles of D8 plus mailbox_user (5.3) and compliance_officer (8.6), each referencing existing permissions only', () => {
    expect(SYSTEM_ROLES.map((r) => r.key)).toEqual([...SYSTEM_ROLE_KEYS]);
    expect([...SYSTEM_ROLE_KEYS]).toEqual([
      'super_admin',
      'platform_admin',
      'organization_admin',
      'domain_admin',
      'security_analyst',
      'quarantine_reviewer',
      'compliance_auditor',
      'read_only_user',
      'mailbox_user',
      'compliance_officer',
    ]);
    expect(SYSTEM_ROLES.map((r) => r.name)).toEqual([
      'Super Admin',
      'Platform Admin',
      'Organization Admin',
      'Domain Admin',
      'Security Analyst',
      'Quarantine Reviewer',
      'Compliance Auditor',
      'Read-only User',
      'Mailbox User',
      'Compliance Officer',
    ]);
    for (const r of SYSTEM_ROLES) {
      expect(new Set(r.permissions).size, r.key).toBe(r.permissions.length);
      for (const p of r.permissions) expect(keys, `${r.key} → ${p}`).toContain(p);
      expect(r.description.length, r.key).toBeGreaterThan(0);
    }
  });

  it('treats exactly the roles holding a platform:* permission as platform roles', () => {
    const platformRoles = SYSTEM_ROLES.filter((r) =>
      r.permissions.some((p) => p.startsWith('platform:')),
    ).map((r) => r.key);
    expect(platformRoles).toEqual([...PLATFORM_ROLE_KEYS]);
    expect([...PLATFORM_ROLE_KEYS]).toEqual(['super_admin', 'platform_admin']);
  });

  it('maps the roles exactly as D8 describes', () => {
    const read = TENANT_READ_PERMISSIONS;
    const expected: Record<string, readonly PermissionKey[]> = {
      super_admin: keys as PermissionKey[],
      platform_admin: [
        'platform:organizations',
        'platform:operations',
        'platform:tenant_override',
        'platform:dead_letter_replay',
        'platform:scan_training',
        'platform:threat_intel_manage',
        'platform:scan_rescan',
        ...read,
        'audit:read',
        'threat_intel:read',
        'ato:read',
        'assistant:use',
        'threat_incidents:read',
        'threat_campaigns:read',
        'false_positives:read',
      ],
      organization_admin: TENANT_PERMISSIONS.filter((k) => !ARCHIVE_ACCESS_PERMISSIONS.includes(k)),
      domain_admin: [
        'organization:read',
        'user:read',
        'domain:read',
        'domain:manage',
        'domain:dkim_rotate',
        'domain:routing_manage',
        'connector:read',
        'connector:manage',
        'policy:read',
        'message:read',
        'delivery:read',
        'delivery:suppression_manage',
        'quarantine:read',
        'report:read',
        'integration:read',
        'integration:manage',
        'journal:read',
        'journal:manage',
        'assistant:use',
        'remediation:read',
      ],
      security_analyst: [
        'organization:read',
        'domain:read',
        'policy:read',
        'policy:manage',
        'message:read',
        'message:read_content',
        'message:rescan',
        'scan:settings_manage',
        'delivery:read',
        'quarantine:read',
        'quarantine:preview',
        'quarantine:release',
        'quarantine:approve',
        'quarantine:reject',
        'quarantine:delete',
        'quarantine:manage',
        'report:read',
        'archive:read',
        'audit:read',
        'bec:read',
        'bec:manage',
        'bec:feedback',
        'dlp:read',
        'dlp:manage',
        'dlp:evidence_read',
        'threat_intel:read',
        'webhook:read',
        'message:reveal',
        'archive:search',
        'ato:read',
        'ato:manage',
        'ato:respond',
        'integration:read',
        'journal:read',
        'assistant:use',
        'remediation:read',
        'remediation:write',
        'remediation:purge',
        'threat_intel:manage',
        'threat_incidents:read',
        'threat_incidents:manage',
        'threat_campaigns:read',
        'ai_analysis:use',
        'false_positives:read',
        'false_positives:review',
      ],
      quarantine_reviewer: [
        'organization:read',
        'message:read',
        'delivery:read',
        'quarantine:read',
        'quarantine:release',
        'quarantine:approve',
        'quarantine:reject',
        'quarantine:delete',
        'quarantine:request_release',
        'report:read',
        'assistant:use',
      ],
      compliance_auditor: [
        ...read,
        'audit:read',
        'archive:export',
        'bec:read',
        'dlp:read',
        'dlp:evidence_read',
        'billing:read',
        'webhook:read',
        'message:reveal',
        'archive:search',
        'archive:retrieve',
        'ediscovery:manage',
        'ato:read',
        'assistant:use',
        'threat_incidents:read',
        'threat_campaigns:read',
        'false_positives:read',
      ],
      read_only_user: [...read, 'assistant:use'],
      mailbox_user: ['quarantine:self'],
      compliance_officer: [
        'organization:read',
        'user:read',
        'domain:read',
        'journal:read',
        'archive:read',
        ...ARCHIVE_ACCESS_PERMISSIONS,
        'message:reveal',
        'audit:read',
        'report:read',
        'assistant:use',
      ],
    };
    expect(Object.keys(expected)).toEqual([...SYSTEM_ROLE_KEYS]);
    for (const [key, permissions] of Object.entries(expected)) {
      expect(sorted(role(key)), key).toEqual(sorted(permissions));
    }
    // Step 4.4 (B18): the BEC permissions are tenant permissions with these holders.
    const bec = (key: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(key)).map(
        (r) => r.key,
      );
    expect(bec('bec:read')).toEqual([
      'super_admin',
      'organization_admin',
      'security_analyst',
      'compliance_auditor',
    ]);
    for (const key of ['bec:manage', 'bec:feedback']) {
      expect(bec(key), key).toEqual(['super_admin', 'organization_admin', 'security_analyst']);
    }
    expect(bec('bec:feedback_export')).toEqual(['super_admin', 'organization_admin']);
    for (const key of ['bec:read', 'bec:manage', 'bec:feedback', 'bec:feedback_export']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
    }
    // Step 4.5 (D21): the DLP permissions are tenant permissions with these holders; never in
    // TENANT_READ_PERMISSIONS, so read_only_user and platform_admin hold none of them.
    expect(bec('dlp:read')).toEqual([
      'super_admin',
      'organization_admin',
      'security_analyst',
      'compliance_auditor',
    ]);
    expect(bec('dlp:manage')).toEqual(['super_admin', 'organization_admin', 'security_analyst']);
    expect(bec('dlp:evidence_read')).toEqual([
      'super_admin',
      'organization_admin',
      'security_analyst',
      'compliance_auditor',
    ]);
    expect(bec('dlp:compliance_manage')).toEqual(['super_admin', 'organization_admin']);
    for (const key of ['dlp:read', 'dlp:manage', 'dlp:evidence_read', 'dlp:compliance_manage']) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
      expect(role('read_only_user'), key).not.toContain(key);
      expect(role('platform_admin'), key).not.toContain(key);
      expect(role('quarantine_reviewer'), key).not.toContain(key);
      expect(role('domain_admin'), key).not.toContain(key);
    }
    // DKIM rotation (step 2.1 D14): domain admin, organization admin and super admin only.
    const rotators = SYSTEM_ROLES.filter((r) =>
      (r.permissions as readonly string[]).includes('domain:dkim_rotate'),
    ).map((r) => r.key);
    expect(rotators).toEqual(['super_admin', 'organization_admin', 'domain_admin']);
    expect(TENANT_READ_PERMISSIONS).not.toContain('domain:dkim_rotate');
    // Content access stays with the roles that investigate messages.
    expect(role('platform_admin')).not.toContain('message:read_content');
    expect(role('quarantine_reviewer')).not.toContain('message:read_content');
    // SMTP connectors (step 2.2): managed by domain admin, organization admin and super admin.
    const connectorManagers = SYSTEM_ROLES.filter((r) =>
      (r.permissions as readonly string[]).includes('connector:manage'),
    ).map((r) => r.key);
    expect(connectorManagers).toEqual(['super_admin', 'organization_admin', 'domain_admin']);
    expect(TENANT_READ_PERMISSIONS).toContain('connector:read');
    expect(TENANT_READ_PERMISSIONS).not.toContain('connector:manage');
    // Step 2.3 (R13): routing changes are separate from domain:manage; delivery status is read
    // by every built-in role (TENANT_READ plus the explicit tenant roles).
    const holders = (key: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(key)).map(
        (r) => r.key,
      );
    expect(holders('domain:routing_manage')).toEqual([
      'super_admin',
      'organization_admin',
      'domain_admin',
    ]);
    expect(TENANT_READ_PERMISSIONS).not.toContain('domain:routing_manage');
    // mailbox_user (5.3) and compliance_officer (8.6, archive access only) do not read deliveries.
    expect(holders('delivery:read')).toEqual(
      SYSTEM_ROLE_KEYS.filter((k) => k !== 'mailbox_user' && k !== 'compliance_officer'),
    );
    expect(TENANT_PERMISSIONS).toContain('domain:routing_manage');
    expect(TENANT_PERMISSIONS).toContain('delivery:read');
    // Step 3.3 (L10.2): the administrative rescan is a tenant write permission.
    expect(holders('message:rescan')).toEqual([
      'super_admin',
      'organization_admin',
      'security_analyst',
    ]);
    expect(TENANT_PERMISSIONS).toContain('message:rescan');
    expect(TENANT_READ_PERMISSIONS).not.toContain('message:rescan');
    // Step 4.1 (S8, S16): tenant scan thresholds are a tenant write permission.
    expect(holders('scan:settings_manage')).toEqual([
      'super_admin',
      'organization_admin',
      'security_analyst',
    ]);
    expect(TENANT_PERMISSIONS).toContain('scan:settings_manage');
    expect(TENANT_READ_PERMISSIONS).not.toContain('scan:settings_manage');
    // Step 4.1 (S13): training the shared classifiers is platform-only.
    expect(holders('platform:scan_training')).toEqual(['super_admin', 'platform_admin']);
    expect(PLATFORM_PERMISSIONS).toContain('platform:scan_training');
    // Step 4.2 (A13, A16, A17): the hash catalog and bulk rescans are platform-only.
    for (const key of ['platform:threat_intel_manage', 'platform:scan_rescan'] as const) {
      expect(holders(key), key).toEqual(['super_admin', 'platform_admin']);
      expect(PLATFORM_PERMISSIONS).toContain(key);
      expect(TENANT_PERMISSIONS).not.toContain(key);
    }
    // Step ATP-1 (§3.4) widened the description (sources and feeds, indicators, hashes).
    expect(PERMISSIONS.find((p) => p.key === 'platform:threat_intel_manage')?.description).toBe(
      "Manage the platform's threat intelligence: sources and feeds, indicators and known-threat " +
        'file hashes',
    );
    expect(PERMISSIONS.find((p) => p.key === 'platform:scan_rescan')?.description).toBe(
      'Start and cancel bulk attachment rescans',
    );
  });

  it('grants the quarantine permissions exactly as the step 5.3 Q25 matrix', () => {
    const holders = (key: string) =>
      SYSTEM_ROLES.filter((r) => (r.permissions as readonly string[]).includes(key)).map(
        (r) => r.key,
      );
    const readers = [
      'super_admin',
      'platform_admin',
      'organization_admin',
      'domain_admin',
      'security_analyst',
      'quarantine_reviewer',
      'compliance_auditor',
      'read_only_user',
    ];
    expect(holders('quarantine:read')).toEqual(readers);
    expect(holders('quarantine:preview')).toEqual([
      'super_admin',
      'organization_admin',
      'security_analyst',
    ]);
    for (const key of ['quarantine:release', 'quarantine:delete'] as const) {
      expect(holders(key), key).toEqual([
        'super_admin',
        'organization_admin',
        'security_analyst',
        'quarantine_reviewer',
      ]);
    }
    for (const key of ['quarantine:approve', 'quarantine:reject'] as const) {
      expect(holders(key), key).toEqual([
        'super_admin',
        'organization_admin',
        'security_analyst',
        'quarantine_reviewer',
      ]);
    }
    expect(holders('quarantine:manage')).toEqual([
      'super_admin',
      'organization_admin',
      'security_analyst',
    ]);
    expect(holders('quarantine:download')).toEqual(['super_admin', 'organization_admin']);
    expect(holders('quarantine:request_release')).toEqual([
      'super_admin',
      'organization_admin',
      'quarantine_reviewer',
    ]);
    expect(holders('quarantine:self')).toEqual([
      'super_admin',
      'organization_admin',
      'mailbox_user',
    ]);
    // The end-user role holds nothing else; quarantine:self is never a read permission.
    expect(role('mailbox_user')).toEqual(['quarantine:self']);
    for (const key of [
      'quarantine:preview',
      'quarantine:approve',
      'quarantine:reject',
      'quarantine:manage',
      'quarantine:download',
      'quarantine:self',
    ]) {
      expect(TENANT_PERMISSIONS, key).toContain(key);
      expect(PLATFORM_PERMISSIONS, key).not.toContain(key);
      expect(TENANT_READ_PERMISSIONS, key).not.toContain(key);
    }
    expect(PLATFORM_ROLE_KEYS).not.toContain('mailbox_user');
  });

  it('maps every retired step-1.1 role key to an existing, non-retired role', () => {
    expect(RETIRED_ROLE_KEYS).toEqual({
      platform_support: 'platform_admin',
      tenant_admin: 'organization_admin',
      security_admin: 'organization_admin',
      helpdesk: 'quarantine_reviewer',
      auditor: 'compliance_auditor',
      end_user: 'read_only_user',
    });
    for (const [retired, target] of Object.entries(RETIRED_ROLE_KEYS)) {
      expect(SYSTEM_ROLE_KEYS as readonly string[], retired).not.toContain(retired);
      expect(SYSTEM_ROLE_KEYS, retired).toContain(target);
    }
  });

  it('defines the platform organization as catalog data with mandatory MFA', () => {
    expect(PLATFORM_ORGANIZATION_SLUG).toBe('platform');
    expect(PLATFORM_ORGANIZATION).toMatchObject({
      slug: 'platform',
      plan: 'enterprise',
      dataRegion: 'ap-south-1',
      mfaRequired: true,
    });
    expect(PLANS.map((p) => p.code)).toContain(PLATFORM_ORGANIZATION.plan);
  });

  it('seeds demo users with current role keys, platform roles only in the platform org', () => {
    expect(DEMO.users.map((u) => [u.email, u.organization, u.role])).toEqual([
      ['admin@gateway.test', 'demo', 'organization_admin'],
      ['analyst@gateway.test', 'demo', 'security_analyst'],
      ['operator@gateway.test', 'platform', 'super_admin'],
    ]);
    for (const u of DEMO.users) {
      const isPlatformRole = (PLATFORM_ROLE_KEYS as readonly string[]).includes(u.role);
      expect(isPlatformRole, u.email).toBe(u.organization === 'platform');
    }
  });

  it('defines the five plans with every limit and feature key', () => {
    expect(PLANS.map((p) => p.code)).toEqual([
      'trial',
      'standard',
      'enterprise',
      'dedicated',
      'archive_only',
    ]);
    for (const plan of PLANS) {
      expect(Object.keys(plan.limits).sort(), plan.code).toEqual([...LIMIT_KEYS].sort());
      expect(Object.keys(plan.features).sort(), plan.code).toEqual([...FEATURE_KEYS].sort());
      for (const value of Object.values(plan.limits))
        expect(Number.isInteger(value) && value >= 0).toBe(true);
    }
  });

  it('defines the step 2.2 SMTP recipient rate limits per plan (D6)', () => {
    const smtpLimits = Object.fromEntries(
      PLANS.map((p) => [
        p.code,
        [
          p.limits.inbound_recipients_per_minute,
          p.limits.outbound_recipients_per_minute,
          p.limits.outbound_recipients_per_day,
        ],
      ]),
    );
    // Design plan names: starter = trial, business = standard.
    expect(smtpLimits).toEqual({
      trial: [600, 60, 2_000],
      standard: [3_000, 300, 50_000],
      enterprise: [12_000, 1_200, 500_000],
      dedicated: [30_000, 3_000, 2_000_000],
      // Step 8.6 (D13): no mail filtering, so no SMTP recipients at all.
      archive_only: [0, 0, 0],
    });
  });

  it('defines the step 8.6 journal intake feature, limits and the archive_only plan (D13, ADR-0090)', () => {
    expect(FEATURE_KEYS.at(-3)).toBe('journal_intake');
    expect(OPERATOR_ENABLED_FEATURE_KEYS).not.toContain('journal_intake');
    const byCode = Object.fromEntries(PLANS.map((p) => [p.code, p]));
    expect(
      Object.fromEntries(
        PLANS.map((p) => [
          p.code,
          [
            p.features.journal_intake,
            p.limits.journal_intake_messages_per_minute,
            p.limits.journal_intake_max_message_bytes,
          ],
        ]),
      ),
    ).toEqual({
      trial: [false, 0, 0],
      standard: [false, 0, 0],
      enterprise: [true, 6_000, 50 * 1024 * 1024],
      dedicated: [true, 20_000, 50 * 1024 * 1024],
      archive_only: [true, 6_000, 50 * 1024 * 1024],
    });
    const plan = byCode.archive_only!;
    expect(plan.name).toBe('Archive only');
    expect(FEATURE_KEYS.filter((key) => plan.features[key])).toEqual([
      'archiving',
      'api_access',
      'sso',
      'webhooks',
      'journal_intake',
    ]);
    // serviceProfile = archive_only: neither inbound nor outbound filtering, archiving on.
    expect(plan.features.inbound_filtering).toBe(false);
    expect(plan.features.outbound_filtering).toBe(false);
    expect(plan.limits).toEqual({
      messages_per_day: 0,
      max_domains: 100,
      max_users: 10_000,
      max_message_size_bytes: 50 * 1024 * 1024,
      api_requests_per_minute: 1_200,
      quarantine_retention_days: 0,
      archive_retention_days: 3_650,
      inbound_recipients_per_minute: 0,
      outbound_recipients_per_minute: 0,
      outbound_recipients_per_domain_per_minute: 0,
      outbound_recipients_per_day: 0,
      journal_intake_messages_per_minute: 6_000,
      journal_intake_max_message_bytes: 50 * 1024 * 1024,
    });
    expect(LIMIT_KEYS.slice(-2)).toEqual([
      'journal_intake_messages_per_minute',
      'journal_intake_max_message_bytes',
    ]);
  });

  it('defines the step 2.3 per-destination-domain limit as half the per-minute limit (R11)', () => {
    for (const plan of PLANS) {
      // 0 = no outbound delivery at all (step 8.6 archive_only), so the domain limit is 0 too.
      expect(plan.limits.outbound_recipients_per_domain_per_minute, plan.code).toBe(
        plan.limits.outbound_recipients_per_minute === 0
          ? 0
          : Math.max(1, Math.floor(plan.limits.outbound_recipients_per_minute / 2)),
      );
    }
    expect(
      Object.fromEntries(
        PLANS.map((p) => [p.code, p.limits.outbound_recipients_per_domain_per_minute]),
      ),
    ).toEqual({ trial: 30, standard: 150, enterprise: 600, dedicated: 1_500, archive_only: 0 });
  });

  it('defines the destination provider presets of R2 with valid anchored patterns', () => {
    expect(MAIL_DESTINATION_PRESETS.map((p) => p.provider)).toEqual([
      'microsoft_365',
      'google_workspace',
    ]);
    const [m365, google] = MAIL_DESTINATION_PRESETS;
    expect(m365).toMatchObject({
      displayName: 'Microsoft 365 (Exchange Online)',
      defaultServers: null,
      port: 25,
      tlsMode: 'verify',
      tlsVerifyNames: 'nexthop:mail.protection.outlook.com:.mail.protection.outlook.com',
      maxServers: 1,
      documentationUrl: 'docs/domains/destination-servers.md#microsoft-365',
    });
    expect(google).toMatchObject({
      displayName: 'Google Workspace (Gmail)',
      hostHint: null,
      port: 25,
      tlsMode: 'verify',
      tlsVerifyNames: 'nexthop:mx.google.com:.aspmx.l.google.com',
      maxServers: 5,
      documentationUrl: 'docs/domains/destination-servers.md#google-workspace',
    });
    expect(google!.defaultServers).toEqual([
      { host: 'aspmx.l.google.com', priority: 1 },
      { host: 'alt1.aspmx.l.google.com', priority: 5 },
      { host: 'alt2.aspmx.l.google.com', priority: 5 },
      { host: 'alt3.aspmx.l.google.com', priority: 10 },
      { host: 'alt4.aspmx.l.google.com', priority: 10 },
    ]);
    const matches = (patterns: readonly string[], host: string) =>
      patterns.some((p) => new RegExp(p).test(host));
    for (const preset of MAIL_DESTINATION_PRESETS) {
      for (const pattern of preset.hostPatterns) {
        expect(pattern.startsWith('^') && pattern.endsWith('$'), pattern).toBe(true);
      }
      expect(preset.defaultServers?.length ?? 1).toBeLessThanOrEqual(preset.maxServers);
      for (const server of preset.defaultServers ?? []) {
        expect(matches(preset.hostPatterns, server.host), server.host).toBe(true);
      }
    }
    expect(matches(m365!.hostPatterns, 'contoso-com.mail.protection.outlook.com')).toBe(true);
    expect(matches(m365!.hostPatterns, 'contoso-com.o-v1.mx.microsoft')).toBe(true);
    expect(matches(m365!.hostPatterns, 'mail.protection.outlook.com')).toBe(false);
    expect(matches(m365!.hostPatterns, 'x.mail.protection.outlook.com.evil.test')).toBe(false);
    expect(matches(google!.hostPatterns, 'alt5.aspmx.l.google.com')).toBe(false);
    expect(matches(google!.hostPatterns, 'aspmxxl.google.com')).toBe(false);
    expect(DEMO.inboundMailServer).toEqual({
      host: 'mail.gateway.test',
      port: 25,
      provider: 'custom',
    });
  });

  it('defines the demo policy as the policy-dsl/1 document of step 5.2 §3', () => {
    expect(DEMO_POLICY_DSL_VERSION).toBe('policy-dsl/1');
    expect(DEMO.policy.name).toBe('Quarantine malware and phishing');
    expect(DEMO.policy.dslVersion).toBe(DEMO_POLICY_DSL_VERSION);
    expect(DEMO.policy.definition).toEqual({
      dslVersion: 'policy-dsl/1',
      direction: 'inbound',
      priority: 100,
      rules: [
        {
          id: 'quarantine-malware-phishing',
          priority: 10,
          when: { field: 'risk.verdict', op: 'in', value: ['malware', 'phishing'] },
          actions: [{ type: 'QUARANTINE' }, { type: 'TAG', label: 'sample-policy' }],
        },
      ],
    });
    // The publish facts stored with the version match the document.
    expect(DEMO.policy.ruleCount).toBe(DEMO.policy.definition.rules.length);
    expect(DEMO.policy.hasOverrideRules).toBe(false);
    expect(DEMO.policy.references).toEqual({ departmentIds: [], userIds: [] });
  });

  it('has unique system setting keys', () => {
    const settingKeys = SYSTEM_SETTINGS.map((s) => s.key);
    expect(new Set(settingKeys).size).toBe(settingKeys.length);
  });
});
