import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { readPortalUsage, staleOutputs } from '../../scripts/generate-registry';
import {
  buildRegistry,
  freeFormResponsePaths,
  isPlatformOnly,
  normalizeSchema,
  organizationFieldPaths,
  responseOrganizationFields,
  successResponseSchema,
  toolNameOf,
  untrustedFieldsOf,
  type OpenApiDocument,
} from './build';
import {
  CONFIRMATION_SPECS,
  confirmationSpecOf,
  type ConfirmationSpec,
} from '../confirmations/specs';
import {
  organizationInputPaths,
  organizationScopeIssues,
  registryConsistencyIssues,
} from './consistency';
import { ASSISTANT_EXCLUDED_PERMISSIONS } from './scope';
import {
  AI2_WRITES_TESTED_BY,
  AI3_WRITES_TESTED_BY,
  AI4_WRITES_TESTED_BY,
  AI5_WRITES_TESTED_BY,
  API_MODE_PORTAL_ONLY_WRITES,
  API_MODE_WRITES_TESTED_BY,
  API_MODE_WRITES_TESTED_BY_SUITE,
  ASSISTANT_PROGRAM_PHASE,
  CRITICAL_OPERATIONS,
  CROSS_ORGANIZATION_OPERATIONS,
  OWN_ACCOUNT_READS,
  PLATFORM_GLOBAL_TOOLS,
  RISK_OVERRIDES,
  COMPLIANCE_WRITES_TESTED_BY,
  INTEGRATIONS_WRITES_TESTED_BY,
  ATO_WRITES_TESTED_BY,
  DETECTION_WRITES_TESTED_BY,
  PLATFORM_OPS_WRITES_TESTED_BY,
  DOMAIN_WRITES_TESTED_BY,
  IDENTITY_WRITES_TESTED_BY,
  TENANT_ADMIN_WRITES_TESTED_BY,
  CONTROLLER_HINTS,
  MAIL_OPS_WRITES_TESTED_BY,
  POLICY_WRITES_TESTED_BY,
  NOT_APPLICABLE_REASONS,
  NOT_APPLICABLE_TAGS,
  OPERATION_OVERRIDES,
  READ_TOOLS_TESTED_BY,
  PLATFORM_THREAT_INTEL_PORTAL_ONLY_WRITES,
  THREAT_INTEL_WRITES_TESTED_BY,
  BEC_BRAND_WRITES_TESTED_BY,
  THREAT_INTEL_WRITES_TESTED_BY_SUITE,
  classifyOperation,
} from './manifest';
import {
  ALL_TOOLS,
  NATIVE_TOOLS,
  NOT_APPLICABLE_OPERATIONS,
  OPERATION_TOOLS,
  REDACTED_PARAM,
  REGISTRY_VERSION,
  isNativeTool,
  redactToolArguments,
  compileValidator,
  describeTool,
  enabledTools,
  findOperation,
  findTool,
  renderCatalogueIndex,
  satisfiesRequirement,
  toolSignature,
} from './registry';
import { ORG_SCOPES, PROGRAM_PHASES, type OperationOverride, type OperationTool } from './types';

const REPO = join(__dirname, '../../../..');
const openapi = JSON.parse(
  readFileSync(join(REPO, 'docs/api/openapi.json'), 'utf8'),
) as OpenApiDocument;
const METHODS = ['get', 'put', 'post', 'delete', 'patch'] as const;
const operations = Object.entries(openapi.paths).flatMap(([path, item]) =>
  METHODS.flatMap((method) => (item[method] ? [{ path, method, op: item[method] }] : [])),
);
const phase = (p: string) => PROGRAM_PHASES.indexOf(p as (typeof PROGRAM_PHASES)[number]);
const OPENAPI_IDS: ReadonlySet<string> = new Set(operations.map((o) => o.op.operationId!));

describe('registry check (generated outputs)', () => {
  it('operations.generated.ts and UI_TO_CHAT_CAPABILITY_MATRIX.md are in sync', async () => {
    expect(await staleOutputs()).toEqual([]);
  }, 60_000);

  it('the version is the first 16 hex of the content hash', () => {
    expect(REGISTRY_VERSION).toMatch(/^[0-9a-f]{16}$/);
  });
});

describe('registry completeness and consistency (D3)', () => {
  it('classifies every OpenAPI operation exactly once', () => {
    const ids = operations.map((o) => o.op.operationId).sort();
    const classified = [
      ...OPERATION_TOOLS.map((t) => t.operationId),
      ...NOT_APPLICABLE_OPERATIONS.map((o) => o.operationId),
    ].sort();
    expect(classified).toEqual(ids);
    for (const op of NOT_APPLICABLE_OPERATIONS)
      expect(op.reason.length, op.operationId).toBeGreaterThan(0);
  });

  it('requirement equals x-eg-permissions (authenticated when absent)', () => {
    for (const { op } of operations) {
      const record = findOperation(op.operationId!)!;
      const expected = op['x-eg-permissions'] ?? { mode: 'authenticated' };
      expect(record.requirement, op.operationId).toEqual(expected);
    }
  });

  it('x-eg-returns-secret operations and the auth/mfa/sessions/meta/assistant tags are not applicable (except the own-account reads, step AI-7a)', () => {
    for (const { op, method } of operations) {
      const notApplicable = NOT_APPLICABLE_OPERATIONS.some((o) => o.operationId === op.operationId);
      if (op['x-eg-returns-secret'] === true) expect(notApplicable, op.operationId).toBe(true);
      const ownAccountRead = method === 'get' && OWN_ACCOUNT_READS.has(op.operationId!);
      if ((op.tags ?? []).some((tag) => tag in NOT_APPLICABLE_TAGS))
        expect(notApplicable, op.operationId).toBe(!ownAccountRead);
    }
    expect(Object.keys(NOT_APPLICABLE_TAGS).sort()).toEqual([
      // Step ATP-8 A12: AI-assisted analysis is never a tool or write.
      'ai-analysis',
      'assistant',
      'auth',
      'meta',
      'mfa',
      'provider-notifications',
      'sessions',
    ]);
  });

  it('AI-6: enabled tools are within the program phase; writes are enabled only with testedBy, a spec and a template', () => {
    expect(ASSISTANT_PROGRAM_PHASE).toBe('AI-6');
    expect(PROGRAM_PHASES).toEqual(['AI-1', 'AI-2', 'AI-3', 'AI-R', 'AI-4', 'AI-5', 'AI-6']);
    expect(registryConsistencyIssues(ALL_TOOLS, { openApiOperationIds: OPENAPI_IDS })).toEqual([]);
    // AI-R adds no OpenAPI tool; every generated tool of AI-5 and later stays disabled.
    expect(OPERATION_TOOLS.some((t) => t.phase === 'AI-R')).toBe(false);
    for (const tool of OPERATION_TOOLS) {
      if (tool.enabled) {
        expect(phase(tool.phase), tool.name).toBeLessThanOrEqual(phase(ASSISTANT_PROGRAM_PHASE));
        expect(tool.status, tool.name).toBe('IMPLEMENTED');
        if (tool.access === 'read') expect(tool.testedBy, tool.name).toBe(READ_TOOLS_TESTED_BY);
        else {
          expect(tool.testedBy, tool.name).toBe(
            AI2_WRITES_TESTED_BY[tool.operationId] ??
              AI3_WRITES_TESTED_BY[tool.operationId] ??
              AI4_WRITES_TESTED_BY[tool.operationId] ??
              AI5_WRITES_TESTED_BY[tool.operationId] ??
              API_MODE_WRITES_TESTED_BY[tool.operationId] ??
              THREAT_INTEL_WRITES_TESTED_BY[tool.operationId] ??
              BEC_BRAND_WRITES_TESTED_BY[tool.operationId],
          );
          expect(confirmationSpecOf(tool.operationId), tool.name).toBeDefined();
          expect(['low', 'medium', 'high'], tool.name).toContain(tool.risk);
        }
      } else {
        expect(tool.status, tool.name).toBe('MISSING');
        expect(phase(tool.phase), tool.name).toBeGreaterThan(phase(ASSISTANT_PROGRAM_PHASE));
      }
    }
    const policyWrites = Object.values(AI2_WRITES_TESTED_BY).filter(
      (suite) => suite === POLICY_WRITES_TESTED_BY,
    );
    const mailOps = Object.values(AI2_WRITES_TESTED_BY).filter(
      (suite) => suite === MAIL_OPS_WRITES_TESTED_BY,
    );
    expect([policyWrites.length, mailOps.length]).toEqual([11, 20]);
    const ai3 = (suite: string) =>
      Object.values(AI3_WRITES_TESTED_BY).filter((value) => value === suite).length;
    expect([
      ai3(IDENTITY_WRITES_TESTED_BY),
      ai3(DOMAIN_WRITES_TESTED_BY),
      ai3(TENANT_ADMIN_WRITES_TESTED_BY),
    ]).toEqual([18, 10, 13]);
    const ai4 = (suite: string) =>
      Object.values(AI4_WRITES_TESTED_BY).filter((value) => value === suite).length;
    expect([
      ai4(ATO_WRITES_TESTED_BY),
      ai4(DETECTION_WRITES_TESTED_BY),
      ai4(PLATFORM_OPS_WRITES_TESTED_BY),
    ]).toEqual([22, 34, 4]);
    expect(Object.keys(AI4_WRITES_TESTED_BY)).toHaveLength(60);
    const ai5 = (suite: string) =>
      Object.values(AI5_WRITES_TESTED_BY).filter((value) => value === suite).length;
    expect([ai5(COMPLIANCE_WRITES_TESTED_BY), ai5(INTEGRATIONS_WRITES_TESTED_BY)]).toEqual([16, 9]);
    // Nine critical operations of §4.4 plus the step API-3 hard-delete purge (C15).
    expect(NOT_APPLICABLE_OPERATIONS.filter((o) => o.risk === 'critical')).toHaveLength(10);
    // 20 of step API-3 plus the 2 of step API-4 (design note 38 B10).
    expect(Object.values(API_MODE_WRITES_TESTED_BY)).toEqual(
      Array(22).fill(API_MODE_WRITES_TESTED_BY_SUITE),
    );
    for (const op of NOT_APPLICABLE_OPERATIONS.filter((o) => o.risk === 'critical'))
      expect(findTool(toolNameOf(op.operationId)), op.operationId).toBeUndefined();
  });

  it('AI-2 totals: 348 tools, 209 enabled (174 AI-1 + 35 AI-2), 139 missing', () => {
    if (OPERATION_TOOLS.length !== 348) return; // later steps add tools; the rules above still hold
    const count = (pred: (t: (typeof OPERATION_TOOLS)[number]) => boolean) =>
      OPERATION_TOOLS.filter(pred).length;
    expect(count((t) => t.enabled)).toBe(209);
    expect(count((t) => t.status === 'IMPLEMENTED')).toBe(209);
    expect(count((t) => t.status === 'MISSING')).toBe(139);
    expect(count((t) => t.enabled && t.phase === 'AI-2')).toBe(35);
    expect(count((t) => t.enabled && t.phase === 'AI-2' && t.access === 'write')).toBe(31);
    expect(count((t) => t.enabled && t.phase !== 'AI-1' && t.phase !== 'AI-2')).toBe(0);
  });

  it('AI-3 totals (design 30 D1): 422 operations, 349 tools, 257 enabled (179 reads, 78 writes)', () => {
    if (operations.length !== 422) return; // later steps add operations; the rules above still hold
    const count = (pred: (t: (typeof OPERATION_TOOLS)[number]) => boolean) =>
      OPERATION_TOOLS.filter(pred).length;
    expect(OPERATION_TOOLS).toHaveLength(349);
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(73);
    expect(count((t) => t.enabled)).toBe(257);
    expect(count((t) => t.enabled && t.access === 'read')).toBe(179);
    expect(count((t) => t.enabled && t.access === 'write')).toBe(78);
    expect(count((t) => t.status === 'MISSING')).toBe(92);
    expect(count((t) => t.status === 'MISSING' && t.access === 'read')).toBe(3);
    expect(Object.fromEntries(PROGRAM_PHASES.map((p) => [p, count((t) => t.phase === p)]))).toEqual(
      { 'AI-1': 174, 'AI-2': 35, 'AI-3': 48, 'AI-R': 0, 'AI-4': 66, 'AI-5': 26, 'AI-6': 0 },
    );
    expect(count((t) => t.enabled && phase(t.phase) > phase('AI-3'))).toBe(0);
    const writesByRisk = Object.fromEntries(
      ['low', 'medium', 'high'].map((r) => [
        r,
        count((t) => t.enabled && t.access === 'write' && t.phase === 'AI-3' && t.risk === r),
      ]),
    );
    expect(writesByRisk).toEqual({ low: 8, medium: 13, high: 26 });
  });

  it('AI-3 manifest: risks of D2, webhooks_test is a low write, api_keys_get an AI-3 read', () => {
    const risks = Object.fromEntries(
      [
        'users_invite',
        'roles_update',
        'domain_destinations_replace',
        'scan_settings_replace',
        'smtp_connectors_update',
        'webhooks_test',
      ].map((name) => [name, findTool(name)!.risk]),
    );
    expect(risks).toEqual({
      users_invite: 'high',
      roles_update: 'high',
      domain_destinations_replace: 'high',
      scan_settings_replace: 'high',
      smtp_connectors_update: 'medium',
      webhooks_test: 'low',
    });
    expect(findTool('webhooks_test')).toMatchObject({
      access: 'write',
      confirm: 'confirm',
      phase: 'AI-3',
      enabled: true,
      testedBy: TENANT_ADMIN_WRITES_TESTED_BY,
    });
    expect(findTool('api_keys_get')).toMatchObject({
      access: 'read',
      phase: 'AI-3',
      enabled: true,
      testedBy: READ_TOOLS_TESTED_BY,
    });
    expect(findTool('roles_create')!.display.refField).toBe('key');
    expect(findTool('users_list_sessions')!.untrustedFields).toContain('data[].userAgent');
    expect(findTool('users_list')!.untrustedFields).toContain('data[].displayName');
    expect(findTool('webhook_deliveries_get')!.untrustedFields).toEqual(
      expect.arrayContaining(['attempts[].responseSnippet', 'attempts[].errorCode', 'lastError']),
    );
  });

  it('AI-4 manifest: risks of D2, the four new reads, untrusted fields of D7, redactParams of D9', () => {
    const risks = Object.fromEntries(
      [
        'ato_accounts_add_trusted_context',
        'bec_trusted_senders_create',
        'dlp_exceptions_create',
        'ato_settings_update',
        'ato_providers_update',
        'ato_providers_create',
        'ato_providers_health_check',
        'ato_account_mailbox_refresh',
        // unchanged §4.4 rules (design D2 "unchanged and right")
        'ato_responses_request',
        'ato_responses_approve',
        'ato_responses_rollback',
        'ato_responses_reject',
        'ato_responses_cancel',
        'ato_accounts_update',
        'ato_accounts_set_override',
        'ato_accounts_clear_override',
        'ato_accounts_remove_trusted_context',
        'ato_providers_remove',
        'ato_providers_backfill',
        'bec_feedback_delete_suppression',
        'dlp_compliance_enable',
        'risk_profiles_update_draft',
        'risk_profiles_publish',
        'risk_profiles_reset',
        'threat_hashes_add',
      ].map((name) => [name, findTool(name)!.risk]),
    );
    expect(risks).toEqual({
      ato_accounts_add_trusted_context: 'high',
      bec_trusted_senders_create: 'high',
      dlp_exceptions_create: 'high',
      ato_settings_update: 'high',
      ato_providers_update: 'high',
      ato_providers_create: 'medium',
      ato_providers_health_check: 'low',
      ato_account_mailbox_refresh: 'low',
      ato_responses_request: 'high',
      ato_responses_approve: 'high',
      ato_responses_rollback: 'high',
      ato_responses_reject: 'medium',
      ato_responses_cancel: 'medium',
      ato_accounts_update: 'low',
      ato_accounts_set_override: 'medium',
      ato_accounts_clear_override: 'low',
      ato_accounts_remove_trusted_context: 'high',
      ato_providers_remove: 'high',
      ato_providers_backfill: 'medium',
      bec_feedback_delete_suppression: 'medium',
      dlp_compliance_enable: 'high',
      risk_profiles_update_draft: 'medium',
      risk_profiles_publish: 'medium',
      risk_profiles_reset: 'high',
      threat_hashes_add: 'high',
    });
    for (const name of [
      'bec_trusted_senders_get',
      'bec_feedback_get_suppression',
      'dlp_exceptions_get',
      'threat_indicators_get',
    ])
      expect(findTool(name), name).toMatchObject({
        access: 'read',
        phase: 'AI-4',
        enabled: true,
        testedBy: READ_TOOLS_TESTED_BY,
      });
    expect(findTool('threat_indicators_get')!.platformOnly).toBe(true);
    expect(findTool('bec_feedback_get_suppression')!.untrustedFields).toEqual(['senderValue']);
    // Step ATP-1: feed tags and suppression reasons are third-party / operator text too.
    expect(findTool('threat_indicators_get')!.untrustedFields).toEqual([
      'value',
      'tags',
      'suppressionReason',
    ]);
    expect(findTool('bec_trusted_senders_get')!.untrustedFields).toEqual([]);
    expect(findTool('dlp_exceptions_get')!.untrustedFields).toEqual([]);
    expect(findTool('ato_responses_get')!.untrustedFields).toEqual([
      'requestReason',
      'decisionReason',
      'rollbackReason',
      'params.description',
    ]);
    expect(findTool('ato_responses_list')!.untrustedFields).toEqual(
      expect.arrayContaining(['data[].requestReason', 'data[].params.description']),
    );
    expect(findTool('ato_account_mailbox_get')!.untrustedFields).toEqual(
      expect.arrayContaining(['items[].targetDomain', 'identities[].userPrincipalName']),
    );
    expect(findTool('risk_dry_run_dry_run')!.untrustedFields).toEqual(
      expect.arrayContaining(['result.explanation.text', 'result.explanation.lines[].params']),
    );
    expect(findTool('dlp_patterns_test')!.redactParams).toEqual(['body.sample', 'body.pattern']);
    expect(ALL_TOOLS.filter((t) => t.redactParams.length > 0).map((t) => t.name)).toEqual([
      'dlp_patterns_test',
    ]);
    expect(findTool('threat_hashes_add')!.display.refField).toBe('sha256');
    // D11: the platform writes are platform-only (absent for customers); step AI-7a kept only the
    // platform catalogue writes (rescans, dead-letter replay and scan training are portal only).
    for (const name of [
      'threat_hashes_add',
      'threat_hashes_remove',
      'threat_indicators_add',
      'threat_indicators_remove',
    ]) {
      expect(findTool(name)!.platformOnly, name).toBe(true);
      expect(findTool(name)!.testedBy, name).toBe(PLATFORM_OPS_WRITES_TESTED_BY);
    }
    const customer = enabledTools(
      [
        ...new Set(
          ALL_TOOLS.flatMap((t) =>
            t.requirement.mode === 'authenticated' ? [] : t.requirement.permissions,
          ),
        ),
      ].filter((p) => !p.startsWith('platform:')),
      false,
    );
    expect(customer.some((t) => t.platformOnly)).toBe(false);
    const matrix = readFileSync(
      join(REPO, 'docs/assistant/UI_TO_CHAT_CAPABILITY_MATRIX.md'),
      'utf8',
    );
    expect(matrix).toMatch(
      /`dlp_patterns_test` \(redacted: body\.sample, body\.pattern, stored as \[redacted\]/,
    );
    expect(matrix).toMatch(
      /`ato_responses_approve` \(guard: not requester; guard: canDecide = true\)/,
    );
    expect(matrix).toMatch(/confirm ↑ high when body\.protected = true/);
  });

  it('redactToolArguments replaces the redactParams paths with [redacted] in a copy (D9)', () => {
    const test = findTool('dlp_patterns_test')!;
    const args = {
      body: { pattern: '\\b\\d{4}\\b', sample: 'the sample text 1234', validator: 'none' },
    };
    const { args: stored, redacted } = redactToolArguments(test, args);
    expect(redacted).toBe(true);
    expect(stored).toEqual({
      body: { pattern: REDACTED_PARAM, sample: REDACTED_PARAM, validator: 'none' },
    });
    expect(REDACTED_PARAM).toBe('[redacted]');
    // The loopback arguments keep the real values.
    expect(args.body.sample).toBe('the sample text 1234');
    // Absent paths are not added; tools without redactParams are copied unchanged.
    expect(redactToolArguments(test, { body: { validator: 'luhn' } })).toEqual({
      args: { body: { validator: 'luhn' } },
      redacted: false,
    });
    expect(redactToolArguments(test, { body: 'x' })).toEqual({
      args: { body: 'x' },
      redacted: false,
    });
    const list = findTool('policy_management_list')!;
    expect(redactToolArguments(list, { status: 'active' })).toEqual({
      args: { status: 'active' },
      redacted: false,
    });
  });

  it('an access override may only make a read a write (generator check)', () => {
    const overrides = OPERATION_OVERRIDES as Record<string, OperationOverride>;
    const doc: OpenApiDocument = {
      paths: {
        '/api/v1/domains/{id}/widgets': {
          get: { operationId: 'WidgetsController_get_v1', tags: ['domains'] },
          post: { operationId: 'WidgetsController_create_v1', tags: ['domains'] },
        },
        '/api/v1/domains/{id}/widgets/test': {
          post: { operationId: 'WidgetsController_test_v1', tags: ['domains'] },
        },
      },
    };
    try {
      overrides.WidgetsController_create_v1 = { access: 'read' as 'write' };
      expect(() => buildRegistry(doc, new Map())).toThrow(/only make a read a write/);
      delete overrides.WidgetsController_create_v1;
      overrides.WidgetsController_test_v1 = { access: 'write' };
      expect(() => buildRegistry(doc, new Map())).toThrow(/needs a risk override/);
      overrides.WidgetsController_test_v1 = { access: 'write', risk: 'low' };
      const built = buildRegistry(doc, new Map());
      expect(built.tools.find((t) => t.operationId === 'WidgetsController_test_v1')).toMatchObject({
        access: 'write',
        risk: 'low',
        confirm: 'confirm',
        phase: 'AI-3',
        enabled: false,
      });
    } finally {
      delete overrides.WidgetsController_create_v1;
      delete overrides.WidgetsController_test_v1;
    }
  });

  it('the created policy is row ref r<seq>.1 (refField policy.id)', () => {
    expect(findTool('policy_management_create')!.display.refField).toBe('policy.id');
  });

  it('tool names match ^[a-z0-9_]{1,64}$, are unique and derive from the operation id', () => {
    const names = OPERATION_TOOLS.map((t) => t.name);
    expect(new Set(names).size).toBe(names.length);
    for (const tool of OPERATION_TOOLS) {
      expect(tool.name).toMatch(/^[a-z0-9_]{1,64}$/);
      expect(tool.name).toBe(toolNameOf(tool.operationId));
    }
    expect(toolNameOf('PolicyManagementController_list_v1')).toBe('policy_management_list');
    expect(toolNameOf('MessageScansController_scansOf_v1')).toBe('message_scans_scans_of');
  });

  it('agrees with the design baseline totals (Appendix A at 403 operations)', () => {
    if (operations.length !== 403) return; // later steps add operations; the per-rule tests still hold
    const count = (pred: (t: (typeof OPERATION_TOOLS)[number]) => boolean) =>
      OPERATION_TOOLS.filter(pred).length;
    expect(OPERATION_TOOLS).toHaveLength(348);
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(55);
    expect(count((t) => t.enabled)).toBe(174);
    expect(Object.fromEntries(PROGRAM_PHASES.map((p) => [p, count((t) => t.phase === p)]))).toEqual(
      { 'AI-1': 174, 'AI-2': 35, 'AI-3': 47, 'AI-R': 0, 'AI-4': 66, 'AI-5': 26, 'AI-6': 0 },
    );
    expect(NOT_APPLICABLE_OPERATIONS.filter((o) => o.risk === 'critical')).toHaveLength(9);
  });

  it('every tool has a portal route; overrides and hints name real operations and controllers', () => {
    for (const tool of OPERATION_TOOLS) expect(tool.portalRoute, tool.name).toMatch(/^\//);
    for (const id of Object.keys(OPERATION_OVERRIDES)) expect(findOperation(id), id).toBeDefined();
    const controllers = new Set(operations.map((o) => o.op.operationId!.split('_')[0]));
    for (const controller of Object.keys(CONTROLLER_HINTS))
      expect(controllers.has(controller), controller).toBe(true);
  });

  it('untrustedFields name paths of the operation’s success (200/201) response schema', () => {
    const resolve = (schema: unknown, segments: string[]): boolean => {
      let node = normalizeSchema(schema, openapi.components?.schemas ?? {});
      for (const segment of segments) {
        const array = segment.endsWith('[]');
        const key = array ? segment.slice(0, -2) : segment;
        const variants = [node, ...((node.anyOf as Record<string, unknown>[] | undefined) ?? [])];
        const holder = variants.find(
          (v) => (v.properties as Record<string, unknown> | undefined)?.[key] !== undefined,
        );
        if (!holder) return false;
        node = (holder.properties as Record<string, Record<string, unknown>>)[key]!;
        if (array) {
          const inner =
            (node.items as Record<string, unknown> | undefined) ??
            ((node.anyOf as Record<string, unknown>[] | undefined) ?? []).find((v) => v.items)
              ?.items;
          if (!inner) return false;
          node = inner as Record<string, unknown>;
        }
      }
      return true;
    };
    for (const tool of OPERATION_TOOLS) {
      if (tool.untrustedFields.length === 0) continue;
      const op = operations.find((o) => o.op.operationId === tool.operationId)!.op;
      const schema = successResponseSchema(op);
      for (const path of tool.untrustedFields)
        expect(path === '' || resolve(schema, path.split('.')), `${tool.name}: ${path}`).toBe(true);
    }
  });

  it('every free-form response path of every tool is untrusted (no unclassified free-form value)', () => {
    const components = openapi.components?.schemas ?? {};
    const covered = (path: string, fields: readonly string[]) =>
      fields.some(
        (entry) =>
          entry === '' ||
          path === entry ||
          path.startsWith(`${entry}.`) ||
          path.startsWith(`${entry}[]`),
      );
    let freeForm = 0;
    for (const tool of OPERATION_TOOLS) {
      const op = operations.find((o) => o.op.operationId === tool.operationId)!.op;
      for (const path of freeFormResponsePaths(op, components)) {
        freeForm += 1;
        expect(covered(path, tool.untrustedFields), `${tool.name}: ${path}`).toBe(true);
      }
    }
    expect(freeForm).toBeGreaterThan(0);
    const signals = ['ato_accounts_signals', 'ato_incident_evidence_signals'].map((name) =>
      findTool(name)!,
    );
    for (const tool of signals)
      expect(tool.untrustedFields).toEqual(
        expect.arrayContaining(['data[].evidence', 'data[].explanation']),
      );
    expect(findTool('incidents_get')!.untrustedFields).toEqual(
      expect.arrayContaining(['evidence', 'detail']),
    );
  });

  it('freeFormResponsePaths: open objects, maps and untyped values; typed objects are walked', () => {
    const op = {
      operationId: 'XController_get_v1',
      responses: {
        '200': {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  name: { type: 'string' },
                  evidence: { type: 'object', additionalProperties: {} },
                  counts: { type: 'object', additionalProperties: { type: 'number' } },
                  rows: {
                    type: 'array',
                    items: {
                      type: 'object',
                      properties: { any: {}, typed: { type: 'object', properties: {} } },
                    },
                  },
                  maybe: { anyOf: [{ type: 'object' }, { type: 'null' }] },
                  closed: {
                    type: 'object',
                    properties: { a: { type: 'string' } },
                    additionalProperties: false,
                  },
                },
              },
            },
          },
        },
      },
    };
    expect(freeFormResponsePaths(op, {}).sort()).toEqual(
      ['counts', 'evidence', 'maybe', 'rows[].any', 'rows[].typed'].sort(),
    );
    expect(freeFormResponsePaths({ operationId: 'XController_none_v1' }, {})).toEqual([]);
    expect(untrustedFieldsOf(['subject', 'evidence'], ['evidence.x', 'detail', 'subject'])).toEqual(
      ['subject', 'evidence', 'detail'],
    );
  });
});

describe('classification rules (synthetic operations)', () => {
  it('classifies tags, secrets, content, consent, critical and risk verbs', () => {
    const facts = (
      method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      path: string,
      tags: string[],
      extra = {},
    ) => ({
      operationId: 'XController_y_v1',
      method,
      path,
      tags,
      returnsSecret: false,
      ...extra,
    });
    expect(classifyOperation(facts('GET', '/assistant/status', ['assistant']))).toMatchObject({
      kind: 'not_applicable',
    });
    expect(
      classifyOperation(facts('POST', '/things', ['domains'], { returnsSecret: true })),
    ).toMatchObject({
      kind: 'not_applicable',
      reason: 'returns a secret (never through chat)',
    });
    expect(classifyOperation(facts('GET', '/things/{id}/preview', ['domains']))).toMatchObject({
      kind: 'not_applicable',
    });
    expect(classifyOperation(facts('GET', '/things', ['domains']))).toMatchObject({
      kind: 'tool',
      access: 'read',
      risk: 'read',
      phase: 'AI-1',
    });
    expect(classifyOperation(facts('POST', '/things/validate', ['policies']))).toMatchObject({
      access: 'read',
      phase: 'AI-2',
    });
    expect(classifyOperation(facts('DELETE', '/things/{id}', ['domains']))).toMatchObject({
      risk: 'high',
      confirm: 'confirm+impact+reauth',
    });
    expect(classifyOperation(facts('POST', '/things/{id}/enable', ['domains']))).toMatchObject({
      risk: 'medium',
      confirm: 'confirm+impact',
    });
    expect(classifyOperation(facts('PATCH', '/things/{id}', ['domains']))).toMatchObject({
      risk: 'low',
      confirm: 'confirm',
    });
    expect(() => classifyOperation(facts('POST', '/x', ['brand-new-module']))).toThrow(
      /MODULE_WRITE_PHASE/,
    );
  });

  it('a new operation without classification fails the build (unknown module)', () => {
    const doc: OpenApiDocument = {
      paths: {
        '/api/v1/widgets': {
          post: { operationId: 'WidgetsController_create_v1', tags: ['widgets'] },
        },
      },
    };
    expect(() => buildRegistry(doc, new Map())).toThrow(/widgets/);
  });
});

describe('input schemas (strict Ajv)', () => {
  it('compiles every tool schema in Ajv strict mode', () => {
    for (const tool of OPERATION_TOOLS)
      expect(() => compileValidator(tool), tool.name).not.toThrow();
  });

  it('validates arguments: formats, enums, required path params, no additional properties (paths only, never values)', () => {
    const get = compileValidator(findTool('policy_management_get')!);
    expect(get({ policyId: '0190aaaa-0000-7000-8000-000000000001' })).toEqual({ ok: true });
    const bad = get({ policyId: 'not-a-uuid', extra: 'SECRETVALUE' });
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect([...new Set(bad.issues.map((i) => i.path))].sort()).toEqual(['/extra', '/policyId']);
      expect(JSON.stringify(bad.issues)).not.toContain('SECRETVALUE');
    }
    const missing = get({});
    expect(missing.ok === false && missing.issues[0]!.path).toBe('/policyId');
    const list = compileValidator(findTool('policy_management_list')!);
    expect(list({ status: 'active', limit: 10 }).ok).toBe(true);
    expect(list({ status: 'bogus' }).ok).toBe(false);
    expect(list({ limit: 1000 }).ok).toBe(false);
  });

  it('bound parameters are optional for the model (filled server-side)', () => {
    const tool = findTool('organizations_get')!;
    expect(tool.bind).toEqual({ id: 'self_organization' });
    expect(tool.inputSchema.required).toBeUndefined();
    expect(compileValidator(tool)({}).ok).toBe(true);
  });

  it('normalizes OpenAPI schemas: $ref inlined, nullable, example dropped, descriptions trimmed', () => {
    const components = {
      Thing: { type: 'object', properties: { a: { type: 'string' } }, example: { a: 'x' } },
    };
    expect(
      normalizeSchema(
        {
          type: 'object',
          properties: {
            ref: { $ref: '#/components/schemas/Thing' },
            maybe: { type: 'string', nullable: true, enum: ['a', 'b'] },
            any: {
              nullable: true,
              oneOf: [{ type: 'string' }, { type: 'integer' }],
              description: 'd'.repeat(400),
            },
          },
          additionalProperties: false,
        },
        components,
      ),
    ).toEqual({
      type: 'object',
      properties: {
        ref: { type: 'object', properties: { a: { type: 'string' } } },
        maybe: { type: ['string', 'null'], enum: ['a', 'b', null] },
        any: {
          description: `${'d'.repeat(299)}…`,
          anyOf: [{ oneOf: [{ type: 'string' }, { type: 'integer' }] }, { type: 'null' }],
        },
      },
      additionalProperties: false,
    });
    expect(() => normalizeSchema({ $ref: '#/components/schemas/Missing' }, {})).toThrow(
      /unresolved/,
    );
  });

  it('header parameters (Idempotency-Key) never reach the input schema', () => {
    for (const tool of OPERATION_TOOLS)
      expect(Object.keys(tool.inputSchema.properties as object), tool.name).not.toContain(
        'Idempotency-Key',
      );
  });
});

describe('permission pre-filter, catalogue index, describe', () => {
  it('enabledTools filters by permission, phase and platform-only', () => {
    const reader = enabledTools(['policy:read'], false);
    expect(reader.map((t) => t.name)).toContain('policy_management_list');
    expect(
      reader.every(
        (t) => t.enabled && satisfiesRequirement(t.requirement, new Set(['policy:read'])),
      ),
    ).toBe(true);
    expect(reader.some((t) => t.name === 'users_list')).toBe(false);
    const platformPerms = OPERATION_TOOLS.filter((t) => t.platformOnly).flatMap((t) =>
      t.requirement.mode === 'authenticated' ? [] : t.requirement.permissions,
    );
    expect(enabledTools(platformPerms, false).some((t) => t.platformOnly)).toBe(false);
    expect(enabledTools(platformPerms, true).some((t) => t.name === 'dead_letters_stats')).toBe(
      true,
    );
    expect(enabledTools([], false).every((t) => t.requirement.mode === 'authenticated')).toBe(true);
    expect(
      isPlatformOnly({ mode: 'any', permissions: ['organization:read', 'platform:organizations'] }),
    ).toBe(false);
    expect(isPlatformOnly({ mode: 'all', permissions: ['platform:dead_letters'] })).toBe(true);
  });

  it('renders a deterministic, module-grouped index with one signature line per tool', () => {
    const tools = OPERATION_TOOLS.filter((t) => t.enabled);
    const a = renderCatalogueIndex(tools);
    const b = renderCatalogueIndex([...tools].reverse());
    expect(a).toBe(b);
    const lines = a.split('\n').filter((l) => l && !l.startsWith('## '));
    expect(lines).toHaveLength(tools.length);
    const modules = a
      .split('\n')
      .filter((l) => l.startsWith('## '))
      .map((l) => l.slice(3));
    expect(modules).toEqual([...modules].sort((x, y) => x.localeCompare(y, 'en')));
    expect(toolSignature(findTool('policy_management_list')!)).toBe(
      'policy_management_list(status?: draft|active|disabled, direction?: inbound|outbound|internal|any, limit?, cursor?) - List policies',
    );
    expect(toolSignature(findTool('policy_management_get')!)).toMatch(
      /^policy_management_get\(policyId\) - /,
    );
  });

  it('describeTool returns the schema, risk and availability', () => {
    const tool = findTool('policy_management_remove')!;
    expect(describeTool(tool)).toMatchObject({
      name: 'policy_management_remove',
      access: 'write',
      risk: 'high',
      confirm: 'confirm+impact+reauth',
      available: true,
      unavailableReason: null,
    });
    // Every planned tool is enabled since AI-5: a disabled record is synthetic.
    expect(
      describeTool({ ...findTool('archive_retention_create')!, enabled: false }),
    ).toMatchObject({
      access: 'write',
      available: false,
      unavailableReason: 'disabled',
    });
    expect(
      describeTool(findTool('users_list')!, { available: false, reason: 'permission' }),
    ).toMatchObject({
      available: false,
      unavailableReason: 'permission',
    });
  });
});

describe('native tools (step AI-R D1)', () => {
  const generate = findTool('report_generate')!;
  const send = findTool('report_send_email')!;

  it('are exactly report_generate and report_send_email with the design D1 records', () => {
    expect(NATIVE_TOOLS.map((t) => t.name)).toEqual(['report_generate', 'report_send_email']);
    expect(ALL_TOOLS).toEqual([...OPERATION_TOOLS, ...NATIVE_TOOLS]);
    expect(generate).toMatchObject({
      operationId: 'AssistantNative_reportGenerate',
      method: 'POST',
      pathTemplate: 'native:report_generate',
      native: true,
      module: 'reports',
      phase: 'AI-R',
      access: 'read',
      risk: 'read_audited',
      confirm: 'none',
      requirement: { mode: 'all', permissions: ['report:read'] },
      enabled: true,
      status: 'IMPLEMENTED',
      display: { title: 'Generate security report' },
      untrustedFields: [],
      bind: {},
      portalRoute: null,
      testedBy: 'apps/api/integration/assistant-reports.test.ts',
    });
    expect(send).toMatchObject({
      operationId: 'AssistantNative_reportSendEmail',
      method: 'POST',
      pathTemplate: 'native:report_send_email',
      native: true,
      module: 'reports',
      phase: 'AI-R',
      access: 'write',
      risk: 'medium',
      confirm: 'confirm+impact',
      requirement: { mode: 'all', permissions: ['report:read'] },
      enabled: true,
      status: 'IMPLEMENTED',
      display: { title: 'Email security report' },
      untrustedFields: [],
      bind: {},
      portalRoute: '/assistant',
      testedBy: 'apps/api/integration/assistant-report-emails.test.ts',
    });
    for (const tool of NATIVE_TOOLS) {
      expect(isNativeTool(tool)).toBe(true);
      expect(tool.operationId).toMatch(/^AssistantNative_[A-Za-z]+$/);
      expect(OPENAPI_IDS.has(tool.operationId)).toBe(false);
      expect(tool.pathTemplate.startsWith('native:')).toBe(true);
      expect(tool.inputSchema.additionalProperties).toBe(false);
      expect([tool.pathParams, tool.queryParams, tool.hasBody]).toEqual([[], [], false]);
      expect(findOperation(tool.operationId)).toBe(tool);
      expect(findTool(tool.name)).toBe(tool);
      expect(() => compileValidator(tool)).not.toThrow();
    }
    expect(OPERATION_TOOLS.some(isNativeTool)).toBe(false);
    expect(new Set(ALL_TOOLS.map((t) => t.name)).size).toBe(ALL_TOOLS.length);
    expect(confirmationSpecOf('AssistantNative_reportSendEmail')?.native).toBe('report_send_email');
    expect(confirmationSpecOf('AssistantNative_reportGenerate')).toBeUndefined();
  });

  it('are in the pre-filter view, the catalogue index and describe_tool', () => {
    const names = enabledTools(['report:read'], false).map((t) => t.name);
    expect(names).toEqual(expect.arrayContaining(['report_generate', 'report_send_email']));
    expect(enabledTools(['policy:read'], false).some((t) => t.native)).toBe(false);
    expect(toolSignature(generate)).toBe(
      'report_generate(range?: 24h|7d|30d, from?, to?, sections?) - Generate a security report (HTML dashboard) for a period',
    );
    expect(toolSignature(send)).toBe(
      'report_send_email(reportId?, to?) - Email a generated security report',
    );
    const index = renderCatalogueIndex(enabledTools(['report:read'], false));
    expect(index).toContain('\nreport_generate(');
    expect(index).toContain('\nreport_send_email(');
    expect(describeTool(send)).toMatchObject({
      name: 'report_send_email',
      access: 'write',
      risk: 'medium',
      available: true,
      inputSchema: send.inputSchema,
    });
  });

  it('validate arguments strictly (Ajv)', () => {
    const g = compileValidator(generate);
    expect(g({}).ok).toBe(true);
    expect(g({ range: '24h', sections: ['summary', 'ato'] }).ok).toBe(true);
    expect(g({ from: '2026-11-01T00:00:00Z', to: '2026-11-08T00:00:00Z' }).ok).toBe(true);
    for (const bad of [
      { range: '90d' },
      { from: '2026-11-01T00:00:00Z' },
      { to: '2026-11-01T00:00:00Z' },
      { from: 'yesterday', to: '2026-11-01T00:00:00Z' },
      { sections: [] },
      { sections: ['traffic', 'traffic'] },
      { sections: ['top_senders'] },
      { format: 'pdf' },
    ])
      expect(g(bad).ok, JSON.stringify(bad)).toBe(false);
    const s = compileValidator(send);
    expect(s({}).ok).toBe(true);
    expect(s({ reportId: '@r3.1', to: 'ada@example.test' }).ok).toBe(true);
    expect(s({ reportId: '0193aaaa-0000-7000-8000-000000000040' }).ok).toBe(true);
    for (const bad of [
      { reportId: 'r3.1' },
      { reportId: '@r3' },
      { to: 'Ada <ada@example.test>' },
      { to: 'ada@example.test\r\nBcc: x@example.test' },
      { to: 'ada@example.test,bob@example.test' },
      { to: 'ada@example.test bob@example.test' },
      { to: 'jürgen@example.test' },
      { to: `${'a'.repeat(250)}@x.test` },
      { to: 'ada@example.test', cc: 'bob@example.test' },
    ])
      expect(s(bad).ok, JSON.stringify(bad)).toBe(false);
  });

  it('consistency rules for native records (synthetic breaks)', () => {
    const issues = (
      natives: OperationTool[],
      specs?: Parameters<typeof registryConsistencyIssues>[1],
    ) =>
      registryConsistencyIssues([...OPERATION_TOOLS, ...natives], {
        openApiOperationIds: OPENAPI_IDS,
        ...specs,
      });
    expect(issues([...NATIVE_TOOLS])).toEqual([]);
    expect(issues([send, { ...generate, operationId: 'ReportsController_traffic_v1' }])).toEqual(
      expect.arrayContaining([
        'report_generate: native operation id must match ^AssistantNative_[A-Za-z]+$',
        'report_generate: native operation id ReportsController_traffic_v1 exists in OpenAPI',
        'ReportsController_traffic_v1: duplicate operation id',
      ]),
    );
    expect(issues([send, { ...generate, pathTemplate: '/api/v1/reports/generate' }])).toEqual([
      'report_generate: native path template must start with native:',
    ]);
    expect(issues([send, { ...generate, testedBy: null }])).toEqual([
      'report_generate: native tool without testedBy',
    ]);
    expect(issues([send, { ...generate, name: 'reports_traffic' }])).toEqual([
      'reports_traffic: duplicate tool name',
    ]);
    expect(issues([send, { ...generate, queryParams: ['range'] }])).toEqual([
      'report_generate: a native tool has no path, query or body parameters',
    ]);
    expect(
      issues([
        send,
        {
          ...generate,
          inputSchema: {
            type: 'object',
            properties: { apiToken: { type: 'string' } },
            additionalProperties: true,
          },
        },
      ]),
    ).toEqual([
      'report_generate: native input schema must set additionalProperties: false',
      'report_generate: input property apiToken matches the credential-key pattern',
    ]);
    const plainSpec = CONFIRMATION_SPECS_WITHOUT_NATIVE();
    expect(issues([...NATIVE_TOOLS], { specs: plainSpec })).toEqual([
      'report_send_email: enabled native write without a native confirmation spec',
    ]);
    // A generated tool may not borrow the native markers.
    const traffic = findTool('reports_traffic')!;
    expect(
      registryConsistencyIssues(
        ALL_TOOLS.map((t) =>
          t.name === 'reports_traffic' ? { ...traffic, native: true as const } : t,
        ),
      ),
    ).toEqual(
      expect.arrayContaining([
        'reports_traffic: native operation id must match ^AssistantNative_[A-Za-z]+$',
        'reports_traffic: native path template must start with native:',
      ]),
    );
    expect(
      registryConsistencyIssues(
        ALL_TOOLS.map((t) =>
          t.name === 'reports_traffic' ? { ...traffic, pathTemplate: 'native:reports_traffic' } : t,
        ),
      ),
    ).toEqual(['reports_traffic: only native tools may use native ids or native: paths']);
  });

  it('§4.4 totals: 349 operation tools, 2 native tools, 259 enabled (180 reads, 79 writes)', () => {
    if (OPERATION_TOOLS.length !== 349) return; // later steps add tools; the AI-4 totals follow
    const enabled = ALL_TOOLS.filter((t) => t.enabled);
    expect(OPERATION_TOOLS).toHaveLength(349);
    expect(NATIVE_TOOLS).toHaveLength(2);
    // Not-applicable operations are derived from the document (step AI-R adds one assistant route).
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(operations.length - OPERATION_TOOLS.length);
    expect(enabled).toHaveLength(259);
    expect(enabled.filter((t) => t.access === 'read')).toHaveLength(180);
    expect(enabled.filter((t) => t.access === 'write')).toHaveLength(79);
    expect(ALL_TOOLS.filter((t) => t.enabled && t.phase === 'AI-R').map((t) => t.name)).toEqual([
      'report_generate',
      'report_send_email',
    ]);
    expect(ALL_TOOLS.some((t) => t.enabled && phase(t.phase) > phase('AI-R'))).toBe(false);
  });

  it('AI-4 totals (design 32 D1): 427 operations, 353 operation tools (327 enabled), 329 enabled tools (186 reads, 143 writes)', () => {
    if (operations.length !== 427) return; // later steps add operations; the rules above still hold (AI-5 totals below)
    const count = (pred: (t: OperationTool) => boolean) => OPERATION_TOOLS.filter(pred).length;
    const enabled = ALL_TOOLS.filter((t) => t.enabled);
    expect(OPERATION_TOOLS).toHaveLength(353);
    expect(NATIVE_TOOLS).toHaveLength(2);
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(74);
    expect(count((t) => t.enabled)).toBe(327);
    expect(enabled).toHaveLength(329);
    expect(enabled.filter((t) => t.access === 'read')).toHaveLength(186);
    expect(enabled.filter((t) => t.access === 'write')).toHaveLength(143);
    expect(count((t) => t.status === 'MISSING')).toBe(26);
    expect(count((t) => t.status === 'MISSING' && t.phase !== 'AI-5')).toBe(0);
    expect(Object.fromEntries(PROGRAM_PHASES.map((p) => [p, count((t) => t.phase === p)]))).toEqual(
      { 'AI-1': 174, 'AI-2': 35, 'AI-3': 48, 'AI-R': 0, 'AI-4': 70, 'AI-5': 26, 'AI-6': 0 },
    );
    // AI-4: 66 planned operations (64 writes, 2 side-effect-free reads) + the 4 new reads.
    const ai4 = OPERATION_TOOLS.filter((t) => t.phase === 'AI-4');
    expect(ai4.every((t) => t.enabled && t.status === 'IMPLEMENTED')).toBe(true);
    expect(ai4.filter((t) => t.access === 'write')).toHaveLength(64);
    expect(
      ai4
        .filter((t) => t.access === 'read')
        .map((t) => t.name)
        .sort(),
    ).toEqual([
      'bec_feedback_get_suppression',
      'bec_trusted_senders_get',
      'dlp_exceptions_get',
      'dlp_patterns_test',
      'risk_dry_run_dry_run',
      'threat_indicators_get',
    ]);
    const writesByRisk = Object.fromEntries(
      ['low', 'medium', 'high'].map((r) => [
        r,
        ai4.filter((t) => t.access === 'write' && t.risk === r).length,
      ]),
    );
    expect(writesByRisk).toEqual({ low: 23, medium: 11, high: 30 });
    expect(ALL_TOOLS.some((t) => t.enabled && phase(t.phase) > phase('AI-4'))).toBe(false);
  });

  it('are part of the REGISTRY_VERSION hash input and of the capability matrix', () => {
    const built = buildRegistry(openapi, readPortalUsage());
    const hash = (input: unknown) =>
      createHash('sha256').update(JSON.stringify(input)).digest('hex').slice(0, 16);
    expect(built.version).toBe(REGISTRY_VERSION);
    expect(
      hash({ tools: built.tools, notApplicable: built.notApplicable, native: NATIVE_TOOLS }),
    ).toBe(REGISTRY_VERSION);
    expect(hash({ tools: built.tools, notApplicable: built.notApplicable })).not.toBe(
      REGISTRY_VERSION,
    );
    const matrix = readFileSync(
      join(REPO, 'docs/assistant/UI_TO_CHAT_CAPABILITY_MATRIX.md'),
      'utf8',
    );
    expect(matrix).toContain('## Native assistant tools');
    expect(matrix).toMatch(
      /\| `report_generate` +\| `AssistantNative_reportGenerate` +\| `native:report_generate` +\| `report:read` +\| own +\| R +\| read_audited +\| none +\| IMPLEMENTED +\| AI-R +\| - +\| `apps\/api\/integration\/assistant-reports\.test\.ts` +\|/,
    );
    expect(matrix).toMatch(
      /\| `report_send_email` .*\| W +\| medium +\| confirm\+impact +\| IMPLEMENTED +\| AI-R +\| \/assistant +\|/,
    );
  });
});

describe('step AI-5 (design 33 D1, D2, D7, D8, D10)', () => {
  it('AI-5/AI-6 totals (D1, §11; design 34 §0): 439 operations, 354 operation tools (354 enabled), 356 enabled tools (188 reads, 168 writes), MISSING 0', () => {
    if (operations.length !== 439) return; // step API-1 adds operations (API-1 totals below)
    const count = (pred: (t: OperationTool) => boolean) => OPERATION_TOOLS.filter(pred).length;
    const enabled = ALL_TOOLS.filter((t) => t.enabled);
    // 428 operations after AI-5 plus the 11 assistant routes of step AI-6 (contracts §35.6),
    // which are `not_applicable` (the assistant's own routes are never tools): no new tool.
    expect(operations).toHaveLength(439);
    expect(OPERATION_TOOLS).toHaveLength(354);
    expect(NATIVE_TOOLS).toHaveLength(2);
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(85);
    expect(
      NOT_APPLICABLE_OPERATIONS.filter((o) =>
        /^Assistant(ProviderKey|Search|Feedback|Admin|AdminAudit)Controller_/.test(o.operationId),
      ),
    ).toHaveLength(11);
    expect(NOT_APPLICABLE_OPERATIONS.filter((o) => o.risk === 'critical')).toHaveLength(9);
    expect(count((t) => t.enabled)).toBe(354);
    expect(enabled).toHaveLength(356);
    expect(enabled.filter((t) => t.access === 'read')).toHaveLength(188);
    expect(enabled.filter((t) => t.access === 'write')).toHaveLength(168);
    expect(count((t) => t.status === 'MISSING')).toBe(0);
    expect(Object.fromEntries(PROGRAM_PHASES.map((p) => [p, count((t) => t.phase === p)]))).toEqual(
      { 'AI-1': 174, 'AI-2': 35, 'AI-3': 48, 'AI-R': 0, 'AI-4': 70, 'AI-5': 27, 'AI-6': 0 },
    );
    // AI-5: the 25 writes, the side-effect-free preview read and the new capture-issue read.
    const ai5 = OPERATION_TOOLS.filter((t) => t.phase === 'AI-5');
    expect(ai5.every((t) => t.enabled && t.status === 'IMPLEMENTED')).toBe(true);
    expect(
      ai5
        .filter((t) => t.access === 'write')
        .map((t) => t.operationId)
        .sort(),
    ).toEqual(Object.keys(AI5_WRITES_TESTED_BY).sort());
    expect(
      ai5
        .filter((t) => t.access === 'read')
        .map((t) => t.name)
        .sort(),
    ).toEqual(['archive_admin_capture_issue', 'provider_mail_flow_preview']);
    const writesByRisk = Object.fromEntries(
      ['low', 'medium', 'high'].map((r) => [
        r,
        ai5.filter((t) => t.access === 'write' && t.risk === r).length,
      ]),
    );
    expect(writesByRisk).toEqual({ low: 7, medium: 10, high: 8 });
    expect(ALL_TOOLS.some((t) => t.enabled && phase(t.phase) > phase('AI-5'))).toBe(false);
  });

  it('risks of D2 and the unchanged §4.4 rules of the AI-5 writes', () => {
    const risks = Object.fromEntries(
      Object.keys(AI5_WRITES_TESTED_BY).map((id) => {
        const tool = OPERATION_TOOLS.find((t) => t.operationId === id)!;
        return [tool.name, tool.risk];
      }),
    );
    expect(risks).toEqual({
      archive_retention_create: 'high',
      archive_retention_update: 'medium',
      archive_retention_delete: 'high',
      archive_admin_retry: 'medium',
      archive_admin_update: 'medium',
      journaling_update: 'medium',
      intake_sources_update: 'low',
      intake_sources_disable: 'high',
      intake_sources_attest: 'medium',
      ediscovery_cases_create: 'low',
      ediscovery_cases_update: 'low',
      ediscovery_cases_close: 'medium',
      ediscovery_cases_create_hold: 'high',
      ediscovery_searches_create: 'low',
      ediscovery_searches_review: 'medium',
      ediscovery_exports_create: 'high',
      provider_connections_create: 'low',
      provider_connections_update: 'low',
      provider_connections_disconnect: 'high',
      provider_attestations_record: 'medium',
      provider_domains_replace: 'medium',
      provider_grants_revoke: 'high',
      provider_grants_verify: 'medium',
      provider_health_check_now: 'low',
      provider_mail_flow_apply: 'high',
    });
    expect(findTool('provider_mail_flow_preview')).toMatchObject({
      access: 'read',
      risk: 'read',
      method: 'POST',
      phase: 'AI-5',
      enabled: true,
      testedBy: READ_TOOLS_TESTED_BY,
    });
  });

  it('the capture-issue read (D8) is an AI-5 read of the sweep with the message ref', () => {
    expect(findTool('archive_admin_capture_issue')).toMatchObject({
      operationId: 'ArchiveAdminController_captureIssue_v1',
      method: 'GET',
      pathTemplate: '/api/v1/archive/capture-issues/{messageId}',
      access: 'read',
      risk: 'read',
      phase: 'AI-5',
      enabled: true,
      testedBy: READ_TOOLS_TESTED_BY,
      pathParams: ['messageId'],
      display: expect.objectContaining({ refField: 'messageId' }),
    });
  });

  it('untrusted fields and display hints of D10 name response paths; hits refs are message ids', () => {
    const untrusted = (name: string) => findTool(name)!.untrustedFields;
    expect(untrusted('archive_retention_list')).toContain('data[].name');
    expect(untrusted('archive_retention_get')).toContain('name');
    for (const name of [
      'ediscovery_cases_get',
      'ediscovery_cases_update',
      'ediscovery_cases_close',
    ])
      expect(untrusted(name), name).toEqual(
        expect.arrayContaining(['name', 'description', 'matterReference']),
      );
    expect(untrusted('ediscovery_cases_list')).toEqual(
      expect.arrayContaining(['data[].name', 'data[].description', 'data[].matterReference']),
    );
    expect(untrusted('ediscovery_cases_create_hold')).toEqual(
      expect.arrayContaining(['name', 'reason']),
    );
    expect(untrusted('legal_holds_list')).toEqual(
      expect.arrayContaining(['data[].name', 'data[].reason']),
    );
    expect(untrusted('intake_sources_get')).toContain('displayName');
    expect(untrusted('intake_sources_list')).toContain('data[].displayName');
    expect(untrusted('provider_connections_get')).toContain('displayName');
    expect(untrusted('provider_connections_list')).toContain('data[].displayName');
    expect(untrusted('provider_connections_disconnect')).toContain('connection.displayName');
    // The hits' row refs are the archive message ids `ediscovery_searches_review` expects.
    const hits = findTool('ediscovery_searches_hits')!;
    expect(hits.display.refField).toBe('messageId');
    const review = findTool('ediscovery_searches_review')!;
    expect(
      (review.inputSchema.properties as Record<string, { properties: Record<string, unknown> }>)
        .body!.properties.messageIds,
    ).toMatchObject({ type: 'array', items: { format: 'uuid' } });
    // Creates keep the default ref field (`id`) so follow-ups use the created row's ref.
    for (const name of [
      'archive_retention_create',
      'ediscovery_cases_create',
      'ediscovery_cases_create_hold',
      'ediscovery_exports_create',
      'provider_connections_create',
    ])
      expect(findTool(name)!.display.refField, name).toBeUndefined();
  });

  it('description overrides of D5 and D10', () => {
    expect(findTool('provider_mail_flow_apply')!.description).toContain(
      '`impactToken` and `confirm` are filled by the server from a fresh preview; pass only `change`.',
    );
    expect(findTool('provider_connections_disconnect')!.description).toContain(
      'Pass only `id`; the server previews the disconnect',
    );
    expect(findTool('provider_connections_wizard')!.description).toContain(
      'Use `nextAction` to guide the setup; steps `connect` (grants, credentials, consent) and `validate` are done in the portal.',
    );
  });
});

function CONFIRMATION_SPECS_WITHOUT_NATIVE(): ConfirmationSpec[] {
  return CONFIRMATION_SPECS.map((spec) => {
    if (!spec.native) return spec;
    const { native: _native, ...rest } = spec;
    return rest;
  });
}

describe('step API-1 (docs/plan/steps/35-api-mode-protection.md D15)', () => {
  const API_MODE_READS = [
    'ProtectionModeController_getOrganization_v1',
    'ApiModeController_overview_v1',
    'ApiModeController_listConnections_v1',
    'ApiModeController_getConnection_v1',
    'ApiModeController_setupGuide_v1',
    'ApiModeController_listMailboxes_v1',
    'ApiModeController_getMailbox_v1',
    'ApiModeController_listDetections_v1',
    'ApiModeController_getDetection_v1',
  ];

  it('API-1 totals: 455 operations, 363 operation tools (363 enabled), 365 enabled tools (197 reads, 168 writes), MISSING 0', () => {
    if (operations.length !== 455) return; // step API-2 adds operations (API-2 totals below)
    const count = (pred: (t: OperationTool) => boolean) => OPERATION_TOOLS.filter(pred).length;
    const enabled = ALL_TOOLS.filter((t) => t.enabled);
    // 439 after AI-6 plus the 16 operations of step API-1: 9 enabled reads, 5 writes deferred to
    // API-3 and the 2 public Graph callbacks (`provider-notifications`), both `not_applicable`.
    expect(operations).toHaveLength(455);
    expect(OPERATION_TOOLS).toHaveLength(363);
    expect(NATIVE_TOOLS).toHaveLength(2);
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(92);
    expect(count((t) => t.enabled)).toBe(363);
    expect(enabled).toHaveLength(365);
    expect(enabled.filter((t) => t.access === 'read')).toHaveLength(197);
    expect(enabled.filter((t) => t.access === 'write')).toHaveLength(168);
    expect(count((t) => t.status === 'MISSING')).toBe(0);
    expect(Object.fromEntries(PROGRAM_PHASES.map((p) => [p, count((t) => t.phase === p)]))).toEqual(
      { 'AI-1': 183, 'AI-2': 35, 'AI-3': 48, 'AI-R': 0, 'AI-4': 70, 'AI-5': 27, 'AI-6': 0 },
    );
    expect(ASSISTANT_PROGRAM_PHASE).toBe('AI-6');
    expect(OPERATION_TOOLS.find((t) => t.operationId === 'ReportsController_atp_v1')).toMatchObject(
      {
        name: 'reports_atp',
        enabled: true,
        access: 'read',
        risk: 'read',
        confirm: 'none',
        orgScope: 'own_organization',
        requirement: { mode: 'all', permissions: ['report:read'] },
      },
    );
  });

  it('the API-mode reads are enabled AI-1 read tools covered by the sweep suite', () => {
    for (const id of API_MODE_READS) {
      const tool = OPERATION_TOOLS.find((t) => t.operationId === id);
      expect(tool, id).toBeDefined();
      expect(tool!.enabled, id).toBe(true);
      expect(tool!.access, id).toBe('read');
      expect(tool!.risk, id).toBe('read');
      expect(tool!.phase, id).toBe('AI-1');
      expect(tool!.testedBy, id).toBe(READ_TOOLS_TESTED_BY);
    }
    expect(findTool('api_mode_list_detections')).toBeDefined();
  });

  it('since API-3 the protection-mode writes stay portal only; the callbacks never are tools', () => {
    expect([...API_MODE_PORTAL_ONLY_WRITES].sort()).toEqual([
      'ProtectionModeController_putDomain_v1',
      'ProtectionModeController_putOrganization_v1',
    ]);
    for (const id of API_MODE_PORTAL_ONLY_WRITES) {
      const op = NOT_APPLICABLE_OPERATIONS.find((o) => o.operationId === id);
      expect(op?.reason, id).toBe(NOT_APPLICABLE_REASONS.apiModePortalOnly);
      expect(
        OPERATION_TOOLS.some((t) => t.operationId === id),
        id,
      ).toBe(false);
    }
    // Step API-4 (design note 38 B10): PO-D1 is decided (the add-domain wizard).
    expect(NOT_APPLICABLE_REASONS.apiModePortalOnly).toBe(
      'API-mode protection mode: portal only (MX conflict checks and the add-domain wizard)',
    );
    expect('apiModeDeferred' in NOT_APPLICABLE_REASONS).toBe(false);
    // The three API-1 connection writes are AI-6 write tools since API-3 (C15).
    for (const id of [
      'ApiModeController_updateSettings_v1',
      'ApiModeController_inventorySync_v1',
      'ApiModeController_resyncMailbox_v1',
    ]) {
      expect(
        OPERATION_TOOLS.find((t) => t.operationId === id),
        id,
      ).toMatchObject({
        enabled: true,
        access: 'write',
        phase: 'AI-6',
      });
    }
    for (const id of [
      'ProviderNotificationsController_graph_v1',
      'ProviderNotificationsController_lifecycle_v1',
    ]) {
      expect(NOT_APPLICABLE_OPERATIONS.find((o) => o.operationId === id)?.reason, id).toBe(
        'provider callback (no user principal)',
      );
    }
  });

  it('mail- and directory-derived fields of the API-mode reads are untrusted', () => {
    expect(OPERATION_OVERRIDES.ApiModeController_listDetections_v1!.untrustedFields).toEqual([
      'data[].mailboxAddress',
      'data[].headerFrom',
      'data[].subject',
    ]);
    expect(OPERATION_OVERRIDES.ApiModeController_getMailbox_v1!.untrustedFields).toEqual(
      expect.arrayContaining(['address', 'aliases', 'recentDetections[].headerFrom']),
    );
    expect(OPERATION_OVERRIDES.DomainsController_create_v1!.omitInputs).toEqual([
      'body.protectionMode',
    ]);
  });
});

describe('step API-2 (docs/plan/steps/36-api-mode-remediation.md R16)', () => {
  const REMEDIATION_READS = [
    'ApiModeRemediationController_getPolicy_v1',
    'ApiModeRemediationController_list_v1',
    'ApiModeRemediationController_detail_v1',
  ];
  const REMEDIATION_WRITES = [
    'ApiModeRemediationController_putPolicy_v1',
    'ApiModeRemediationController_putDomainPolicy_v1',
    'ApiModeRemediationController_deleteDomainPolicy_v1',
    'ApiModeRemediationController_retry_v1',
    'ApiModeRemediationController_remediate_v1',
    'ApiModeRemediationController_restore_v1',
  ];

  it('API-2 totals: 464 operations, 366 operation tools (366 enabled), 368 enabled tools (200 reads, 168 writes), 98 not applicable, MISSING 0', () => {
    if (operations.length !== 464) return; // step API-3 adds operations (API-3 totals below)
    const count = (pred: (t: OperationTool) => boolean) => OPERATION_TOOLS.filter(pred).length;
    const enabled = ALL_TOOLS.filter((t) => t.enabled);
    // 455 after API-1 plus the 9 remediation operations of step API-2: 3 enabled reads and 6
    // writes deferred to API-3 (`not_applicable`, reason `apiModeDeferred`).
    expect(operations).toHaveLength(464);
    expect(OPERATION_TOOLS).toHaveLength(366);
    expect(NATIVE_TOOLS).toHaveLength(2);
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(98);
    expect(count((t) => t.enabled)).toBe(366);
    expect(enabled).toHaveLength(368);
    expect(enabled.filter((t) => t.access === 'read')).toHaveLength(200);
    expect(enabled.filter((t) => t.access === 'write')).toHaveLength(168);
    expect(count((t) => t.status === 'MISSING')).toBe(0);
    expect(Object.fromEntries(PROGRAM_PHASES.map((p) => [p, count((t) => t.phase === p)]))).toEqual(
      { 'AI-1': 186, 'AI-2': 35, 'AI-3': 48, 'AI-R': 0, 'AI-4': 70, 'AI-5': 27, 'AI-6': 0 },
    );
    expect(ASSISTANT_PROGRAM_PHASE).toBe('AI-6');
  });

  it('the remediation reads are enabled AI-1 read tools covered by the sweep suite', () => {
    for (const id of REMEDIATION_READS) {
      const tool = OPERATION_TOOLS.find((t) => t.operationId === id);
      expect(tool, id).toBeDefined();
      expect(tool!.enabled, id).toBe(true);
      expect(tool!.access, id).toBe('read');
      expect(tool!.risk, id).toBe('read');
      expect(tool!.phase, id).toBe('AI-1');
      expect(tool!.testedBy, id).toBe(READ_TOOLS_TESTED_BY);
    }
  });

  it('since API-3 the six remediation writes are confirmed AI-6 write tools', () => {
    for (const id of REMEDIATION_WRITES) {
      expect(
        OPERATION_TOOLS.find((t) => t.operationId === id),
        id,
      ).toMatchObject({
        enabled: true,
        access: 'write',
        phase: 'AI-6',
        testedBy: API_MODE_WRITES_TESTED_BY_SUITE,
      });
    }
  });

  it('operator-typed and directory-derived fields of the remediation reads are untrusted', () => {
    expect(OPERATION_OVERRIDES.ApiModeRemediationController_list_v1!.untrustedFields).toEqual([
      'data[].mailbox.address',
    ]);
    expect(OPERATION_OVERRIDES.ApiModeRemediationController_detail_v1!.untrustedFields).toEqual(
      expect.arrayContaining(['mailbox.address', 'requestReason', 'decision']),
    );
    expect(OPERATION_OVERRIDES.ApiModeRemediationController_getPolicy_v1!.untrustedFields).toEqual(
      expect.arrayContaining(['organization.document.rules[].id', 'domains[].domainName']),
    );
  });
});

describe('step API-3 (docs/plan/steps/37-api-mode-clawback-reporting.md C15)', () => {
  const API3_READS = [
    'ApiModeClawbackController_list_v1',
    'ApiModeClawbackController_detail_v1',
    'ApiModeClawbackController_targets_v1',
    'ApiModeReportsController_list_v1',
    'ApiModeReportsController_detail_v1',
    'ApiModeReportsController_listMailboxes_v1',
    'ApiModeSettingsController_get_v1',
  ];

  it('ATP-9 totals: 540 operations, 417 operation tools (417 enabled), 419 enabled tools (229 reads, 190 writes), 123 not applicable, MISSING 0', () => {
    const count = (pred: (t: OperationTool) => boolean) => OPERATION_TOOLS.filter(pred).length;
    const enabled = ALL_TOOLS.filter((t) => t.enabled);
    // 464 after API-2 plus the 19 operations of step API-3 (7 enabled reads, 11 new writes —
    // one, the hard delete, critical and portal only — and the 9 API-1/API-2 writes enabled),
    // plus the 5 of step API-4 (design note 38 B10: 3 enabled reads, 2 confirmed writes), plus
    // the 25 of step ATP-1 (design note 39 §5: 8 enabled reads, 4 confirmed tenant writes, 13
    // platform writes portal only). Step AI-7a (design note 40 D3, ADR-0111) adds no operation:
    // 14 cross-organization operations (4 reads, 10 writes) become not applicable and the 3
    // own-account reads become tools (410 − 14 + 3 = 399; 103 + 14 − 3 = 114). Step AI-7b
    // (design note 41 D3) adds the report PDF route, an assistant route: not applicable (115).
    // Step ATP-4 (design note 44 A8) adds `GET /reports/atp`, an enabled AI-1 read like
    // `GET /reports/threats` (400 operation tools, 218 reads). Step ATP-5 (design note 45 C11)
    // adds the 5 campaign reads, enabled AI-1 reads of the own organization (405 operation
    // tools, 223 reads). Step ATP-7 (design note 46 G11) adds the 10 protected brand and trusted
    // relationship operations: 4 AI-1 reads and 6 confirmed writes of the own organization (415
    // operation tools, 227 reads, 190 writes). Step ATP-8 (design note 47 A12) adds the 7
    // AI-assisted analysis operations, all not applicable by their tag (122). Step ATP-9 (design
    // note 48 M7) adds the false-positive list and report, enabled AI-1 reads (417 operation
    // tools, 229 reads), and the review decision, not applicable as an analyst's judgement (123).
    expect(operations).toHaveLength(540);
    expect(OPERATION_TOOLS).toHaveLength(417);
    expect(NATIVE_TOOLS).toHaveLength(2);
    expect(NOT_APPLICABLE_OPERATIONS).toHaveLength(123);
    expect(count((t) => t.enabled)).toBe(417);
    expect(enabled).toHaveLength(419);
    expect(enabled.filter((t) => t.access === 'read')).toHaveLength(229);
    expect(enabled.filter((t) => t.access === 'write')).toHaveLength(190);
    expect(count((t) => t.status === 'MISSING')).toBe(0);
    expect(count((t) => t.enabled && t.platformOnly)).toBe(13);
    expect(
      NOT_APPLICABLE_OPERATIONS.filter(
        (o) => o.reason === NOT_APPLICABLE_REASONS.crossOrganization,
      ),
    ).toHaveLength(14);
    expect(
      NOT_APPLICABLE_OPERATIONS.filter((o) => o.reason === NOT_APPLICABLE_REASONS.aiAnalysis),
    ).toHaveLength(7);
    expect(
      NOT_APPLICABLE_OPERATIONS.filter((o) => o.reason === NOT_APPLICABLE_REASONS.ceremony),
    ).toHaveLength(17);
    expect(
      NOT_APPLICABLE_OPERATIONS.filter(
        (o) => o.reason === NOT_APPLICABLE_REASONS.analystJudgement,
      ).map((o) => o.operationId),
    ).toEqual(['FalsePositivesController_review_v1']);
    for (const id of ['FalsePositivesController_list_v1', 'ReportsController_falsePositives_v1']) {
      expect(
        OPERATION_TOOLS.find((t) => t.operationId === id),
        id,
      ).toMatchObject({
        enabled: true,
        access: 'read',
        risk: 'read',
        phase: 'AI-1',
        orgScope: 'own_organization',
      });
    }
    expect(Object.fromEntries(PROGRAM_PHASES.map((p) => [p, count((t) => t.phase === p)]))).toEqual(
      { 'AI-1': 215, 'AI-2': 35, 'AI-3': 42, 'AI-R': 0, 'AI-4': 72, 'AI-5': 27, 'AI-6': 26 },
    );
    expect(ASSISTANT_PROGRAM_PHASE).toBe('AI-6');
  });

  it('the seven reads are enabled AI-1 read tools covered by the sweep suite', () => {
    for (const id of API3_READS) {
      const tool = OPERATION_TOOLS.find((t) => t.operationId === id);
      expect(tool, id).toMatchObject({
        enabled: true,
        access: 'read',
        risk: 'read',
        phase: 'AI-1',
        testedBy: READ_TOOLS_TESTED_BY,
      });
    }
  });

  it('the 20 API-mode writes (+ the 2 of step API-4) are AI-6 tools with the C15 / B10 risks; high risk needs re-authentication', () => {
    expect(Object.keys(API_MODE_WRITES_TESTED_BY)).toHaveLength(22);
    const risks = Object.fromEntries(
      Object.keys(API_MODE_WRITES_TESTED_BY).map((id) => [
        id,
        OPERATION_TOOLS.find((t) => t.operationId === id)?.risk,
      ]),
    );
    expect(risks).toEqual({
      ApiModeRemediationController_remediate_v1: 'medium',
      ApiModeRemediationController_restore_v1: 'high',
      ApiModeRemediationController_retry_v1: 'low',
      ApiModeRemediationController_putPolicy_v1: 'high',
      ApiModeRemediationController_putDomainPolicy_v1: 'high',
      ApiModeRemediationController_deleteDomainPolicy_v1: 'high',
      ApiModeController_updateSettings_v1: 'high',
      ApiModeController_inventorySync_v1: 'low',
      ApiModeController_resyncMailbox_v1: 'low',
      ApiModeClawbackController_create_v1: 'medium',
      ApiModeClawbackController_submit_v1: 'high',
      ApiModeClawbackController_approve_v1: 'high',
      ApiModeClawbackController_deny_v1: 'low',
      ApiModeClawbackController_cancel_v1: 'medium',
      ApiModeClawbackController_restore_v1: 'high',
      ApiModeReportsController_triage_v1: 'medium',
      ApiModeReportsController_clawback_v1: 'medium',
      ApiModeReportsController_addMailbox_v1: 'medium',
      ApiModeReportsController_setMailbox_v1: 'medium',
      ApiModeSettingsController_put_v1: 'high',
      // Step API-4 B10.
      ApiModeOnboardingController_putScope_v1: 'high',
      DomainsController_providerOwnershipCheck_v1: 'low',
    });
    for (const [id, risk] of Object.entries(risks)) {
      expect(RISK_OVERRIDES[id], id).toBe(risk);
      const tool = OPERATION_TOOLS.find((t) => t.operationId === id)!;
      expect(tool.confirm, id).toBe(
        risk === 'high'
          ? 'confirm+impact+reauth'
          : risk === 'medium'
            ? 'confirm+impact'
            : 'confirm',
      );
      expect(tool.phase, id).toBe('AI-6');
      expect(confirmationSpecOf(id), id).toBeDefined();
    }
    expect(findTool('api_mode_clawback_submit')!.confirm).toBe('confirm+impact+reauth');
  });

  it('the hard-delete purge is critical and portal only, like the other critical actions', () => {
    expect(CRITICAL_OPERATIONS.has('ApiModeClawbackController_submitHardDelete_v1')).toBe(true);
    const op = NOT_APPLICABLE_OPERATIONS.find(
      (o) => o.operationId === 'ApiModeClawbackController_submitHardDelete_v1',
    );
    expect(op).toMatchObject({ risk: 'critical', reason: NOT_APPLICABLE_REASONS.critical });
    expect(
      OPERATION_TOOLS.some(
        (t) => t.operationId === 'ApiModeClawbackController_submitHardDelete_v1',
      ),
    ).toBe(false);
  });

  it('approve and deny refuse the requester and submitter before anything is stored (four eyes)', () => {
    for (const id of [
      'ApiModeClawbackController_approve_v1',
      'ApiModeClawbackController_deny_v1',
    ]) {
      expect(confirmationSpecOf(id)!.guards).toEqual([
        {
          kind: 'not_self_field',
          field: 'requestedBy.userId',
          message: 'api_mode_purge_four_eyes',
        },
        { kind: 'not_self_field', field: 'submittedBy', message: 'api_mode_purge_four_eyes' },
        {
          kind: 'require_read_value',
          field: 'hints.canApprove',
          equals: true,
          message: 'api_mode_purge_four_eyes',
        },
      ]);
    }
  });

  it('mail-derived, directory and operator fields of the API-3 reads are untrusted', () => {
    expect(OPERATION_OVERRIDES.ApiModeClawbackController_targets_v1!.untrustedFields).toEqual([
      'data[].mailbox.address',
      'data[].headerFrom',
      'data[].subject',
    ]);
    expect(OPERATION_OVERRIDES.ApiModeReportsController_detail_v1!.untrustedFields).toEqual(
      expect.arrayContaining(['original.sender', 'original.subjectKey', 'analyst.note']),
    );
    expect(OPERATION_OVERRIDES.ApiModeClawbackController_detail_v1!.untrustedFields).toEqual(
      expect.arrayContaining(['criteria.keys.senderSubject.subjectKey', 'requestReason']),
    );
    expect(CONTROLLER_HINTS.ApiModeClawbackController).toEqual({
      portalRoute: '/api-mode',
      resourceType: 'api_clawback',
    });
  });
});

describe('step API-4 (docs/plan/steps/38-api-mode-parity-onboarding.md B10)', () => {
  it('the three onboarding reads are enabled AI-1 read tools covered by the sweep suite', () => {
    for (const [id, name] of [
      [
        'ApiModeOnboardingController_protectionCoverage_v1',
        'api_mode_onboarding_protection_coverage',
      ],
      ['ApiModeOnboardingController_domainOnboarding_v1', 'api_mode_onboarding_domain_onboarding'],
      ['ApiModeOnboardingController_getScope_v1', 'api_mode_onboarding_get_scope'],
    ] as const) {
      const tool = OPERATION_TOOLS.find((t) => t.operationId === id);
      expect(tool, id).toMatchObject({
        name,
        enabled: true,
        access: 'read',
        risk: 'read',
        phase: 'AI-1',
        testedBy: READ_TOOLS_TESTED_BY,
      });
    }
    expect(
      OPERATION_OVERRIDES.ApiModeOnboardingController_protectionCoverage_v1!.untrustedFields,
    ).toEqual(['items[].name']);
    expect(OPERATION_OVERRIDES.ApiModeOnboardingController_getScope_v1!.untrustedFields).toEqual([
      'departments[].name',
    ]);
  });

  it('the scope put is a high-risk confirmed write, the provider ownership check a low one', () => {
    const scope = findTool('api_mode_onboarding_put_scope')!;
    expect(scope).toMatchObject({
      operationId: 'ApiModeOnboardingController_putScope_v1',
      access: 'write',
      risk: 'high',
      confirm: 'confirm+impact+reauth',
      phase: 'AI-6',
      enabled: true,
      testedBy: API_MODE_WRITES_TESTED_BY_SUITE,
    });
    const check = findTool('domains_provider_ownership_check')!;
    expect(check).toMatchObject({
      operationId: 'DomainsController_providerOwnershipCheck_v1',
      access: 'write',
      risk: 'low',
      confirm: 'confirm',
      phase: 'AI-6',
      enabled: true,
      testedBy: API_MODE_WRITES_TESTED_BY_SUITE,
    });
    expect(confirmationSpecOf(scope.operationId)!.precondition).toMatchObject({
      tool: 'api_mode_onboarding_get_scope',
      params: { domainId: 'domainId' },
    });
    expect(confirmationSpecOf(check.operationId)!.precondition).toMatchObject({
      tool: 'domains_get',
      params: { id: 'domainId' },
    });
  });

  it('the protection-mode writes stay portal only with the decided reason text', () => {
    for (const id of API_MODE_PORTAL_ONLY_WRITES) {
      expect(NOT_APPLICABLE_OPERATIONS.find((o) => o.operationId === id)?.reason, id).toBe(
        'API-mode protection mode: portal only (MX conflict checks and the add-domain wizard)',
      );
    }
  });
});

describe('step ATP-1 (docs/plan/steps/39-atp-threat-intelligence.md §5, TI15)', () => {
  it('tenant and platform reads are enabled AI-1 read tools covered by the sweep suite', () => {
    for (const [id, name] of [
      ['ThreatIntelIndicatorsController_list_v1', 'threat_intel_indicators_list'],
      ['ThreatIntelIndicatorsController_get_v1', 'threat_intel_indicators_get'],
      ['ThreatIntelIndicatorsController_summary_v1', 'threat_intel_indicators_summary'],
      ['ThreatIntelSourcesController_list_v1', 'threat_intel_sources_list'],
      ['ThreatIntelSourcesController_get_v1', 'threat_intel_sources_get'],
      ['ThreatIntelSourcesController_listRuns_v1', 'threat_intel_sources_list_runs'],
      ['ThreatIntelSourcesController_getRun_v1', 'threat_intel_sources_get_run'],
      ['ThreatIntelSearchController_search_v1', 'threat_intel_search_search'],
    ] as const) {
      expect(
        OPERATION_TOOLS.find((t) => t.operationId === id),
        id,
      ).toMatchObject({
        name,
        enabled: true,
        access: 'read',
        risk: 'read',
        phase: 'AI-1',
        testedBy: READ_TOOLS_TESTED_BY,
      });
    }
    expect(findTool('threat_intel_indicators_list')!.untrustedFields).toEqual(
      expect.arrayContaining(['data[].value', 'data[].reason', 'data[].tags']),
    );
    expect(findTool('threat_intel_sources_get')!.untrustedFields).toEqual(
      expect.arrayContaining(['displayName', 'description', 'termsNote', 'licenceName']),
    );
    expect(findTool('threat_intel_sources_list')!.platformOnly).toBe(true);
    expect(findTool('threat_intel_indicators_list')!.platformOnly).toBe(false);
  });

  it('the four tenant writes are confirmed AI-6 writes with the §5 risks and specs', () => {
    expect(THREAT_INTEL_WRITES_TESTED_BY).toEqual({
      ThreatIntelIndicatorsController_add_v1: THREAT_INTEL_WRITES_TESTED_BY_SUITE,
      ThreatIntelIndicatorsController_bulkAdd_v1: THREAT_INTEL_WRITES_TESTED_BY_SUITE,
      ThreatIntelIndicatorsController_update_v1: THREAT_INTEL_WRITES_TESTED_BY_SUITE,
      ThreatIntelIndicatorsController_remove_v1: THREAT_INTEL_WRITES_TESTED_BY_SUITE,
    });
    const expected: Record<string, [string, string]> = {
      ThreatIntelIndicatorsController_add_v1: ['medium', 'confirm+impact'],
      ThreatIntelIndicatorsController_bulkAdd_v1: ['high', 'confirm+impact+reauth'],
      ThreatIntelIndicatorsController_update_v1: ['medium', 'confirm+impact'],
      ThreatIntelIndicatorsController_remove_v1: ['medium', 'confirm+impact'],
    };
    for (const [id, [risk, confirm]] of Object.entries(expected)) {
      expect(
        OPERATION_TOOLS.find((t) => t.operationId === id),
        id,
      ).toMatchObject({
        access: 'write',
        risk,
        confirm,
        phase: 'AI-6',
        enabled: true,
        testedBy: THREAT_INTEL_WRITES_TESTED_BY_SUITE,
      });
      expect(RISK_OVERRIDES[id], id).toBe(risk);
      expect(confirmationSpecOf(id), id).toBeDefined();
    }
    expect(confirmationSpecOf('ThreatIntelIndicatorsController_update_v1')).toMatchObject({
      precondition: { tool: 'threat_intel_indicators_get', rowVersionField: 'version' },
      inject: { in: 'body', field: 'version', min: 0 },
    });
  });

  it('every new platform write is portal only with the new reason; the analyst catalog writes stay tools', () => {
    expect(NOT_APPLICABLE_REASONS.platformThreatIntelPortalOnly).toBe(
      'platform threat-intelligence administration: portal only (licences, source credentials, feed trust)',
    );
    expect(PLATFORM_THREAT_INTEL_PORTAL_ONLY_WRITES.size).toBe(13);
    for (const id of PLATFORM_THREAT_INTEL_PORTAL_ONLY_WRITES) {
      expect(NOT_APPLICABLE_OPERATIONS.find((o) => o.operationId === id)?.reason, id).toBe(
        NOT_APPLICABLE_REASONS.platformThreatIntelPortalOnly,
      );
      expect(
        OPERATION_TOOLS.some((t) => t.operationId === id),
        id,
      ).toBe(false);
    }
    for (const id of [
      'ThreatIndicatorsController_add_v1',
      'ThreatIndicatorsController_remove_v1',
      'ThreatHashesController_add_v1',
      'ThreatHashesController_remove_v1',
    ]) {
      expect(
        OPERATION_TOOLS.find((t) => t.operationId === id),
        id,
      ).toMatchObject({
        enabled: true,
        testedBy: PLATFORM_OPS_WRITES_TESTED_BY,
      });
    }
    expect(CONTROLLER_HINTS.ThreatIntelIndicatorsController).toEqual({
      portalRoute: '/threat-intelligence',
      resourceType: 'tenant_threat_indicator',
    });
  });
});

describe('step AI-7a (docs/plan/steps/40-assistant-own-org-scope.md D3, ADR-0111)', () => {
  const RESPONSE_ORG_FIELDS = responseOrganizationFields(openapi);
  const check = (tools: readonly OperationTool[]) =>
    registryConsistencyIssues(tools, {
      openApiOperationIds: OPENAPI_IDS,
      responseOrganizationFields: RESPONSE_ORG_FIELDS,
    });
  const replace = (name: string, patch: Partial<OperationTool>): OperationTool[] =>
    ALL_TOOLS.map((t) => (t.name === name ? { ...t, ...patch } : t));

  it('the real registry passes every rule, with the response organization fields', () => {
    expect(check(ALL_TOOLS)).toEqual([]);
    expect(
      organizationScopeIssues(ALL_TOOLS, { responseOrganizationFields: RESPONSE_ORG_FIELDS }),
    ).toEqual([]);
  });

  it('the 14 cross-organization operations are not applicable with the new reason', () => {
    expect(NOT_APPLICABLE_REASONS.crossOrganization).toBe(
      "another organization's data or a cross-organization action: the assistant works only within your own organization (portal only, ADR-0111)",
    );
    expect([...CROSS_ORGANIZATION_OPERATIONS].sort()).toEqual(
      [
        'OrganizationsController_create_v1',
        'OrganizationDeletionController_get_v1',
        'OrganizationDeletionController_cancel_v1',
        'OrganizationConfigurationController_overrideFeature_v1',
        'OrganizationConfigurationController_resetFeature_v1',
        'OrganizationConfigurationController_overrideLimit_v1',
        'OrganizationConfigurationController_resetLimit_v1',
        'PlatformAuditLogsController_search_v1',
        'AttachmentRescansController_list_v1',
        'AttachmentRescansController_get_v1',
        'AttachmentRescansController_request_v1',
        'AttachmentRescansController_cancel_v1',
        'DeadLettersController_replay_v1',
        'ScanTrainingController_train_v1',
      ].sort(),
    );
    for (const id of CROSS_ORGANIZATION_OPERATIONS) {
      expect(OPENAPI_IDS.has(id), id).toBe(true);
      expect(NOT_APPLICABLE_OPERATIONS.find((o) => o.operationId === id)?.reason, id).toBe(
        NOT_APPLICABLE_REASONS.crossOrganization,
      );
      expect(
        OPERATION_TOOLS.some((t) => t.operationId === id),
        id,
      ).toBe(false);
      expect(confirmationSpecOf(id), id).toBeUndefined();
      expect(AI3_WRITES_TESTED_BY[id] ?? AI4_WRITES_TESTED_BY[id], id).toBeUndefined();
    }
  });

  it('the own-account reads are enabled AI-1 read tools covered by the sweep suite', () => {
    expect([...OWN_ACCOUNT_READS].sort()).toEqual([
      'AuthController_me_v1',
      'MetaController_get_v1',
      'SessionsController_list_v1',
    ]);
    const expected: Record<string, string> = {
      AuthController_me_v1: 'auth_me',
      SessionsController_list_v1: 'sessions_list',
      MetaController_get_v1: 'meta_get',
    };
    for (const [id, name] of Object.entries(expected))
      expect(
        OPERATION_TOOLS.find((t) => t.operationId === id),
        id,
      ).toMatchObject({
        name,
        method: 'GET',
        enabled: true,
        access: 'read',
        risk: 'read',
        phase: 'AI-1',
        orgScope: 'own_organization',
        platformOnly: false,
        testedBy: READ_TOOLS_TESTED_BY,
      });
    expect(findTool('auth_me')).toMatchObject({
      summary: 'Your account',
      display: { columns: ['user', 'organization', 'roles'] },
      untrustedFields: ['user.displayName'],
      portalRoute: '/settings',
    });
    expect(findTool('sessions_list')).toMatchObject({
      summary: 'Your sign-in sessions',
      display: {
        columns: ['current', 'authenticatedAt', 'lastUsedAt', 'ipAddress', 'userAgent'],
        refField: 'id',
        resourceType: 'session',
      },
      untrustedFields: ['data[].userAgent'],
    });
    expect(findTool('meta_get')!.summary).toBe('Service version');
    // Every ceremony write of the same tags stays portal only.
    for (const id of [
      'SessionsController_revoke_v1',
      'AuthController_login_v1',
      'AuthController_logout_v1',
      'AuthController_changePassword_v1',
      'MfaController_disable_v1',
    ])
      expect(NOT_APPLICABLE_OPERATIONS.find((o) => o.operationId === id)?.reason, id).toBe(
        NOT_APPLICABLE_REASONS.ceremony,
      );
  });

  it('the generator refuses a non-GET OWN_ACCOUNT_READS member', () => {
    const doc: OpenApiDocument = {
      paths: {
        '/api/v1/auth/me': {
          post: { operationId: 'AuthController_me_v1', tags: ['auth'] },
        },
      },
    };
    expect(() => buildRegistry(doc, new Map())).toThrow(/OWN_ACCOUNT_READS may only name GET/);
    // As a classification fact, a non-GET member keeps the tag rule.
    expect(
      classifyOperation({
        operationId: 'AuthController_me_v1',
        method: 'POST',
        path: '/auth/me',
        tags: ['auth'],
        returnsSecret: false,
      }),
    ).toMatchObject({ kind: 'not_applicable', reason: NOT_APPLICABLE_REASONS.ceremony });
  });

  it('orgScope: platform_global exactly for the 13 reviewed platform-only tools, native tools own', () => {
    expect(Object.keys(PLATFORM_GLOBAL_TOOLS)).toHaveLength(13);
    for (const reason of Object.values(PLATFORM_GLOBAL_TOOLS))
      expect(reason.length).toBeGreaterThan(10);
    const platformOnly = OPERATION_TOOLS.filter((t) => t.enabled && t.platformOnly)
      .map((t) => t.operationId)
      .sort();
    expect(platformOnly).toEqual(Object.keys(PLATFORM_GLOBAL_TOOLS).sort());
    expect(
      ALL_TOOLS.filter((t) => t.orgScope === 'platform_global')
        .map((t) => t.name)
        .sort(),
    ).toEqual(
      [
        'dead_letters_stats',
        'threat_hashes_list',
        'threat_hashes_add',
        'threat_hashes_remove',
        'threat_indicators_list',
        'threat_indicators_get',
        'threat_indicators_add',
        'threat_indicators_remove',
        'threat_intel_search_search',
        'threat_intel_sources_list',
        'threat_intel_sources_get',
        'threat_intel_sources_list_runs',
        'threat_intel_sources_get_run',
      ].sort(),
    );
    for (const tool of ALL_TOOLS) expect(ORG_SCOPES, tool.name).toContain(tool.orgScope);
    for (const tool of NATIVE_TOOLS) expect(tool.orgScope, tool.name).toBe('own_organization');
    // No platform-global tool returns an organization field; an organization-scoped one may.
    for (const id of Object.keys(PLATFORM_GLOBAL_TOOLS))
      expect(RESPONSE_ORG_FIELDS.get(id), id).toBeUndefined();
    expect(RESPONSE_ORG_FIELDS.get('AuthController_me_v1')).toEqual([
      'organization',
      'override.organizationId',
    ]);
    expect(RESPONSE_ORG_FIELDS.get('AttachmentRescansController_list_v1')).toEqual(
      expect.arrayContaining(['data[].organizationId']),
    );
  });

  it('organizationFieldPaths follows $ref, allOf/anyOf/oneOf, items and maps; recursion stops', () => {
    const components = {
      Row: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          organizationSlug: { type: 'string' },
          parent: { $ref: '#/components/schemas/Row' },
        },
      },
      Wrapped: {
        allOf: [
          { $ref: '#/components/schemas/Row' },
          { type: 'object', properties: { organizations: { type: 'array', items: {} } } },
        ],
      },
    };
    expect(
      organizationFieldPaths(
        {
          type: 'object',
          properties: {
            data: { type: 'array', items: { $ref: '#/components/schemas/Wrapped' } },
            byKey: { type: 'object', additionalProperties: { $ref: '#/components/schemas/Row' } },
            variant: {
              anyOf: [
                { type: 'object', properties: { organizationId: { type: 'string' } } },
                { oneOf: [{ type: 'object', properties: { organizationName: {} } }] },
              ],
            },
            nested: { type: 'object', properties: { organization: { type: 'object' } } },
            organizationPublicId: { type: 'string' },
          },
        },
        components,
      ),
    ).toEqual(
      [
        'byKey.*.organizationSlug',
        'data[].organizationSlug',
        'data[].organizations',
        'nested.organization',
        'organizationPublicId',
        'variant.organizationId',
        'variant.organizationName',
      ].sort(),
    );
    expect(organizationFieldPaths({ type: 'object', properties: { name: {} } })).toEqual([]);
    expect(() => organizationFieldPaths({ $ref: '#/components/schemas/Missing' })).toThrow(
      /unresolved/,
    );
  });

  it('rule 1: an enabled cross-organization operation fails', () => {
    const stats = findTool('dead_letters_stats')!;
    const forged = {
      ...stats,
      name: 'platform_audit_logs_search',
      operationId: 'PlatformAuditLogsController_search_v1',
      orgScope: 'own_organization' as const,
      platformOnly: false,
    };
    expect(check([...ALL_TOOLS, forged])).toEqual([
      'platform_audit_logs_search: a cross-organization operation is enabled',
    ]);
  });

  it('rule 2: platformOnly tools and PLATFORM_GLOBAL_TOOLS must match, and orgScope follows it', () => {
    // A platform-only tool missing from the reviewed list.
    expect(check(replace('reports_traffic', { platformOnly: true }))).toEqual([
      'reports_traffic: an enabled platformOnly tool missing from PLATFORM_GLOBAL_TOOLS',
    ]);
    // A reviewed key whose tool is gone or disabled.
    expect(check(ALL_TOOLS.filter((t) => t.name !== 'dead_letters_stats'))).toEqual([
      'DeadLettersController_stats_v1: PLATFORM_GLOBAL_TOOLS names no enabled platformOnly tool',
    ]);
    expect(check(replace('dead_letters_stats', { enabled: false }))).toEqual([
      'DeadLettersController_stats_v1: PLATFORM_GLOBAL_TOOLS names no enabled platformOnly tool',
    ]);
    // orgScope must follow the list (generated and native records).
    expect(check(replace('reports_traffic', { orgScope: 'platform_global' }))).toEqual([
      'reports_traffic: orgScope must be own_organization',
    ]);
    expect(check(replace('dead_letters_stats', { orgScope: 'own_organization' }))).toEqual([
      'dead_letters_stats: orgScope must be platform_global',
    ]);
    expect(check(replace('report_generate', { orgScope: 'platform_global' }))).toEqual([
      'report_generate: orgScope must be own_organization',
    ]);
  });

  it('rule 3: a platform-global tool whose response has an organization field fails', () => {
    const fields = new Map(RESPONSE_ORG_FIELDS);
    fields.set('DeadLettersController_stats_v1', ['queues[].organizationId']);
    expect(
      registryConsistencyIssues(ALL_TOOLS, {
        openApiOperationIds: OPENAPI_IDS,
        responseOrganizationFields: fields,
      }),
    ).toEqual([
      "dead_letters_stats: a platform-global tool's response has the organization field queues[].organizationId",
    ]);
    // Synthetic: the response schema of a platform route that names organizations.
    const doc: OpenApiDocument = {
      paths: {
        '/api/v1/platform/widgets': {
          get: {
            operationId: 'WidgetsController_list_v1',
            responses: {
              '200': {
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      properties: {
                        data: { type: 'array', items: { $ref: '#/components/schemas/W' } },
                      },
                    },
                  },
                },
              },
              '404': {
                content: {
                  'application/json': {
                    schema: { type: 'object', properties: { organizationId: {} } },
                  },
                },
              },
            },
          },
        },
      },
      components: {
        schemas: { W: { type: 'object', properties: { organizationName: { type: 'string' } } } },
      },
    };
    expect(responseOrganizationFields(doc)).toEqual(
      new Map([['WidgetsController_list_v1', ['data[].organizationName']]]),
    );
  });

  it('rule 4: organization inputs must be bound to self_organization', () => {
    // An unbound {id} below /organizations/{id}.
    expect(check(replace('organizations_get_usage', { bind: {} }))).toEqual([
      'organizations_get_usage: organization input id is not bound to self_organization',
    ]);
    // A query parameter and a nested body property named like an organization id.
    const traffic = findTool('reports_traffic')!;
    const properties = traffic.inputSchema.properties as Record<string, unknown>;
    const withInputs: OperationTool = {
      ...traffic,
      inputSchema: {
        ...traffic.inputSchema,
        properties: {
          ...properties,
          organizationId: { type: 'string' },
          body: {
            type: 'object',
            properties: {
              filter: { type: 'object', properties: { organizationPublicId: { type: 'string' } } },
            },
          },
        },
      },
    };
    expect(check(ALL_TOOLS.map((t) => (t.name === 'reports_traffic' ? withInputs : t)))).toEqual([
      'reports_traffic: organization input organizationId is not bound to self_organization',
      'reports_traffic: organization input body.filter.organizationPublicId is not bound to self_organization',
    ]);
    const bound = {
      ...withInputs,
      inputSchema: {
        ...withInputs.inputSchema,
        properties: { ...properties, organizationId: { type: 'string' } },
      },
      bind: { organizationId: 'self_organization' as const },
    };
    expect(check(ALL_TOOLS.map((t) => (t.name === 'reports_traffic' ? bound : t)))).toEqual([]);
    expect(
      organizationInputPaths({ type: 'object', properties: { organizationName: {} } }),
    ).toEqual([]);
  });

  it('rule 5: requirements on excluded permissions fail', () => {
    expect(
      check(
        replace('reports_traffic', {
          requirement: { mode: 'all', permissions: ['report:read', 'platform:scan_rescan'] },
        }),
      ),
    ).toEqual(['reports_traffic: requires platform:scan_rescan, which the assistant never holds']);
    expect(
      check(
        replace('reports_traffic', {
          requirement: {
            mode: 'any',
            permissions: ['platform:organizations', 'platform:tenant_override'],
          },
        }),
      ),
    ).toEqual([
      'reports_traffic: every alternative of its requirement is excluded for the assistant',
    ]);
    // An `any` requirement with an alternative outside the list is fine (organization reads).
    expect(findTool('organizations_get')!.requirement).toEqual({
      mode: 'any',
      permissions: ['organization:read', 'platform:organizations'],
    });
    for (const tool of ALL_TOOLS.filter((t) => t.enabled && t.requirement.mode === 'all'))
      for (const permission of (tool.requirement as { permissions: string[] }).permissions)
        expect(ASSISTANT_EXCLUDED_PERMISSIONS as readonly string[], tool.name).not.toContain(
          permission,
        );
  });

  it('rule 6: only the own-account reads of the never-a-tool tags are enabled', () => {
    const me = findTool('auth_me')!;
    const forged: OperationTool = {
      ...me,
      name: 'sessions_revoke',
      operationId: 'SessionsController_revoke_v1',
      method: 'DELETE',
      module: 'sessions',
    };
    expect(check([...ALL_TOOLS, forged])).toEqual([
      'sessions_revoke: an operation tagged sessions is enabled',
    ]);
    expect(check(replace('auth_me', { method: 'POST' }))).toEqual([
      'auth_me: an operation tagged auth is enabled',
      'AuthController_me_v1: OWN_ACCOUNT_READS names no enabled GET read tool',
    ]);
    expect(check(ALL_TOOLS.filter((t) => t.name !== 'meta_get'))).toEqual([
      'MetaController_get_v1: OWN_ACCOUNT_READS names no enabled GET read tool',
    ]);
  });

  it('the capability matrix shows the org scope of every tool', () => {
    const matrix = readFileSync(
      join(REPO, 'docs/assistant/UI_TO_CHAT_CAPABILITY_MATRIX.md'),
      'utf8',
    );
    expect(matrix).toMatch(/\| Permission +\| Org scope +\| R\/W +\|/);
    expect(matrix).toMatch(
      /\| `DeadLettersController_stats_v1` +\| `platform:operations` +\| platform-global +\| R +\|/,
    );
    expect(matrix).toMatch(/\| `AuthController_me_v1` +\| \(authenticated\) +\| own +\| R +\|/);
    expect(matrix).toContain('- By org scope (enabled OpenAPI tools): own 404, platform-global 13');
  });
});
