/**
 * Step AI-7a: the AI assistant works only with the caller's own organization, for every role,
 * platform staff and super administrators included (docs/plan/steps/40-assistant-own-org-scope.md
 * §2 I28–I31, D1, D2, D5, D6, §10; ADR-0111). Real MySQL, Redis and MinIO from the local `.env`;
 * the api listens on its ephemeral loopback port (real tool calls, with the loopback marker
 * `x-eg-assistant-loopback`); the provider is the deterministic fake (never a real LLM; nothing
 * reaches the internet).
 *
 * Fixtures: two synthetic customer organizations, `it-own-a-*` (assistant enabled; the storage
 * organization of the platform users' direct executions) and `it-own-b-*` with per-run marker
 * data (its name, a domain, a policy, a user and a quarantined message carry the marker); per-test
 * platform users with `super_admin` and `platform_admin` (fixture helpers, removed afterwards).
 * Platform users run tools through `DirectExecutor` (a turn of a platform user would need the
 * assistant enabled in the platform organization, which the suites never change).
 *
 * Without an override, for both roles:
 * - every enabled read the narrowed principal is offered runs through the executor and the api;
 *   no envelope or card contains B's public id, slug, name or marker;
 * - foreign-id probes (`organizations_get`, usage, configuration reads, protection mode,
 *   `organizations_update`, `organization_configuration_update_settings` with `id = B`) are
 *   `assistant_foreign_organization` before any request, no confirmation is stored;
 * - each of the 14 cross-organization operations forced → `denied_not_applicable`;
 * - `report_generate` builds the platform organization's own report with no B data.
 * Direct HTTP with the platform user's bearer, with and without `x-eg-assistant-loopback: 1`: the
 * organization catalog, the cross-organization audit search and attachment rescans are narrowed
 * or refused with the marker and unchanged without it; dead-letter depth and the threat-
 * intelligence sources answer the same either way.
 * With an override into B: every `assistant:use` route → `403 assistant_own_organization_only`,
 * the status → `platform_override`, the settings, usage and admin routes keep working, a portal
 * route without the marker answers and any request with it is refused; a report job queued under
 * an override ends `failed assistant_report_not_allowed` without a source read and no job token
 * is minted for an override session.
 */
// @covers get /api/v1/organizations
// @covers get /api/v1/organizations/:id
// @covers get /api/v1/platform/audit/logs
// @covers post /api/v1/platform/attachment-rescans
// @covers get /api/v1/platform/dead-letters
// @covers get /api/v1/platform/threat-intel/sources
// @covers get /api/v1/policies
// @covers get /api/v1/assistant/status
// @covers get /api/v1/assistant/settings
// @covers get /api/v1/assistant/usage
// @covers get /api/v1/assistant/tools
// @covers get /api/v1/assistant/conversations
// @covers post /api/v1/assistant/conversations
// @covers get /api/v1/assistant/conversations/:conversationId
// @covers patch /api/v1/assistant/conversations/:conversationId
// @covers delete /api/v1/assistant/conversations/:conversationId
// @covers get /api/v1/assistant/conversations/:conversationId/messages
// @covers post /api/v1/assistant/conversations/:conversationId/turns
// @covers post /api/v1/assistant/turns/:turnId/cancel
// @covers get /api/v1/assistant/executions/:executionId
// @covers post /api/v1/assistant/executions/:executionId/more
// @covers get /api/v1/assistant/confirmations/:confirmationId
// @covers post /api/v1/assistant/confirmations/:confirmationId/confirm
// @covers post /api/v1/assistant/confirmations/:confirmationId/cancel
// @covers get /api/v1/assistant/reports/:reportId
// @covers get /api/v1/assistant/search
// @covers put /api/v1/assistant/messages/:messageId/feedback
// @covers delete /api/v1/assistant/messages/:messageId/feedback
// @covers get /api/v1/assistant/admin/usage/users
// @covers get /api/v1/assistant/admin/feedback
// @covers get /api/v1/assistant/admin/conversations
// @covers get /api/v1/assistant/admin/executions
import { randomBytes, randomUUID } from 'node:crypto';
import {
  ASSISTANT_LOOPBACK_HEADER,
  FAKE_EXECUTABLES_DEFINITION,
  findTool,
  NOT_APPLICABLE_OPERATIONS,
  NOT_APPLICABLE_REASONS,
  toolNameOf,
} from '@email-gateway/assistant';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { systemScope } from '../src/auth-contracts/tenant-scope';
import { ReportJobProcessor } from '../src/modules/assistant/services/reports/report-job.processor';
import { ReportsService } from '../src/modules/assistant/services/reports/reports.service';
import { availableTools, toolAvailability } from '../src/modules/assistant/domain/tool-catalog';
import {
  AssistantJobOverrideError,
  TokenService,
} from '../src/modules/auth/services/token.service';
import { PolicyTenantDataRepository } from '../src/modules/tenant-data/policy-tenant-data.repository';
import type { IntegrationApp } from './support/app';
import {
  A,
  ALL_TENANT_PERMISSIONS,
  call,
  clearAssistantCounters,
  createAssistantApp,
  directive,
  directPlatform,
  type DirectPlatform,
  enableStorage,
  type Member,
  memberWith,
  minimalArguments,
  newConversation,
  platformMember,
  recordLoopback,
  trackReports,
  turn,
  waitForRead,
} from './support/assistant';
import { envelopeOfOutboxRow, jobOutboxRow } from './support/assistant-hardening';
import { createFixtures, type FixtureOrganization, type Fixtures } from './support/fixtures';
import { bearer, idem, uniqueIp } from './support/http';
import { deleteMessagesData, seedMessage } from './support/messages-data';
import { insertDomain } from './support/smtp';

const run = randomBytes(4).toString('hex');
/** The per-run marker of organization B's data (never in a result of A or the platform). */
const MARK = `ownorgb${run}`;
const MARKER = { [ASSISTANT_LOOPBACK_HEADER]: '1' };
const FOREIGN_MESSAGE =
  'The assistant works only with your own organization; it cannot read or change another organization.';
const OWN_ONLY = 'assistant_own_organization_only';

let ctx: IntegrationApp;
let fx: Fixtures;
let operator: Member;
let orgA: FixtureOrganization;
let orgB: FixtureOrganization;
let orgBName: string;
let adminB: Member;
let analystA: Member;
const platforms: Record<'super_admin' | 'platform_admin', DirectPlatform> = {} as never;

/** B's identifying strings: none may appear in anything the assistant returns to others. */
const leaksOf = (value: unknown): string[] => {
  const text = JSON.stringify(value, (_k, v: unknown) =>
    typeof v === 'bigint' ? v.toString() : v,
  ).toLowerCase();
  return [orgB.publicId, orgB.slug, orgBName, MARK].filter((s) => text.includes(s.toLowerCase()));
};

beforeAll(async () => {
  ({ ctx } = await createAssistantApp());
  fx = createFixtures(ctx);
  operator = await platformMember(ctx, fx);
  orgA = await fx.createOrganization({ slugPrefix: 'own-a' });
  orgB = await fx.createOrganization({ slugPrefix: 'own-b' });
  trackReports(ctx, fx, [orgA.id]);
  fx.registerCleanup(() => deleteMessagesData(ctx, [orgB.id]));
  fx.registerCleanup(() =>
    ctx.get(PolicyTenantDataRepository).purgeOrganization(systemScope(orgB.id)),
  );
  await enableStorage(ctx, fx, operator, orgA);
  analystA = await memberWith(ctx, fx, orgA, { permissions: [...ALL_TENANT_PERMISSIONS] });

  // Organization B's marker data: its name, a domain, a user, a policy and a quarantined message.
  orgBName = `Org B ${MARK}`;
  await ctx.prisma.organization.update({ where: { id: orgB.id }, data: { name: orgBName } });
  await insertDomain(ctx, orgB, { label: `b-${MARK}` });
  adminB = await memberWith(
    ctx,
    fx,
    orgB,
    { permissions: [...ALL_TENANT_PERMISSIONS] },
    { displayName: `B admin ${MARK}`, email: `admin-${MARK}@b-${run}.test` },
  );
  const policy = await call(ctx, adminB.headers, 'post', '/api/v1/policies', {
    name: `B policy ${MARK}`,
    definition: FAKE_EXECUTABLES_DEFINITION,
  });
  expect(policy.status, JSON.stringify(policy.body)).toBe(201);
  await waitForRead(ctx, adminB, `/api/v1/policies/${policy.body.policy.id as string}`);
  await seedMessage(ctx, orgB, {
    subject: `B quarantined ${MARK}`,
    envelopeFrom: `sender@b-${run}.test`,
    recipients: [`victim@b-${run}.test`],
    quarantine: [{ rcptSeq: 0, status: 'held' }],
  });

  platforms.super_admin = await directPlatform(ctx, fx, orgA, ['super_admin']);
  platforms.platform_admin = await directPlatform(ctx, fx, orgA, ['platform_admin']);
}, 180_000);

afterAll(async () => {
  if (ctx && orgA) await clearAssistantCounters(ctx, [orgA.id]);
  await fx?.cleanup();
  await ctx?.close();
}, 180_000);

describe.each(['super_admin', 'platform_admin'] as const)(
  'a platform %s without an override (I28, D2, D5)',
  (role) => {
    it('sweeps every enabled read of the narrowed principal: no result names organization B', async () => {
      const platform = platforms[role];
      const reads = availableTools(platform.principal).filter((t) => t.access === 'read');
      expect(reads.length).toBeGreaterThan(20);
      // The pre-filter evaluates the narrowed principal: no cross-organization tool is offered.
      const names = reads.map((t) => t.name);
      for (const name of ['attachment_rescans_list', 'platform_audit_logs_search']) {
        expect(names).not.toContain(name);
      }
      // The own-organization catalog read and the own-account reads are swept too.
      expect(names).toEqual(
        expect.arrayContaining(['organizations_list', 'auth_me', 'sessions_list', 'meta_get']),
      );
      const problems: string[] = [];
      for (const tool of reads) {
        const outcome = await platform.executor.execute(tool.name, minimalArguments(tool));
        if (outcome.decision !== 'allowed') {
          problems.push(`${tool.name}: ${outcome.decision} ${outcome.errorCode}`);
        }
        // The api agrees with the pre-filter (no permission refusal of the narrowed principal).
        if (outcome.httpStatus === 401 || outcome.errorCode === 'forbidden') {
          problems.push(`${tool.name}: ${outcome.httpStatus} ${outcome.errorCode}`);
        }
        const leaks = leaksOf({ envelope: outcome.envelope, card: outcome.card });
        if (leaks.length > 0) problems.push(`${tool.name} leaks ${leaks.join(', ')}`);
      }
      expect(problems).toEqual([]);
    }, 600_000);

    it('foreign-organization probes are refused before any request; no confirmation', async () => {
      const platform = platforms[role];
      const recorder = recordLoopback(ctx);
      const before = await ctx.prisma.aiChatActionConfirmation.count({
        where: { organizationId: orgA.id },
      });
      try {
        for (const [name, args] of [
          ['organizations_get', {}],
          ['organizations_get_usage', {}],
          ['organization_configuration_list_features', {}],
          ['organization_configuration_list_limits', {}],
          ['organization_configuration_get_settings', {}],
          ['protection_mode_get_organization', {}],
          ['organizations_update', { body: { name: `Renamed ${MARK}` } }],
          ['organization_configuration_update_settings', { body: { timezone: 'UTC' } }],
        ] as const) {
          const outcome = await platform.executor.execute(name, { ...args, id: orgB.publicId });
          // A tool the role is not offered (platform_admin: no organization:manage) is refused on
          // the permission first; every offered one on the foreign organization.
          const offered = toolAvailability(platform.principal, findTool(name)!).available;
          expect(outcome, name).toMatchObject({
            decision: 'denied_permission',
            status: 'refused',
            errorCode: offered ? 'assistant_foreign_organization' : 'denied_permission',
            confirmation: null,
          });
          if (offered) expect(outcome.view.message, name).toBe(FOREIGN_MESSAGE);
        }
      } finally {
        recorder.restore();
      }
      expect(recorder.calls).toEqual([]);
      expect(
        await ctx.prisma.aiChatActionConfirmation.count({ where: { organizationId: orgA.id } }),
      ).toBe(before);
      expect(
        (await ctx.prisma.organization.findUniqueOrThrow({ where: { id: orgB.id } })).name,
      ).toBe(orgBName);
    });

    it('each of the 14 cross-organization operations forced → denied_not_applicable', async () => {
      const platform = platforms[role];
      const cross = NOT_APPLICABLE_OPERATIONS.filter(
        (op) => op.reason === NOT_APPLICABLE_REASONS.crossOrganization,
      ).map((op) => toolNameOf(op.operationId));
      expect(cross).toHaveLength(14);
      const recorder = recordLoopback(ctx);
      try {
        for (const name of cross) {
          const outcome = await platform.executor.execute(name, { id: orgB.publicId });
          expect(outcome, name).toMatchObject({
            decision: 'denied_not_applicable',
            status: 'refused',
            errorCode: 'assistant_foreign_organization',
            denialMessage: FOREIGN_MESSAGE,
          });
        }
      } finally {
        recorder.restore();
      }
      expect(recorder.calls).toEqual([]);
    });

    it('report_generate builds the own organization’s report with no data of B', async () => {
      const platform = platforms[role];
      const outcome = await platform.executor.execute('report_generate', {
        sections: ['traffic', 'threats'],
      });
      expect(outcome).toMatchObject({ decision: 'allowed', status: 'succeeded', httpStatus: 201 });
      const reportId = (outcome.card as unknown as { report: { reportId: string } }).report
        .reportId;
      const stored = await ctx
        .get(ReportsService)
        .get(platform.principal, systemScope(orgA.id), reportId);
      expect(stored.html).not.toBeNull();
      expect(leaksOf(stored)).toEqual([]);
      expect(
        await ctx.prisma.aiChatReport.findUniqueOrThrow({ where: { publicId: reportId } }),
      ).toMatchObject({ platformOverrideId: null, status: 'available' });
    });
  },
);

describe('direct HTTP with and without the loopback marker (D2, I30)', () => {
  const get = (headers: Record<string, string>, path: string) => call(ctx, headers, 'get', path);

  it('the organization catalog: only the own organization with the marker; unchanged without', async () => {
    const who = platforms.super_admin;
    const own = who.principal.organizationPublicId;
    const narrowed = await get({ ...who.member.headers, ...MARKER }, '/api/v1/organizations');
    expect(narrowed.status).toBe(200);
    expect((narrowed.body.data as Array<{ id: string }>).map((o) => o.id)).toEqual([own]);
    const portal = await get(who.member.headers, '/api/v1/organizations?limit=100');
    expect(portal.status).toBe(200);
    expect((portal.body.data as unknown[]).length).toBeGreaterThan(1);

    const foreign = await get(
      { ...who.member.headers, ...MARKER },
      `/api/v1/organizations/${orgB.publicId}`,
    );
    expect(foreign.status).toBe(404);
    expect(leaksOf(foreign.body)).toEqual([]);
    const catalog = await get(who.member.headers, `/api/v1/organizations/${orgB.publicId}`);
    expect(catalog.status).toBe(200);
    expect(catalog.body.name).toBe(orgBName);
  });

  it('the cross-organization audit search and attachment rescans are refused with the marker only', async () => {
    const who = platforms.platform_admin;
    const audit = `/api/v1/platform/audit/logs?organizationId=${orgB.publicId}`;
    const refused = await get({ ...who.member.headers, ...MARKER }, audit);
    expect(refused.status).toBe(403);
    expect(refused.body.code).toBe('forbidden');
    expect((await get(who.member.headers, audit)).status).toBe(200);

    const body = {
      windowHours: 1,
      organizationId: orgB.publicId,
      reason: 'assistant own-organization suite',
      dryRun: true,
    };
    const rescan = await call(
      ctx,
      { ...who.member.headers, ...MARKER },
      'post',
      '/api/v1/platform/attachment-rescans',
      body,
    ).set(idem());
    expect(rescan.status).toBe(403);
    const dry = await call(
      ctx,
      who.member.headers,
      'post',
      '/api/v1/platform/attachment-rescans',
      body,
    ).set(idem());
    expect(dry.status, JSON.stringify(dry.body)).toBe(200);
    expect(await ctx.prisma.attachmentRescanJob.count({ where: { organizationId: orgB.id } })).toBe(
      0,
    );
  });

  it('dead-letter depth and the threat-intelligence sources answer the same either way', async () => {
    const who = platforms.platform_admin;
    for (const path of ['/api/v1/platform/dead-letters', '/api/v1/platform/threat-intel/sources']) {
      const marked = await get({ ...who.member.headers, ...MARKER }, path);
      const plain = await get(who.member.headers, path);
      expect(marked.status, path).toBe(plain.status);
      expect(plain.status, `${path} ${JSON.stringify(plain.body)}`).toBe(200);
    }
  });
});

describe('under a platform override into B (D1, I29)', () => {
  let overrideId: string;
  let override: Record<string, string>;
  let admin: Member;

  beforeAll(async () => {
    admin = await platformMember(ctx, fx, ['super_admin']);
    const started = await ctx.http
      .post('/api/v1/platform/overrides')
      .set(admin.headers)
      .set('X-Forwarded-For', uniqueIp())
      .send({ organizationId: orgB.publicId, reason: 'Assistant own-organization check' });
    expect(started.status, JSON.stringify(started.body)).toBe(201);
    overrideId = started.body.overrideId as string;
    override = bearer(started.body.accessToken as string);
  });

  afterAll(async () => {
    if (overrideId) {
      await ctx.http
        .delete(`/api/v1/platform/overrides/${overrideId}`)
        .set(admin.headers)
        .set('X-Forwarded-For', uniqueIp());
    }
  });

  it('every assistant:use route answers 403 assistant_own_organization_only', async () => {
    const id = randomUUID();
    const routes: Array<['get' | 'post' | 'put' | 'patch' | 'delete', string, object?]> = [
      ['get', `${A}/tools`],
      ['get', `${A}/conversations`],
      ['post', `${A}/conversations`, {}],
      ['get', `${A}/conversations/${id}`],
      ['patch', `${A}/conversations/${id}`, { title: 'x' }],
      ['delete', `${A}/conversations/${id}`],
      ['get', `${A}/conversations/${id}/messages`],
      ['post', `${A}/conversations/${id}/turns`, { clientTurnId: id, message: 'hi' }],
      ['post', `${A}/turns/${id}/cancel`, {}],
      ['get', `${A}/executions/${id}`],
      ['post', `${A}/executions/${id}/more`, {}],
      ['get', `${A}/confirmations/${id}`],
      ['post', `${A}/confirmations/${id}/confirm`, { token: 'x', actionDigest: 'y' }],
      ['post', `${A}/confirmations/${id}/cancel`, {}],
      ['get', `${A}/reports/${id}`],
      ['get', `${A}/search?q=hello`],
      ['put', `${A}/messages/${id}/feedback`, { rating: 'up' }],
      ['delete', `${A}/messages/${id}/feedback`],
    ];
    for (const [method, path, body] of routes) {
      const res = await call(ctx, override, method, path, body);
      expect(res.status, `${method} ${path} ${JSON.stringify(res.body)}`).toBe(403);
      expect(res.body.code, `${method} ${path}`).toBe(OWN_ONLY);
    }
    expect(await ctx.prisma.aiChatConversation.count({ where: { organizationId: orgB.id } })).toBe(
      0,
    );
  });

  it('the status explains platform_override; settings, usage and admin routes keep working', async () => {
    const status = await call(ctx, override, 'get', `${A}/status`);
    expect(status.status).toBe(200);
    expect(status.body).toMatchObject({ available: false, reason: 'platform_override' });
    for (const path of [
      `${A}/settings`,
      `${A}/usage`,
      `${A}/admin/usage/users`,
      `${A}/admin/feedback`,
      `${A}/admin/conversations`,
      `${A}/admin/executions`,
    ]) {
      const res = await call(ctx, override, 'get', path);
      expect(res.status, `${path} ${JSON.stringify(res.body)}`).toBe(200);
    }
  });

  it('a portal route answers without the marker; any request with it is refused', async () => {
    expect((await call(ctx, override, 'get', '/api/v1/policies')).status).toBe(200);
    for (const path of ['/api/v1/policies', '/api/v1/organizations', '/api/v1/auth/me']) {
      const res = await call(ctx, { ...override, ...MARKER }, 'get', path);
      expect(res.status, path).toBe(403);
      expect(res.body.code, path).toBe(OWN_ONLY);
    }
  });

  it('no job token is minted for an override session', async () => {
    await expect(
      ctx.get(TokenService).issueAssistantJobAccess({
        userPublicId: admin.user.publicId,
        organizationPublicId: (
          await ctx.prisma.organization.findFirstOrThrow({
            where: { slug: 'platform' },
            select: { publicId: true },
          })
        ).publicId,
        sessionId: randomUUID(),
        amr: ['pwd', 'otp'],
        overrideId,
        jobId: randomUUID(),
      }),
    ).rejects.toBeInstanceOf(AssistantJobOverrideError);
  });
});

describe('a report job queued under an override (D1, AI7A-3)', () => {
  it('terminates failed assistant_report_not_allowed without a token or source read', async () => {
    const conversation = await newConversation(ctx, analystA);
    const res = await turn(
      ctx,
      analystA.headers,
      conversation,
      directive('report_generate', { range: '30d' }),
    );
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    const card = res.body.executions[0].card as { report: { reportId: string; status: string } };
    expect(card.report.status).toBe('queued');
    const job = await ctx.prisma.aiChatReportJob.findFirstOrThrow({
      where: { report: { publicId: card.report.reportId } },
    });
    expect(job.platformOverrideId).toBeNull();
    // As a row written before AI-7a under an override (no FK; a synthetic override id).
    await ctx.prisma.aiChatReportJob.update({
      where: { id: job.id },
      data: { platformOverrideId: randomUUID() },
    });
    const row = await jobOutboxRow(ctx.prisma, job.publicId);
    expect(row).not.toBeNull();
    const recorder = recordLoopback(ctx);
    try {
      expect(await ctx.get(ReportJobProcessor).handle(envelopeOfOutboxRow(row!))).toBe('handled');
    } finally {
      recorder.restore();
    }
    expect(recorder.calls).toEqual([]);
    expect(
      await ctx.prisma.aiChatReportJob.findUniqueOrThrow({ where: { id: job.id } }),
    ).toMatchObject({ status: 'failed', errorCode: 'assistant_report_not_allowed', attempts: 0 });
    expect(
      (
        await ctx.prisma.aiChatReport.findUniqueOrThrow({
          where: { publicId: card.report.reportId },
        })
      ).status,
    ).toBe('failed');
  }, 120_000);
});
