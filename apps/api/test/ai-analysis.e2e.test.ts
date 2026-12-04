/**
 * The AI-assisted analysis routes of step ATP-8 (docs/plan/steps/47-atp-ai-assisted-analysis.md
 * A10, contracts §48) over HTTP with the dependencies stubbed: the real `AiAnalysisService` and
 * `AiAuthorizationService` of the unit-test world (the real provider router over the capturing
 * fake, limits, package builders and validator; in-memory authorizations, audit and usage)
 * behind the real guards, pipes and filters. For every operation: success with a body that parses
 * with its schema and `Cache-Control: no-store`, 401, 403 without the permission and for an API
 * key, 400 for a malformed id or body, 404 for an unknown target; the template and AI paths, the
 * MFA requirement of grant and revoke, 409/422 rules and the per-user 429 window.
 */
// @covers get /api/v1/ai-analysis/status
// @covers post /api/v1/ai-analysis/messages/:messageId
// @covers post /api/v1/ai-analysis/incidents/:incidentId
// @covers post /api/v1/ai-analysis/campaigns/:campaignId
// @covers get /api/v1/ai-analysis/authorizations
// @covers post /api/v1/ai-analysis/authorizations
// @covers post /api/v1/ai-analysis/authorizations/:authorizationId/revoke
import { HttpStatus } from '@nestjs/common';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { aiAnalysisViewSchema } from '@email-gateway/assistant';
import { CodedHttpException } from '../src/http/coded-exception';
import { aiAnalysisTargetNotSupported } from '../src/modules/ai-analysis/ai-analysis.errors';
import {
  AnalysisStatusSchema,
  AuthorizationListSchema,
  AuthorizationViewSchema,
} from '../src/modules/ai-analysis/dto/ai-analysis.schemas';
import { messageNotFound } from '../src/modules/messages/messages.errors';
import type { StubbedApiApp } from './support/api-test-app';
import {
  analysisWorld,
  incidentFacts,
  INCIDENT_ID,
  MESSAGE_ID,
  messageFacts,
} from './support/ai-analysis-world';

const BASE = '/api/v1/ai-analysis';
const OTHER_INCIDENT = '0193b000-0000-7000-8000-00000000a003';
const CAMPAIGN_ID = '0193b000-0000-7000-8000-00000000a004';
const UNKNOWN = '0193b000-0000-7000-8000-00000000ffff';
const USE = 'ai_analysis:use';
const AUTHORIZE = 'ai_analysis:authorize';
const READS = ['message:read', 'threat_incidents:read', 'threat_campaigns:read'];

const reviewDue = () => new Date(Date.now() + 90 * 86_400_000).toISOString();
const grantBody = (over: Record<string, unknown> = {}) => ({
  feature: 'message_analysis',
  basis: 'contract',
  reference: 'DPA-E2E-1',
  provider: 'fake',
  region: 'test-local',
  dataCategories: ['security_facts', 'message_metadata'],
  providerRetention: 'zero_retention',
  attested: true,
  reviewDueAt: reviewDue(),
  ...over,
});

const world = analysisWorld({
  env: { AI_ANALYSIS_PER_USER_PER_MINUTE: '3' },
  collect: (type, id) => {
    if (id === UNKNOWN) {
      return Promise.reject(
        type === 'message'
          ? messageNotFound()
          : new CodedHttpException(HttpStatus.NOT_FOUND, `${type}_not_found`, 'Not found'),
      );
    }
    if (type === 'incident')
      return id === OTHER_INCIDENT
        ? Promise.reject(aiAnalysisTargetNotSupported())
        : Promise.resolve(incidentFacts());
    if (type === 'campaign')
      return Promise.resolve({
        targetType: 'campaign',
        link: { type: 'campaign', id: CAMPAIGN_ID },
        status: 'active',
        severity: 'high',
        seedKind: 'url',
        memberCount: 3,
        threatMemberCount: 2,
        maliciousMemberCount: 1,
        recipientTotal: 6,
        indicatorCount: 2,
        indicatorCounts: { url_domain: 1 },
        topDomains: [],
        indicators: [],
        events: [{ type: 'detected' }],
        members: null,
        incident: null,
      });
    return Promise.resolve(messageFacts());
  },
});

describe('AI-assisted analysis routes (e2e, dependencies stubbed)', () => {
  let api: StubbedApiApp;

  beforeAll(async () => {
    const support = await import('./support/api-test-app');
    const { AiAnalysisService } =
      await import('../src/modules/ai-analysis/services/ai-analysis.service');
    const { AiAuthorizationService } =
      await import('../src/modules/ai-analysis/services/ai-authorization.service');
    api = await support.createStubbedApiApp(
      {},
      {
        override: (b) =>
          b
            .overrideProvider(AiAnalysisService)
            .useValue(world.service)
            .overrideProvider(AiAuthorizationService)
            .useValue(world.authorizationService),
      },
    );
  }, 60_000);

  afterAll(async () => {
    await api?.close();
  });

  beforeEach(() => {
    world.store.length = 0;
    world.audits.length = 0;
    world.usageRows.length = 0;
    world.provider.requests.length = 0;
    world.kv.entries.clear();
  });

  const as = async (permissions: string[], mfa = false) => {
    api.principals.user(permissions, { mfaAuthenticated: mfa });
    return api.principals.bearer();
  };
  const grant = async (over: Record<string, unknown> = {}) =>
    api
      .http()
      .post(`${BASE}/authorizations`)
      .set(await as([AUTHORIZE], true))
      .send(grantBody(over));

  describe('GET /ai-analysis/status', () => {
    it('answers each feature with its reason and the platform offer', async () => {
      const res = await api
        .http()
        .get(`${BASE}/status`)
        .set(await as([USE]));
      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(res.headers['cache-control']).toBe('no-store');
      const body = AnalysisStatusSchema.parse(res.body);
      expect(body.features.map((f) => [f.feature, f.aiAvailable, f.reason])).toEqual([
        ['message_analysis', false, 'not_authorized'],
        ['incident_analysis', false, 'not_authorized'],
        ['campaign_analysis', false, 'not_authorized'],
      ]);
      expect(body.offer).toEqual([
        { provider: 'fake', region: 'test-local', model: 'fake', role: 'primary' },
      ]);
    });

    it('401 without a token, 403 without ai_analysis:use and for an API key', async () => {
      expect((await api.http().get(`${BASE}/status`)).status).toBe(401);
      const denied = await api
        .http()
        .get(`${BASE}/status`)
        .set(await as(READS));
      expect(denied.status).toBe(403);
      api.principals.apiKeyWith([USE]);
      const key = await api.http().get(`${BASE}/status`).set(api.principals.apiKeyHeaders);
      expect(key.status).toBe(403);
      expect(key.body.code).toBe('user_required');
    });
  });

  describe('POST /ai-analysis/messages/:messageId', () => {
    it('answers the template with the reason when AI is not authorized (read permission only)', async () => {
      const res = await api
        .http()
        .post(`${BASE}/messages/${MESSAGE_ID}`)
        .set(await as(['message:read']))
        .send({});
      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(res.headers['cache-control']).toBe('no-store');
      const view = aiAnalysisViewSchema.parse(res.body);
      expect(view).toMatchObject({
        generatedBy: 'template',
        fallbackReason: 'no_permission',
        ai: null,
        advisory: true,
        target: { type: 'message', id: MESSAGE_ID },
      });
      expect(view.recommendations.every((r) => r.manual)).toBe(true);
      expect(world.provider.requests).toHaveLength(0);
    });

    it('calls the model after a grant; mode template never does; no body means auto', async () => {
      expect((await grant()).status).toBe(201);
      const ai = await api
        .http()
        .post(`${BASE}/messages/${MESSAGE_ID}`)
        .set(await as(['message:read', USE]));
      expect(ai.status, JSON.stringify(ai.body)).toBe(200);
      expect(aiAnalysisViewSchema.parse(ai.body)).toMatchObject({
        generatedBy: 'ai',
        fallbackReason: null,
        ai: { provider: 'fake', promptVersion: 'atp-analysis/1' },
      });
      expect(world.provider.requests).toHaveLength(1);
      expect(world.audits.map((a) => a.action)).toContain('ai_analysis.generated');
      const template = await api
        .http()
        .post(`${BASE}/messages/${MESSAGE_ID}`)
        .set(await as(['message:read', USE]))
        .send({ mode: 'template' });
      expect(template.body).toMatchObject({
        generatedBy: 'template',
        fallbackReason: 'template_requested',
      });
      expect(world.provider.requests).toHaveLength(1);
    });

    it('429 ai_analysis_rate_limited beyond the per-user window (AI calls only)', async () => {
      expect((await grant()).status).toBe(201);
      const auth = await as(['message:read', USE]);
      const statuses: number[] = [];
      for (let i = 0; i < 4; i += 1) {
        statuses.push(
          (await api.http().post(`${BASE}/messages/${MESSAGE_ID}`).set(auth).send({})).status,
        );
      }
      expect(statuses).toEqual([200, 200, 200, 429]);
      const limited = await api.http().post(`${BASE}/messages/${MESSAGE_ID}`).set(auth).send({});
      expect(limited.body.code).toBe('ai_analysis_rate_limited');
      expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
      // The template is never limited.
      const template = await api
        .http()
        .post(`${BASE}/messages/${MESSAGE_ID}`)
        .set(auth)
        .send({ mode: 'template' });
      expect(template.status).toBe(200);
    });

    it('400 for a malformed id or body, 404 for an unknown message, 403 without message:read', async () => {
      const auth = await as(['message:read', USE]);
      expect((await api.http().post(`${BASE}/messages/not-a-uuid`).set(auth).send({})).status).toBe(
        400,
      );
      const extra = await api
        .http()
        .post(`${BASE}/messages/${MESSAGE_ID}`)
        .set(auth)
        .send({ mode: 'auto', execute: true });
      expect(extra.status).toBe(400);
      const unknown = await api.http().post(`${BASE}/messages/${UNKNOWN}`).set(auth).send({});
      expect(unknown.status).toBe(404);
      expect(unknown.body.code).toBe('message_not_found');
      const denied = await api
        .http()
        .post(`${BASE}/messages/${MESSAGE_ID}`)
        .set(await as([USE]))
        .send({});
      expect(denied.status).toBe(403);
      expect((await api.http().post(`${BASE}/messages/${MESSAGE_ID}`).send({})).status).toBe(401);
    });
  });

  describe('POST /ai-analysis/incidents/:incidentId and /campaigns/:campaignId', () => {
    it('analyses an email threat incident; 422 for another category; 404; 403', async () => {
      const auth = await as(['threat_incidents:read', USE]);
      const ok = await api.http().post(`${BASE}/incidents/${INCIDENT_ID}`).set(auth).send({});
      expect(ok.status, JSON.stringify(ok.body)).toBe(200);
      expect(aiAnalysisViewSchema.parse(ok.body)).toMatchObject({
        feature: 'incident_analysis',
        generatedBy: 'template',
        fallbackReason: 'not_authorized',
      });
      const other = await api.http().post(`${BASE}/incidents/${OTHER_INCIDENT}`).set(auth).send({});
      expect(other.status).toBe(422);
      expect(other.body.code).toBe('ai_analysis_target_not_supported');
      expect(
        (await api.http().post(`${BASE}/incidents/${UNKNOWN}`).set(auth).send({})).status,
      ).toBe(404);
      const denied = await api
        .http()
        .post(`${BASE}/incidents/${INCIDENT_ID}`)
        .set(await as(['message:read', USE]))
        .send({});
      expect(denied.status).toBe(403);
    });

    it('analyses a campaign; 404; 403 without threat_campaigns:read', async () => {
      const auth = await as(['threat_campaigns:read', USE]);
      const ok = await api.http().post(`${BASE}/campaigns/${CAMPAIGN_ID}`).set(auth).send({});
      expect(ok.status, JSON.stringify(ok.body)).toBe(200);
      expect(aiAnalysisViewSchema.parse(ok.body)).toMatchObject({
        feature: 'campaign_analysis',
        target: { type: 'campaign', id: CAMPAIGN_ID },
        generatedBy: 'template',
      });
      expect(
        (await api.http().post(`${BASE}/campaigns/${UNKNOWN}`).set(auth).send({})).status,
      ).toBe(404);
      const denied = await api
        .http()
        .post(`${BASE}/campaigns/${CAMPAIGN_ID}`)
        .set(await as(['message:read', USE]))
        .send({});
      expect(denied.status).toBe(403);
    });
  });

  describe('authorizations', () => {
    it('grant (MFA) → list → second grant 409 → revoke → revoke again 409', async () => {
      const granted = await grant();
      expect(granted.status, JSON.stringify(granted.body)).toBe(201);
      const view = AuthorizationViewSchema.parse(granted.body);
      expect(view).toMatchObject({ status: 'active', feature: 'message_analysis', attested: true });
      expect(world.audits.map((a) => a.action)).toEqual(['ai_analysis.authorization_granted']);
      expect(JSON.stringify(world.audits.map((a) => a.metadata))).not.toContain('DPA-E2E-1');

      const list = await api
        .http()
        .get(`${BASE}/authorizations`)
        .set(await as([AUTHORIZE]));
      expect(list.status).toBe(200);
      const parsed = AuthorizationListSchema.parse(list.body);
      expect(parsed.active.map((a) => a.id)).toEqual([view.id]);

      const again = await grant();
      expect(again.status).toBe(409);
      expect(again.body.code).toBe('ai_authorization_exists');

      const auth = await as([AUTHORIZE], true);
      const revoked = await api
        .http()
        .post(`${BASE}/authorizations/${view.id}/revoke`)
        .set(auth)
        .send({ reason: 'Contract ended' });
      expect(revoked.status, JSON.stringify(revoked.body)).toBe(200);
      expect(AuthorizationViewSchema.parse(revoked.body)).toMatchObject({
        status: 'revoked',
        revokeReason: 'Contract ended',
      });
      const twice = await api
        .http()
        .post(`${BASE}/authorizations/${view.id}/revoke`)
        .set(auth)
        .send({ reason: 'again' });
      expect(twice.status).toBe(409);
      expect(twice.body.code).toBe('ai_authorization_not_active');
    });

    it('grant and revoke need an MFA session and ai_analysis:authorize', async () => {
      const noMfa = await api
        .http()
        .post(`${BASE}/authorizations`)
        .set(await as([AUTHORIZE], false))
        .send(grantBody());
      expect(noMfa.status).toBe(403);
      expect(noMfa.body.code).toBe('mfa_required');
      const noPermission = await api
        .http()
        .post(`${BASE}/authorizations`)
        .set(await as([USE], true))
        .send(grantBody());
      expect(noPermission.status).toBe(403);
      const revokeNoMfa = await api
        .http()
        .post(`${BASE}/authorizations/${UNKNOWN}/revoke`)
        .set(await as([AUTHORIZE], false))
        .send({ reason: 'x' });
      expect(revokeNoMfa.status).toBe(403);
      const list = await api
        .http()
        .get(`${BASE}/authorizations`)
        .set(await as([USE]));
      expect(list.status).toBe(403);
      expect(world.store).toHaveLength(0);
    });

    it('422 rules, 400 bodies, 404 unknown and 400 malformed revoke ids', async () => {
      const cases: Array<[Record<string, unknown>, number, string]> = [
        [{ region: 'eu-west-9' }, 422, 'ai_provider_not_offered'],
        [{ provider: 'anthropic' }, 422, 'ai_provider_not_offered'],
        [{ dataCategories: ['message_metadata'] }, 422, 'ai_data_category_not_allowed'],
        [{ attested: false }, 422, 'ai_authorization_attestation_required'],
        [
          { reviewDueAt: new Date(Date.now() + 400 * 86_400_000).toISOString() },
          422,
          'ai_authorization_review_date_invalid',
        ],
        [{ dataCategories: ['redacted_excerpt'] }, 400, 'validation_failed'],
        [{ extra: 1 }, 400, 'validation_failed'],
      ];
      for (const [over, status, code] of cases) {
        const res = await grant(over);
        expect(res.status, JSON.stringify([over, res.body])).toBe(status);
        expect(res.body.code, JSON.stringify(over)).toBe(code);
      }
      expect(world.store).toHaveLength(0);
      const auth = await as([AUTHORIZE], true);
      const unknown = await api
        .http()
        .post(`${BASE}/authorizations/${UNKNOWN}/revoke`)
        .set(auth)
        .send({ reason: 'x' });
      expect(unknown.status).toBe(404);
      expect(unknown.body.code).toBe('ai_authorization_not_found');
      expect(
        (
          await api
            .http()
            .post(`${BASE}/authorizations/nope/revoke`)
            .set(auth)
            .send({ reason: 'x' })
        ).status,
      ).toBe(400);
      expect(
        (await api.http().post(`${BASE}/authorizations/${UNKNOWN}/revoke`).set(auth).send({}))
          .status,
      ).toBe(400);
    });
  });
});
