import { describe, expect, it } from 'vitest';
import {
  admin,
  analysisWorld,
  authorization,
  NOW,
} from '../../../../test/support/ai-analysis-world';
import type { GrantAuthorizationInput } from './ai-authorization.service';

/** Step ATP-8 A4: the authorization record's rules. */

const client = { ip: '203.0.113.9', userAgent: null };
const grant = (over: Partial<GrantAuthorizationInput> = {}): GrantAuthorizationInput => ({
  feature: 'message_analysis',
  basis: 'contract',
  reference: 'DPA-2026-17 MARKER-REFERENCE',
  provider: 'fake',
  region: 'test-local',
  dataCategories: ['security_facts', 'message_metadata'],
  providerRetention: 'zero_retention',
  attested: true,
  reviewDueAt: new Date('2027-06-01T00:00:00Z'),
  ...over,
});

describe('AiAuthorizationService (A4)', () => {
  it('grants an active authorization with an audit row that never holds the reference', async () => {
    const w = analysisWorld();
    const principal = admin();
    const view = await w.authorizationService.grant(
      principal,
      w.scopeOf(principal),
      grant(),
      client,
      NOW,
    );
    expect(view).toMatchObject({
      feature: 'message_analysis',
      status: 'active',
      expired: false,
      provider: 'fake',
      region: 'test-local',
      dataCategories: ['security_facts', 'message_metadata'],
      grantedAt: NOW.toISOString(),
    });
    expect(w.audits).toHaveLength(1);
    expect(w.audits[0]).toMatchObject({
      action: 'ai_analysis.authorization_granted',
      resourceType: 'ai_feature_authorization',
      resourceId: view.id,
      sourceIp: '203.0.113.9',
      metadata: {
        authorizationId: view.id,
        feature: 'message_analysis',
        provider: 'fake',
        region: 'test-local',
        dataCategories: ['security_facts', 'message_metadata'],
        basis: 'contract',
      },
    });
    expect(JSON.stringify(w.audits[0]!.metadata)).not.toContain('MARKER-REFERENCE');
  });

  it('refuses API keys, platform overrides and sessions without MFA', async () => {
    const w = analysisWorld();
    const user = admin();
    const scope = w.scopeOf(user);
    const apiKey = {
      kind: 'api_key' as const,
      apiKeyId: 1n,
      apiKeyPublicId: '0193b000-0000-7000-8000-00000000k001',
      organizationId: 7001n,
      organizationPublicId: user.organizationPublicId,
      permissions: new Set(['ai_analysis:authorize']),
    };
    await expect(
      w.authorizationService.grant(apiKey, scope, grant(), client, NOW),
    ).rejects.toMatchObject({
      code: 'ai_analysis_user_required',
    });
    const override = admin({
      override: {
        id: '0193b000-0000-7000-8000-00000000f001',
        reason: 'support',
        targetOrganizationId: 7001n,
        targetOrganizationPublicId: user.organizationPublicId,
        expiresAt: new Date('2027-01-01T00:00:00Z'),
      },
    });
    await expect(
      w.authorizationService.grant(override, scope, grant(), client, NOW),
    ).rejects.toMatchObject({ response: { code: 'assistant_own_organization_only' } });
    await expect(
      w.authorizationService.grant(admin({ mfaAuthenticated: false }), scope, grant(), client, NOW),
    ).rejects.toMatchObject({ code: 'ai_analysis_mfa_required' });
    expect(w.store).toHaveLength(0);
    expect(w.audits).toHaveLength(0);
  });

  it('checks attestation, categories, the platform offer and the review date', async () => {
    const w = analysisWorld({ env: { AI_ANALYSIS_DATA_CATEGORIES: 'security_facts' } });
    const p = admin();
    const s = w.scopeOf(p);
    const refused = (over: Partial<GrantAuthorizationInput>) =>
      w.authorizationService.grant(p, s, grant(over), client, NOW);
    await expect(refused({ attested: false })).rejects.toMatchObject({
      code: 'ai_authorization_attestation_required',
    });
    await expect(refused({})).rejects.toMatchObject({ code: 'ai_data_category_not_allowed' });
    await expect(refused({ dataCategories: ['message_metadata'] })).rejects.toMatchObject({
      code: 'ai_data_category_not_allowed',
    });
    const ok = { dataCategories: ['security_facts'] as const };
    await expect(refused({ ...ok, provider: 'anthropic' })).rejects.toMatchObject({
      code: 'ai_provider_not_offered',
    });
    await expect(refused({ ...ok, region: 'eu-west-1' })).rejects.toMatchObject({
      code: 'ai_provider_not_offered',
    });
    await expect(refused({ ...ok, reviewDueAt: NOW })).rejects.toMatchObject({
      code: 'ai_authorization_review_date_invalid',
    });
    await expect(
      refused({ ...ok, reviewDueAt: new Date(NOW.getTime() + 366 * 86_400_000) }),
    ).rejects.toMatchObject({ code: 'ai_authorization_review_date_invalid' });
    await expect(
      refused({ ...ok, reviewDueAt: new Date(NOW.getTime() + 365 * 86_400_000) }),
    ).resolves.toMatchObject({ status: 'active' });
  });

  it('never offers an unlabelled region or the fake in production', () => {
    expect(
      analysisWorld({
        env: { ASSISTANT_PROVIDER_REGION: 'unspecified' },
      }).authorizationService.offer(),
    ).toEqual([]);
    const fallback = analysisWorld({
      env: {
        ASSISTANT_FALLBACK_PROVIDER: 'fake',
        ASSISTANT_FALLBACK_MODEL: 'fake-2',
        ASSISTANT_FALLBACK_PROVIDER_REGION: 'test-b',
      },
    });
    expect(fallback.authorizationService.offer()).toEqual([
      { provider: 'fake', region: 'test-local', model: 'fake', role: 'primary' },
      { provider: 'fake', region: 'test-b', model: 'fake-2', role: 'fallback' },
    ]);
  });

  it('revokes an active authorization once (409 afterwards; 404 for an unknown id), audited', async () => {
    const w = analysisWorld();
    const p = admin();
    const s = w.scopeOf(p);
    w.store.push(authorization());
    const id = w.store[0]!.publicId;
    const view = await w.authorizationService.revoke(
      p,
      s,
      id,
      'contract ended MARKER-REASON',
      client,
      NOW,
    );
    expect(view).toMatchObject({ status: 'revoked', revokedAt: NOW.toISOString() });
    expect(w.audits[0]).toMatchObject({
      action: 'ai_analysis.authorization_revoked',
      resourceId: id,
    });
    expect(JSON.stringify(w.audits[0]!.metadata)).not.toContain('MARKER-REASON');
    await expect(
      w.authorizationService.revoke(p, s, id, 'again', client, NOW),
    ).rejects.toMatchObject({
      code: 'ai_authorization_not_active',
    });
    await expect(
      w.authorizationService.revoke(p, s, '0193b000-0000-7000-8000-00000000dead', 'x', client, NOW),
    ).rejects.toMatchObject({ code: 'ai_authorization_not_found' });
    expect(w.audits).toHaveLength(1);
  });

  it('lists the active rows and the history with expiry evaluated at read', async () => {
    const w = analysisWorld();
    w.store.push(authorization({ reviewDueAt: new Date('2026-12-01T00:00:00Z') }));
    w.store.push(
      authorization({
        id: 2n,
        publicId: '0193b000-0000-7000-8000-00000000b002',
        status: 'revoked',
        feature: 'incident_analysis',
      }),
    );
    const p = admin();
    const list = await w.authorizationService.list(w.scopeOf(p), NOW);
    expect(list.active).toHaveLength(1);
    expect(list.active[0]).toMatchObject({ expired: true, status: 'active' });
    expect(list.history.map((h) => h.status)).toEqual(['revoked', 'active']);
  });
});
