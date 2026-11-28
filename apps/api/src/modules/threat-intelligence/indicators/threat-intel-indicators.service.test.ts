import { createHash } from 'node:crypto';
import { BadRequestException } from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { scopeFromPrincipal } from '../../../auth-contracts/tenant-scope';
import type { CursorCodec } from '../../../http/cursor/cursor-codec';
import type { CodedHttpException } from '../../../http/coded-exception';
import type { IdempotencyService } from '../../../http/idempotency/idempotency.service';
import type { ThreatIntelSourcesRepository } from '../../threat-intel-sources/repositories/threat-intel-sources.repository';
import type { IntelGenerationWriter } from '../shared/intel-gate.service';
import type {
  TenantIndicatorRow,
  ThreatIntelIndicatorsRepository,
} from './threat-intel-indicators.repository';
import {
  TENANT_INDICATOR_AUDIT,
  tenantIndicatorRelists,
  ThreatIntelIndicatorsService,
} from './threat-intel-indicators.service';

const sha = (v: string) => createHash('sha256').update(v).digest('hex');
const NOW = new Date('2026-11-28T10:00:00.000Z');
const tenantUser: UserPrincipal = {
  kind: 'user',
  userId: 9n,
  userPublicId: '0190f0f0-0000-7000-8000-000000000009',
  organizationId: 42n,
  organizationPublicId: '0190f0f0-0000-7000-8000-000000000042',
  organizationKind: 'customer',
  sessionId: 's',
  mfaAuthenticated: true,
  mfaEnrollmentRequired: false,
  permissions: new Set(['threat_intel:manage', 'threat_intel:read']),
};
const scope = scopeFromPrincipal(tenantUser);

const stored = (overrides: Partial<TenantIndicatorRow> = {}): TenantIndicatorRow => ({
  id: 77n,
  organizationId: 42n,
  indicatorType: 'domain',
  value: 'evil.example',
  valueSha256: sha('evil.example'),
  source: 'tenant',
  severity: 'high',
  confidence: 100,
  category: null,
  reason: null,
  tags: null,
  status: 'active',
  expiresAt: null,
  hitCount: 0,
  lastHitAt: null,
  createdAt: NOW,
  updatedAt: NOW,
  addedBy: { publicId: tenantUser.userPublicId },
  ...overrides,
});

function setup(
  options: {
    existing?: { id: bigint } | null;
    count?: number;
    locked?: TenantIndicatorRow | null;
  } = {},
) {
  const tx = { marker: 'tx' };
  const repository = {
    findByValue: vi.fn(() => Promise.resolve(options.existing ?? null)),
    count: vi.fn(() => Promise.resolve(options.count ?? 0)),
    create: vi.fn((_tx: unknown, _scope: unknown, input: Record<string, unknown>) =>
      Promise.resolve(
        stored({
          indicatorType: input.type as TenantIndicatorRow['indicatorType'],
          value: String(input.value),
          valueSha256: String(input.valueSha256),
        }),
      ),
    ),
    lockById: vi.fn(() => Promise.resolve(options.locked ?? null)),
    update: vi.fn((_tx: unknown, row: TenantIndicatorRow, data: Record<string, unknown>) =>
      Promise.resolve({ ...row, ...data, updatedAt: new Date(NOW.getTime() + 1) }),
    ),
    remove: vi.fn(() => Promise.resolve()),
    summary: vi.fn(() =>
      Promise.resolve({
        byType: [
          { type: 'domain', count: 3 },
          { type: 'cidr', count: 1 },
        ],
        byStatus: [{ status: 'active', count: 4 }],
        expired: 1,
      }),
    ),
  };
  const sources = {
    freshness: vi.fn(() => Promise.resolve({ enabledSources: 2, latestSuccessAt: NOW })),
  };
  const idempotency = {
    execute: vi.fn(
      async (
        _r: unknown,
        work: (t: unknown) => Promise<{ statusCode: number; body: unknown }>,
      ) => ({
        replayed: false,
        ...(await work(tx)),
      }),
    ),
  };
  const audit = {
    record: vi.fn(() => Promise.resolve()),
    actorFrom: vi.fn(() => ({ type: 'user', id: tenantUser.userPublicId })),
  };
  const generations = { bumpOrganization: vi.fn(() => Promise.resolve()) };
  const service = new ThreatIntelIndicatorsService(
    repository as unknown as ThreatIntelIndicatorsRepository,
    sources as unknown as ThreatIntelSourcesRepository,
    idempotency as unknown as IdempotencyService,
    audit as unknown as AuditService,
    generations as unknown as IntelGenerationWriter,
    {} as CursorCodec,
    {
      TI_TENANT_MAX_INDICATORS: 5,
      TI_TENANT_BULK_MAX: 3,
      TI_PROTECTED_DOMAINS: ['mail-gateway.test'],
    },
  );
  vi.spyOn(service, 'now').mockReturnValue(NOW);
  return { service, repository, audit, generations, tx };
}

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (error: unknown) => error as CodedHttpException,
  );

describe('ThreatIntelIndicatorsService (step ATP-1 TI4, TI-I3)', () => {
  it('adds a normalized indicator for the scope organization, bumping its generation first', async () => {
    const { service, repository, audit, generations, tx } = setup();
    const result = await service.add(
      tenantUser,
      scope,
      { type: 'domain', value: 'Evil.Example.', severity: 'high', tags: ['tlp:amber'] },
      'k',
      '198.51.100.7',
    );
    expect(result.statusCode).toBe(201);
    expect(generations.bumpOrganization).toHaveBeenCalledWith(tx, 42n);
    expect(repository.create).toHaveBeenCalledWith(
      tx,
      scope,
      expect.objectContaining({
        type: 'domain',
        value: 'evil.example',
        valueSha256: sha('evil.example'),
        confidence: 100,
        addedByUserId: 9n,
        tags: ['tlp:amber'],
      }),
    );
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        organizationId: 42n,
        action: TENANT_INDICATOR_AUDIT.added,
        metadata: expect.objectContaining({ value: 'evil.example' }),
      }),
      tx,
    );
    expect(result.body.version).toBe(NOW.getTime());
  });

  it('refuses other types, protected domains, public suffixes and broad networks before any write', async () => {
    const { service, repository } = setup();
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ type: 'email', value: 'a@evil.example' }, 'ti_type_not_allowed'],
      [{ type: 'file_sha256', value: 'a'.repeat(64) }, 'ti_type_not_allowed'],
      [{ type: 'domain', value: 'portal.mail-gateway.test' }, 'ti_value_protected'],
      [{ type: 'url', value: 'https://mail-gateway.test/login' }, 'ti_value_protected'],
      [{ type: 'domain', value: 'co.uk' }, 'ti_value_invalid'],
      [{ type: 'cidr', value: '10.0.0.0/8' }, 'ti_value_invalid'],
    ];
    for (const [body, code] of cases) {
      const error = await failure(
        service.add(tenantUser, scope, { severity: 'high', ...body } as never, 'k', null),
      );
      expect(error?.code, JSON.stringify(body)).toBe(code);
    }
    expect(repository.create).not.toHaveBeenCalled();
    await expect(
      service.add(
        tenantUser,
        scope,
        { type: 'ip', value: '192.0.2.1', severity: 'low', expiresAt: '2029-01-01T00:00:00.000Z' },
        'k',
        null,
      ),
    ).rejects.toBeInstanceOf(BadRequestException);
  });

  it('409 indicator_exists with the id and 409 ti_tenant_limit at the limit', async () => {
    const exists = setup({ existing: { id: 12n } });
    const error = await failure(
      exists.service.add(
        tenantUser,
        scope,
        { type: 'ip', value: '192.0.2.1', severity: 'low' },
        'k',
        null,
      ),
    );
    expect(error?.code).toBe('indicator_exists');
    expect(error?.details).toEqual({ id: '12' });
    const full = setup({ count: 5 });
    expect(
      (
        await failure(
          full.service.add(
            tenantUser,
            scope,
            { type: 'ip', value: '192.0.2.1', severity: 'low' },
            'k',
            null,
          ),
        )
      )?.code,
    ).toBe('ti_tenant_limit');
  });

  it('bulk: per-entry results (created, exists, duplicate, invalid, limit) and one audit row', async () => {
    const { service, repository, audit } = setup({ count: 3 });
    repository.findByValue
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({ id: 33n })
      .mockResolvedValueOnce(null);
    const result = await service.bulkAdd(
      tenantUser,
      scope,
      {
        entries: [
          { type: 'domain', value: 'one.example', severity: 'high' },
          { type: 'domain', value: 'two.example', severity: 'high' },
          { type: 'domain', value: 'ONE.example', severity: 'low' },
        ],
      },
      'k',
      null,
    );
    expect(result.body.results.map((r) => r.result)).toEqual([
      'created',
      'exists',
      'invalid:duplicate',
    ]);
    const capped = setup({ count: 4 });
    const second = await capped.service.bulkAdd(
      tenantUser,
      scope,
      {
        entries: [
          { type: 'domain', value: 'a.example', severity: 'high' },
          { type: 'domain', value: 'b.example', severity: 'high' },
          { type: 'domain', value: 'co.uk', severity: 'high' },
        ],
      },
      'k',
      null,
    );
    expect(second.body).toMatchObject({ created: 1, exists: 0, invalid: 2 });
    expect(second.body.results.map((r) => r.result)).toEqual([
      'created',
      'invalid:limit_reached',
      'invalid:public_suffix',
    ]);
    expect(audit.record).toHaveBeenCalledTimes(1);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: TENANT_INDICATOR_AUDIT.bulkAdded,
        metadata: expect.objectContaining({ entries: 3, created: 1, exists: 1, invalid: 1 }),
      }),
      expect.anything(),
    );
    expect(
      (
        await failure(
          service.bulkAdd(
            tenantUser,
            scope,
            {
              entries: Array.from({ length: 4 }, () => ({
                type: 'domain',
                value: 'x.example',
                severity: 'low',
              })),
            } as never,
            'k',
            null,
          ),
        )
      )?.code,
    ).toBe('ti_bulk_too_large');
  });

  it('update: version CAS on updatedAt; changed fields audited; generation bumped; 404 for others', async () => {
    const locked = stored();
    const { service, repository, generations, audit } = setup({ locked });
    expect(
      (
        await failure(
          service.update(tenantUser, scope, 77n, { version: 1, severity: 'low' }, 'k', null),
        )
      )?.code,
    ).toBe('ti_indicator_conflict');
    const result = await service.update(
      tenantUser,
      scope,
      77n,
      { version: NOW.getTime(), severity: 'low', reason: 'downgraded' },
      'k',
      null,
    );
    expect(result.body.severity).toBe('low');
    expect(result.body.version).toBe(NOW.getTime() + 1);
    expect(repository.update).toHaveBeenCalledWith(
      expect.anything(),
      locked,
      { severity: 'low', reason: 'downgraded' },
      NOW,
    );
    expect(generations.bumpOrganization).toHaveBeenCalledWith(expect.anything(), 42n);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: TENANT_INDICATOR_AUDIT.updated,
        metadata: expect.objectContaining({ changed: ['severity', 'reason'] }),
      }),
      expect.anything(),
    );
    const missing = setup({ locked: null });
    expect(
      (await failure(missing.service.update(tenantUser, scope, 1n, { version: 0 }, 'k', null)))
        ?.code,
    ).toBe('threat_indicator_not_found');
    expect((await failure(missing.service.remove(tenantUser, scope, 1n, 'k', null)))?.code).toBe(
      'threat_indicator_not_found',
    );
  });

  it('update: a severity or confidence rise re-lists the row (listed_at = now, TI14)', async () => {
    const locked = stored({ severity: 'medium', confidence: 60 });
    const { service, repository } = setup({ locked });
    await service.update(
      tenantUser,
      scope,
      77n,
      { version: NOW.getTime(), severity: 'high' },
      'k',
      null,
    );
    expect(repository.update).toHaveBeenCalledWith(
      expect.anything(),
      locked,
      { severity: 'high', listedAt: NOW },
      NOW,
    );
    const confidence = setup({ locked });
    await confidence.service.update(
      tenantUser,
      scope,
      77n,
      { version: NOW.getTime(), confidence: 95 },
      'k',
      null,
    );
    expect(confidence.repository.update).toHaveBeenCalledWith(
      expect.anything(),
      locked,
      { confidence: 95, listedAt: NOW },
      NOW,
    );
    // A lowering or a non-gate field keeps listed_at.
    const lower = setup({ locked });
    await lower.service.update(
      tenantUser,
      scope,
      77n,
      { version: NOW.getTime(), severity: 'low', reason: 'x' },
      'k',
      null,
    );
    expect(lower.repository.update).toHaveBeenCalledWith(
      expect.anything(),
      locked,
      { severity: 'low', reason: 'x' },
      NOW,
    );
  });

  it('tenantIndicatorRelists: rises and reactivation of an expired row only', () => {
    const past = new Date(NOW.getTime() - 1000);
    const future = new Date(NOW.getTime() + 86_400_000);
    const base = { severity: 'high' as const, confidence: 70, expiresAt: null };
    expect(tenantIndicatorRelists(base, { severity: 'critical' }, NOW)).toBe(true);
    expect(tenantIndicatorRelists(base, { severity: 'medium' }, NOW)).toBe(false);
    expect(tenantIndicatorRelists(base, { confidence: 71 }, NOW)).toBe(true);
    expect(tenantIndicatorRelists(base, { confidence: 70 }, NOW)).toBe(false);
    expect(tenantIndicatorRelists(base, { expiresAt: future }, NOW)).toBe(false);
    const expired = { ...base, expiresAt: past };
    expect(tenantIndicatorRelists(expired, { expiresAt: future }, NOW)).toBe(true);
    expect(tenantIndicatorRelists(expired, { expiresAt: null }, NOW)).toBe(true);
    expect(tenantIndicatorRelists(expired, {}, NOW)).toBe(false);
    const current = { ...base, expiresAt: future };
    expect(tenantIndicatorRelists(current, { expiresAt: null }, NOW)).toBe(false);
  });

  it('summary: own counts and platform freshness without names', async () => {
    const { service } = setup();
    expect(await service.summary(scope)).toEqual({
      total: 4,
      limit: 5,
      byType: { url: 0, domain: 3, ip: 0, cidr: 1 },
      byStatus: { active: 4, suppressed: 0 },
      expired: 1,
      platform: { enabledSources: 2, latestSuccessAt: NOW.toISOString() },
    });
  });
});
