import { createHash } from 'node:crypto';
import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { Prisma } from '@email-gateway/database';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import type { TransactionRunner } from '../../../database/transaction-runner';
import { CodedHttpException } from '../../../http/coded-exception';
import { THREAT_INDICATOR_EXAMPLE } from '../api-docs';
import { ThreatIndicatorViewSchema } from '../dto/threat-indicators.schemas';
import type {
  ThreatIndicatorRow,
  ThreatIndicatorsRepository,
} from '../repositories/threat-indicators.repository';
import {
  IntelGate,
  type IntelGenerationWriter,
} from '../../threat-intelligence/shared/intel-gate.service';
import {
  INDICATOR_TX,
  normalizeIndicatorValue,
  THREAT_INDICATOR_AUDIT,
  ThreatIndicatorsService,
} from './threat-indicators.service';

const gate = new IntelGate({ TI_MALICIOUS_MIN_CONFIDENCE: 80, TI_SUSPICIOUS_MIN_CONFIDENCE: 40 });

const NOW = new Date('2026-11-06T12:00:00.000Z');
const sha = (value: string) => createHash('sha256').update(value).digest('hex');

const platformUser: UserPrincipal = {
  kind: 'user',
  userId: 3n,
  userPublicId: '0190f0f0-0000-7000-8000-000000000003',
  organizationId: 1n,
  organizationPublicId: '0190f0f0-0000-7000-8000-000000000001',
  organizationKind: 'platform',
  sessionId: 's',
  mfaAuthenticated: true,
  mfaEnrollmentRequired: false,
  permissions: new Set(['platform:threat_intel_manage']),
};
const client = { ip: '198.51.100.7', userAgent: null } as never;

const stored = (overrides: Partial<ThreatIndicatorRow> = {}): ThreatIndicatorRow => ({
  id: 41n,
  organizationId: null,
  indicatorType: 'domain',
  value: 'evil.example',
  valueSha256: sha('evil.example'),
  severity: 'high',
  category: 'phishing',
  source: 'analyst',
  reason: 'campaign',
  expiresAt: null,
  firstSeenAt: NOW,
  lastSeenAt: NOW,
  createdAt: NOW,
  updatedAt: NOW,
  addedBy: { publicId: platformUser.userPublicId },
  confidence: 100,
  sourceId: null,
  status: 'active',
  suppressedAt: null,
  suppressionReason: null,
  tags: null,
  listedAt: NOW,
  hitCount: 0,
  lastHitAt: null,
  intelSource: null,
  ...overrides,
});

function setup(existing: ThreatIndicatorRow | null = null, byId: ThreatIndicatorRow | null = null) {
  const tx = { marker: 'tx' };
  const repository = {
    list: vi.fn(() => Promise.resolve([stored(), stored({ id: 40n })])),
    findAnalystForUpdate: vi.fn(() => Promise.resolve(existing)),
    findPlatformForUpdate: vi.fn(() => Promise.resolve(byId)),
    findPlatform: vi.fn(() => Promise.resolve(byId)),
    create: vi.fn(
      (
        _tx: unknown,
        input: { type: 'url' | 'domain' | 'ip'; value: string; valueSha256: string },
      ) =>
        Promise.resolve(
          stored({ indicatorType: input.type, value: input.value, valueSha256: input.valueSha256 }),
        ),
    ),
    remove: vi.fn(() => Promise.resolve()),
    setStatus: vi.fn((_tx: unknown, _id: bigint, change: { status: 'active' | 'suppressed' }) =>
      Promise.resolve(stored({ status: change.status })),
    ),
  };
  const generations = { bumpPlatform: vi.fn(() => Promise.resolve()) };
  const audit = {
    record: vi.fn(() => Promise.resolve()),
    actorFrom: vi.fn(() => ({ type: 'user', id: platformUser.userPublicId })),
  };
  const transactions = {
    run: vi.fn((fn: (t: unknown) => Promise<unknown>, _options?: unknown) => fn(tx)),
  };
  const service = new ThreatIndicatorsService(
    repository as unknown as ThreatIndicatorsRepository,
    transactions as unknown as TransactionRunner,
    audit as unknown as AuditService,
    gate,
    generations as unknown as IntelGenerationWriter,
  );
  return { service, repository, audit, transactions, tx, generations };
}

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (error: unknown) => error,
  );
const body = {
  type: 'domain' as const,
  value: 'Evil.Example.',
  severity: 'high' as const,
  category: 'phishing' as const,
  reason: 'campaign',
};

describe('normalizeIndicatorValue (step 4.3 U16)', () => {
  it.each([
    ['url', 'HTTPS://User:pw@Evil.Example:443/a/../b?x=1#frag', 'https://evil.example/b?x=1'],
    ['domain', 'Bücher.Example.', 'xn--bcher-kva.example'],
    ['domain', 'login.evil.co.uk', 'login.evil.co.uk'],
    ['ip', '::FFFF:7F00:1', '::ffff:7f00:1'],
    ['ip', '203.0.113.010', null],
  ] as const)('%s %s → %s', (type, raw, expected) => {
    if (expected === null) {
      expect(() => normalizeIndicatorValue(type, raw)).toThrow(BadRequestException);
      return;
    }
    expect(normalizeIndicatorValue(type, raw)).toEqual({
      type,
      value: expected,
      valueSha256: sha(expected),
    });
  });

  it('normalizes a cidr to its network (step ATP-1 TI2); a /32 is an ip; broad prefixes are refused', () => {
    expect(normalizeIndicatorValue('cidr', '198.51.100.77/24')).toEqual({
      type: 'cidr',
      value: '198.51.100.0/24',
      valueSha256: sha('198.51.100.0/24'),
    });
    expect(normalizeIndicatorValue('cidr', '198.51.100.7/32')).toEqual({
      type: 'ip',
      value: '198.51.100.7',
      valueSha256: sha('198.51.100.7'),
    });
    expect(() => normalizeIndicatorValue('cidr', '10.0.0.0/8')).toThrow(BadRequestException);
    expect(() => normalizeIndicatorValue('cidr', '2001:db8::/36')).toThrow(BadRequestException);
  });

  it.each([
    ['domain', 'co.uk'],
    ['domain', 'github.io'],
    ['domain', 'localhost'],
    ['domain', '10.0.0.1'],
    ['url', 'ftp://evil.example/'],
    ['url', `https://evil.example/${'a'.repeat(2100)}`],
    ['ip', 'evil.example'],
  ] as const)('refuses %s %s with a value message', (type, raw) => {
    try {
      normalizeIndicatorValue(type, raw);
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(BadRequestException);
      expect(JSON.stringify((error as BadRequestException).getResponse())).toContain('value:');
    }
  });
});

describe('ThreatIndicatorsService (step 4.3 U16)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
  });
  afterEach(() => vi.useRealTimers());

  it('adds a normalized analyst indicator with its audit row in one long transaction', async () => {
    const { service, repository, audit, transactions, tx, generations } = setup();
    const view = await service.add(platformUser, { ...body, tags: ['tlp:green'] }, client);
    expect(generations.bumpPlatform).toHaveBeenCalledWith(tx);
    expect(repository.findAnalystForUpdate).toHaveBeenCalledWith(tx, 'domain', sha('evil.example'));
    expect(repository.create).toHaveBeenCalledWith(
      tx,
      expect.objectContaining({
        type: 'domain',
        value: 'evil.example',
        valueSha256: sha('evil.example'),
        severity: 'high',
        category: 'phishing',
        addedByUserId: 3n,
        expiresAt: null,
        tags: ['tlp:green'],
        now: NOW,
      }),
    );
    expect(transactions.run).toHaveBeenCalledWith(expect.any(Function), INDICATOR_TX);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        organizationId: null,
        action: THREAT_INDICATOR_AUDIT.added,
        resourceType: 'threat_indicator',
        resourceId: '41',
        metadata: expect.objectContaining({ value: 'evil.example', source: 'analyst' }),
      }),
      tx,
    );
    expect(view).toMatchObject({
      id: '41',
      type: 'domain',
      value: 'evil.example',
      source: 'analyst',
      sourceKind: 'analyst',
      trust: 'authoritative',
      effectiveConfidence: 100,
      gate: 'malicious',
      status: 'active',
    });
  });

  it('shows the gate of feed rows by their source trust (TI5)', async () => {
    const { service, repository } = setup();
    repository.list.mockResolvedValueOnce([
      stored({
        source: 'feed:low-list',
        sourceId: 7n,
        confidence: 95,
        intelSource: { publicId: '0190f0f0-0000-7000-8000-0000000000c1', trust: 'low' },
      }),
      stored({
        id: 40n,
        source: 'feed:high-list',
        sourceId: 8n,
        confidence: 85,
        intelSource: { publicId: '0190f0f0-0000-7000-8000-0000000000c2', trust: 'high' },
      }),
    ]);
    const page = await service.list(platformUser, { limit: 5 });
    expect(page.data.map((v) => [v.trust, v.effectiveConfidence, v.gate])).toEqual([
      ['low', 50, 'suspicious'],
      ['high', 85, 'malicious'],
    ]);
    expect(page.data[0]!.sourcePublicId).toBe('0190f0f0-0000-7000-8000-0000000000c1');
  });

  it('409 indicator_exists for a listed value and for the unique-key race', async () => {
    const listed = setup(stored());
    const error = await failure(listed.service.add(platformUser, body, client));
    expect(error).toBeInstanceOf(CodedHttpException);
    expect((error as CodedHttpException).code).toBe('indicator_exists');
    expect(listed.repository.create).not.toHaveBeenCalled();
    expect(listed.audit.record).not.toHaveBeenCalled();

    const raced = setup();
    raced.repository.create.mockRejectedValueOnce(
      new Prisma.PrismaClientKnownRequestError('dup', { code: 'P2002', clientVersion: 'x' }),
    );
    const raceError = await failure(raced.service.add(platformUser, body, client));
    expect((raceError as CodedHttpException).code).toBe('indicator_exists');
  });

  it('refuses a past expiry and an invalid value before any database access', async () => {
    const { service, transactions } = setup();
    await expect(
      service.add(platformUser, { ...body, expiresAt: '2026-11-06T11:59:59.000Z' }, client),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      service.add(platformUser, { ...body, value: 'co.uk' }, client),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(transactions.run).not.toHaveBeenCalled();
  });

  it('removes with the before-image in the audit row, 404 when not a platform indicator', async () => {
    const { service, repository, audit, transactions, tx, generations } = setup(null, stored());
    await service.remove(platformUser, 41n, 'false positive', client);
    expect(repository.remove).toHaveBeenCalledWith(tx, 41n);
    expect(generations.bumpPlatform).toHaveBeenCalledWith(tx);
    expect(transactions.run).toHaveBeenCalledWith(expect.any(Function), INDICATOR_TX);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: THREAT_INDICATOR_AUDIT.removed,
        resourceId: '41',
        metadata: {
          reason: 'false positive',
          before: expect.objectContaining({ id: '41', value: 'evil.example', severity: 'high' }),
        },
      }),
      tx,
    );
    const missing = setup(null, null);
    const error = await failure(missing.service.remove(platformUser, 9n, 'x', client));
    expect((error as CodedHttpException).code).toBe('threat_indicator_not_found');
    expect(missing.repository.remove).not.toHaveBeenCalled();
    // Step ATP-1 TI13: feed rows are suppressed, never deleted.
    const feed = setup(null, stored({ source: 'feed:some-list', sourceId: 7n }));
    const feedError = await failure(feed.service.remove(platformUser, 41n, 'x', client));
    expect((feedError as CodedHttpException).code).toBe('ti_indicator_feed_managed');
    expect(feed.repository.remove).not.toHaveBeenCalled();
    expect(feed.generations.bumpPlatform).not.toHaveBeenCalled();
  });

  it('suppresses and unsuppresses with the generation bump and audit; a no-op writes nothing (TI13)', async () => {
    const { service, repository, audit, tx, generations } = setup(null, stored());
    const view = await service.setSuppressed(platformUser, 41n, true, 'vendor host', client);
    expect(view.status).toBe('suppressed');
    expect(repository.setStatus).toHaveBeenCalledWith(tx, 41n, {
      status: 'suppressed',
      reason: 'vendor host',
      userId: 3n,
      now: NOW,
    });
    expect(generations.bumpPlatform).toHaveBeenCalledWith(tx);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: THREAT_INDICATOR_AUDIT.suppressed,
        metadata: expect.objectContaining({ reason: 'vendor host', status: 'suppressed' }),
      }),
      tx,
    );
    const already = setup(null, stored({ status: 'suppressed' }));
    await already.service.setSuppressed(platformUser, 41n, true, 'again', client);
    expect(already.repository.setStatus).not.toHaveBeenCalled();
    expect(already.audit.record).not.toHaveBeenCalled();
    const back = setup(null, stored({ status: 'suppressed' }));
    await back.service.setSuppressed(platformUser, 41n, false, 'fixed', client);
    expect(back.repository.setStatus).toHaveBeenCalledWith(tx, 41n, { status: 'active', now: NOW });
    expect(back.audit.record).toHaveBeenCalledWith(
      expect.objectContaining({ action: THREAT_INDICATOR_AUDIT.unsuppressed }),
      tx,
    );
    const missing = setup(null, null);
    const error = await failure(missing.service.setSuppressed(platformUser, 9n, true, 'x', client));
    expect((error as CodedHttpException).code).toBe('threat_indicator_not_found');
  });

  it('lists with filters, normalizing a value filter, and requires type with value', async () => {
    const { service, repository } = setup();
    const page = await service.list(platformUser, {
      limit: 1,
      type: 'url',
      value: 'HTTPS://Evil.Example/x#f',
      source: 'analyst',
      sourceId: '0190f0f0-0000-7000-8000-0000000000c1',
      status: 'active',
      minConfidence: 60,
    });
    expect(repository.list).toHaveBeenCalledWith({
      take: 2,
      type: 'url',
      source: 'analyst',
      valueSha256: sha('https://evil.example/x'),
      sourcePublicId: '0190f0f0-0000-7000-8000-0000000000c1',
      status: 'active',
      minConfidence: 60,
    });
    expect(page.data).toHaveLength(1);
    expect(page.nextCursor).not.toBeNull();
    await expect(
      service.list(platformUser, { limit: 5, value: 'x.example' }),
    ).rejects.toBeInstanceOf(BadRequestException);
  });

  it('gets one platform indicator by id from the replica, expired included; 404 otherwise (AI-4 D8)', async () => {
    const past = new Date('2026-11-01T00:00:00.000Z');
    const { service, repository, transactions } = setup(null, stored({ expiresAt: past }));
    const view = await service.get(platformUser, 41n);
    expect(view).toMatchObject({ id: '41', value: 'evil.example', expiresAt: past.toISOString() });
    expect(repository.findPlatform).toHaveBeenCalledWith(41n);
    expect(repository.findPlatformForUpdate).not.toHaveBeenCalled();
    expect(transactions.run).not.toHaveBeenCalled();
    const missing = setup(null, null);
    const error = await failure(missing.service.get(platformUser, 9n));
    expect((error as CodedHttpException).code).toBe('threat_indicator_not_found');
    const tenant = { ...platformUser, organizationKind: 'customer' } as UserPrincipal;
    await expect(service.get(tenant, 41n)).rejects.toBeInstanceOf(ForbiddenException);
    expect(ThreatIndicatorViewSchema.parse(THREAT_INDICATOR_EXAMPLE)).toEqual(
      THREAT_INDICATOR_EXAMPLE,
    );
    expect(THREAT_INDICATOR_EXAMPLE.valueSha256).toBe(sha(THREAT_INDICATOR_EXAMPLE.value));
  });

  it('refuses non-platform principals and override sessions', async () => {
    const { service } = setup();
    const tenant = { ...platformUser, organizationKind: 'customer' } as UserPrincipal;
    await expect(service.list(tenant, { limit: 5 })).rejects.toBeInstanceOf(ForbiddenException);
    const override = { ...platformUser, override: {} } as unknown as UserPrincipal;
    await expect(service.add(override, body, client)).rejects.toBeInstanceOf(ForbiddenException);
  });
});
