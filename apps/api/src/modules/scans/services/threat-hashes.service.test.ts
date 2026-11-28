import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { Prisma } from '@email-gateway/database';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import type { TransactionRunner } from '../../../database/transaction-runner';
import { CodedHttpException } from '../../../http/coded-exception';
import type {
  ThreatHashesRepository,
  ThreatHashRow,
} from '../repositories/threat-hashes.repository';
import {
  IntelGate,
  type IntelGenerationWriter,
} from '../../threat-intelligence/shared/intel-gate.service';
import { THREAT_HASH_AUDIT, ThreatHashesService } from './threat-hashes.service';

const gate = new IntelGate({ TI_MALICIOUS_MIN_CONFIDENCE: 80, TI_SUSPICIOUS_MIN_CONFIDENCE: 40 });

const NOW = new Date('2026-11-05T12:00:00.000Z');
const SHA = 'a'.repeat(64);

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

const stored = (overrides: Partial<ThreatHashRow> = {}): ThreatHashRow => ({
  id: 41n,
  sha256: SHA,
  md5: null,
  severity: 'high',
  family: 'Win.Test',
  source: 'analyst',
  reason: 'seen in a campaign',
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

function setup(existing: ThreatHashRow | null = null, others = false) {
  const tx = { marker: 'tx' };
  const repository = {
    list: vi.fn(() => Promise.resolve([stored(), stored({ id: 40n, sha256: 'b'.repeat(64) })])),
    findForUpdate: vi.fn(() => Promise.resolve(existing)),
    create: vi.fn((_tx: unknown, input: { sha256: string }) =>
      Promise.resolve(stored({ sha256: input.sha256 })),
    ),
    remove: vi.fn(() => Promise.resolve()),
    anyForHash: vi.fn(() => Promise.resolve(others)),
    findSourceForUpdate: vi.fn(() => Promise.resolve(existing)),
    setStatus: vi.fn((_tx: unknown, _id: bigint, change: { status: 'active' | 'suppressed' }) =>
      Promise.resolve(stored({ ...(existing ?? {}), status: change.status })),
    ),
  };
  const generations = { bumpPlatform: vi.fn(() => Promise.resolve()) };
  const audit = {
    record: vi.fn(() => Promise.resolve()),
    actorFrom: vi.fn(() => ({ type: 'user', id: platformUser.userPublicId })),
  };
  const transactions = { run: vi.fn((fn: (t: unknown) => Promise<unknown>) => fn(tx)) };
  const service = new ThreatHashesService(
    repository as unknown as ThreatHashesRepository,
    transactions as unknown as TransactionRunner,
    audit as unknown as AuditService,
    gate,
    generations as unknown as IntelGenerationWriter,
  );
  return { service, repository, audit, tx, generations };
}

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (error: unknown) => error,
  );

describe('ThreatHashesService (step 4.2 A16, A17)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
  });
  afterEach(() => vi.useRealTimers());

  it('adds an analyst hash with its audit row in the same transaction', async () => {
    const { service, repository, audit, tx, generations } = setup();
    const view = await service.add(
      platformUser,
      { sha256: SHA, severity: 'high', family: 'Win.Test', reason: 'seen in a campaign' },
      client,
    );
    expect(view).toMatchObject({
      sha256: SHA,
      source: 'analyst',
      severity: 'high',
      sourceKind: 'analyst',
      trust: 'authoritative',
      gate: 'malicious',
    });
    expect(repository.create).toHaveBeenCalledWith(tx, {
      sha256: SHA,
      md5: null,
      severity: 'high',
      family: 'Win.Test',
      reason: 'seen in a campaign',
      expiresAt: null,
      addedByUserId: 3n,
      confidence: 100,
      tags: [],
      now: NOW,
    });
    expect(generations.bumpPlatform).toHaveBeenCalledWith(tx);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        organizationId: null,
        action: THREAT_HASH_AUDIT.added,
        resourceType: 'malware_signature',
        resourceId: SHA,
        sourceIp: '198.51.100.7',
        metadata: expect.objectContaining({ sha256: SHA, severity: 'high', family: 'Win.Test' }),
      }),
      tx,
    );
  });

  it('refuses a hash that is already listed (409 hash_exists), also on a raced unique key', async () => {
    const listed = setup(stored());
    const error = await failure(
      listed.service.add(platformUser, { sha256: SHA, severity: 'low', reason: 'x' }, client),
    );
    expect(error).toBeInstanceOf(CodedHttpException);
    expect((error as CodedHttpException).getResponse()).toMatchObject({ code: 'hash_exists' });
    expect(listed.repository.create).not.toHaveBeenCalled();
    expect(listed.audit.record).not.toHaveBeenCalled();

    const raced = setup();
    raced.repository.create.mockRejectedValueOnce(
      new Prisma.PrismaClientKnownRequestError('dup', { code: 'P2002', clientVersion: 't' }),
    );
    const racedError = await failure(
      raced.service.add(platformUser, { sha256: SHA, severity: 'low', reason: 'x' }, client),
    );
    expect((racedError as CodedHttpException).getStatus()).toBe(409);
  });

  it('refuses an expiresAt that is not in the future', async () => {
    const { service, repository } = setup();
    const error = await failure(
      service.add(
        platformUser,
        { sha256: SHA, severity: 'low', reason: 'x', expiresAt: NOW.toISOString() },
        client,
      ),
    );
    expect(error).toBeInstanceOf(BadRequestException);
    expect(repository.create).not.toHaveBeenCalled();
  });

  it('removes a hash with the before-image in the audit row', async () => {
    const { service, repository, audit, tx } = setup(stored());
    await service.remove(platformUser, SHA, 'false positive', client);
    expect(repository.remove).toHaveBeenCalledWith(tx, 41n);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: THREAT_HASH_AUDIT.removed,
        resourceId: SHA,
        metadata: {
          reason: 'false positive',
          before: expect.objectContaining({
            sha256: SHA,
            severity: 'high',
            family: 'Win.Test',
            source: 'analyst',
            addedByUserId: platformUser.userPublicId,
          }),
        },
      }),
      tx,
    );
  });

  it('answers 409 ti_hash_feed_managed when only feed or sandbox rows list the hash (TI13)', async () => {
    const { service, repository, generations } = setup(null, true);
    const error = await failure(service.remove(platformUser, SHA, 'x', client));
    expect((error as CodedHttpException).code).toBe('ti_hash_feed_managed');
    expect(repository.remove).not.toHaveBeenCalled();
    expect(generations.bumpPlatform).not.toHaveBeenCalled();
  });

  it('suppresses one (hash, source) row with the generation bump and audit (TI13)', async () => {
    const feedRow = stored({
      source: 'feed:some-list',
      sourceId: 9n,
      confidence: 70,
      intelSource: { publicId: '0190f0f0-0000-7000-8000-0000000000c3', trust: 'medium' },
    });
    const { service, repository, audit, tx, generations } = setup(feedRow);
    const view = await service.setSuppressed(
      platformUser,
      SHA,
      'feed:some-list',
      true,
      'benign',
      client,
    );
    expect(repository.findSourceForUpdate).toHaveBeenCalledWith(tx, SHA, 'feed:some-list');
    expect(view).toMatchObject({ status: 'suppressed', trust: 'medium', gate: 'suspicious' });
    expect(generations.bumpPlatform).toHaveBeenCalledWith(tx);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: THREAT_HASH_AUDIT.suppressed,
        metadata: expect.objectContaining({ source: 'feed:some-list', reason: 'benign' }),
      }),
      tx,
    );
    const missing = setup(null);
    const error = await failure(
      missing.service.setSuppressed(platformUser, SHA, 'feed:none', false, 'x', client),
    );
    expect((error as CodedHttpException).code).toBe('threat_hash_not_found');
  });

  it('answers 404 threat_hash_not_found when removing an unknown hash', async () => {
    const { service, repository, audit } = setup(null);
    const error = await failure(service.remove(platformUser, SHA, 'x', client));
    expect((error as CodedHttpException).getResponse()).toMatchObject({
      code: 'threat_hash_not_found',
    });
    expect(repository.remove).not.toHaveBeenCalled();
    expect(audit.record).not.toHaveBeenCalled();
  });

  it('pages newest first with a cursor', async () => {
    const { service, repository } = setup();
    const page = await service.list(platformUser, { limit: 1, source: 'analyst' });
    expect(repository.list).toHaveBeenCalledWith({ take: 2, source: 'analyst' });
    expect(page.data.map((h) => h.sha256)).toEqual([SHA]);
    expect(page.nextCursor).not.toBeNull();
  });

  it('refuses customer users and override sessions even with the permission', async () => {
    const { service } = setup();
    for (const principal of [
      { ...platformUser, organizationKind: 'customer' as const },
      {
        ...platformUser,
        override: {
          id: 'o',
          reason: 'r',
          targetOrganizationId: 9n,
          targetOrganizationPublicId: 'x',
          expiresAt: NOW,
        },
      },
    ]) {
      expect(await failure(service.list(principal, { limit: 10 }))).toBeInstanceOf(
        ForbiddenException,
      );
    }
  });
});
