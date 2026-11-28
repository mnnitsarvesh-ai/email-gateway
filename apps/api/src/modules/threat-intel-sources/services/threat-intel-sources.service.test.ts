import { randomBytes } from 'node:crypto';
import { ForbiddenException } from '@nestjs/common';
import { ThreatIntelCredentialCipher } from '@email-gateway/threat-intel';
import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import type { CursorCodec } from '../../../http/cursor/cursor-codec';
import { type CodedHttpException } from '../../../http/coded-exception';
import type { IdempotencyService } from '../../../http/idempotency/idempotency.service';
import type { IntelGenerationWriter } from '../../threat-intelligence/shared/intel-gate.service';
import { licenceTermsSha256 } from '../domain/source-rules';
import type { CreateSourceBody } from '../dto/threat-intel-sources.schemas';
import type {
  SourceRow,
  ThreatIntelSourcesRepository,
} from '../repositories/threat-intel-sources.repository';
import { TI_SOURCE_AUDIT, ThreatIntelSourcesService } from './threat-intel-sources.service';

const KEY = randomBytes(32).toString('hex');
const NOW = new Date('2026-11-28T10:00:00.000Z');
const PUBLIC_ID = '0190f0f0-0000-7000-8000-0000000000c1';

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

const licence = {
  licenceName: 'Example Licence 1.0',
  licenceUrl: 'https://feeds.example.test/licence',
  termsNote: 'Internal use only.',
};
const FEED_URL = 'https://feeds.example.test/list.txt';
/** The confirmation hash of the fixture row (licence fields + feed URL). */
const TERMS = licenceTermsSha256({ ...licence, url: FEED_URL });

const row = (overrides: Partial<SourceRow> = {}): SourceRow => ({
  id: 5n,
  publicId: PUBLIC_ID,
  sourceKey: 'example-list',
  displayName: 'Example list',
  description: null,
  format: 'plain_list',
  url: FEED_URL,
  config: { indicatorType: 'domain' },
  authKind: 'none',
  authHeaderName: null,
  credentialKeyId: null,
  credentialVersion: 0,
  credentialSetAt: null,
  trust: 'low',
  defaultConfidence: 50,
  defaultSeverity: 'medium',
  defaultCategory: null,
  defaultTtlDays: null,
  removalMode: 'expire_missing',
  scheduleMinutes: 360,
  enabled: false,
  status: 'active',
  rspamdExport: false,
  ...licence,
  licenceConfirmedAt: null,
  licenceTermsSha256: null,
  licenceConfirmedBy: null,
  nextRunAt: null,
  syncRequestedAt: null,
  lastRunId: null,
  lastSuccessAt: null,
  lastFailureAt: null,
  consecutiveFailures: 0,
  lastErrorCode: null,
  activeIndicatorCount: 0,
  version: 1,
  createdAt: NOW,
  updatedAt: NOW,
  ...overrides,
});

const confirmed = (overrides: Partial<SourceRow> = {}) =>
  row({
    licenceConfirmedAt: NOW,
    licenceTermsSha256: TERMS,
    ...overrides,
  });

function setup(locked: SourceRow | null = row()) {
  const tx = { marker: 'tx' };
  const writes: Array<Record<string, unknown>> = [];
  const repository = {
    lockByPublicId: vi.fn(() => Promise.resolve(locked)),
    keyTaken: vi.fn(() => Promise.resolve(false)),
    create: vi.fn((_tx: unknown, data: Record<string, unknown>) => {
      writes.push(data);
      return Promise.resolve(row(data as Partial<SourceRow>));
    }),
    update: vi.fn((_tx: unknown, _id: bigint, data: Record<string, unknown>) => {
      writes.push(data);
      return Promise.resolve({
        ...(locked ?? row()),
        ...data,
        version: (locked?.version ?? 1) + 1,
      });
    }),
    setSyncRequested: vi.fn((_tx: unknown, _id: bigint, now: Date) =>
      Promise.resolve({ ...(locked ?? row()), syncRequestedAt: now }),
    ),
    byPublicId: vi.fn(() => Promise.resolve(locked)),
    runsByIds: vi.fn(() => Promise.resolve(new Map())),
    relistGatedRows: vi.fn(() => Promise.resolve({ indicators: 3, signatures: 1 })),
  };
  const requests: Array<Record<string, unknown>> = [];
  const idempotency = {
    execute: vi.fn(
      async (
        request: Record<string, unknown>,
        work: (t: unknown) => Promise<{ statusCode: number; body: unknown }>,
      ) => {
        requests.push(request);
        return { replayed: false, ...(await work(tx)) };
      },
    ),
  };
  const audit = {
    record: vi.fn(() => Promise.resolve()),
    actorFrom: vi.fn(() => ({ type: 'user', id: platformUser.userPublicId })),
  };
  const generations = { bumpPlatform: vi.fn(() => Promise.resolve()) };
  const service = new ThreatIntelSourcesService(
    repository as unknown as ThreatIntelSourcesRepository,
    idempotency as unknown as IdempotencyService,
    audit as unknown as AuditService,
    generations as unknown as IntelGenerationWriter,
    {} as CursorCodec,
    {
      THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY: KEY,
      THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS: undefined,
      TI_ALLOW_HTTP_SOURCES: false,
      TI_MALICIOUS_MIN_CONFIDENCE: 80,
    },
  );
  vi.spyOn(service, 'now').mockReturnValue(NOW);
  return { service, repository, audit, generations, requests, writes, tx };
}

const json = (value: unknown): string =>
  JSON.stringify(value, (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v));

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (error: unknown) => error as CodedHttpException,
  );

const createBody: CreateSourceBody = {
  sourceKey: 'example-list',
  displayName: 'Example list',
  format: 'plain_list',
  url: FEED_URL,
  config: { indicatorType: 'domain' },
  credential: { kind: 'header', value: 'fixture-token-one' },
  authHeaderName: 'X-Api-Key',
  ...licence,
};

describe('ThreatIntelSourcesService (step ATP-1 §6.2, TI5, TI11, D2)', () => {
  it('creates a disabled source with an encrypted credential bound to its id and version 1', async () => {
    const { service, writes, audit, requests } = setup();
    const result = await service.create(platformUser, createBody, 'key-1', '198.51.100.7');
    expect(result.statusCode).toBe(201);
    expect(result.body).toMatchObject({ enabled: false, hasCredential: true, authKind: 'header' });
    expect(JSON.stringify(result.body)).not.toContain('fixture-token-one');
    const data = writes[0]!;
    expect(data.enabled).toBe(false);
    expect(data.credentialVersion).toBe(1);
    expect(String(data.credentialCiphertext)).toMatch(/^v1\.k[0-9a-f]{7}\./);
    const decrypted = new ThreatIntelCredentialCipher({ key: KEY }).decryptCredential(
      String(data.credentialCiphertext),
      { sourcePublicId: String(data.publicId), credentialVersion: 1 },
    );
    expect(decrypted.credential).toEqual({ kind: 'header', value: 'fixture-token-one' });
    // The idempotency fingerprint and the audit row never carry the credential or licence text.
    expect(json(requests)).not.toContain('fixture-token-one');
    const entry = json(audit.record.mock.calls);
    expect(entry).toContain(TI_SOURCE_AUDIT.created);
    expect(entry).not.toContain('fixture-token-one');
    expect(entry).not.toContain('Internal use only.');
    expect(entry).toContain('feeds.example.test');
    expect(entry).not.toContain('/list.txt');
  });

  it('refuses userinfo or http URLs, invalid configs, mismatched auth and taken keys', async () => {
    const { service, repository } = setup();
    const cases: Array<[Partial<CreateSourceBody>, string]> = [
      [{ url: 'https://user:pw@feeds.example.test/x' }, 'ti_source_url_invalid'],
      [{ url: 'http://feeds.example.test/x' }, 'ti_source_url_invalid'],
      [{ config: { indicatorType: 'nope' } }, 'ti_source_config_invalid'],
      [{ authKind: 'bearer' }, 'ti_source_auth_invalid'],
      [{ authHeaderName: 'Cookie' }, 'ti_source_auth_invalid'],
    ];
    for (const [patch, code] of cases) {
      const error = await failure(
        service.create(platformUser, { ...createBody, ...patch }, 'k', null),
      );
      expect(error?.code, JSON.stringify(patch)).toBe(code);
    }
    repository.keyTaken.mockResolvedValueOnce(true);
    expect((await failure(service.create(platformUser, createBody, 'k', null)))?.code).toBe(
      'ti_source_exists',
    );
  });

  it('PATCH: version CAS; a licence change revokes the confirmation and disables in the same update', async () => {
    const { service, writes, generations, audit } = setup(confirmed({ enabled: true, version: 4 }));
    expect(
      (await failure(service.update(platformUser, PUBLIC_ID, { version: 3 }, 'k', null)))?.code,
    ).toBe('ti_source_conflict');
    const result = await service.update(
      platformUser,
      PUBLIC_ID,
      { version: 4, termsNote: 'Changed terms.' },
      'k2',
      null,
    );
    expect(writes.at(-1)).toMatchObject({
      termsNote: 'Changed terms.',
      licenceConfirmedAt: null,
      licenceTermsSha256: null,
      enabled: false,
    });
    expect(result.body.enabled).toBe(false);
    expect(generations.bumpPlatform).toHaveBeenCalledTimes(1);
    const metadata = (audit.record.mock.calls.at(-1) as unknown as [{ metadata: unknown }])[0]
      .metadata;
    expect(metadata).toMatchObject({
      changed: ['termsNote'],
      licenceRevoked: true,
      disabled: true,
    });
    expect(JSON.stringify(metadata)).not.toContain('Changed terms.');
  });

  it('PATCH: a trust change of an enabled source bumps the generation and is flagged', async () => {
    const { service, generations, audit } = setup(confirmed({ enabled: true }));
    await service.update(platformUser, PUBLIC_ID, { version: 1, trust: 'high' }, 'k', null);
    expect(generations.bumpPlatform).toHaveBeenCalledTimes(1);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        metadata: expect.objectContaining({ trustChanged: { from: 'low', to: 'high' } }),
      }),
      expect.anything(),
    );
    // No change: no write, no audit.
    const same = setup(row());
    await same.service.update(platformUser, PUBLIC_ID, { version: 1, trust: 'low' }, 'k', null);
    expect(same.repository.update).not.toHaveBeenCalled();
    expect(same.audit.record).not.toHaveBeenCalled();
  });

  it('PATCH: a feed URL change revokes the confirmation and disables (the licence check covers the endpoint)', async () => {
    const { service, writes, generations, audit } = setup(confirmed({ enabled: true }));
    const result = await service.update(
      platformUser,
      PUBLIC_ID,
      { version: 1, url: 'https://other-provider.example.test/feed.txt' },
      'k',
      null,
    );
    expect(writes.at(-1)).toMatchObject({
      url: 'https://other-provider.example.test/feed.txt',
      licenceConfirmedAt: null,
      licenceConfirmedByUserId: null,
      licenceTermsSha256: null,
      enabled: false,
    });
    expect(result.body.enabled).toBe(false);
    expect(result.body.licence.confirmed).toBe(false);
    expect(generations.bumpPlatform).toHaveBeenCalledTimes(1);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        metadata: expect.objectContaining({
          changed: ['url'],
          licenceRevoked: true,
          disabled: true,
        }),
      }),
      expect.anything(),
    );
    // The confirmation hash binds the URL: the same licence text at another URL differs.
    expect(licenceTermsSha256({ ...licence, url: 'https://other.example.test/x' })).not.toBe(TERMS);
    // A config change keeps the confirmation (it shapes parsing, not the endpoint).
    const config = setup(confirmed({ enabled: true }));
    await config.service.update(
      platformUser,
      PUBLIC_ID,
      { version: 1, config: { indicatorType: 'url' } },
      'k',
      null,
    );
    expect(config.writes.at(-1)).not.toHaveProperty('enabled');
  });

  it('PATCH: a trust raise of an enabled source into a malicious-capable tier re-lists its gated rows (TI14)', async () => {
    const { service, repository, audit } = setup(confirmed({ enabled: true, trust: 'medium' }));
    await service.update(platformUser, PUBLIC_ID, { version: 1, trust: 'high' }, 'k', null);
    expect(repository.relistGatedRows).toHaveBeenCalledWith({ marker: 'tx' }, 5n, NOW, 80);
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        metadata: expect.objectContaining({ relisted: { indicators: 3, signatures: 1 } }),
      }),
      expect.anything(),
    );
    // A lowering, a raise below `high` and a raise of a disabled source re-list nothing.
    for (const [from, to, enabled] of [
      ['high', 'low', true],
      ['low', 'medium', true],
      ['low', 'high', false],
    ] as const) {
      const other = setup(confirmed({ enabled, trust: from }));
      await other.service.update(platformUser, PUBLIC_ID, { version: 1, trust: to }, 'k', null);
      expect(other.repository.relistGatedRows, `${from}->${to} ${enabled}`).not.toHaveBeenCalled();
    }
    // A raise together with a licence change disables the source: nothing re-listed.
    const revoked = setup(confirmed({ enabled: true, trust: 'low' }));
    await revoked.service.update(
      platformUser,
      PUBLIC_ID,
      { version: 1, trust: 'high', termsNote: 'New terms.' },
      'k',
      null,
    );
    expect(revoked.repository.relistGatedRows).not.toHaveBeenCalled();
  });

  it('enable of a high-trust source re-lists its gated rows; a low-trust source re-lists nothing (TI14)', async () => {
    const high = setup(confirmed({ trust: 'high' }));
    await high.service.enable(platformUser, PUBLIC_ID, 'k', null);
    expect(high.repository.relistGatedRows).toHaveBeenCalledWith({ marker: 'tx' }, 5n, NOW, 80);
    expect(high.audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: TI_SOURCE_AUDIT.enabled,
        metadata: expect.objectContaining({ relisted: { indicators: 3, signatures: 1 } }),
      }),
      expect.anything(),
    );
    const low = setup(confirmed({ trust: 'low' }));
    await low.service.enable(platformUser, PUBLIC_ID, 'k', null);
    expect(low.repository.relistGatedRows).not.toHaveBeenCalled();
  });

  it('licence confirmation must match the current fields; a source without terms cannot be confirmed', async () => {
    const { service, writes } = setup();
    expect(
      (
        await failure(
          service.confirmLicence(
            platformUser,
            PUBLIC_ID,
            { confirm: true, termsSha256: 'a'.repeat(64) },
            'k',
            null,
          ),
        )
      )?.code,
    ).toBe('ti_source_licence_changed');
    await service.confirmLicence(
      platformUser,
      PUBLIC_ID,
      { confirm: true, termsSha256: TERMS },
      'k',
      null,
    );
    expect(writes.at(-1)).toMatchObject({
      licenceConfirmedByUserId: 3n,
      licenceTermsSha256: TERMS,
    });
    const bare = setup(row({ licenceName: null, licenceUrl: null, termsNote: null }));
    expect(
      (
        await failure(
          bare.service.confirmLicence(
            platformUser,
            PUBLIC_ID,
            {
              confirm: true,
              termsSha256: licenceTermsSha256({
                licenceName: null,
                licenceUrl: null,
                termsNote: null,
                url: FEED_URL,
              }),
            },
            'k',
            null,
          ),
        )
      )?.code,
    ).toBe('ti_source_licence_missing');
  });

  it('enable needs the confirmation, a valid config and a credential when authenticating', async () => {
    expect(
      (await failure(setup(row()).service.enable(platformUser, PUBLIC_ID, 'k', null)))?.code,
    ).toBe('ti_source_licence_unconfirmed');
    expect(
      (
        await failure(
          setup(confirmed({ config: { indicatorType: 'nope' } })).service.enable(
            platformUser,
            PUBLIC_ID,
            'k',
            null,
          ),
        )
      )?.code,
    ).toBe('ti_source_config_invalid');
    expect(
      (
        await failure(
          setup(confirmed({ authKind: 'bearer' })).service.enable(
            platformUser,
            PUBLIC_ID,
            'k',
            null,
          ),
        )
      )?.code,
    ).toBe('ti_source_credential_missing');
    const ok = setup(confirmed());
    const result = await ok.service.enable(platformUser, PUBLIC_ID, 'k', null);
    expect(result.body.enabled).toBe(true);
    expect(ok.writes.at(-1)).toMatchObject({ enabled: true, nextRunAt: NOW });
    expect(ok.generations.bumpPlatform).toHaveBeenCalledTimes(1);
  });

  it('disable bumps the generation; sync needs an enabled source; delete needs a disabled one', async () => {
    const enabled = setup(confirmed({ enabled: true }));
    await enabled.service.disable(platformUser, PUBLIC_ID, 'k', null);
    expect(enabled.generations.bumpPlatform).toHaveBeenCalledTimes(1);
    expect(
      (
        await failure(
          setup(confirmed({ enabled: true })).service.remove(platformUser, PUBLIC_ID, 'k', null),
        )
      )?.code,
    ).toBe('ti_source_enabled');
    expect(
      (await failure(setup(row()).service.requestSync(platformUser, PUBLIC_ID, 'k', null)))?.code,
    ).toBe('ti_source_disabled');
    const sync = setup(confirmed({ enabled: true }));
    const requested = await sync.service.requestSync(platformUser, PUBLIC_ID, 'k', null);
    expect(requested.statusCode).toBe(202);
    expect(requested.body.syncRequestedAt).toBe(NOW.toISOString());
    expect(sync.repository.update).not.toHaveBeenCalled();
    const removed = await setup(row()).service.remove(platformUser, PUBLIC_ID, 'k', null);
    expect(removed.statusCode).toBe(202);
    expect(removed.body.status).toBe('deleting');
    expect(
      (
        await failure(
          setup(row({ status: 'deleting' })).service.enable(platformUser, PUBLIC_ID, 'k', null),
        )
      )?.code,
    ).toBe('ti_source_deleting');
  });

  it('setCredential increments the credential version and binds it into the AAD', async () => {
    const { service, writes, requests, audit } = setup(
      row({
        authKind: 'header',
        authHeaderName: 'X-Api-Key',
        credentialVersion: 2,
        credentialSetAt: NOW,
      }),
    );
    const result = await service.setCredential(
      platformUser,
      PUBLIC_ID,
      { credential: { kind: 'basic', username: 'fixture-user', password: 'fixture-pass-two' } },
      'k',
      null,
    );
    expect(result.body).toMatchObject({
      authKind: 'basic',
      authHeaderName: null,
      hasCredential: true,
    });
    const data = writes.at(-1)!;
    expect(data.credentialVersion).toBe(3);
    const cipher = new ThreatIntelCredentialCipher({ key: KEY });
    expect(() =>
      cipher.decryptCredential(String(data.credentialCiphertext), {
        sourcePublicId: PUBLIC_ID,
        credentialVersion: 2,
      }),
    ).toThrow();
    expect(
      cipher.decryptCredential(String(data.credentialCiphertext), {
        sourcePublicId: PUBLIC_ID,
        credentialVersion: 3,
      }).credential,
    ).toMatchObject({ kind: 'basic', username: 'fixture-user' });
    expect(json(requests)).not.toContain('fixture-pass-two');
    expect(json(audit.record.mock.calls)).not.toContain('fixture-pass-two');
    // The fingerprint is stable for the same credential (a retry replays) and differs otherwise.
    const again = setup(row());
    await again.service.setCredential(
      platformUser,
      PUBLIC_ID,
      { credential: { kind: 'basic', username: 'fixture-user', password: 'fixture-pass-two' } },
      'k',
      null,
    );
    expect(again.requests[0]!.fingerprint).toBe(requests[0]!.fingerprint);
  });

  it('refuses tenant users and override sessions', async () => {
    const { service } = setup();
    const tenant = { ...platformUser, organizationKind: 'customer' } as UserPrincipal;
    await expect(service.get(tenant, PUBLIC_ID)).rejects.toBeInstanceOf(ForbiddenException);
    const override = { ...platformUser, override: {} } as unknown as UserPrincipal;
    await expect(service.create(override, createBody, 'k', null)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });
});
