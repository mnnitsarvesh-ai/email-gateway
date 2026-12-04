import { BadRequestException } from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { systemScope } from '../../../auth-contracts/tenant-scope';
import type { TransactionRunner } from '../../../database/transaction-runner';
import { CodedHttpException } from '../../../http/coded-exception';
import { BEC_EXAMPLES } from '../api-docs';
import {
  BecProtectedBrandCreateSchema,
  BecProtectedBrandViewSchema,
  BecTrustedRelationshipCreateSchema,
  BecTrustedRelationshipViewSchema,
} from '../dto/bec.schemas';
import type {
  BecBrandsRepository,
  ProtectedBrandRow,
  TrustedRelationshipRow,
} from '../repositories/bec-brands.repository';
import {
  BecProtectedBrandsService,
  protectedBrandData,
  tenantBrandPolicyKey,
} from './bec-protected-brands.service';
import { BecTrustedRelationshipsService } from './bec-trusted-relationships.service';
import { BEC_AUDIT, BecWriter } from './bec-writer';

/** Step ATP-7 G1/G2 (ADR-0118): protected brands and trusted relationships services. */

const NOW = new Date();
const scope = systemScope(7n);
const user: UserPrincipal = {
  kind: 'user',
  userId: 3n,
  userPublicId: '0190f0f0-0000-7000-8000-000000000003',
  organizationId: 7n,
  organizationPublicId: '0190f0f0-0000-7000-8000-000000000007',
  organizationKind: 'customer',
  sessionId: 's',
  mfaAuthenticated: true,
  mfaEnrollmentRequired: false,
  permissions: new Set(['bec:manage']),
};
const client = { ip: '198.51.100.7', userAgent: null } as never;
const BRAND_ID = '0190f0f0-0000-7000-8000-0000000000c1';
const REL_ID = '0190f0f0-0000-7000-8000-0000000000c2';
const inDays = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();

const codeOf = async (promise: Promise<unknown>): Promise<string> => {
  try {
    await promise;
    return 'resolved';
  } catch (error) {
    if (error instanceof CodedHttpException) return error.code;
    if (error instanceof BadRequestException) return 'bad_request';
    throw error;
  }
};

function writerWith() {
  const tx = { marker: 'tx' };
  const transactions = {
    run: vi.fn((fn: (t: unknown) => Promise<unknown>, _options?: unknown) => fn(tx)),
  };
  const audit = {
    actorFrom: () => ({ type: 'user', id: user.userPublicId }),
    record: vi.fn((_entry: Record<string, unknown>, _tx?: unknown) => Promise.resolve()),
  };
  return { tx, audit, writer: new BecWriter(transactions as unknown as TransactionRunner) };
}

const brand = (overrides: Partial<ProtectedBrandRow> = {}): ProtectedBrandRow => ({
  id: 21n,
  publicId: BRAND_ID,
  organizationId: 7n,
  name: 'Acme Pay',
  normalizedName: 'acme pay',
  aliases: [],
  domains: ['acmepay.example'],
  enabled: true,
  version: 1,
  createdAt: NOW,
  updatedAt: NOW,
  createdBy: { publicId: user.userPublicId },
  updatedBy: null,
  ...overrides,
});

const relationship = (overrides: Partial<TrustedRelationshipRow> = {}): TrustedRelationshipRow => ({
  id: 31n,
  publicId: REL_ID,
  organizationId: 7n,
  senderKind: 'domain',
  senderValue: 'partner.example',
  recipientAddress: 'finance@acme.example',
  reason: 'Payroll partner',
  expiresAt: new Date(Date.now() + 30 * 86_400_000),
  version: 1,
  createdAt: NOW,
  updatedAt: NOW,
  createdBy: { publicId: user.userPublicId },
  ...overrides,
});

function setup(
  options: {
    byName?: ProtectedBrandRow | null;
    brandCount?: number;
    currentBrand?: ProtectedBrandRow | null;
    byKey?: TrustedRelationshipRow | null;
    relCount?: number;
    currentRel?: TrustedRelationshipRow | null;
    tenantDomain?: boolean;
  } = {},
) {
  const w = writerWith();
  const repository = {
    lockOrganization: vi.fn(() => Promise.resolve()),
    findBrandByName: vi.fn(() => Promise.resolve(options.byName ?? null)),
    countBrands: vi.fn(() => Promise.resolve(options.brandCount ?? 0)),
    createBrand: vi.fn(
      (_tx: unknown, _scope: unknown, publicId: string, data: Record<string, unknown>) =>
        Promise.resolve(brand({ ...data, publicId })),
    ),
    findBrandForUpdate: vi.fn(() =>
      Promise.resolve(options.currentBrand === undefined ? brand() : options.currentBrand),
    ),
    updateBrand: vi.fn(() => Promise.resolve(true)),
    brandById: vi.fn(() => Promise.resolve(brand({ version: 2, enabled: false }))),
    deleteBrand: vi.fn(() => Promise.resolve()),
    isActiveTenantDomain: vi.fn(() => Promise.resolve(options.tenantDomain ?? true)),
    findRelationshipByKey: vi.fn(() => Promise.resolve(options.byKey ?? null)),
    countRelationships: vi.fn(() => Promise.resolve(options.relCount ?? 0)),
    createRelationship: vi.fn(
      (_tx: unknown, _scope: unknown, publicId: string, data: Record<string, unknown>) =>
        Promise.resolve(relationship({ ...data, publicId })),
    ),
    findRelationshipForUpdate: vi.fn(() =>
      Promise.resolve(options.currentRel === undefined ? relationship() : options.currentRel),
    ),
    updateRelationship: vi.fn(() => Promise.resolve(true)),
    relationshipById: vi.fn(() => Promise.resolve(relationship({ version: 2, reason: 'Renewed' }))),
    deleteRelationship: vi.fn(() => Promise.resolve()),
  };
  const repo = repository as unknown as BecBrandsRepository;
  const audit = w.audit as unknown as AuditService;
  return {
    ...w,
    repository,
    brands: new BecProtectedBrandsService({ BEC_MAX_PROTECTED_BRANDS: 2 }, repo, w.writer, audit),
    relationships: new BecTrustedRelationshipsService(
      { BEC_MAX_TRUSTED_RELATIONSHIPS: 2 },
      repo,
      w.writer,
      audit,
    ),
  };
}

const brandBody = (over: Record<string, unknown> = {}) =>
  BecProtectedBrandCreateSchema.parse({ name: 'Acme Pay', domains: ['AcmePay.Example'], ...over });
const relBody = (over: Record<string, unknown> = {}) =>
  BecTrustedRelationshipCreateSchema.parse({
    senderKind: 'domain',
    senderValue: 'Partner.Example',
    recipientAddress: 'Finance@Acme.Example',
    reason: 'Payroll partner',
    expiresAt: inDays(30),
    ...over,
  });

describe('protected brands (G1)', () => {
  it('normalizes names, aliases and domains; one-word names need ≥ 4 characters', () => {
    const data = protectedBrandData({
      name: '  Acme   Pay ',
      aliases: ['ACME PAY', 'AcmePay', 'acmepay'],
      domains: ['www.AcmePay.example', 'acmepay.example'],
      enabled: true,
    });
    expect(data).toEqual({
      name: 'Acme   Pay',
      normalizedName: 'acme pay',
      aliases: ['AcmePay'],
      domains: ['acmepay.example'],
      enabled: true,
    });
    expect(() =>
      protectedBrandData({ name: 'Abc', aliases: [], domains: [], enabled: true }),
    ).toThrow(BadRequestException);
    expect(() =>
      protectedBrandData({ name: 'Acme Pay', aliases: ['Ab'], domains: [], enabled: true }),
    ).toThrow(BadRequestException);
    expect(() =>
      protectedBrandData({ name: '!!', aliases: [], domains: [], enabled: true }),
    ).toThrow(BadRequestException);
    expect(() =>
      protectedBrandData({ name: 'Acme Pay', aliases: [], domains: ['co.uk'], enabled: true }),
    ).toThrow(BadRequestException);
  });

  it('creates under the organization lock with its audit row and policy key', async () => {
    const s = setup();
    const view = await s.brands.create(user, scope, brandBody(), client);
    expect(BecProtectedBrandViewSchema.parse(view)).toBeTruthy();
    expect(view.policyKey).toBe(`tenant.${view.id.replace(/-/g, '')}`);
    expect(view.domains).toEqual(['acmepay.example']);
    expect(s.repository.lockOrganization).toHaveBeenCalledWith(s.tx, scope);
    expect(s.audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: BEC_AUDIT.brandCreated,
        resourceType: 'bec_protected_brand',
        organizationId: 7n,
        metadata: { after: expect.objectContaining({ name: 'Acme Pay' }) },
      }),
      s.tx,
    );
  });

  it('refuses free-mail domains, duplicates and the cap', async () => {
    expect(
      await codeOf(
        setup().brands.create(user, scope, brandBody({ domains: ['gmail.com'] }), client),
      ),
    ).toBe('brand_domain_freemail');
    expect(
      await codeOf(setup({ byName: brand() }).brands.create(user, scope, brandBody(), client)),
    ).toBe('protected_brand_exists');
    expect(
      await codeOf(setup({ brandCount: 2 }).brands.create(user, scope, brandBody(), client)),
    ).toBe('bec_limit_reached');
  });

  it('updates with compare-and-set and audits before/after; unknown id is 404', async () => {
    const s = setup();
    const view = await s.brands.update(
      user,
      scope,
      BRAND_ID,
      { version: 1, enabled: false },
      client,
    );
    expect(view.version).toBe(2);
    expect(s.audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: BEC_AUDIT.brandUpdated,
        metadata: {
          before: expect.objectContaining({ enabled: true }),
          after: expect.objectContaining({ enabled: false }),
        },
      }),
      s.tx,
    );
    expect(await codeOf(setup().brands.update(user, scope, BRAND_ID, { version: 9 }, client))).toBe(
      'version_conflict',
    );
    expect(
      await codeOf(
        setup({ currentBrand: null }).brands.update(user, scope, BRAND_ID, { version: 1 }, client),
      ),
    ).toBe('bec_protected_brand_not_found');
    expect(
      await codeOf(
        setup({ currentBrand: null }).brands.remove(user, scope, BRAND_ID, undefined, client),
      ),
    ).toBe('bec_protected_brand_not_found');
    expect(await codeOf(setup().brands.remove(user, scope, BRAND_ID, 3, client))).toBe(
      'version_conflict',
    );
  });

  it('the policy key and the documented example agree', () => {
    expect(tenantBrandPolicyKey(BEC_EXAMPLES.protectedBrand.id)).toBe(
      BEC_EXAMPLES.protectedBrand.policyKey,
    );
    expect(BecProtectedBrandViewSchema.parse(BEC_EXAMPLES.protectedBrand)).toBeTruthy();
  });
});

describe('trusted relationships (G2)', () => {
  it('normalizes sender and recipient, checks the tenant domain and audits', async () => {
    const s = setup();
    const view = await s.relationships.create(user, scope, relBody(), client);
    expect(BecTrustedRelationshipViewSchema.parse(view)).toBeTruthy();
    expect(view).toMatchObject({
      senderKind: 'domain',
      senderValue: 'partner.example',
      recipientAddress: 'finance@acme.example',
      expired: false,
    });
    expect(s.repository.isActiveTenantDomain).toHaveBeenCalledWith(s.tx, scope, 'acme.example');
    expect(s.audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        action: BEC_AUDIT.relationshipCreated,
        resourceType: 'bec_trusted_relationship',
      }),
      s.tx,
    );
  });

  it('refuses foreign recipients, free-mail domains, duplicates, the cap and bad expiries', async () => {
    expect(
      await codeOf(
        setup({ tenantDomain: false }).relationships.create(user, scope, relBody(), client),
      ),
    ).toBe('recipient_not_tenant');
    expect(
      await codeOf(
        setup().relationships.create(user, scope, relBody({ senderValue: 'gmail.com' }), client),
      ),
    ).toBe('trusted_domain_freemail');
    expect(
      await codeOf(
        setup({ byKey: relationship() }).relationships.create(user, scope, relBody(), client),
      ),
    ).toBe('trusted_relationship_exists');
    expect(
      await codeOf(setup({ relCount: 2 }).relationships.create(user, scope, relBody(), client)),
    ).toBe('bec_limit_reached');
    expect(
      await codeOf(
        setup().relationships.create(user, scope, relBody({ expiresAt: inDays(400) }), client),
      ),
    ).toBe('bad_request');
    expect(
      await codeOf(
        setup().relationships.create(user, scope, relBody({ expiresAt: inDays(-1) }), client),
      ),
    ).toBe('bad_request');
    expect(
      await codeOf(
        setup().relationships.create(
          user,
          scope,
          relBody({ senderValue: 'mail.partner.example' }),
          client,
        ),
      ),
    ).toBe('bad_request');
    expect(() =>
      BecTrustedRelationshipCreateSchema.parse({ ...relBody(), expiresAt: undefined }),
    ).toThrow();
  });

  it('updates reason/expiry with CAS; expired entries are flagged; 404 for unknown ids', async () => {
    const s = setup();
    const view = await s.relationships.update(
      user,
      scope,
      REL_ID,
      { version: 1, reason: 'Renewed' },
      client,
    );
    expect(view).toMatchObject({ version: 2, reason: 'Renewed' });
    expect(
      await codeOf(setup().relationships.update(user, scope, REL_ID, { version: 5 }, client)),
    ).toBe('version_conflict');
    expect(
      await codeOf(
        setup({ currentRel: null }).relationships.remove(user, scope, REL_ID, undefined, client),
      ),
    ).toBe('bec_trusted_relationship_not_found');
    const expired = setup({ currentRel: relationship({ expiresAt: new Date(Date.now() - 1000) }) });
    await expired.relationships.remove(user, scope, REL_ID, 1, client);
    expect(expired.repository.deleteRelationship).toHaveBeenCalledWith(expired.tx, scope, 31n);
    expect(BecTrustedRelationshipViewSchema.parse(BEC_EXAMPLES.trustedRelationship)).toBeTruthy();
  });
});
