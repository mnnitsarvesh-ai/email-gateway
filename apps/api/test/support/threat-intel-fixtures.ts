/**
 * In-memory stand-ins of the step ATP-1 threat-intelligence repositories for the e2e suites
 * (`threat-intel-platform.e2e.test.ts`, `threat-intel-tenant.e2e.test.ts`): sources and sync runs,
 * the cross-source search, the platform catalog rows the suppression routes touch and the tenant
 * indicators — each honouring the scope rules of the real repository (tenant rows by
 * `organization_id`; platform rows only on platform routes). Plus the shared stubbed app with the
 * in-memory idempotency store, an audit recorder and a generation-bump counter. Nothing here is
 * used by production code.
 */
import { randomUUID } from 'node:crypto';
import type { TestingModuleBuilder } from '@nestjs/testing';
import { AuditService } from '../../src/audit/audit.service';
import type { Principal } from '../../src/auth-contracts/principal';
import type { TenantScope } from '../../src/auth-contracts/tenant-scope';
import type { ThreatHashRow } from '../../src/modules/scans/repositories/threat-hashes.repository';
import { ThreatHashesRepository } from '../../src/modules/scans/repositories/threat-hashes.repository';
import {
  type ThreatIndicatorRow,
  ThreatIndicatorsRepository,
} from '../../src/modules/scans/repositories/threat-indicators.repository';
import { ThreatIntelSearchRepository } from '../../src/modules/threat-intel-sources/repositories/threat-intel-search.repository';
import {
  type SourceRow,
  type SyncRunRow,
  ThreatIntelSourcesRepository,
} from '../../src/modules/threat-intel-sources/repositories/threat-intel-sources.repository';
import {
  type TenantIndicatorRow,
  ThreatIntelIndicatorsRepository,
} from '../../src/modules/threat-intelligence/indicators/threat-intel-indicators.repository';
import { IntelGenerationWriter } from '../../src/modules/threat-intelligence/shared/intel-gate.service';
import { createStubbedApiApp, InMemoryIdempotencyStore, type StubbedApiApp } from './api-test-app';

export interface AuditEntryRecord {
  organizationId: bigint | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  metadata?: Record<string, unknown>;
}

const clone = <T>(value: T): T => ({ ...value });

/** A repository stand-in: method name → implementation (the shapes follow the real class). */
type Double = Record<string, (...args: never[]) => unknown>;

/** `threat_intel_sources` + `threat_intel_sync_runs` in memory. */
export class InMemorySources {
  readonly rows: SourceRow[] = [];
  readonly runs: SyncRunRow[] = [];
  private nextId = 1n;

  add(overrides: Partial<SourceRow> = {}): SourceRow {
    const now = new Date();
    const row: SourceRow = {
      id: this.nextId++,
      publicId: randomUUID(),
      sourceKey: `src-${this.nextId}`,
      displayName: 'Fixture source',
      description: null,
      format: 'plain_list',
      url: 'https://feeds.example.test/list.txt',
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
      licenceName: null,
      licenceUrl: null,
      termsNote: null,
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
      createdAt: now,
      updatedAt: now,
      ...overrides,
    };
    this.rows.push(row);
    return row;
  }

  /** The stored row incl. what the api never returns (the test reads the ciphertext here). */
  readonly ciphertexts = new Map<bigint, string | null>();

  readonly double: Double = {
    list: (page: { take: number; beforeId?: bigint; enabled?: boolean; formats?: string[] }) =>
      Promise.resolve(
        this.rows
          .filter((r) => page.beforeId === undefined || r.id < page.beforeId)
          .filter((r) => page.enabled === undefined || r.enabled === page.enabled)
          .filter((r) => page.formats === undefined || page.formats.includes(r.format))
          .sort((a, b) => Number(b.id - a.id))
          .slice(0, page.take)
          .map(clone),
      ),
    byPublicId: (publicId: string) =>
      Promise.resolve(this.rows.find((r) => r.publicId === publicId) ?? null),
    runsByIds: (ids: bigint[]) =>
      Promise.resolve(new Map(this.runs.filter((r) => ids.includes(r.id)).map((r) => [r.id, r]))),
    lockByPublicId: (_tx: unknown, publicId: string) =>
      Promise.resolve(this.rows.find((r) => r.publicId === publicId) ?? null),
    keyTaken: (_tx: unknown, key: string) =>
      Promise.resolve(this.rows.some((r) => r.sourceKey === key)),
    create: (_tx: unknown, data: Record<string, unknown>) => {
      const { credentialCiphertext, ...rest } = data;
      const row = this.add({ ...(rest as Partial<SourceRow>), version: 1 });
      this.ciphertexts.set(row.id, (credentialCiphertext as string | null) ?? null);
      return Promise.resolve(clone(row));
    },
    update: (_tx: unknown, id: bigint, data: Record<string, unknown>) => {
      const row = this.rows.find((r) => r.id === id)!;
      const { credentialCiphertext, ...rest } = data;
      if (credentialCiphertext !== undefined) {
        this.ciphertexts.set(id, credentialCiphertext as string | null);
      }
      Object.assign(row, rest, { version: row.version + 1, updatedAt: new Date() });
      return Promise.resolve(clone(row));
    },
    setSyncRequested: (_tx: unknown, id: bigint, now: Date) => {
      const row = this.rows.find((r) => r.id === id)!;
      row.syncRequestedAt = now;
      return Promise.resolve(clone(row));
    },
    runs: (page: { sourceId: bigint; take: number; beforeId?: bigint; statuses?: string[] }) =>
      Promise.resolve(
        this.runs
          .filter((r) => r.sourceId === page.sourceId)
          .filter((r) => page.beforeId === undefined || r.id < page.beforeId)
          .filter((r) => page.statuses === undefined || page.statuses.includes(r.status))
          .sort((a, b) => Number(b.id - a.id))
          .slice(0, page.take),
      ),
    run: (id: bigint) => Promise.resolve(this.runs.find((r) => r.id === id) ?? null),
    freshness: () =>
      Promise.resolve({
        enabledSources: this.rows.filter((r) => r.enabled && r.status === 'active').length,
        latestSuccessAt: null,
      }),
  };

  addRun(source: SourceRow, id: bigint, status: SyncRunRow['status'] = 'succeeded'): SyncRunRow {
    const run: SyncRunRow = {
      id,
      sourceId: source.id,
      trigger: 'manual',
      status,
      startedAt: new Date('2026-11-28T09:00:00.000Z'),
      finishedAt: new Date('2026-11-28T09:00:05.000Z'),
      durationMs: 5000,
      httpStatus: 200,
      bytesDownloaded: 1024n,
      pages: 1,
      entriesTotal: 10,
      entriesAccepted: 9,
      entriesRejected: 1,
      inserted: 9,
      updated: 0,
      unchanged: 0,
      reactivated: 0,
      removed: 0,
      rejectedByReason: { public_suffix: 1 },
      errorCode: null,
      warnings: [],
      createdAt: new Date('2026-11-28T09:00:00.000Z'),
      requestedBy: null,
      source: { publicId: source.publicId },
    };
    this.runs.push(run);
    return run;
  }
}

/** Platform catalog rows the suppression routes lock and change. */
export class InMemoryCatalog {
  readonly indicators: ThreatIndicatorRow[] = [];
  readonly hashes: ThreatHashRow[] = [];

  readonly indicatorDouble: Double = {
    findPlatformForUpdate: (_tx: unknown, id: bigint) =>
      Promise.resolve(
        this.indicators.find((r) => r.id === id && r.organizationId === null) ?? null,
      ),
    setStatus: (
      _tx: unknown,
      id: bigint,
      change: { status: 'active' | 'suppressed'; reason?: string },
    ) => {
      const row = this.indicators.find((r) => r.id === id)!;
      row.status = change.status;
      row.suppressionReason = change.status === 'suppressed' ? (change.reason ?? null) : null;
      return Promise.resolve(clone(row));
    },
  };

  readonly hashDouble: Double = {
    findSourceForUpdate: (_tx: unknown, sha256: string, source: string) =>
      Promise.resolve(this.hashes.find((r) => r.sha256 === sha256 && r.source === source) ?? null),
    setStatus: (_tx: unknown, id: bigint, change: { status: 'active' | 'suppressed' }) => {
      const row = this.hashes.find((r) => r.id === id)!;
      row.status = change.status;
      return Promise.resolve(clone(row));
    },
  };
}

/** Tenant indicators in memory, scoped by organization like the real repository. */
export class InMemoryTenantIndicators {
  readonly rows: TenantIndicatorRow[] = [];
  private nextId = 100n;

  readonly double: Double = {
    list: (scope: TenantScope, page: { take: number; beforeId?: bigint; types?: string[] }) =>
      Promise.resolve(
        this.rows
          .filter((r) => r.organizationId === scope.organizationId)
          .filter((r) => page.beforeId === undefined || r.id < page.beforeId)
          .filter((r) => page.types === undefined || page.types.includes(r.indicatorType))
          .sort((a, b) => Number(b.id - a.id))
          .slice(0, page.take),
      ),
    byId: (scope: TenantScope, id: bigint) =>
      Promise.resolve(
        this.rows.find((r) => r.id === id && r.organizationId === scope.organizationId) ?? null,
      ),
    lockById: (_tx: unknown, scope: TenantScope, id: bigint) =>
      Promise.resolve(
        this.rows.find((r) => r.id === id && r.organizationId === scope.organizationId) ?? null,
      ),
    findByValue: (_tx: unknown, scope: TenantScope, type: string, valueSha256: string) => {
      const row = this.rows.find(
        (r) =>
          r.organizationId === scope.organizationId &&
          r.indicatorType === type &&
          r.valueSha256 === valueSha256,
      );
      return Promise.resolve(row ? { id: row.id } : null);
    },
    count: (_tx: unknown, scope: TenantScope) =>
      Promise.resolve(this.rows.filter((r) => r.organizationId === scope.organizationId).length),
    create: (_tx: unknown, scope: TenantScope, input: Record<string, unknown>) => {
      const row = this.insert(scope.organizationId, input);
      return Promise.resolve(clone(row));
    },
    update: (_tx: unknown, row: TenantIndicatorRow, data: Record<string, unknown>, now: Date) => {
      const stored = this.rows.find((r) => r.id === row.id)!;
      Object.assign(stored, data, {
        updatedAt: new Date(Math.max(now.getTime(), stored.updatedAt.getTime() + 1)),
      });
      return Promise.resolve(clone(stored));
    },
    remove: (_tx: unknown, id: bigint) => {
      const index = this.rows.findIndex((r) => r.id === id);
      if (index >= 0) this.rows.splice(index, 1);
      return Promise.resolve();
    },
    summary: (scope: TenantScope) => {
      const own = this.rows.filter((r) => r.organizationId === scope.organizationId);
      const count = (pick: (r: TenantIndicatorRow) => string) => {
        const map = new Map<string, number>();
        for (const r of own) map.set(pick(r), (map.get(pick(r)) ?? 0) + 1);
        return [...map];
      };
      return Promise.resolve({
        byType: count((r) => r.indicatorType).map(([type, n]) => ({ type, count: n })),
        byStatus: count((r) => r.status).map(([status, n]) => ({ status, count: n })),
        expired: 0,
      });
    },
  };

  insert(organizationId: bigint, input: Record<string, unknown>): TenantIndicatorRow {
    const now = (input.now as Date | undefined) ?? new Date();
    const row: TenantIndicatorRow = {
      id: this.nextId++,
      organizationId,
      indicatorType: (input.type as TenantIndicatorRow['indicatorType']) ?? 'domain',
      value: typeof input.value === 'string' ? input.value : 'fixture.example',
      valueSha256: typeof input.valueSha256 === 'string' ? input.valueSha256 : 'x',
      source: 'tenant',
      severity: (input.severity as TenantIndicatorRow['severity']) ?? 'high',
      confidence: Number(input.confidence ?? 100),
      category: (input.category as TenantIndicatorRow['category']) ?? null,
      reason: (input.reason as string | null) ?? null,
      tags: (input.tags as string[] | undefined) ?? null,
      status: 'active',
      expiresAt: (input.expiresAt as Date | null) ?? null,
      hitCount: 0,
      lastHitAt: null,
      createdAt: now,
      updatedAt: now,
      addedBy: null,
    };
    this.rows.push(row);
    return row;
  }
}

export interface ThreatIntelApp extends StubbedApiApp {
  sources: InMemorySources;
  catalog: InMemoryCatalog;
  tenant: InMemoryTenantIndicators;
  store: InMemoryIdempotencyStore;
  audits: AuditEntryRecord[];
  bumps: { platform: number; organizations: bigint[] };
  searchRows: { indicators: unknown[]; hashes: unknown[] };
}

/** The stubbed api with every threat-intelligence repository in memory. */
export async function createThreatIntelApp(
  env: Record<string, string> = {},
): Promise<ThreatIntelApp> {
  const sources = new InMemorySources();
  const catalog = new InMemoryCatalog();
  const tenant = new InMemoryTenantIndicators();
  const store = new InMemoryIdempotencyStore();
  const audits: AuditEntryRecord[] = [];
  const bumps = { platform: 0, organizations: [] as bigint[] };
  const searchRows = { indicators: [] as unknown[], hashes: [] as unknown[] };
  const app = await createStubbedApiApp(env, {
    override: (builder: TestingModuleBuilder) =>
      store
        .override(builder)
        .overrideProvider(AuditService)
        .useValue({
          record: (entry: AuditEntryRecord) => {
            audits.push(entry);
            return Promise.resolve();
          },
          actorFrom: (principal: Principal) =>
            principal.kind === 'user'
              ? { type: 'user', id: principal.userPublicId }
              : { type: 'api_key', id: principal.apiKeyPublicId },
        })
        .overrideProvider(IntelGenerationWriter)
        .useValue({
          bumpPlatform: () => {
            bumps.platform += 1;
            return Promise.resolve();
          },
          bumpOrganization: (_tx: unknown, organizationId: bigint) => {
            bumps.organizations.push(organizationId);
            return Promise.resolve();
          },
        })
        .overrideProvider(ThreatIntelSourcesRepository)
        .useValue(sources.double)
        .overrideProvider(ThreatIntelSearchRepository)
        .useValue({
          indicators: () => Promise.resolve(searchRows.indicators),
          hashes: () => Promise.resolve(searchRows.hashes),
        })
        .overrideProvider(ThreatIndicatorsRepository)
        .useValue(catalog.indicatorDouble)
        .overrideProvider(ThreatHashesRepository)
        .useValue(catalog.hashDouble)
        .overrideProvider(ThreatIntelIndicatorsRepository)
        .useValue(tenant.double),
  });
  return { ...app, sources, catalog, tenant, store, audits, bumps, searchRows };
}

/** A fresh Idempotency-Key header. */
export const key = (value: string = `e2e-${randomUUID()}`): Record<string, string> => ({
  'Idempotency-Key': value,
});

export const jsonOf = (value: unknown): string =>
  JSON.stringify(value, (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v));
