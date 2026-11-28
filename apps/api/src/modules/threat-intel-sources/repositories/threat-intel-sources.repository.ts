import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import type {
  Prisma,
  ThreatIntelSourceFormat,
  ThreatIntelSyncStatus,
} from '@email-gateway/database';
import { InconsistentReadError } from '../../../http/listing/echo-check';

type Client = Prisma.TransactionClient;

/**
 * Every column of `threat_intel_sources` the api reads — never `credential_ciphertext` (TI11:
 * the api encrypts and never decrypts; `credential_set_at` tells whether one is stored).
 */
export const sourceSelect = {
  id: true,
  publicId: true,
  sourceKey: true,
  displayName: true,
  description: true,
  format: true,
  url: true,
  config: true,
  authKind: true,
  authHeaderName: true,
  credentialKeyId: true,
  credentialVersion: true,
  credentialSetAt: true,
  trust: true,
  defaultConfidence: true,
  defaultSeverity: true,
  defaultCategory: true,
  defaultTtlDays: true,
  removalMode: true,
  scheduleMinutes: true,
  enabled: true,
  status: true,
  rspamdExport: true,
  licenceName: true,
  licenceUrl: true,
  termsNote: true,
  licenceConfirmedAt: true,
  licenceTermsSha256: true,
  licenceConfirmedBy: { select: { publicId: true } },
  nextRunAt: true,
  syncRequestedAt: true,
  lastRunId: true,
  lastSuccessAt: true,
  lastFailureAt: true,
  consecutiveFailures: true,
  lastErrorCode: true,
  activeIndicatorCount: true,
  version: true,
  createdAt: true,
  updatedAt: true,
} satisfies Prisma.ThreatIntelSourceSelect;

export type SourceRow = Prisma.ThreatIntelSourceGetPayload<{ select: typeof sourceSelect }>;

export const syncRunSelect = {
  id: true,
  sourceId: true,
  trigger: true,
  status: true,
  startedAt: true,
  finishedAt: true,
  durationMs: true,
  httpStatus: true,
  bytesDownloaded: true,
  pages: true,
  entriesTotal: true,
  entriesAccepted: true,
  entriesRejected: true,
  inserted: true,
  updated: true,
  unchanged: true,
  reactivated: true,
  removed: true,
  rejectedByReason: true,
  errorCode: true,
  warnings: true,
  createdAt: true,
  requestedBy: { select: { publicId: true } },
  source: { select: { publicId: true } },
} satisfies Prisma.ThreatIntelSyncRunSelect;

export type SyncRunRow = Prisma.ThreatIntelSyncRunGetPayload<{ select: typeof syncRunSelect }>;

/** A new source; the service generates `publicId` (the credential's AAD needs it first). */
export type SourceCreate = Omit<
  Prisma.ThreatIntelSourceUncheckedCreateInput,
  'id' | 'createdAt' | 'updatedAt'
> & { publicId: string };
export type SourceUpdate = Prisma.ThreatIntelSourceUncheckedUpdateInput;

/** The largest BigInt Prisma binds (signed 64-bit). */
const PRISMA_MAX_BIGINT = 9_223_372_036_854_775_807n;

/**
 * `threat_intel_sources` and `threat_intel_sync_runs` (step ATP-1 §3.1): platform tables (no
 * `organization_id`), reached only by platform users with `platform:threat_intel_manage`. Lists
 * and details read the replica (writer fallback above the lag threshold); every change locks the
 * source row on the writer transaction the service passes, and every writer read is echo-checked.
 */
@Injectable()
export class ThreatIntelSourcesRepository {
  constructor(private readonly reader: PrismaReadService) {}

  /** Newest first (id descending), below `beforeId`. */
  list(page: {
    take: number;
    beforeId?: bigint;
    enabled?: boolean;
    formats?: readonly ThreatIntelSourceFormat[];
  }): Promise<SourceRow[]> {
    return this.reader.client.threatIntelSource.findMany({
      where: {
        ...(page.beforeId !== undefined && { id: { lt: page.beforeId } }),
        ...(page.enabled !== undefined && { enabled: page.enabled }),
        ...(page.formats !== undefined && { format: { in: [...page.formats] } }),
      },
      select: sourceSelect,
      orderBy: { id: 'desc' },
      take: page.take,
    });
  }

  /** One source by public id (replica). */
  byPublicId(publicId: string): Promise<SourceRow | null> {
    return this.reader.client.threatIntelSource.findUnique({
      where: { publicId },
      select: sourceSelect,
    });
  }

  /** The summaries of the last runs of a page of sources (replica). */
  async runsByIds(ids: readonly bigint[]): Promise<Map<bigint, SyncRunRow>> {
    if (ids.length === 0) return new Map();
    const rows = await this.reader.client.threatIntelSyncRun.findMany({
      where: { id: { in: [...ids] } },
      select: syncRunSelect,
    });
    return new Map(rows.map((r) => [r.id, r]));
  }

  /** The source locked on the writer (`SELECT … FOR UPDATE`), echo-checked; null if absent. */
  async lockByPublicId(tx: Client, publicId: string): Promise<SourceRow | null> {
    await tx.$queryRaw`SELECT id FROM threat_intel_sources WHERE public_id = ${publicId} FOR UPDATE`;
    const row = await tx.threatIntelSource.findUnique({
      where: { publicId },
      select: sourceSelect,
    });
    if (row !== null && row.publicId !== publicId) {
      throw new InconsistentReadError('threat_intel_sources');
    }
    return row;
  }

  /** Whether the source key is taken (writer). */
  async keyTaken(tx: Client, sourceKey: string): Promise<boolean> {
    const row = await tx.threatIntelSource.findUnique({
      where: { sourceKey },
      select: { sourceKey: true },
    });
    return row !== null;
  }

  create(tx: Client, data: SourceCreate): Promise<SourceRow> {
    return tx.threatIntelSource.create({ data, select: sourceSelect });
  }

  /** Updates by id and increments `version` (every change is a new version). */
  update(tx: Client, id: bigint, data: SourceUpdate): Promise<SourceRow> {
    return tx.threatIntelSource.update({
      where: { id },
      data: { ...data, version: { increment: 1 } },
      select: sourceSelect,
    });
  }

  /**
   * Re-lists (`listed_at = now`) the source's rows that can now reach the `malicious` gate (TI14:
   * "whenever … its gate result rises"), so the API-mode clawback sweep checks them again: rows
   * of the sweep's SQL pre-filter (`status = 'active'`, severity high/critical, not expired,
   * indicators of the swept types) with `confidence ≥ minConfidence`. The sweep re-evaluates the
   * gate and the organization floor; its signal key keeps an already swept row idempotent. Runs
   * in the caller's transaction (atomic with the trust change or the enable), on the
   * `(source_id, …)` indexes.
   */
  async relistGatedRows(
    tx: Client,
    sourceId: bigint,
    now: Date,
    minConfidence: number,
  ): Promise<{ indicators: number; signatures: number }> {
    const indicators = await tx.$executeRaw`
      UPDATE threat_indicators
         SET listed_at = ${now}
       WHERE source_id = ${sourceId}
         AND organization_id IS NULL
         AND status = 'active'
         AND severity IN ('high', 'critical')
         AND indicator_type IN ('url', 'domain', 'file_sha256', 'email')
         AND confidence >= ${minConfidence}
         AND (expires_at IS NULL OR expires_at > ${now})
         AND listed_at < ${now}`;
    const signatures = await tx.$executeRaw`
      UPDATE malware_signatures
         SET listed_at = ${now}
       WHERE source_id = ${sourceId}
         AND status = 'active'
         AND severity IN ('high', 'critical')
         AND confidence >= ${minConfidence}
         AND (expires_at IS NULL OR expires_at > ${now})
         AND listed_at < ${now}`;
    return { indicators, signatures };
  }

  /** "Sync now" (operational state, not configuration: `version` stays). */
  setSyncRequested(tx: Client, id: bigint, now: Date): Promise<SourceRow> {
    return tx.threatIntelSource.update({
      where: { id },
      data: { syncRequestedAt: now },
      select: sourceSelect,
    });
  }

  /** The source's runs, newest first (replica). */
  runs(page: {
    sourceId: bigint;
    take: number;
    beforeId?: bigint;
    statuses?: readonly ThreatIntelSyncStatus[];
  }): Promise<SyncRunRow[]> {
    return this.reader.client.threatIntelSyncRun.findMany({
      where: {
        sourceId: page.sourceId,
        ...(page.beforeId !== undefined && { id: { lt: page.beforeId } }),
        ...(page.statuses !== undefined && { status: { in: [...page.statuses] } }),
      },
      select: syncRunSelect,
      orderBy: { id: 'desc' },
      take: page.take,
    });
  }

  /** One run by id (replica); an id above the signed range Prisma binds is absent. */
  async run(id: bigint): Promise<SyncRunRow | null> {
    if (id > PRISMA_MAX_BIGINT) return null;
    return this.reader.client.threatIntelSyncRun.findUnique({
      where: { id },
      select: syncRunSelect,
    });
  }

  /** Platform intelligence freshness for tenants (no names): enabled sources, latest success. */
  async freshness(): Promise<{ enabledSources: number; latestSuccessAt: Date | null }> {
    const result = await this.reader.client.threatIntelSource.aggregate({
      where: { enabled: true, status: 'active' },
      _count: { _all: true },
      _max: { lastSuccessAt: true },
    });
    return { enabledSources: result._count._all, latestSuccessAt: result._max.lastSuccessAt };
  }
}
