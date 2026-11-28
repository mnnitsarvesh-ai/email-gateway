import { Prisma } from '@email-gateway/database';
import {
  feedSourceName,
  type ThreatCategory,
  type TiAuthKind,
  type TiIndicatorStatus,
  type TiRemovalMode,
  type TiSeverity,
  type TiSourceFormat,
  type TiTrustTier,
} from '@email-gateway/security-contracts';
import {
  bumpGeneration,
  planIntelDiff,
  PLATFORM_SCOPE_KEY,
  tiSyncCursorSchema,
  type ExistingIntelRow,
  type NormalizedIndicator,
  type TiSyncCursor,
} from '@email-gateway/threat-intel';
import { sha256Hex } from '@email-gateway/url-security';
import { InconsistentReadError } from '../shared/errors';
import type {
  DueSource,
  MissingIds,
  RunRecord,
  SourceHealthRow,
  SourceRow,
  SourceRunUpdate,
  SourceState,
  StartRunInput,
  SyncRepository,
  WriteContext,
  WriteCounts,
} from './types';

/**
 * The SQL of the intel-worker on its own account (`gateway_intel`: SELECT/INSERT/UPDATE/DELETE on
 * `threat_indicators`, `malware_signatures`, `threat_intel_sync_runs`, `threat_intel_generations`;
 * SELECT/UPDATE/DELETE on `threat_intel_sources`; nothing else). Raw parameterized statements
 * through Prisma (`$queryRaw` / `$executeRaw`, `Prisma.sql`), like `@email-gateway/threat-intel`.
 * Every select by key is echo-checked (`InconsistentReadError` on a row outside the request).
 * Writes are keyed by the unique keys (`(org_scope, source, indicator_type, value_sha256)`,
 * `(sha256, source)`), so a replayed batch converges (TI-I6).
 */

/** A Prisma client or interactive transaction (raw SQL only). */
export interface IntelSql {
  $queryRaw<T = unknown>(query: Prisma.Sql): PromiseLike<T>;
  $executeRaw(query: Prisma.Sql): PromiseLike<number>;
}

/** The Prisma client (transactions included). */
export interface IntelPrisma extends IntelSql {
  $transaction<T>(
    fn: (tx: IntelSql) => Promise<T>,
    options?: { timeout?: number; maxWait?: number },
  ): Promise<T>;
}

/** Interactive transaction timeout: one batch of ≤ 1 000 rows (generous for a loaded writer). */
export const TX_TIMEOUT_MS = 120_000;

const toBool = (v: unknown): boolean => v === true || v === 1 || v === 1n || v === '1';
const toNum = (v: unknown): number => (typeof v === 'bigint' ? Number(v) : Number(v ?? 0));
const toDate = (v: unknown): Date | null =>
  v instanceof Date ? v : typeof v === 'string' || typeof v === 'number' ? new Date(v) : null;
const json = (v: unknown): unknown => {
  if (typeof v !== 'string') return v ?? null;
  try {
    return JSON.parse(v) as unknown;
  } catch {
    return null;
  }
};
const tagsOf = (v: unknown): string[] | null => {
  const parsed = json(v);
  return Array.isArray(parsed) ? parsed.filter((t): t is string => typeof t === 'string') : null;
};
const jsonParam = (v: unknown): Prisma.Sql =>
  v === null || v === undefined ? Prisma.sql`NULL` : Prisma.sql`CAST(${JSON.stringify(v)} AS JSON)`;

interface RawSource {
  id: bigint;
  public_id: string;
  source_key: string;
  format: TiSourceFormat;
  url: string;
  config: unknown;
  auth_kind: TiAuthKind;
  auth_header_name: string | null;
  credential_ciphertext: string | null;
  credential_version: number | bigint;
  trust: TiTrustTier;
  default_confidence: number | bigint;
  default_severity: TiSeverity;
  default_category: ThreatCategory | null;
  default_ttl_days: number | bigint | null;
  removal_mode: TiRemovalMode;
  schedule_minutes: number | bigint;
  enabled: unknown;
  status: 'active' | 'deleting';
  sync_cursor: unknown;
  sync_requested_at: Date | null;
  consecutive_failures: number | bigint;
}

interface RawIndicator {
  id: bigint;
  organization_id: bigint | null;
  source: string;
  indicator_type: string;
  value_sha256: string;
  severity: TiSeverity;
  confidence: number | bigint;
  category: ThreatCategory | null;
  expires_at: Date | null;
  tags: unknown;
  external_id: string | null;
  status: TiIndicatorStatus;
}

interface RawHash {
  id: bigint;
  sha256: string;
  source: string;
  severity: TiSeverity;
  confidence: number | bigint;
  expires_at: Date | null;
  tags: unknown;
  external_id: string | null;
  status: TiIndicatorStatus;
}

/** A stored cursor (a malformed one is dropped: the next run starts from scratch). */
function cursorOf(value: unknown): TiSyncCursor | null {
  const parsed = tiSyncCursorSchema.safeParse(json(value));
  return parsed.success ? parsed.data : null;
}

export class SqlSyncRepository implements SyncRepository<IntelSql> {
  constructor(private readonly prisma: IntelPrisma) {}

  transaction<T>(fn: (tx: IntelSql) => Promise<T>): Promise<T> {
    return this.prisma.$transaction(fn, { timeout: TX_TIMEOUT_MS, maxWait: 30_000 });
  }

  async loadSource(id: bigint): Promise<SourceRow | null> {
    const rows = await this.prisma.$queryRaw<RawSource[]>(Prisma.sql`
      SELECT id, public_id, source_key, format, url, config, auth_kind, auth_header_name,
             credential_ciphertext, credential_version, trust, default_confidence,
             default_severity, default_category, default_ttl_days, removal_mode,
             schedule_minutes, enabled, status, sync_cursor, sync_requested_at,
             consecutive_failures
        FROM threat_intel_sources WHERE id = ${id}`);
    const row = rows[0];
    if (!row) return null;
    if (BigInt(row.id) !== id || rows.length !== 1)
      throw new InconsistentReadError('threat_intel_sources');
    return {
      id: BigInt(row.id),
      publicId: row.public_id,
      key: row.source_key,
      format: row.format,
      url: row.url,
      config: json(row.config),
      authKind: row.auth_kind,
      authHeaderName: row.auth_header_name,
      credentialCiphertext: row.credential_ciphertext,
      credentialVersion: toNum(row.credential_version),
      trust: row.trust,
      defaultConfidence: toNum(row.default_confidence),
      defaultSeverity: row.default_severity,
      defaultCategory: row.default_category,
      defaultTtlDays: row.default_ttl_days === null ? null : toNum(row.default_ttl_days),
      removalMode: row.removal_mode,
      scheduleMinutes: toNum(row.schedule_minutes),
      enabled: toBool(row.enabled),
      status: row.status,
      syncCursor: cursorOf(row.sync_cursor),
      syncRequestedAt: toDate(row.sync_requested_at),
      consecutiveFailures: toNum(row.consecutive_failures),
    };
  }

  async sourceState(id: bigint): Promise<SourceState | null> {
    const rows = await this.prisma.$queryRaw<
      { id: bigint; enabled: unknown; status: 'active' | 'deleting' }[]
    >(Prisma.sql`SELECT id, enabled, status FROM threat_intel_sources WHERE id = ${id}`);
    const row = rows[0];
    if (!row) return null;
    if (BigInt(row.id) !== id) throw new InconsistentReadError('threat_intel_sources');
    return { enabled: toBool(row.enabled), status: row.status };
  }

  async recoverStaleRuns(sourceId: bigint | null, startedBefore: Date, now: Date): Promise<number> {
    const filter = sourceId === null ? Prisma.empty : Prisma.sql`AND source_id = ${sourceId}`;
    return this.prisma.$executeRaw(Prisma.sql`
      UPDATE threat_intel_sync_runs
         SET status = 'failed', error_code = 'worker_lost', finished_at = ${now},
             duration_ms = LEAST(GREATEST(TIMESTAMPDIFF(MICROSECOND, started_at, ${now}) DIV 1000, 0), 4294967295)
       WHERE status = 'running' AND started_at < ${startedBefore} ${filter}`);
  }

  async startRun(input: StartRunInput): Promise<bigint> {
    return this.transaction(async (tx) => {
      await tx.$executeRaw(Prisma.sql`
        INSERT INTO threat_intel_sync_runs (source_id, \`trigger\`, status, started_at, created_at)
        VALUES (${input.sourceId}, ${input.trigger}, 'running', ${input.startedAt}, ${input.startedAt})`);
      const [row] = await tx.$queryRaw<{ id: bigint }[]>(Prisma.sql`SELECT LAST_INSERT_ID() AS id`);
      if (!row) throw new InconsistentReadError('threat_intel_sync_runs');
      if (input.clearRequestedAt !== null) {
        // Cleared only when it still holds the observed value (a newer request stays pending).
        await tx.$executeRaw(Prisma.sql`
          UPDATE threat_intel_sources SET sync_requested_at = NULL
           WHERE id = ${input.sourceId} AND sync_requested_at = ${input.clearRequestedAt}`);
      }
      return BigInt(row.id);
    });
  }

  async writeEntries(
    tx: IntelSql,
    source: SourceRow,
    table: NormalizedIndicator['table'],
    entries: readonly NormalizedIndicator[],
    ctx: WriteContext,
  ): Promise<WriteCounts> {
    if (entries.length === 0) return { inserted: 0, updated: 0, unchanged: 0, reactivated: 0 };
    return table === 'malware_signatures'
      ? this.writeHashes(tx, source, entries, ctx)
      : this.writeIndicators(tx, source, entries, ctx);
  }

  private async writeIndicators(
    tx: IntelSql,
    source: SourceRow,
    entries: readonly NormalizedIndicator[],
    ctx: WriteContext,
  ): Promise<WriteCounts> {
    const name = feedSourceName(source.key);
    const hashes = [...new Set(entries.map((e) => e.valueSha256))];
    const requested = new Set(hashes);
    const rows = await tx.$queryRaw<RawIndicator[]>(Prisma.sql`
      SELECT id, organization_id, source, indicator_type, value_sha256, severity, confidence,
             category, expires_at, tags, external_id, status
        FROM threat_indicators
       WHERE org_scope = 0 AND source = ${name} AND value_sha256 IN (${Prisma.join(hashes)})`);
    const existing: ExistingIntelRow[] = rows.map((row) => {
      if (row.organization_id !== null || row.source !== name || !requested.has(row.value_sha256)) {
        throw new InconsistentReadError('threat_indicators');
      }
      return {
        id: BigInt(row.id),
        indicatorType: row.indicator_type,
        valueSha256: row.value_sha256,
        severity: row.severity,
        confidence: toNum(row.confidence),
        category: row.category,
        expiresAt: toDate(row.expires_at),
        tags: tagsOf(row.tags),
        externalId: row.external_id,
        status: row.status,
      };
    });
    const plan = planIntelDiff({
      entries,
      existing,
      trust: source.trust,
      thresholds: ctx.thresholds,
      now: ctx.now,
    });
    if (plan.inserts.length > 0) {
      const values = plan.inserts.map(
        (
          e,
        ) => Prisma.sql`(NULL, ${e.indicatorType}, ${e.value}, ${e.valueSha256}, ${name}, ${source.id},
          ${e.severity}, ${e.confidence}, ${e.category}, ${e.firstSeenAt ?? ctx.runStart}, ${ctx.runStart},
          ${e.expiresAt}, ${jsonParam(e.tags.length > 0 ? e.tags : null)}, ${e.externalId}, ${ctx.now}, ${ctx.now}, ${ctx.now})`,
      );
      // Two leaders after a lost lock may insert the same rows: the duplicate converges.
      await tx.$executeRaw(Prisma.sql`
        INSERT INTO threat_indicators (organization_id, indicator_type, value, value_sha256, source,
               source_id, severity, confidence, category, first_seen_at, last_seen_at, expires_at,
               tags, external_id, listed_at, created_at, updated_at)
        VALUES ${Prisma.join(values)}
        AS new ON DUPLICATE KEY UPDATE
          severity = new.severity, confidence = new.confidence, category = new.category,
          expires_at = new.expires_at, tags = new.tags, external_id = new.external_id,
          source_id = new.source_id,
          last_seen_at = GREATEST(threat_indicators.last_seen_at, new.last_seen_at),
          updated_at = new.updated_at`);
    }
    for (const update of plan.updates) {
      const e = update.indicator;
      await tx.$executeRaw(Prisma.sql`
        UPDATE threat_indicators
           SET severity = ${e.severity}, confidence = ${e.confidence}, category = ${e.category},
               expires_at = ${e.expiresAt}, tags = ${jsonParam(e.tags.length > 0 ? e.tags : null)},
               external_id = ${e.externalId}, source_id = ${source.id},
               last_seen_at = GREATEST(last_seen_at, ${ctx.runStart}),
               listed_at = IF(${update.relist}, ${ctx.now}, listed_at), updated_at = ${ctx.now}
         WHERE id = ${update.id} AND source = ${name} AND org_scope = 0`);
    }
    await this.touch(tx, Prisma.raw('threat_indicators'), plan.unchanged, ctx.runStart);
    return plan.counts;
  }

  private async writeHashes(
    tx: IntelSql,
    source: SourceRow,
    entries: readonly NormalizedIndicator[],
    ctx: WriteContext,
  ): Promise<WriteCounts> {
    const name = feedSourceName(source.key);
    // Hash rows carry no category (malware_signatures has none): never a spurious change.
    const normalized = entries.map((e) => ({ ...e, category: null }));
    const values = [...new Set(normalized.map((e) => e.value))];
    const requested = new Set(values);
    const rows = await tx.$queryRaw<RawHash[]>(Prisma.sql`
      SELECT id, sha256, source, severity, confidence, expires_at, tags, external_id, status
        FROM malware_signatures
       WHERE source = ${name} AND sha256 IN (${Prisma.join(values)})`);
    const existing: ExistingIntelRow[] = rows.map((row) => {
      if (row.source !== name || !requested.has(row.sha256)) {
        throw new InconsistentReadError('malware_signatures');
      }
      return {
        id: BigInt(row.id),
        indicatorType: 'file_sha256',
        valueSha256: sha256Hex(row.sha256),
        severity: row.severity,
        confidence: toNum(row.confidence),
        category: null,
        expiresAt: toDate(row.expires_at),
        tags: tagsOf(row.tags),
        externalId: row.external_id,
        status: row.status,
      };
    });
    const plan = planIntelDiff({
      entries: normalized,
      existing,
      trust: source.trust,
      thresholds: ctx.thresholds,
      now: ctx.now,
    });
    if (plan.inserts.length > 0) {
      const insertValues = plan.inserts.map(
        (e) => Prisma.sql`(${e.value}, ${e.severity}, ${name}, ${source.id}, ${e.confidence},
          ${e.firstSeenAt ?? ctx.runStart}, ${ctx.runStart}, ${e.expiresAt},
          ${jsonParam(e.tags.length > 0 ? e.tags : null)}, ${e.externalId}, ${ctx.now}, ${ctx.now}, ${ctx.now})`,
      );
      await tx.$executeRaw(Prisma.sql`
        INSERT INTO malware_signatures (sha256, severity, source, source_id, confidence,
               first_seen_at, last_seen_at, expires_at, tags, external_id, listed_at, created_at,
               updated_at)
        VALUES ${Prisma.join(insertValues)}
        AS new ON DUPLICATE KEY UPDATE
          severity = new.severity, confidence = new.confidence, expires_at = new.expires_at,
          tags = new.tags, external_id = new.external_id, source_id = new.source_id,
          last_seen_at = GREATEST(malware_signatures.last_seen_at, new.last_seen_at),
          updated_at = new.updated_at`);
    }
    for (const update of plan.updates) {
      const e = update.indicator;
      await tx.$executeRaw(Prisma.sql`
        UPDATE malware_signatures
           SET severity = ${e.severity}, confidence = ${e.confidence}, expires_at = ${e.expiresAt},
               tags = ${jsonParam(e.tags.length > 0 ? e.tags : null)}, external_id = ${e.externalId},
               source_id = ${source.id}, last_seen_at = GREATEST(last_seen_at, ${ctx.runStart}),
               listed_at = IF(${update.relist}, ${ctx.now}, listed_at), updated_at = ${ctx.now}
         WHERE id = ${update.id} AND source = ${name}`);
    }
    await this.touch(tx, Prisma.raw('malware_signatures'), plan.unchanged, ctx.runStart);
    return plan.counts;
  }

  /** `last_seen_at = run start` for rows listed again unchanged (one statement per batch). */
  private async touch(
    tx: IntelSql,
    table: Prisma.Sql,
    ids: readonly bigint[],
    runStart: Date,
  ): Promise<void> {
    if (ids.length === 0) return;
    await tx.$executeRaw(Prisma.sql`
      UPDATE ${table} SET last_seen_at = ${runStart}
       WHERE id IN (${Prisma.join(ids)}) AND last_seen_at < ${runStart}`);
  }

  async countRemoval(
    sourceId: bigint,
    runStart: Date,
    now: Date,
  ): Promise<{ active: number; missing: number }> {
    const count = async (table: Prisma.Sql) => {
      const [row] = await this.prisma.$queryRaw<{ active: unknown; missing: unknown }[]>(Prisma.sql`
        SELECT COUNT(*) AS active, COALESCE(SUM(last_seen_at < ${runStart}), 0) AS missing
          FROM ${table}
         WHERE source_id = ${sourceId} AND (expires_at IS NULL OR expires_at > ${now})`);
      return { active: toNum(row?.active), missing: toNum(row?.missing) };
    };
    const a = await count(Prisma.raw('threat_indicators'));
    const b = await count(Prisma.raw('malware_signatures'));
    return { active: a.active + b.active, missing: a.missing + b.missing };
  }

  async missingIds(
    sourceId: bigint,
    runStart: Date,
    now: Date,
    limit: number,
  ): Promise<MissingIds> {
    const select = (table: Prisma.Sql, n: number) =>
      this.prisma.$queryRaw<{ id: bigint }[]>(Prisma.sql`
        SELECT id FROM ${table}
         WHERE source_id = ${sourceId} AND last_seen_at < ${runStart}
           AND (expires_at IS NULL OR expires_at > ${now})
         ORDER BY id LIMIT ${n}`);
    const indicators = (await select(Prisma.raw('threat_indicators'), limit)).map((r) =>
      BigInt(r.id),
    );
    const rest = limit - indicators.length;
    const hashes =
      rest > 0
        ? (await select(Prisma.raw('malware_signatures'), rest)).map((r) => BigInt(r.id))
        : [];
    return { indicators, hashes };
  }

  async expire(
    tx: IntelSql,
    sourceId: bigint,
    ids: MissingIds,
    runStart: Date,
    now: Date,
  ): Promise<number> {
    let removed = 0;
    const run = async (table: Prisma.Sql, list: readonly bigint[]) => {
      if (list.length === 0) return;
      removed += await tx.$executeRaw(Prisma.sql`
        UPDATE ${table} SET expires_at = ${now}, updated_at = ${now}
         WHERE id IN (${Prisma.join(list)}) AND source_id = ${sourceId}
           AND last_seen_at < ${runStart} AND (expires_at IS NULL OR expires_at > ${now})`);
    };
    await run(Prisma.raw('threat_indicators'), ids.indicators);
    await run(Prisma.raw('malware_signatures'), ids.hashes);
    return removed;
  }

  async activeCount(tx: IntelSql, sourceId: bigint, now: Date): Promise<number> {
    const count = async (table: Prisma.Sql) => {
      const [row] = await tx.$queryRaw<{ n: unknown }[]>(Prisma.sql`
        SELECT COUNT(*) AS n FROM ${table}
         WHERE source_id = ${sourceId} AND status = 'active'
           AND (expires_at IS NULL OR expires_at > ${now})`);
      return toNum(row?.n);
    };
    return (
      (await count(Prisma.raw('threat_indicators'))) +
      (await count(Prisma.raw('malware_signatures')))
    );
  }

  bumpPlatformGeneration(tx: IntelSql): Promise<void> {
    return bumpGeneration(tx, PLATFORM_SCOPE_KEY);
  }

  async finishRun(tx: IntelSql, runId: bigint, r: RunRecord): Promise<void> {
    const rejected = Object.keys(r.rejectedByReason).length > 0 ? r.rejectedByReason : null;
    const warnings = r.warnings.length > 0 ? r.warnings.slice(0, 10) : null;
    await tx.$executeRaw(Prisma.sql`
      UPDATE threat_intel_sync_runs
         SET status = ${r.status}, finished_at = ${r.finishedAt}, duration_ms = ${Math.min(r.durationMs, 4_294_967_295)},
             http_status = ${r.httpStatus}, bytes_downloaded = ${r.bytes}, pages = ${r.pages},
             entries_total = ${r.entriesTotal}, entries_accepted = ${r.entriesAccepted},
             entries_rejected = ${r.entriesRejected}, inserted = ${r.inserted}, updated = ${r.updated},
             unchanged = ${r.unchanged}, reactivated = ${r.reactivated}, removed = ${r.removed},
             rejected_by_reason = ${jsonParam(rejected)}, error_code = ${r.errorCode},
             warnings = ${jsonParam(warnings)}
       WHERE id = ${runId}`);
  }

  async updateSourceAfterRun(tx: IntelSql, sourceId: bigint, u: SourceRunUpdate): Promise<void> {
    const cursor =
      u.cursor === undefined ? Prisma.empty : Prisma.sql`, sync_cursor = ${jsonParam(u.cursor)}`;
    // Worker state only: never `version` (the api's CAS) nor `updated_at` (admin changes).
    if (u.outcome === 'success') {
      await tx.$executeRaw(Prisma.sql`
        UPDATE threat_intel_sources
           SET last_run_id = ${u.runId}, last_success_at = ${u.at}, consecutive_failures = 0,
               last_error_code = NULL, next_run_at = ${u.nextRunAt},
               active_indicator_count = ${u.activeIndicatorCount} ${cursor}
         WHERE id = ${sourceId}`);
    } else if (u.outcome === 'failure') {
      await tx.$executeRaw(Prisma.sql`
        UPDATE threat_intel_sources
           SET last_run_id = ${u.runId}, last_failure_at = ${u.at},
               consecutive_failures = ${Math.min(u.consecutiveFailures, 65_535)},
               last_error_code = ${u.errorCode}, next_run_at = ${u.nextRunAt},
               active_indicator_count = ${u.activeIndicatorCount}
         WHERE id = ${sourceId}`);
    } else {
      await tx.$executeRaw(Prisma.sql`
        UPDATE threat_intel_sources
           SET last_run_id = ${u.runId}, next_run_at = ${u.nextRunAt},
               active_indicator_count = ${u.activeIndicatorCount}
         WHERE id = ${sourceId}`);
    }
  }

  // --- scheduler, gauges -----------------------------------------------------------------

  /** Due sources (TI10): enabled, active, "sync now" first, then the oldest `next_run_at`. */
  async dueSources(now: Date, limit: number): Promise<DueSource[]> {
    const rows = await this.prisma.$queryRaw<
      {
        id: bigint;
        source_key: string;
        sync_requested_at: Date | null;
        next_run_at: Date | null;
        consecutive_failures: number | bigint;
      }[]
    >(Prisma.sql`
      SELECT id, source_key, sync_requested_at, next_run_at, consecutive_failures
        FROM threat_intel_sources
       WHERE enabled = 1 AND status = 'active'
         AND (sync_requested_at IS NOT NULL OR next_run_at IS NULL OR next_run_at <= ${now})
       ORDER BY sync_requested_at IS NULL, sync_requested_at, next_run_at IS NOT NULL, next_run_at, id
       LIMIT ${limit}`);
    return rows.map((r) => ({
      id: BigInt(r.id),
      key: r.source_key,
      syncRequestedAt: toDate(r.sync_requested_at),
      nextRunAt: toDate(r.next_run_at),
      consecutiveFailures: toNum(r.consecutive_failures),
    }));
  }

  /** Health of the enabled, active sources (gauges). */
  async sourceHealth(): Promise<SourceHealthRow[]> {
    const rows = await this.prisma.$queryRaw<
      {
        source_key: string;
        schedule_minutes: number | bigint;
        last_success_at: Date | null;
        consecutive_failures: number | bigint;
        active_indicator_count: number | bigint;
        updated_at: Date;
      }[]
    >(Prisma.sql`
      SELECT source_key, schedule_minutes, last_success_at, consecutive_failures,
             active_indicator_count, updated_at
        FROM threat_intel_sources
       WHERE enabled = 1 AND status = 'active'
       ORDER BY id LIMIT 1000`);
    return rows.map((r) => ({
      key: r.source_key,
      scheduleMinutes: toNum(r.schedule_minutes),
      lastSuccessAt: toDate(r.last_success_at),
      consecutiveFailures: toNum(r.consecutive_failures),
      activeIndicatorCount: toNum(r.active_indicator_count),
      updatedAt: toDate(r.updated_at) ?? new Date(0),
    }));
  }
}
