import { isTransientInfrastructureError } from '@email-gateway/common';
import type { Logger } from '@email-gateway/logger';
import {
  TI_REJECT_REASONS,
  TI_SYNC_ERROR_CODES,
  type IntelThresholds,
  type TiRejectReason,
  type TiSyncErrorCode,
  type TiSyncStatus,
  type TiSyncTrigger,
  type TiSyncWarningCode,
} from '@email-gateway/security-contracts';
import {
  createFeedProviders,
  credentialHeaders,
  FeedConfigError,
  FeedSyncError,
  RunNormalizer,
  type ThreatIntelCredentialCipher,
  type FeedHttpClient,
  type FeedLimits,
  type FeedProvider,
  type NormalizedIndicator,
  type TiSyncCursor,
} from '@email-gateway/threat-intel';
import type { TiSourceFormat } from '@email-gateway/security-contracts';
import type { IntelMetrics } from '../metrics/intel-metrics';
import { errorFields } from '../shared/errors';
import { RunHttpClient } from './feed-http';
import {
  cursorToStore,
  GENERATION_BUMP_ROWS,
  nextRunAt,
  REMOVAL_BATCH,
  removalAllowed,
  removalDecision,
  runStatus,
} from './policy';
import type { MissingIds, RunRecord, SourceRow, SyncRepository, WriteCounts } from './types';

/**
 * One feed sync run (docs/plan/steps/39-atp-threat-intelligence.md TI3, ADR-0108):
 *
 * 1. A `running` run row; runs of the source still `running` after `TI_RUN_STALE_MINUTES` become
 *    `failed` / `worker_lost`; a manual run clears `sync_requested_at`.
 * 2. The credential is decrypted (`ThreatIntelCredentialCipher`, AAD source public id + version)
 *    into request headers; the adapter's batches are normalized (`RunNormalizer`) and diff-upserted
 *    per table in one transaction per batch (≤ 1 000 rows; hashes into `malware_signatures` with
 *    `source = feed:<key>`); the source is re-read between batches (disabled / deleting →
 *    `cancelled`).
 * 3. Only after the last batch of a **complete** snapshot of an `expire_missing` source: the rows
 *    not listed by this run expire (batches of 1 000) unless more than `TI_MAX_REMOVAL_PERCENT` % of
 *    the active rows would go (`partial` + `removal_guard`).
 * 4. The platform generation is bumped in the same transaction as the final unit of work (the last
 *    batch or the last removal batch, with the run and source records) and every 50 000 written
 *    rows; the source's counters, `next_run_at`, `consecutive_failures`, `last_*` and (on success)
 *    `sync_cursor` are updated.
 *
 * Outcomes: `succeeded`, `partial` (limits or the guard; rows stay, no removals), `failed` (rows
 * written stay, no removals, no cursor advance), `cancelled`. Logs carry codes and counts only:
 * never a credential, a header value, a URL or feed content.
 */

export interface SyncRunnerConfig {
  /** TI_RUN_STALE_MINUTES. */
  staleMinutes: number;
  /** TI_MAX_REMOVAL_PERCENT. */
  maxRemovalPercent: number;
  limits: FeedLimits;
  protectedDomains: readonly string[];
  thresholds: IntelThresholds;
}

export interface SyncRunnerDeps<Tx> {
  repo: SyncRepository<Tx>;
  cipher: ThreatIntelCredentialCipher;
  http: FeedHttpClient;
  metrics: IntelMetrics;
  logger: Logger;
  config: SyncRunnerConfig;
  providers?: Readonly<Record<TiSourceFormat, FeedProvider>>;
  now?: () => Date;
}

export interface RunResult {
  runId: bigint;
  status: Exclude<TiSyncStatus, 'running'>;
  errorCode: TiSyncErrorCode | null;
  warnings: TiSyncWarningCode[];
  counts: WriteCounts & { removed: number };
}

/** A run failure with its code (never content). */
export class RunFailure extends Error {
  override readonly name = 'RunFailure';
  constructor(
    readonly code: TiSyncErrorCode,
    readonly httpStatus: number | null = null,
  ) {
    super(code);
  }
}

const isErrorCode = (code: string): code is TiSyncErrorCode =>
  (TI_SYNC_ERROR_CODES as readonly string[]).includes(code);
const isRejectReason = (code: string): code is TiRejectReason =>
  (TI_REJECT_REASONS as readonly string[]).includes(code);

/** The run's error code of a thrown error. */
export function failureOf(error: unknown): { code: TiSyncErrorCode; httpStatus: number | null } {
  if (error instanceof RunFailure) return { code: error.code, httpStatus: error.httpStatus };
  if (error instanceof FeedSyncError) {
    return {
      code: isErrorCode(error.code) ? error.code : 'internal',
      httpStatus: error.httpStatus,
    };
  }
  if (error instanceof FeedConfigError) return { code: 'config_invalid', httpStatus: null };
  return { code: 'internal', httpStatus: null };
}

/** A minute of slack between the run deadline and the stale threshold. */
const DEADLINE_SLACK_MS = 60_000;
/** Attempts of one batch transaction on a deadlock or lock wait timeout. */
const CHUNK_WRITE_ATTEMPTS = 3;

export class SyncRunner<Tx> {
  private readonly providers: Readonly<Record<TiSourceFormat, FeedProvider>>;
  private readonly now: () => Date;

  constructor(private readonly deps: SyncRunnerDeps<Tx>) {
    this.providers = deps.providers ?? createFeedProviders();
    this.now = deps.now ?? (() => new Date());
  }

  /** Runs one sync of `sourceId`; null when the source is gone, disabled or deleting. */
  async run(
    sourceId: bigint,
    trigger: TiSyncTrigger,
    signal?: AbortSignal,
  ): Promise<RunResult | null> {
    const { repo, config, metrics, logger } = this.deps;
    const source = await repo.loadSource(sourceId);
    if (!source || !source.enabled || source.status !== 'active') return null;

    const runStart = this.now();
    const staleMs = config.staleMinutes * 60_000;
    const recovered = await repo.recoverStaleRuns(
      source.id,
      new Date(runStart.getTime() - staleMs),
      runStart,
    );
    if (recovered > 0) metrics.maintenanceRows.inc({ task: 'stale_runs' }, recovered);
    const runId = await repo.startRun({
      sourceId: source.id,
      trigger,
      startedAt: runStart,
      clearRequestedAt: trigger === 'manual' ? source.syncRequestedAt : null,
    });

    const state = new RunState();
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), Math.max(60_000, staleMs - DEADLINE_SLACK_MS));
    timer.unref?.();
    const runSignal = signal ? AbortSignal.any([signal, deadline.signal]) : deadline.signal;
    let http: RunHttpClient | null = null;
    let failure: { code: TiSyncErrorCode; httpStatus: number | null } | null = null;
    let cancelled = false;
    let held: NormalizedIndicator[] | null = null;

    try {
      const provider = this.providers[source.format];
      if (!provider) throw new RunFailure('config_invalid');
      provider.validateConfig(source.config);
      http = new RunHttpClient(this.deps.http, this.headersOf(source));
      const normalizer = new RunNormalizer({
        protectedDomains: config.protectedDomains,
        now: runStart,
        defaults: {
          severity: source.defaultSeverity,
          confidence: source.defaultConfidence,
          category: source.defaultCategory,
          ttlDays: source.defaultTtlDays,
        },
      });
      const batches = provider.sync({
        source: {
          key: source.key,
          url: source.url,
          format: source.format,
          config: source.config,
          defaults: {
            severity: source.defaultSeverity,
            confidence: source.defaultConfidence,
            category: source.defaultCategory,
            ttlDays: source.defaultTtlDays,
          },
          cursor: source.syncCursor,
          removalMode: source.removalMode,
        },
        http,
        limits: config.limits,
        signal: runSignal,
        now: () => runStart,
      });
      for await (const batch of batches) {
        state.entriesTotal += batch.entries.length;
        for (const [reason, n] of Object.entries(batch.rejected ?? {})) {
          if (isRejectReason(reason) && n) {
            state.reject(reason, n);
            state.adapterRejected += n;
          }
        }
        for (const w of batch.warnings ?? []) state.warnings.add(w);
        if (batch.notModified) state.notModified = true;
        if (batch.cursor) state.cursor = batch.cursor;
        state.complete = batch.complete;
        const accepted: NormalizedIndicator[] = [];
        for (const entry of batch.entries) {
          const outcome = normalizer.normalize(entry);
          if (outcome.ok) accepted.push(outcome.indicator);
          else state.reject(outcome.reason, 1);
        }
        state.entriesAccepted += accepted.length;
        if (accepted.length > 0) {
          if (held) await this.writeChunk(held, source, state, runStart);
          held = accepted;
        }
        const current = await repo.sourceState(source.id);
        if (!current || !current.enabled || current.status !== 'active') {
          cancelled = true;
          break;
        }
      }
    } catch (error) {
      failure =
        runSignal.aborted && !(error instanceof RunFailure)
          ? { code: signal?.aborted ? 'worker_lost' : 'timeout', httpStatus: null }
          : failureOf(error);
      if (failure.code === 'internal')
        logger.warn(
          { source: source.key, runId: String(runId), ...errorFields(error) },
          'ti sync failed with an internal error',
        );
    } finally {
      clearTimeout(timer);
    }

    if (cancelled) held = null; // A disabled or deleting source gets no more rows.
    let status = runStatus({
      failed: failure !== null,
      cancelled,
      complete: state.complete,
      notModified: state.notModified,
      warnings: state.warnings,
    });
    if (
      state.entriesTotal + state.adapterRejected >= 20 &&
      state.rejectedTotal * 2 > state.entriesTotal + state.adapterRejected
    ) {
      state.warnings.add('rejected_ratio_high');
    }

    let finalExpiry: MissingIds | null = null;
    try {
      if (removalAllowed(status, source.removalMode, state.notModified)) {
        if (held) {
          await this.writeChunk(held, source, state, runStart);
          held = null;
        }
        const now = this.now();
        const { active, missing } = await repo.countRemoval(source.id, runStart, now);
        const decision = removalDecision(active, missing, config.maxRemovalPercent);
        if (decision === 'guard') {
          state.warnings.add('removal_guard');
          status = 'partial';
          logger.warn(
            { source: source.key, runId: String(runId), active, missing },
            'ti removal guard: removals skipped',
          );
        } else if (decision === 'remove') {
          let chunk = await repo.missingIds(source.id, runStart, now, REMOVAL_BATCH);
          while (chunk.indicators.length + chunk.hashes.length >= REMOVAL_BATCH) {
            const ids = chunk;
            await repo.transaction(async (tx) => {
              state.removed += await repo.expire(tx, source.id, ids, runStart, now);
              state.dirty = true;
            });
            chunk = await repo.missingIds(source.id, runStart, now, REMOVAL_BATCH);
          }
          finalExpiry = chunk;
        }
      }
      await this.finish(source, runId, runStart, status, failure, state, held, finalExpiry, http);
    } catch (error) {
      // The records could not be written (database failure): the run stays `running` until the
      // stale-run recovery marks it `worker_lost`; the next tick retries the source.
      logger.error(
        { source: source.key, runId: String(runId), ...errorFields(error) },
        'ti sync could not record its outcome',
      );
      throw error;
    }

    const counts = {
      inserted: state.inserted,
      updated: state.updated,
      unchanged: state.unchanged,
      reactivated: state.reactivated,
      removed: state.removed,
    };
    const errorCode = failure?.code ?? null;
    metrics.runs.inc({ source: source.key, status });
    metrics.duration.observe(
      { source: source.key },
      (this.now().getTime() - runStart.getTime()) / 1000,
    );
    for (const [outcome, n] of Object.entries(counts)) {
      if (n > 0) metrics.entries.inc({ source: source.key, outcome }, n);
    }
    if (state.rejectedTotal > 0)
      metrics.entries.inc({ source: source.key, outcome: 'rejected' }, state.rejectedTotal);
    for (const [reason, n] of Object.entries(state.rejectedByReason)) {
      if (n) metrics.rejected.inc({ source: source.key, reason }, n);
    }
    for (const warning of state.warnings) metrics.warnings.inc({ source: source.key, warning });
    logger.info(
      {
        source: source.key,
        runId: String(runId),
        trigger,
        status,
        errorCode,
        ...counts,
        rejected: state.rejectedTotal,
        warnings: [...state.warnings],
        pages: http?.totals.pages ?? 0,
        bytes: http?.totals.bytes ?? 0,
      },
      'ti sync finished',
    );
    return { runId, status, errorCode, warnings: [...state.warnings], counts };
  }

  /** The credential's request headers (TI11); any problem is `credential_unavailable`. */
  private headersOf(source: SourceRow): Record<string, string> {
    if (source.authKind === 'none') return {};
    if (!source.credentialCiphertext) throw new RunFailure('credential_unavailable');
    try {
      const { credential } = this.deps.cipher.decryptCredential(source.credentialCiphertext, {
        sourcePublicId: source.publicId,
        credentialVersion: source.credentialVersion,
      });
      return credentialHeaders(credential, source.authKind, source.authHeaderName);
    } catch {
      throw new RunFailure('credential_unavailable');
    }
  }

  /**
   * One batch in its own transaction (a generation bump every 50 000 written rows). A MySQL
   * deadlock or lock wait timeout (two leaders after a lost lock writing the same rows) rolls the
   * batch back; it is retried a bounded number of times with the run counters restored first, so
   * a retried batch is never counted twice.
   */
  private async writeChunk(
    chunk: readonly NormalizedIndicator[],
    source: SourceRow,
    state: RunState,
    runStart: Date,
  ): Promise<void> {
    for (let attempt = 1; ; attempt += 1) {
      const saved = state.saveCounters();
      try {
        await this.deps.repo.transaction(async (tx) => {
          await this.writeInTx(tx, chunk, source, state, runStart);
          if (state.writtenSinceBump >= GENERATION_BUMP_ROWS) {
            await this.deps.repo.bumpPlatformGeneration(tx);
            state.writtenSinceBump = 0;
            state.dirty = false;
          }
        });
        return;
      } catch (error) {
        state.restoreCounters(saved);
        if (attempt >= CHUNK_WRITE_ATTEMPTS || !isTransientInfrastructureError(error)) throw error;
        await new Promise((resolve) => setTimeout(resolve, 50 * attempt + Math.random() * 50));
      }
    }
  }

  private async writeInTx(
    tx: Tx,
    chunk: readonly NormalizedIndicator[],
    source: SourceRow,
    state: RunState,
    runStart: Date,
  ): Promise<void> {
    const ctx = { runStart, now: this.now(), thresholds: this.deps.config.thresholds };
    const byTable = {
      threat_indicators: chunk.filter((e) => e.table === 'threat_indicators'),
      malware_signatures: chunk.filter((e) => e.table === 'malware_signatures'),
    };
    for (const table of ['threat_indicators', 'malware_signatures'] as const) {
      const entries = byTable[table];
      if (entries.length === 0) continue;
      const counts = await this.deps.repo.writeEntries(tx, source, table, entries, ctx);
      state.add(counts);
    }
  }

  /** The final transaction: the last unit of work, the generation bump and the records. */
  private async finish(
    source: SourceRow,
    runId: bigint,
    runStart: Date,
    status: Exclude<TiSyncStatus, 'running'>,
    failure: { code: TiSyncErrorCode; httpStatus: number | null } | null,
    state: RunState,
    held: NormalizedIndicator[] | null,
    finalExpiry: MissingIds | null,
    http: RunHttpClient | null,
  ): Promise<void> {
    const { repo } = this.deps;
    await repo.transaction(async (tx) => {
      if (held) await this.writeInTx(tx, held, source, state, runStart);
      const now = this.now();
      if (finalExpiry && finalExpiry.indicators.length + finalExpiry.hashes.length > 0) {
        state.removed += await repo.expire(tx, source.id, finalExpiry, runStart, now);
        state.dirty = true;
      }
      if (state.dirty) await repo.bumpPlatformGeneration(tx);
      const activeIndicatorCount = await repo.activeCount(tx, source.id, now);
      const record: RunRecord = {
        status,
        finishedAt: now,
        durationMs: Math.max(0, now.getTime() - runStart.getTime()),
        httpStatus: failure?.httpStatus ?? http?.totals.httpStatus ?? null,
        bytes: http?.totals.bytes ?? 0,
        pages: http?.totals.pages ?? 0,
        entriesTotal: state.entriesTotal + state.adapterRejected,
        entriesAccepted: state.entriesAccepted,
        entriesRejected: state.rejectedTotal,
        inserted: state.inserted,
        updated: state.updated,
        unchanged: state.unchanged,
        reactivated: state.reactivated,
        removed: state.removed,
        rejectedByReason: state.rejectedByReason,
        errorCode: failure?.code ?? null,
        warnings: [...state.warnings],
      };
      await repo.finishRun(tx, runId, record);
      const outcome =
        status === 'failed' ? 'failure' : status === 'cancelled' ? 'cancelled' : 'success';
      const failures = outcome === 'failure' ? source.consecutiveFailures + 1 : 0;
      const cursor: TiSyncCursor | undefined = cursorToStore(
        status,
        state.cursor,
        state.notModified,
      );
      await repo.updateSourceAfterRun(tx, source.id, {
        runId,
        outcome,
        at: now,
        nextRunAt: nextRunAt(outcome, source.scheduleMinutes, failures, now),
        consecutiveFailures: failures,
        errorCode: failure?.code ?? null,
        ...(cursor !== undefined ? { cursor } : {}),
        activeIndicatorCount,
      });
    });
  }
}

/** The accumulators of one run. */
interface WriteCounterSnapshot {
  inserted: number;
  updated: number;
  unchanged: number;
  reactivated: number;
  writtenSinceBump: number;
  dirty: boolean;
}

class RunState {
  entriesTotal = 0;
  entriesAccepted = 0;
  /** Rejections reported by the adapter (entries it never emitted). */
  adapterRejected = 0;
  rejectedTotal = 0;
  rejectedByReason: Partial<Record<TiRejectReason, number>> = {};
  warnings = new Set<TiSyncWarningCode>();
  cursor: TiSyncCursor | undefined;
  complete = false;
  notModified = false;
  inserted = 0;
  updated = 0;
  unchanged = 0;
  reactivated = 0;
  removed = 0;
  writtenSinceBump = 0;
  /** Rows changed since the last generation bump. */
  dirty = false;

  reject(reason: TiRejectReason, n: number): void {
    this.rejectedByReason[reason] = (this.rejectedByReason[reason] ?? 0) + n;
    this.rejectedTotal += n;
  }

  /** The write counters, to restore after a rolled-back batch (writeChunk retries). */
  saveCounters(): WriteCounterSnapshot {
    return {
      inserted: this.inserted,
      updated: this.updated,
      unchanged: this.unchanged,
      reactivated: this.reactivated,
      writtenSinceBump: this.writtenSinceBump,
      dirty: this.dirty,
    };
  }

  restoreCounters(saved: WriteCounterSnapshot): void {
    Object.assign(this, saved);
  }

  add(counts: WriteCounts): void {
    this.inserted += counts.inserted;
    this.updated += counts.updated;
    this.unchanged += counts.unchanged;
    this.reactivated += counts.reactivated;
    const written = counts.inserted + counts.updated + counts.reactivated;
    this.writtenSinceBump += written;
    if (written > 0) this.dirty = true;
  }
}
