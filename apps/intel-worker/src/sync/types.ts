import type {
  IntelThresholds,
  ThreatCategory,
  TiAuthKind,
  TiRejectReason,
  TiRemovalMode,
  TiSeverity,
  TiSourceFormat,
  TiSyncErrorCode,
  TiSyncStatus,
  TiSyncTrigger,
  TiSyncWarningCode,
  TiTrustTier,
} from '@email-gateway/security-contracts';
import type { NormalizedIndicator, TiSyncCursor } from '@email-gateway/threat-intel';

/** A `threat_intel_sources` row as the worker needs it (the credential stays ciphertext). */
export interface SourceRow {
  id: bigint;
  publicId: string;
  key: string;
  format: TiSourceFormat;
  url: string;
  /** The stored `ti-source-config/1` document (validated by the adapter). */
  config: unknown;
  authKind: TiAuthKind;
  authHeaderName: string | null;
  credentialCiphertext: string | null;
  credentialVersion: number;
  trust: TiTrustTier;
  defaultConfidence: number;
  defaultSeverity: TiSeverity;
  defaultCategory: ThreatCategory | null;
  defaultTtlDays: number | null;
  removalMode: TiRemovalMode;
  scheduleMinutes: number;
  enabled: boolean;
  status: 'active' | 'deleting';
  syncCursor: TiSyncCursor | null;
  syncRequestedAt: Date | null;
  consecutiveFailures: number;
}

/** The two flags checked between batches (cancellation). */
export interface SourceState {
  enabled: boolean;
  status: 'active' | 'deleting';
}

/** A due source of the scheduler. */
export interface DueSource {
  id: bigint;
  key: string;
  syncRequestedAt: Date | null;
  nextRunAt: Date | null;
  consecutiveFailures: number;
}

/** Per-source health of the gauges. */
export interface SourceHealthRow {
  key: string;
  scheduleMinutes: number;
  lastSuccessAt: Date | null;
  consecutiveFailures: number;
  activeIndicatorCount: number;
  /** When the source was last changed by an admin (the "enabled since" of a never-synced one). */
  updatedAt: Date;
}

/** Counters of one write. */
export interface WriteCounts {
  inserted: number;
  updated: number;
  unchanged: number;
  reactivated: number;
}

/** Rows a removal pass expires (by table). */
export interface MissingIds {
  indicators: bigint[];
  hashes: bigint[];
}

export interface WriteContext {
  runStart: Date;
  now: Date;
  thresholds: IntelThresholds;
}

export interface StartRunInput {
  sourceId: bigint;
  trigger: TiSyncTrigger;
  startedAt: Date;
  /** Manual runs clear `sync_requested_at` when it still holds this value. */
  clearRequestedAt: Date | null;
}

/** The final record of a run (`threat_intel_sync_runs`). */
export interface RunRecord {
  status: Exclude<TiSyncStatus, 'running'>;
  finishedAt: Date;
  durationMs: number;
  httpStatus: number | null;
  bytes: number;
  pages: number;
  entriesTotal: number;
  entriesAccepted: number;
  entriesRejected: number;
  inserted: number;
  updated: number;
  unchanged: number;
  reactivated: number;
  removed: number;
  rejectedByReason: Partial<Record<TiRejectReason, number>>;
  errorCode: TiSyncErrorCode | null;
  warnings: TiSyncWarningCode[];
}

/** The source update after a run (TI3 step 4). */
export interface SourceRunUpdate {
  runId: bigint;
  outcome: 'success' | 'failure' | 'cancelled';
  at: Date;
  nextRunAt: Date;
  /** Failure: the new `consecutive_failures`. */
  consecutiveFailures: number;
  errorCode: TiSyncErrorCode | null;
  /** Undefined: keep the stored cursor. */
  cursor?: TiSyncCursor | null;
  activeIndicatorCount: number;
}

/**
 * The persistence of a sync run (`SqlSyncRepository` on the `gateway_intel` account; an in-memory
 * fake in the unit tests). Methods taking `tx` run inside `transaction`.
 */
export interface SyncRepository<Tx = unknown> {
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T>;
  loadSource(id: bigint): Promise<SourceRow | null>;
  sourceState(id: bigint): Promise<SourceState | null>;
  /** Marks `running` runs started before `startedBefore` as `failed` / `worker_lost`. */
  recoverStaleRuns(sourceId: bigint | null, startedBefore: Date, now: Date): Promise<number>;
  startRun(input: StartRunInput): Promise<bigint>;
  /** Diff-upserts one batch of one table (TI3 step 2). */
  writeEntries(
    tx: Tx,
    source: SourceRow,
    table: NormalizedIndicator['table'],
    entries: readonly NormalizedIndicator[],
    ctx: WriteContext,
  ): Promise<WriteCounts>;
  /** Active rows of the source and those not listed by this run (TI3 step 3). */
  countRemoval(
    sourceId: bigint,
    runStart: Date,
    now: Date,
  ): Promise<{ active: number; missing: number }>;
  missingIds(sourceId: bigint, runStart: Date, now: Date, limit: number): Promise<MissingIds>;
  expire(tx: Tx, sourceId: bigint, ids: MissingIds, runStart: Date, now: Date): Promise<number>;
  activeCount(tx: Tx, sourceId: bigint, now: Date): Promise<number>;
  bumpPlatformGeneration(tx: Tx): Promise<void>;
  finishRun(tx: Tx, runId: bigint, record: RunRecord): Promise<void>;
  updateSourceAfterRun(tx: Tx, sourceId: bigint, update: SourceRunUpdate): Promise<void>;
}
