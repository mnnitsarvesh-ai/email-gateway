import type {
  TiSyncStatus,
  TiSyncTrigger,
  TiSyncWarningCode,
} from '@email-gateway/security-contracts';
import type { TiSyncCursor } from '@email-gateway/threat-intel';
import type { DueSource, SourceHealthRow } from './types';

/**
 * The pure rules of the scheduler and the sync runner (docs/plan/steps/39-atp-threat-
 * intelligence.md TI3, TI10, TI17). No I/O; unit-tested on their own.
 */

const MINUTE_MS = 60_000;
/** First retry delay after a failed run (TI10: 5 min × 2^(failures − 1), capped by the schedule). */
export const RETRY_BASE_MS = 5 * MINUTE_MS;
/** Rows written between two platform generation bumps of a long run (TI3 step 4). */
export const GENERATION_BUMP_ROWS = 50_000;
/** Rows expired per removal statement (TI3 step 3). */
export const REMOVAL_BATCH = 1000;
/** Warnings that make a run `partial` (limits hit; the removal guard adds itself). */
export const LIMIT_WARNINGS: readonly TiSyncWarningCode[] = [
  'entry_limit',
  'page_limit',
  'byte_limit',
];

/** The retry delay after `failures` consecutive failures: min(schedule, 5 min × 2^(failures−1)). */
export function retryDelayMs(scheduleMinutes: number, failures: number): number {
  const schedule = scheduleMinutes * MINUTE_MS;
  const exponent = Math.min(Math.max(failures, 1) - 1, 20);
  return Math.min(schedule, RETRY_BASE_MS * 2 ** exponent);
}

/** The next run of a source after a run outcome. */
export function nextRunAt(
  outcome: 'success' | 'failure' | 'cancelled',
  scheduleMinutes: number,
  failures: number,
  now: Date,
): Date {
  const delay =
    outcome === 'failure' ? retryDelayMs(scheduleMinutes, failures) : scheduleMinutes * MINUTE_MS;
  return new Date(now.getTime() + delay);
}

/** The trigger of a due source: a pending "sync now" is manual, a failed source retries. */
export function triggerOf(
  source: Pick<DueSource, 'syncRequestedAt' | 'consecutiveFailures'>,
): TiSyncTrigger {
  if (source.syncRequestedAt !== null) return 'manual';
  if (source.consecutiveFailures > 0) return 'retry';
  return 'schedule';
}

/** Due: "sync now" requested, never scheduled (just enabled) or `next_run_at` reached. */
export function isDue(
  source: Pick<DueSource, 'syncRequestedAt' | 'nextRunAt'>,
  now: Date,
): boolean {
  return (
    source.syncRequestedAt !== null ||
    source.nextRunAt === null ||
    source.nextRunAt.getTime() <= now.getTime()
  );
}

export type RemovalDecision = 'none' | 'remove' | 'guard';

/**
 * The mass-removal guard (TI3 step 3): removing more than `maxPercent` % of the source's active
 * rows is refused (the run ends `partial` with `removal_guard`).
 */
export function removalDecision(
  active: number,
  missing: number,
  maxPercent: number,
): RemovalDecision {
  if (missing <= 0) return 'none';
  if (missing * 100 > maxPercent * active) return 'guard';
  return 'remove';
}

export interface StatusInput {
  failed: boolean;
  cancelled: boolean;
  /** The adapter's last batch said the snapshot is complete. */
  complete: boolean;
  /** The source answered 304 (nothing to write). */
  notModified: boolean;
  warnings: ReadonlySet<TiSyncWarningCode>;
}

/** The final status before the removal pass (the guard may still turn `succeeded` into `partial`). */
export function runStatus(input: StatusInput): Exclude<TiSyncStatus, 'running'> {
  if (input.cancelled) return 'cancelled';
  if (input.failed) return 'failed';
  if (input.notModified) return 'succeeded';
  if (LIMIT_WARNINGS.some((w) => input.warnings.has(w)) || !input.complete) return 'partial';
  return 'succeeded';
}

/** True when the run may expire missing rows (complete snapshot of an `expire_missing` source). */
export const removalAllowed = (
  status: Exclude<TiSyncStatus, 'running'>,
  removalMode: 'expire_missing' | 'keep_until_expiry',
  notModified: boolean,
): boolean => status === 'succeeded' && removalMode === 'expire_missing' && !notModified;

/**
 * The cursor stored after a run (`undefined` = keep the stored one). Succeeded: the run's cursor
 * (validators and delta positions). Partial: only the delta positions (`addedAfter`,
 * `mispTimestamp`: the rows up to them are written, so the next run continues), never validators
 * (a partial snapshot must not be answered by a 304 next time). Failed or cancelled: unchanged.
 */
export function cursorToStore(
  status: Exclude<TiSyncStatus, 'running'>,
  runCursor: TiSyncCursor | undefined,
  notModified: boolean,
): TiSyncCursor | undefined {
  if (status === 'failed' || status === 'cancelled' || notModified) return undefined;
  if (runCursor === undefined) return status === 'succeeded' ? {} : undefined;
  if (status === 'succeeded') return { ...runCursor };
  const delta: TiSyncCursor = {};
  if (runCursor.addedAfter !== undefined) delta.addedAfter = runCursor.addedAfter;
  if (runCursor.mispTimestamp !== undefined) delta.mispTimestamp = runCursor.mispTimestamp;
  return Object.keys(delta).length > 0 ? delta : undefined;
}

/** `ti_source_stale`: no success within 3 × the schedule (never synced: since the last change). */
export function isStale(
  row: Pick<SourceHealthRow, 'scheduleMinutes' | 'lastSuccessAt' | 'updatedAt'>,
  now: Date,
): boolean {
  const since = (row.lastSuccessAt ?? row.updatedAt).getTime();
  return now.getTime() - since > 3 * row.scheduleMinutes * MINUTE_MS;
}

/** MySQL lock names (§6.1). */
export const LOCK_SCHEDULER = 'eg:intel:scheduler';
export const LOCK_MAINTENANCE = 'eg:intel:maintenance';
export const LOCK_SIGHTINGS = 'eg:intel:sightings';
export const sourceLockName = (sourceId: bigint): string => `eg:intel:source:${sourceId}`;
