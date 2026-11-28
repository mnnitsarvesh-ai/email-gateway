import type { Logger } from '@email-gateway/logger';
import type { TiSyncTrigger } from '@email-gateway/security-contracts';
import { errorFields } from '../shared/errors';
import type { LeaderLock } from '../shared/loops';
import { sourceLockName, triggerOf } from './policy';
import type { DueSource } from './types';

/**
 * Per-source locks (`GET_LOCK('eg:intel:source:<id>')` on the dedicated lock connection) plus an
 * in-process registry: MySQL named locks are re-entrant per connection, so the registry keeps a
 * scheduler run and a maintenance purge of the same process from overlapping.
 */
export class SourceLocks {
  private readonly busy = new Set<string>();

  constructor(private readonly locks: LeaderLock) {}

  /** True when this process now exclusively holds the source. */
  async tryAcquire(sourceId: bigint): Promise<boolean> {
    const key = String(sourceId);
    if (this.busy.has(key)) return false;
    this.busy.add(key);
    try {
      if (await this.locks.ensure(sourceLockName(sourceId))) return true;
    } catch (error) {
      this.busy.delete(key);
      throw error;
    }
    this.busy.delete(key);
    return false;
  }

  async release(sourceId: bigint): Promise<void> {
    const key = String(sourceId);
    if (!this.busy.delete(key)) return;
    await this.locks.release(sourceLockName(sourceId)).catch(() => undefined);
  }

  get held(): number {
    return this.busy.size;
  }
}

/** The runner as the scheduler sees it. */
export interface SourceRunner {
  run(sourceId: bigint, trigger: TiSyncTrigger, signal?: AbortSignal): Promise<unknown>;
}

export interface SchedulerDeps {
  dueSources(now: Date, limit: number): Promise<DueSource[]>;
  runner: SourceRunner;
  sourceLocks: SourceLocks;
  /** TI_SYNC_CONCURRENCY. */
  concurrency: number;
  logger: Logger;
  now?: () => Date;
}

/**
 * The scheduler of the leader (`eg:intel:scheduler`, TI10): each tick selects due sources
 * (enabled, active, "sync now" first, then `next_run_at <= now` or never scheduled) and starts at
 * most `TI_SYNC_CONCURRENCY` runs across ticks, each under its source lock; the trigger is
 * `manual` for a pending "sync now", `retry` after failures, else `schedule`. Runs continue when
 * the leadership moves (the source locks prevent overlap); `stop()` aborts and waits for them.
 */
export class Scheduler {
  private readonly inFlight = new Map<string, Promise<void>>();
  private abort = new AbortController();
  private readonly now: () => Date;

  constructor(private readonly deps: SchedulerDeps) {
    if (!Number.isInteger(deps.concurrency) || deps.concurrency < 1) {
      throw new Error('Scheduler concurrency must be a positive integer');
    }
    this.now = deps.now ?? (() => new Date());
  }

  get running(): number {
    return this.inFlight.size;
  }

  /** One tick: starts runs for due sources up to the free concurrency. Never waits for them. */
  async tick(): Promise<number> {
    const free = this.deps.concurrency - this.inFlight.size;
    if (free <= 0 || this.abort.signal.aborted) return 0;
    const due = await this.deps.dueSources(this.now(), free + this.inFlight.size);
    let started = 0;
    for (const source of due) {
      if (started >= free) break;
      const key = String(source.id);
      if (this.inFlight.has(key)) continue;
      if (!(await this.deps.sourceLocks.tryAcquire(source.id))) continue;
      const trigger = triggerOf(source);
      const run = this.deps.runner
        .run(source.id, trigger, this.abort.signal)
        .then(
          () => undefined,
          (error: unknown) => {
            this.deps.logger.warn(
              { source: source.key, ...errorFields(error) },
              'ti sync run aborted',
            );
          },
        )
        .finally(async () => {
          await this.deps.sourceLocks.release(source.id);
          this.inFlight.delete(key);
        });
      this.inFlight.set(key, run);
      started += 1;
    }
    return started;
  }

  /** Waits for the runs in flight (tests, shutdown). */
  async drain(): Promise<void> {
    while (this.inFlight.size > 0) await Promise.allSettled([...this.inFlight.values()]);
  }

  async stop(): Promise<void> {
    this.abort.abort();
    await this.drain();
    this.abort = new AbortController();
  }
}
