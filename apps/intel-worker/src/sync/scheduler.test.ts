/* eslint-disable @typescript-eslint/require-await -- in-memory fakes of async interfaces */
import { describe, expect, it } from 'vitest';
import type { LeaderLock } from '../shared/loops';
import { Scheduler, SourceLocks } from './scheduler';
import { silentLogger } from './sync.test-support';
import type { DueSource } from './types';

/** A lock table shared by "processes" (one `FakeLocks` per process, like one connection each). */
class LockTable {
  owners = new Map<string, FakeLocks>();
}
class FakeLocks implements LeaderLock {
  constructor(private readonly table: LockTable) {}
  async ensure(name: string): Promise<boolean> {
    const owner = this.table.owners.get(name);
    if (owner && owner !== this) return false;
    this.table.owners.set(name, this);
    return true;
  }
  async release(name: string): Promise<void> {
    if (this.table.owners.get(name) === this) this.table.owners.delete(name);
  }
}

const due = (id: bigint, extra: Partial<DueSource> = {}): DueSource => ({
  id,
  key: `it-ti-${id}`,
  syncRequestedAt: null,
  nextRunAt: null,
  consecutiveFailures: 0,
  ...extra,
});

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

describe('Scheduler (TI10)', () => {
  it('starts at most TI_SYNC_CONCURRENCY runs, with the right triggers, each under its source lock', async () => {
    const table = new LockTable();
    const gates = new Map<string, ReturnType<typeof deferred>>();
    const calls: [string, string][] = [];
    const sources = [
      due(1n, { syncRequestedAt: new Date() }),
      due(2n, { consecutiveFailures: 2 }),
      due(3n),
    ];
    const scheduler = new Scheduler({
      dueSources: async (_now, limit) => sources.slice(0, limit),
      runner: {
        run: async (id, trigger) => {
          calls.push([String(id), trigger]);
          const gate = deferred();
          gates.set(String(id), gate);
          await gate.promise;
        },
      },
      sourceLocks: new SourceLocks(new FakeLocks(table)),
      concurrency: 2,
      logger: silentLogger,
    });
    expect(await scheduler.tick()).toBe(2);
    expect(calls).toEqual([
      ['1', 'manual'],
      ['2', 'retry'],
    ]);
    expect([...table.owners.keys()].sort()).toEqual(['eg:intel:source:1', 'eg:intel:source:2']);
    // Full: no new run, and a source in flight is never started twice.
    expect(await scheduler.tick()).toBe(0);
    gates.get('1')?.resolve();
    sources.shift(); // source 1 is no longer due (its next_run_at moved on)
    await new Promise((r) => setTimeout(r, 5));
    expect(await scheduler.tick()).toBe(1);
    expect(calls.at(-1)).toEqual(['3', 'schedule']);
    gates.get('2')?.resolve();
    gates.get('3')?.resolve();
    await scheduler.drain();
    expect(table.owners.size).toBe(0);
  });

  it('skips a source whose lock another process holds (two schedulers never run one source twice)', async () => {
    const table = new LockTable();
    const runsA: string[] = [];
    const runsB: string[] = [];
    const gate = deferred();
    const make = (runs: string[]) =>
      new Scheduler({
        dueSources: async () => [due(7n)],
        runner: {
          run: async (id) => {
            runs.push(String(id));
            await gate.promise;
          },
        },
        sourceLocks: new SourceLocks(new FakeLocks(table)),
        concurrency: 2,
        logger: silentLogger,
      });
    const a = make(runsA);
    const b = make(runsB);
    await a.tick();
    await b.tick();
    expect(runsA).toEqual(['7']);
    expect(runsB).toEqual([]);
    gate.resolve();
    await a.drain();
    await b.tick();
    await b.drain();
    expect(runsB).toEqual(['7']);
  });

  it('keeps going when a run throws and releases its lock', async () => {
    const table = new LockTable();
    const scheduler = new Scheduler({
      dueSources: async () => [due(9n)],
      runner: { run: async () => Promise.reject(new Error('boom')) },
      sourceLocks: new SourceLocks(new FakeLocks(table)),
      concurrency: 1,
      logger: silentLogger,
    });
    await scheduler.tick();
    await scheduler.drain();
    expect(table.owners.size).toBe(0);
    expect(scheduler.running).toBe(0);
  });

  it('refuses a non-positive concurrency and SourceLocks never hands out a held source twice', async () => {
    expect(
      () =>
        new Scheduler({
          dueSources: async () => [],
          runner: { run: async () => null },
          sourceLocks: new SourceLocks(new FakeLocks(new LockTable())),
          concurrency: 0,
          logger: silentLogger,
        }),
    ).toThrow();
    const locks = new SourceLocks(new FakeLocks(new LockTable()));
    expect(await locks.tryAcquire(5n)).toBe(true);
    expect(await locks.tryAcquire(5n)).toBe(false);
    await locks.release(5n);
    expect(await locks.tryAcquire(5n)).toBe(true);
  });
});
