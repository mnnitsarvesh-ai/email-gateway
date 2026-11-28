import { describe, expect, it } from 'vitest';
import {
  cursorToStore,
  isDue,
  isStale,
  nextRunAt,
  removalAllowed,
  removalDecision,
  retryDelayMs,
  runStatus,
  sourceLockName,
  triggerOf,
} from './policy';

const MIN = 60_000;
const NOW = new Date('2026-11-28T12:00:00.000Z');

describe('scheduler rules (TI10)', () => {
  it('backs off 5 min × 2^(failures − 1), capped by the schedule', () => {
    expect(retryDelayMs(360, 1)).toBe(5 * MIN);
    expect(retryDelayMs(360, 2)).toBe(10 * MIN);
    expect(retryDelayMs(360, 3)).toBe(20 * MIN);
    expect(retryDelayMs(360, 6)).toBe(160 * MIN);
    expect(retryDelayMs(360, 7)).toBe(320 * MIN);
    expect(retryDelayMs(360, 8)).toBe(360 * MIN);
    expect(retryDelayMs(15, 3)).toBe(15 * MIN);
    expect(retryDelayMs(360, 0)).toBe(5 * MIN);
    expect(retryDelayMs(10_080, 500)).toBe(10_080 * MIN);
  });

  it('computes the next run per outcome', () => {
    expect(nextRunAt('success', 60, 0, NOW).getTime() - NOW.getTime()).toBe(60 * MIN);
    expect(nextRunAt('cancelled', 60, 0, NOW).getTime() - NOW.getTime()).toBe(60 * MIN);
    expect(nextRunAt('failure', 60, 2, NOW).getTime() - NOW.getTime()).toBe(10 * MIN);
  });

  it('derives the trigger: sync now → manual, failures → retry, else schedule', () => {
    expect(triggerOf({ syncRequestedAt: NOW, consecutiveFailures: 3 })).toBe('manual');
    expect(triggerOf({ syncRequestedAt: null, consecutiveFailures: 1 })).toBe('retry');
    expect(triggerOf({ syncRequestedAt: null, consecutiveFailures: 0 })).toBe('schedule');
  });

  it('is due when requested, never scheduled or next_run_at reached', () => {
    expect(isDue({ syncRequestedAt: NOW, nextRunAt: new Date(NOW.getTime() + MIN) }, NOW)).toBe(
      true,
    );
    expect(isDue({ syncRequestedAt: null, nextRunAt: null }, NOW)).toBe(true);
    expect(isDue({ syncRequestedAt: null, nextRunAt: NOW }, NOW)).toBe(true);
    expect(isDue({ syncRequestedAt: null, nextRunAt: new Date(NOW.getTime() + 1) }, NOW)).toBe(
      false,
    );
  });

  it('names the MySQL locks of §6.1', () => {
    expect(sourceLockName(42n)).toBe('eg:intel:source:42');
  });
});

describe('removal guard (TI3 step 3)', () => {
  it('removes up to the percentage and guards above it', () => {
    expect(removalDecision(10, 0, 50)).toBe('none');
    expect(removalDecision(10, 5, 50)).toBe('remove');
    expect(removalDecision(10, 6, 50)).toBe('guard');
    expect(removalDecision(4, 1, 50)).toBe('remove');
    expect(removalDecision(1, 1, 50)).toBe('guard');
    expect(removalDecision(1, 1, 100)).toBe('remove');
    expect(removalDecision(1000, 11, 1)).toBe('guard');
  });

  it('allows removals only for a complete succeeded snapshot of an expire_missing source', () => {
    expect(removalAllowed('succeeded', 'expire_missing', false)).toBe(true);
    expect(removalAllowed('succeeded', 'keep_until_expiry', false)).toBe(false);
    expect(removalAllowed('succeeded', 'expire_missing', true)).toBe(false);
    expect(removalAllowed('partial', 'expire_missing', false)).toBe(false);
    expect(removalAllowed('failed', 'expire_missing', false)).toBe(false);
    expect(removalAllowed('cancelled', 'expire_missing', false)).toBe(false);
  });
});

describe('run outcome (TI3)', () => {
  const base = {
    failed: false,
    cancelled: false,
    complete: true,
    notModified: false,
    warnings: new Set<never>(),
  };

  it('maps the run state onto a status', () => {
    expect(runStatus(base)).toBe('succeeded');
    expect(runStatus({ ...base, complete: false })).toBe('partial');
    expect(runStatus({ ...base, warnings: new Set(['entry_limit'] as const) })).toBe('partial');
    expect(runStatus({ ...base, warnings: new Set(['page_limit'] as const) })).toBe('partial');
    expect(runStatus({ ...base, warnings: new Set(['byte_limit'] as const) })).toBe('partial');
    expect(runStatus({ ...base, warnings: new Set(['cursor_reset'] as const) })).toBe('succeeded');
    expect(runStatus({ ...base, failed: true })).toBe('failed');
    expect(runStatus({ ...base, failed: true, cancelled: true })).toBe('cancelled');
    expect(runStatus({ ...base, complete: false, notModified: true })).toBe('succeeded');
  });

  it('stores the cursor only on success (delta positions on partial, never validators)', () => {
    const cursor = {
      etag: '"e1"',
      lastModified: 'Sat, 28 Nov 2026 10:00:00 GMT',
      addedAfter: '2026-11-28T10:00:00.000Z',
      mispTimestamp: 17,
    };
    expect(cursorToStore('succeeded', cursor, false)).toEqual(cursor);
    expect(cursorToStore('succeeded', undefined, false)).toEqual({});
    expect(cursorToStore('partial', cursor, false)).toEqual({
      addedAfter: cursor.addedAfter,
      mispTimestamp: 17,
    });
    expect(cursorToStore('partial', { etag: '"e1"' }, false)).toBeUndefined();
    expect(cursorToStore('failed', cursor, false)).toBeUndefined();
    expect(cursorToStore('cancelled', cursor, false)).toBeUndefined();
    expect(cursorToStore('succeeded', cursor, true)).toBeUndefined();
  });
});

describe('staleness (TI17)', () => {
  it('is stale without a success within 3 × the schedule', () => {
    const at = (minutesAgo: number) => new Date(NOW.getTime() - minutesAgo * MIN);
    expect(isStale({ scheduleMinutes: 60, lastSuccessAt: at(179), updatedAt: at(1000) }, NOW)).toBe(
      false,
    );
    expect(isStale({ scheduleMinutes: 60, lastSuccessAt: at(181), updatedAt: at(1) }, NOW)).toBe(
      true,
    );
    expect(isStale({ scheduleMinutes: 60, lastSuccessAt: null, updatedAt: at(10) }, NOW)).toBe(
      false,
    );
    expect(isStale({ scheduleMinutes: 60, lastSuccessAt: null, updatedAt: at(200) }, NOW)).toBe(
      true,
    );
  });
});
