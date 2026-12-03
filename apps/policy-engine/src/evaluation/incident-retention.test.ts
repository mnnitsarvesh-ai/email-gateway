import { createLogger } from '@email-gateway/logger';
import type { PrismaClient } from '@email-gateway/database';
import { describe, expect, it, vi } from 'vitest';
import { ATP_INCIDENT_RETENTION_BATCH, AtpIncidentRetention } from './incident-retention';

/** Step ATP-4 A10: the leader-locked retention of closed email_threat incidents. */
function harness(options: { leader?: boolean; deleted?: number[]; fail?: boolean } = {}) {
  const calls: Array<{ category: string; before: Date; limit: number }> = [];
  const deleted = [...(options.deleted ?? [0])];
  const store = {
    purgeClosedIncidents: vi.fn((_tx: unknown, input: (typeof calls)[number]) => {
      calls.push(input);
      if (options.fail) return Promise.reject(new Error('db down'));
      return Promise.resolve({ deleted: deleted.shift() ?? 0, heldOrganizations: 0 });
    }),
  };
  const prisma = {
    $transaction: (fn: (tx: unknown) => Promise<unknown>) => fn({}),
  } as unknown as PrismaClient;
  const counts: Record<string, number> = {};
  const retention = new AtpIncidentRetention({
    prisma,
    locks: {
      ensure: () => Promise.resolve(options.leader ?? true),
      release: () => Promise.resolve(),
    },
    store,
    metrics: {
      incidentRetention: {
        inc: ({ result }, value = 1) => {
          counts[result] = (counts[result] ?? 0) + value;
        },
      },
    },
    logger: createLogger({ service: 't', level: 'silent' }),
    retentionDays: 730,
    intervalMs: 3_600_000,
    txTimeoutMs: 120_000,
    now: () => new Date('2026-12-03T00:00:00.000Z'),
  });
  return { retention, calls, counts };
}

describe('AtpIncidentRetention (ATP-4 A10)', () => {
  it('purges email_threat incidents resolved before now − retention days, in batches', async () => {
    const h = harness({ deleted: [ATP_INCIDENT_RETENTION_BATCH, 3] });
    expect(await h.retention.runOnce()).toEqual({
      outcome: 'ok',
      deleted: ATP_INCIDENT_RETENTION_BATCH + 3,
    });
    expect(h.calls).toHaveLength(2);
    expect(h.calls[0]).toEqual({
      category: 'email_threat',
      before: new Date(Date.parse('2026-12-03T00:00:00.000Z') - 730 * 86_400_000),
      limit: ATP_INCIDENT_RETENTION_BATCH,
    });
    expect(h.counts).toEqual({ deleted: ATP_INCIDENT_RETENTION_BATCH + 3, ok: 1 });
  });

  it('does nothing without the leader lock', async () => {
    const h = harness({ leader: false });
    expect(await h.retention.runOnce()).toEqual({ outcome: 'not_leader', deleted: 0 });
    expect(h.calls).toEqual([]);
    expect(h.counts).toEqual({ skipped_not_leader: 1 });
  });

  it('a database error is counted and retried next pass (never thrown)', async () => {
    const h = harness({ fail: true });
    expect(await h.retention.runOnce()).toEqual({ outcome: 'error', deleted: 0 });
    expect(h.counts).toEqual({ error: 1 });
  });
});
