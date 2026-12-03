import { createLogger } from '@email-gateway/logger';
import type { PrismaClient } from '@email-gateway/database';
import { describe, expect, it } from 'vitest';
import { CampaignRetention } from './retention';

const NOW = new Date('2026-12-03T00:00:00.000Z');
const DAY = 86_400_000;

/** Step ATP-5 C10: the leader-locked campaign lifecycle job (fake writer). */
function harness(options: {
  leader?: boolean;
  active?: Array<{ id: bigint; organizationId: bigint; lastSeenAt: Date }>;
  old?: Array<{ id: bigint; organizationId: bigint; lastSeenAt: Date }>;
  incidents?: Array<{ subjectRefId: bigint; organizationId: bigint; status: string }>;
  holds?: bigint[];
  fail?: boolean;
}) {
  const deleted: bigint[] = [];
  const dormant: bigint[] = [];
  const events: unknown[] = [];
  const tx = {
    threatCampaign: {
      findMany: ({ where }: { where: { status?: string; id?: { notIn: bigint[] } } }) => {
        if (options.fail) return Promise.reject(new Error('db down'));
        if (where.status === 'active') {
          return Promise.resolve(
            (options.active ?? [])
              .filter((c) => !dormant.includes(c.id))
              .map((c) => ({ ...c, memberCount: 3 })),
          );
        }
        const skip = where.id?.notIn ?? [];
        return Promise.resolve(
          (options.old ?? []).filter((c) => !deleted.includes(c.id) && !skip.includes(c.id)),
        );
      },
      updateMany: ({ where }: { where: { id: { in: bigint[] } } }) => {
        dormant.push(...where.id.in);
        return Promise.resolve({ count: where.id.in.length });
      },
      deleteMany: ({ where }: { where: { id: { in: bigint[] } } }) => {
        deleted.push(...where.id.in);
        return Promise.resolve({ count: where.id.in.length });
      },
    },
    threatCampaignEvent: {
      createMany: ({ data }: { data: unknown[] }) => {
        events.push(...data);
        return Promise.resolve({ count: data.length });
      },
    },
    securityIncident: { findMany: () => Promise.resolve(options.incidents ?? []) },
    archiveLegalHold: {
      findMany: () =>
        Promise.resolve((options.holds ?? []).map((organizationId) => ({ organizationId }))),
    },
  };
  const prisma = {
    $transaction: (fn: (t: unknown) => Promise<unknown>) => fn(tx),
  } as unknown as PrismaClient;
  const counts: Record<string, number> = {};
  const retention = new CampaignRetention({
    prisma,
    locks: {
      ensure: () => Promise.resolve(options.leader ?? true),
      release: () => Promise.resolve(),
    },
    metrics: {
      retention: {
        inc: ({ result }: { result: string }, value = 1) => {
          counts[result] = (counts[result] ?? 0) + value;
        },
      } as never,
    },
    logger: createLogger({ service: 't', level: 'silent' }),
    activeDays: 7,
    retentionDays: 365,
    intervalMs: 3_600_000,
    txTimeoutMs: 120_000,
    now: () => NOW,
  });
  return { retention, deleted, dormant, events, counts };
}

describe('CampaignRetention (C10)', () => {
  it('turns stale active campaigns dormant with a timeline event', async () => {
    const h = harness({
      active: [{ id: 1n, organizationId: 9n, lastSeenAt: new Date(NOW.getTime() - 8 * DAY) }],
    });
    expect(await h.retention.runOnce()).toMatchObject({ outcome: 'ok', dormant: 1, deleted: 0 });
    expect(h.dormant).toEqual([1n]);
    expect(h.events).toEqual([
      expect.objectContaining({ campaignId: 1n, eventType: 'dormant', occurredAt: NOW }),
    ]);
    expect(h.counts.dormant).toBe(1);
  });

  it('purges old campaigns but keeps those with an active incident or a held closed one', async () => {
    const old = new Date(NOW.getTime() - 400 * DAY);
    const h = harness({
      old: [
        { id: 1n, organizationId: 9n, lastSeenAt: old },
        { id: 2n, organizationId: 9n, lastSeenAt: old },
        { id: 3n, organizationId: 8n, lastSeenAt: old },
        { id: 4n, organizationId: 7n, lastSeenAt: old },
      ],
      incidents: [
        { subjectRefId: 2n, organizationId: 9n, status: 'investigating' },
        { subjectRefId: 3n, organizationId: 8n, status: 'resolved' },
        { subjectRefId: 4n, organizationId: 7n, status: 'resolved' },
      ],
      holds: [8n],
    });
    expect(await h.retention.runOnce()).toMatchObject({ outcome: 'ok', deleted: 2, skipped: 2 });
    expect(h.deleted.sort()).toEqual([1n, 4n]);
    expect(h.counts.skipped_incident).toBe(2);
  });

  it('does nothing when not the leader and fails safe on a read error', async () => {
    const follower = harness({ leader: false });
    expect(await follower.retention.runOnce()).toMatchObject({ outcome: 'not_leader' });
    const broken = harness({ fail: true, old: [{ id: 1n, organizationId: 9n, lastSeenAt: NOW }] });
    expect(await broken.retention.runOnce()).toMatchObject({ outcome: 'error', deleted: 0 });
    expect(broken.deleted).toEqual([]);
    expect(broken.counts.error).toBe(1);
  });
});
