import { randomUUID } from 'node:crypto';
import { createLogger } from '@email-gateway/logger';
import type { PrismaClient } from '@email-gateway/database';
import { EXAMPLE_EVENT_PAYLOADS } from '@email-gateway/event-contracts';
import { describe, expect, it } from 'vitest';
import { CampaignCorrelator } from './correlator';
import type { CampaignFactsReader } from './facts';
import type { CampaignPersistence } from './persistence';
import type { CampaignWindowStore } from './window-store';

const scanned = EXAMPLE_EVENT_PAYLOADS['mail.message.scanned.v1'] as Record<string, unknown>;
const event = (payload: Record<string, unknown>) => ({
  eventId: randomUUID(),
  eventType: 'mail.message.scanned.v1',
  occurredAt: '2026-11-01T10:15:31.000Z',
  correlationId: 'corr-12345678',
  organizationId: '42',
  payload,
});

/** Step ATP-5 C4 step 1: the acknowledged no-op paths (no reads, no lock, counted). */
function harness(options: { enabled?: boolean; processed?: boolean; message?: null } = {}) {
  const touched: string[] = [];
  const counts: Record<string, number> = {};
  const prisma = {
    messageIdempotency: {
      findUnique: () => {
        touched.push('ledger');
        return Promise.resolve(options.processed ? { eventId: 'x' } : null);
      },
    },
  } as unknown as PrismaClient;
  const correlator = new CampaignCorrelator({
    prisma,
    facts: {
      forRound: () => {
        touched.push('facts');
        return Promise.resolve(options.message ?? null);
      },
    } as unknown as CampaignFactsReader,
    windows: {
      withLock: () => {
        touched.push('lock');
        return Promise.reject(new Error('unexpected'));
      },
    } as unknown as CampaignWindowStore,
    persistence: {} as CampaignPersistence,
    metrics: {
      events: {
        inc: ({ result }: { result: string }) => (counts[result] = (counts[result] ?? 0) + 1),
      },
      duration: { observe: () => undefined },
    } as never,
    logger: createLogger({ service: 't', level: 'silent' }),
    enabled: options.enabled ?? true,
    minMessages: 3,
    minThreatMessages: 1,
    backfillMax: 200,
    txTimeoutMs: 120_000,
  });
  return { correlator, touched, counts };
}

describe('CampaignCorrelator no-op paths', () => {
  it('acknowledges non-inbound and failed rounds without any read', async () => {
    const h = harness();
    expect(await h.correlator.handle(event({ ...scanned, direction: 'outbound' }))).toBe(
      'skipped_direction',
    );
    expect(h.touched).toEqual([]);
    expect(h.counts.skipped_direction).toBe(1);
  });

  it('acknowledges and counts everything when disabled', async () => {
    const h = harness({ enabled: false });
    expect(await h.correlator.handle(event(scanned))).toBe('disabled');
    expect(h.touched).toEqual([]);
  });

  it('absorbs a processed event and a purged message', async () => {
    expect(await harness({ processed: true }).correlator.handle(event(scanned))).toBe('duplicate');
    const gone = harness({ message: null });
    expect(await gone.correlator.handle(event(scanned))).toBe('skipped_missing');
    expect(gone.touched).toEqual(['ledger', 'facts']);
  });

  it('dead-letters a malformed payload', async () => {
    const h = harness();
    await expect(h.correlator.handle(event({ messageId: 'x' }))).rejects.toThrow('payload_invalid');
    expect(h.counts.error).toBe(1);
  });
});
