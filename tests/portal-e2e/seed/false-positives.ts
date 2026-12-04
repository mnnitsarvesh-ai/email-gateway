import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '@email-gateway/database';

/**
 * Step ATP-9 (docs/plan/steps/48-atp-monitoring-acceptance.md M3, M8): two `continued` URL clicks
 * of alpha (false-positive signals of the source `url_warn_continue`; the seeded `warned` clicks
 * are their base), dated in the last hours so the default 7-day window of `/false-positives`
 * holds them. Synthetic: reason codes and enums only, no URL is stored on the click.
 */
export interface FalsePositiveSeed {
  /** Public ids of the continued clicks, newest first (the list order). */
  clickIds: string[];
}

export async function seedFalsePositives(
  p: PrismaClient,
  organizationId: bigint,
  messages: readonly { id: bigint; receivedAt: Date }[],
): Promise<FalsePositiveSeed> {
  const now = Date.now();
  const clickIds: string[] = [];
  for (const [index, m] of messages.slice(0, 2).entries()) {
    const publicId = randomUUID();
    const clickedAt = new Date(
      Math.max(m.receivedAt.getTime() + 60_000, now - (60 + index * 10) * 60_000),
    );
    await p.urlClickEvent.create({
      data: {
        clickedAt,
        publicId,
        organizationId,
        messageId: m.id,
        messageReceivedAt: m.receivedAt,
        urlSeq: 0,
        decision: 'continued',
        verdict: 'suspicious',
        reasonCodes: ['url.credential_form'],
        tokenKid: 1,
        clientNetwork: '203.0.113.0/24',
        durationMs: 5,
      },
    });
    clickIds.push(publicId);
  }
  return { clickIds };
}
