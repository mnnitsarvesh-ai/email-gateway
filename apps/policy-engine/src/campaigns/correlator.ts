import { performance } from 'node:perf_hooks';
import { NonRetryableError, withTransactionDefaults } from '@email-gateway/common';
import { processOnce, type PrismaClient } from '@email-gateway/database';
import { type EventEnvelope, messageScannedV1 } from '@email-gateway/event-contracts';
import type { Logger } from '@email-gateway/logger';
import type { CampaignStrongKeyKind } from '@email-gateway/security-contracts';
import type { CampaignEventResult, CampaignMetrics } from '../metrics/campaign-metrics';
import { decideCampaign, type KeyWindow } from './decide';
import type { CampaignFactsReader } from './facts';
import {
  isThreat,
  type MessageFacts,
  sameTemplate,
  type StrongKey,
  strongKeys,
  templateSimhash,
} from './keys';
import type { CampaignPersistence, PersistDecision } from './persistence';
import type { CampaignWindowStore, WindowMember } from './window-store';

/** Ledger consumer of the `campaigns` role (topology v20 `email.campaigns`). */
export const CAMPAIGNS_CONSUMER = 'policy-engine.campaigns';

export interface CampaignCorrelatorOptions {
  prisma: PrismaClient;
  facts: CampaignFactsReader;
  windows: CampaignWindowStore;
  persistence: CampaignPersistence;
  metrics: CampaignMetrics;
  logger: Logger;
  /** CAMPAIGN_CORRELATION_ENABLED. */
  enabled: boolean;
  minMessages: number;
  minThreatMessages: number;
  /** CAMPAIGN_BACKFILL_MAX. */
  backfillMax: number;
  /** CAMPAIGN_DB_TX_TIMEOUT_MS: budget of the correlation writer transaction. */
  txTimeoutMs: number;
  consumer?: string;
  now?: () => Date;
}

/**
 * The campaign correlator of the policy-engine `campaigns` role (step ATP-5 C4;
 * docs/plan/steps/45-atp-campaign-correlation.md, ADR-0117). For one `mail.message.scanned.v1`:
 *
 * 1. `outcome = scanned` and `direction = inbound` only (others acknowledged and counted, no
 *    ledger row: the queue is lossy and not reconciled); disabled → acknowledged and counted;
 * 2. an event already in the ledger `policy-engine.campaigns` → duplicate;
 * 3. facts on the writer (message gone → acknowledged);
 * 4. under the organization's Redis lock: the window script for every strong key, the MySQL
 *    indicator fallback for keys without a Redis map, the decision, the seed backfill facts and
 *    one writer transaction (ledger row + `CampaignPersistence`);
 * 5. after commit: the Redis campaign map for the inserted members' strong keys (a failure is
 *    logged and counted; the MySQL fallback covers joins).
 *
 * Redis failures before the commit and lock timeouts are transient (retried by the queue).
 * Logs carry ids and counts only.
 */
export class CampaignCorrelator {
  private readonly consumer: string;
  private readonly now: () => Date;
  private readonly logger: Logger;
  private readonly tx: PrismaClient;

  constructor(private readonly options: CampaignCorrelatorOptions) {
    this.tx = withTransactionDefaults(options.prisma, {
      timeoutMs: options.txTimeoutMs,
      isolationLevel: 'ReadCommitted',
    });
    this.consumer = options.consumer ?? CAMPAIGNS_CONSUMER;
    this.now = options.now ?? (() => new Date());
    this.logger = options.logger.child({ component: 'campaign-correlator' });
  }

  /** Handles one event; returns the counted result. Throws to have the event retried. */
  async handle(event: EventEnvelope<unknown>): Promise<CampaignEventResult> {
    const started = performance.now();
    const result = await this.run(event).catch((error: unknown) => {
      this.options.metrics.events.inc({ result: 'error' });
      throw error;
    });
    this.options.metrics.events.inc({ result });
    if (result === 'seeded' || result === 'joined' || result === 'none') {
      this.options.metrics.duration.observe((performance.now() - started) / 1000);
    }
    return result;
  }

  private async run(event: EventEnvelope<unknown>): Promise<CampaignEventResult> {
    const parsed = messageScannedV1.safeParse(event.payload);
    if (!parsed.success) throw new NonRetryableError('payload_invalid');
    const p = parsed.data;
    if (!this.options.enabled) return 'disabled';
    if (p.direction !== 'inbound') return 'skipped_direction';
    if (p.outcome !== 'scanned') return 'skipped_outcome';
    const organizationId = BigInt(event.organizationId);
    const { prisma, facts, windows } = this.options;
    if (await this.processed(event.eventId)) return 'duplicate';

    const message = await facts.forRound(prisma, organizationId, {
      messageId: BigInt(p.messageId),
      receivedAt: new Date(p.receivedAt),
      scanId: BigInt(p.scanId),
    });
    if (message === null) return 'skipped_missing';
    const tenantDomains = await facts.tenantDomains(prisma, organizationId);
    const keys = strongKeys(message, tenantDomains);
    const simhash = templateSimhash(message);

    const outcome = await windows.withLock(organizationId, async (lease) => {
      const observed = await windows.observe(organizationId, keys, {
        messageId: message.messageId,
        receivedAt: message.receivedAt,
        threat: isThreat(message),
        simhash,
      });
      const refined = await this.refineBands(organizationId, observed, message, simhash);
      const withFallback = await this.verifyBandJoins(
        organizationId,
        await this.fallback(organizationId, refined),
        simhash,
      );
      let decision = decideCampaign(withFallback, {
        minMessages: this.options.minMessages,
        minThreatMessages: this.options.minThreatMessages,
      });
      for (let attempt = 0; attempt < 2; attempt += 1) {
        if (decision.action === 'none') {
          const done = await this.ledgerOnly(event.eventId);
          return done ? ({ kind: 'none' } as const) : ({ kind: 'duplicate' } as const);
        }
        const persistDecision: PersistDecision =
          decision.action === 'seed'
            ? { action: 'seed', kind: decision.kind, hash: decision.hash }
            : {
                action: 'join',
                campaignId: decision.campaignId,
                matchedKind: decision.matchedKind,
              };
        const backfill =
          decision.action === 'seed'
            ? await this.backfill(
                organizationId,
                { kind: decision.kind, hash: decision.hash },
                message,
              )
            : [];
        const ledger = await processOnce(this.tx, this.consumer, event.eventId, async (tx) => {
          const persisted = await this.options.persistence.persist(tx, {
            organizationId,
            decision: persistDecision,
            message,
            backfill,
            tenantDomains,
            now: this.now(),
            correlationId: event.correlationId,
          });
          // Commit only while this worker still holds the organization lock (rolled back and
          // retried otherwise).
          await lease.assertHeld();
          return persisted;
        });
        if (ledger.status === 'duplicate') return { kind: 'duplicate' } as const;
        const result = ledger.result;
        if (result.status === 'stale') {
          // The mapped campaign was purged: drop the stale map entries and decide again.
          const stale = withFallback.filter(
            (k) => decision.action === 'join' && k.campaignId === decision.campaignId,
          );
          await windows.unmap(organizationId, stale);
          for (const k of stale) k.campaignId = null;
          decision = decideCampaign(withFallback, {
            minMessages: this.options.minMessages,
            minThreatMessages: this.options.minThreatMessages,
          });
          continue;
        }
        return { kind: decision.action === 'seed' ? 'seed' : 'join', result } as const;
      }
      throw new Error('campaign correlation did not settle');
    });

    if (outcome.kind === 'duplicate') return 'duplicate';
    if (outcome.kind === 'none') return 'none';
    const { result } = outcome;
    if (result.created) this.options.metrics.created.inc();
    if (result.inserted.length > 0) this.options.metrics.membersAdded.inc(result.inserted.length);
    if (result.campaignId !== null && result.inserted.length > 0) {
      const mapKeys = new Map<string, StrongKey>();
      for (const m of result.inserted) {
        for (const k of strongKeys(m, tenantDomains)) mapKeys.set(`${k.kind}:${k.hash}`, k);
      }
      try {
        await windows.mapCampaign(organizationId, [...mapKeys.values()], result.campaignId);
      } catch (error) {
        this.options.metrics.redisAfterCommitErrors.inc();
        this.logger.warn(
          { campaignId: result.campaignId.toString(), errName: (error as Error).name },
          'campaign map write failed after commit; the indicator fallback covers joins',
        );
      }
    }
    this.logger.debug(
      {
        organizationId: organizationId.toString(),
        messageId: message.messageId.toString(),
        campaignId: result.campaignId?.toString() ?? null,
        created: result.created,
        inserted: result.inserted.length,
        severity: result.severity,
        incident: result.incident,
      },
      'campaign correlation committed',
    );
    return outcome.kind === 'seed' ? 'seeded' : 'joined';
  }

  private async processed(eventId: string): Promise<boolean> {
    const row = await this.options.prisma.messageIdempotency.findUnique({
      where: { consumer_eventId: { consumer: this.consumer, eventId } },
      select: { eventId: true },
    });
    return row !== null;
  }

  /** A correlation without a campaign still records its ledger row (redelivery is a duplicate). */
  private async ledgerOnly(eventId: string): Promise<boolean> {
    const result = await processOnce(this.tx, this.consumer, eventId, async () => {});
    return result.status === 'processed';
  }

  /**
   * Keys without a Redis map: the exact indicator of a campaign that still exists (C4 step 4a;
   * template bands have no indicator rows).
   */
  private async fallback(organizationId: bigint, keys: KeyWindow[]): Promise<KeyWindow[]> {
    const missing = keys.filter((k) => k.campaignId === null && k.kind !== 'template_band');
    if (missing.length === 0) return keys;
    const rows = await this.options.prisma.campaignIndicator.findMany({
      where: {
        organizationId,
        OR: missing.map((k) => ({
          kind: k.kind as Exclude<CampaignStrongKeyKind, 'template_band'>,
          valueHash: k.hash,
        })),
      },
      select: { kind: true, valueHash: true, campaignId: true },
      orderBy: { campaignId: 'asc' },
      take: 64,
    });
    const byKey = new Map<string, bigint>();
    for (const r of rows) {
      const id = `${r.kind}:${r.valueHash}`;
      if (!byKey.has(id)) byKey.set(id, r.campaignId);
    }
    return keys.map((k) =>
      k.campaignId === null && byKey.has(`${k.kind}:${k.hash}`)
        ? { ...k, campaignId: byKey.get(`${k.kind}:${k.hash}`)! }
        : k,
    );
  }

  /**
   * Template bands only find candidates (C3; review of ATP-5): a band window's counts are
   * recomputed over the members whose full SimHash is within `CAMPAIGN_TEMPLATE_MAX_DISTANCE` of
   * the message's (one member per message). Keys below the seed threshold keep their raw counts
   * (they cannot seed either way).
   */
  private async refineBands(
    organizationId: bigint,
    keys: KeyWindow[],
    message: MessageFacts,
    simhash: bigint | null,
  ): Promise<KeyWindow[]> {
    const { windows } = this.options;
    const out: KeyWindow[] = [];
    for (const k of keys) {
      if (k.kind !== 'template_band' || k.count < this.options.minMessages) {
        out.push(k);
        continue;
      }
      const near = (members: WindowMember[]): number => {
        const ids = new Set<string>();
        for (const m of members) {
          const self = m.messageId === message.messageId;
          if (
            self ||
            (simhash !== null && m.simhash !== null && sameTemplate(m.simhash, simhash))
          ) {
            ids.add(m.messageId.toString());
          }
        }
        return ids.size;
      };
      const count = near(await windows.members(organizationId, k, windows.maxMembers, 'w'));
      const threatCount =
        k.threatCount === 0
          ? 0
          : near(await windows.members(organizationId, k, windows.maxMembers, 't'));
      out.push({ ...k, count, threatCount });
    }
    return out;
  }

  /**
   * A template band maps to a campaign only through one of its members' bands: the join is kept
   * only when one of the campaign's `template` indicators (exact 16-hex SimHash) is within
   * `CAMPAIGN_TEMPLATE_MAX_DISTANCE` of the message's SimHash.
   */
  private async verifyBandJoins(
    organizationId: bigint,
    keys: KeyWindow[],
    simhash: bigint | null,
  ): Promise<KeyWindow[]> {
    const campaignIds = [
      ...new Set(
        keys
          .filter((k) => k.kind === 'template_band' && k.campaignId !== null)
          .map((k) => k.campaignId!),
      ),
    ];
    if (campaignIds.length === 0) return keys;
    const near = new Set<bigint>();
    if (simhash !== null) {
      const rows = await this.options.prisma.campaignIndicator.findMany({
        where: { organizationId, campaignId: { in: campaignIds }, kind: 'template' },
        select: { campaignId: true, displayValue: true },
        orderBy: [{ messageCount: 'desc' }, { id: 'asc' }],
        take: 500 * campaignIds.length,
      });
      for (const r of rows) {
        if (r.displayValue === null || !/^[0-9a-f]{16}$/.test(r.displayValue)) continue;
        if (sameTemplate(BigInt(`0x${r.displayValue}`), simhash)) near.add(r.campaignId);
      }
    }
    return keys.map((k) =>
      k.kind === 'template_band' && k.campaignId !== null && !near.has(k.campaignId)
        ? { ...k, campaignId: null }
        : k,
    );
  }

  /**
   * The seed key's window members' facts (≤ CAMPAIGN_BACKFILL_MAX; gone messages skipped; a
   * template-band seed takes only members of the same template).
   */
  private async backfill(
    organizationId: bigint,
    key: StrongKey,
    message: MessageFacts,
  ): Promise<MessageFacts[]> {
    const band = key.kind === 'template_band';
    const simhash = templateSimhash(message);
    const members = await this.options.windows.members(
      organizationId,
      key,
      band ? this.options.windows.maxMembers : this.options.backfillMax + 1,
    );
    const out: MessageFacts[] = [];
    const seen = new Set<string>();
    for (const m of members) {
      if (
        m.messageId === message.messageId &&
        m.receivedAt.getTime() === message.receivedAt.getTime()
      ) {
        continue;
      }
      if (band && (simhash === null || m.simhash === null || !sameTemplate(m.simhash, simhash))) {
        continue;
      }
      const id = `${m.messageId.toString()}@${m.receivedAt.getTime()}`;
      if (seen.has(id)) continue;
      seen.add(id);
      if (out.length >= this.options.backfillMax) break;
      const facts = await this.options.facts.forMember(this.options.prisma, organizationId, m);
      if (facts !== null) out.push(facts);
    }
    return out;
  }
}
