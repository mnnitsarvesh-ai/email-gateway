import { sleep as defaultSleep, withTransactionDefaults } from '@email-gateway/common';
import type { PrismaClient } from '@email-gateway/database';
import type { Logger } from '@email-gateway/logger';
import { isActiveSecurityIncidentStatus } from '@email-gateway/security-contracts';
import type { CampaignMetrics } from '../metrics/campaign-metrics';
import type { LeaderLock } from '../quarantine/sweeper';

/** One cluster-wide leader of the campaign lifecycle job (step ATP-5 C10). */
export const CAMPAIGN_RETENTION_LOCK = 'eg:policy-campaign-retention';
/** Campaigns per transaction and transactions per phase and pass (bounded work). */
export const CAMPAIGN_RETENTION_BATCH = 500;
const MAX_BATCHES = 20;
const DAY_MS = 86_400_000;

export interface CampaignRetentionOptions {
  prisma: PrismaClient;
  locks: LeaderLock;
  metrics: Pick<CampaignMetrics, 'retention'>;
  logger: Logger;
  /** CAMPAIGN_ACTIVE_DAYS. */
  activeDays: number;
  /** CAMPAIGN_RETENTION_DAYS (30–3650). */
  retentionDays: number;
  /** CAMPAIGN_RETENTION_INTERVAL_MS. */
  intervalMs: number;
  /** CAMPAIGN_DB_TX_TIMEOUT_MS. */
  txTimeoutMs: number;
  /** Restricts the job to these organizations (integration suites only). */
  organizationIds?: readonly bigint[];
  lockName?: string;
  batchSize?: number;
  now?: () => Date;
  sleep?: (ms: number, signal: AbortSignal) => Promise<boolean>;
}

export interface CampaignRetentionReport {
  outcome: 'not_leader' | 'error' | 'ok';
  dormant: number;
  deleted: number;
  skipped: number;
}

/**
 * The campaign lifecycle job of the `campaigns` role (step ATP-5 C10, product-owner decision D5;
 * pattern of the ATP-4 incident retention): while this process holds
 * `GET_LOCK('eg:policy-campaign-retention')`, every CAMPAIGN_RETENTION_INTERVAL_MS it
 *
 * 1. turns `active` campaigns whose last member is older than CAMPAIGN_ACTIVE_DAYS `dormant`
 *    (timeline event `dormant`, no outbox event);
 * 2. deletes campaigns whose last member is older than CAMPAIGN_RETENTION_DAYS (indicators and
 *    events by FK cascade), skipping a campaign with an active `email_threat` incident on subject
 *    `campaign`, or with any such incident while its organization has an active legal hold
 *    (fail-safe: a failed read fails the pass, nothing is deleted).
 *
 * `message_fingerprints` and `campaign_members` age out with their monthly partitions. Bounded
 * batches of one writer transaction each; failures are logged without ids and retried next pass.
 */
export class CampaignRetention {
  readonly lockName: string;
  private readonly logger: Logger;
  private readonly now: () => Date;
  private readonly sleepFn: (ms: number, signal: AbortSignal) => Promise<boolean>;
  private readonly tx: PrismaClient;
  private readonly batch: number;
  private abort = new AbortController();
  private loop: Promise<void> | undefined;

  constructor(private readonly options: CampaignRetentionOptions) {
    this.lockName = options.lockName ?? CAMPAIGN_RETENTION_LOCK;
    this.logger = options.logger.child({ component: 'campaign-retention' });
    this.now = options.now ?? (() => new Date());
    this.sleepFn = options.sleep ?? defaultSleep;
    this.batch = options.batchSize ?? CAMPAIGN_RETENTION_BATCH;
    this.tx = withTransactionDefaults(options.prisma, { timeoutMs: options.txTimeoutMs });
  }

  start(): void {
    if (this.loop) return;
    this.abort = new AbortController();
    this.loop = this.run(this.abort.signal);
    this.logger.info(
      {
        intervalMs: this.options.intervalMs,
        activeDays: this.options.activeDays,
        retentionDays: this.options.retentionDays,
      },
      'campaign retention started',
    );
  }

  async stop(): Promise<void> {
    this.abort.abort();
    await this.loop;
    this.loop = undefined;
    await this.options.locks.release(this.lockName).catch(() => undefined);
  }

  private get orgFilter() {
    return this.options.organizationIds
      ? { organizationId: { in: [...this.options.organizationIds] } }
      : {};
  }

  async runOnce(): Promise<CampaignRetentionReport> {
    const { metrics } = this.options;
    const report: CampaignRetentionReport = { outcome: 'ok', dormant: 0, deleted: 0, skipped: 0 };
    let leader: boolean;
    try {
      leader = await this.options.locks.ensure(this.lockName);
    } catch (err) {
      metrics.retention.inc({ result: 'error' });
      this.logger.warn({ errName: (err as Error).name }, 'campaign retention lock check failed');
      return { ...report, outcome: 'error' };
    }
    if (!leader) {
      metrics.retention.inc({ result: 'skipped_not_leader' });
      return { ...report, outcome: 'not_leader' };
    }
    const now = this.now();
    try {
      for (let i = 0; i < MAX_BATCHES; i += 1) {
        const n = await this.dormantBatch(now);
        report.dormant += n;
        if (n < this.batch) break;
      }
      const skippedIds: bigint[] = [];
      for (let i = 0; i < MAX_BATCHES; i += 1) {
        const r = await this.purgeBatch(now, skippedIds);
        report.deleted += r.deleted;
        report.skipped += r.skipped;
        if (r.seen < this.batch) break;
      }
    } catch (err) {
      metrics.retention.inc({ result: 'error' });
      this.count(report);
      this.logger.warn(
        { errName: (err as Error).name, errCode: (err as { code?: string }).code },
        'campaign retention failed; retried next pass',
      );
      return { ...report, outcome: 'error' };
    }
    this.count(report);
    metrics.retention.inc({ result: 'ok' });
    if (report.dormant + report.deleted + report.skipped > 0) {
      this.logger.info(
        { dormant: report.dormant, deleted: report.deleted, skipped: report.skipped },
        'campaign retention',
      );
    }
    return report;
  }

  private count(report: CampaignRetentionReport): void {
    const { metrics } = this.options;
    if (report.dormant > 0) metrics.retention.inc({ result: 'dormant' }, report.dormant);
    if (report.deleted > 0) metrics.retention.inc({ result: 'deleted' }, report.deleted);
    if (report.skipped > 0) metrics.retention.inc({ result: 'skipped_incident' }, report.skipped);
  }

  /** Active campaigns past CAMPAIGN_ACTIVE_DAYS → dormant (with a `dormant` event). */
  private async dormantBatch(now: Date): Promise<number> {
    const before = new Date(now.getTime() - this.options.activeDays * DAY_MS);
    return this.tx.$transaction(async (tx) => {
      const rows = await tx.threatCampaign.findMany({
        where: { status: 'active', lastSeenAt: { lt: before }, ...this.orgFilter },
        orderBy: [{ lastSeenAt: 'asc' }, { id: 'asc' }],
        take: this.batch,
        select: { id: true, organizationId: true, memberCount: true },
      });
      if (rows.length === 0) return 0;
      const updated = await tx.threatCampaign.updateMany({
        where: { id: { in: rows.map((r) => r.id) }, status: 'active', lastSeenAt: { lt: before } },
        data: { status: 'dormant', dormantAt: now, rowVersion: { increment: 1 } },
      });
      await tx.threatCampaignEvent.createMany({
        data: rows.map((r) => ({
          campaignId: r.id,
          organizationId: r.organizationId,
          eventType: 'dormant' as const,
          occurredAt: now,
          data: { memberCount: r.memberCount },
        })),
      });
      return updated.count;
    });
  }

  /** Campaigns past CAMPAIGN_RETENTION_DAYS → deleted unless an incident or a hold keeps them. */
  private async purgeBatch(
    now: Date,
    skippedIds: bigint[],
  ): Promise<{ seen: number; deleted: number; skipped: number }> {
    const before = new Date(now.getTime() - this.options.retentionDays * DAY_MS);
    return this.tx.$transaction(async (tx) => {
      const rows = await tx.threatCampaign.findMany({
        where: {
          lastSeenAt: { lt: before },
          ...this.orgFilter,
          ...(skippedIds.length > 0 ? { id: { notIn: skippedIds } } : {}),
        },
        orderBy: [{ lastSeenAt: 'asc' }, { id: 'asc' }],
        take: this.batch,
        select: { id: true, organizationId: true },
      });
      if (rows.length === 0) return { seen: 0, deleted: 0, skipped: 0 };
      const ids = rows.map((r) => r.id);
      const incidents = await tx.securityIncident.findMany({
        where: {
          category: 'email_threat',
          subjectType: 'campaign',
          subjectRefId: { in: ids },
          organizationId: { in: [...new Set(rows.map((r) => r.organizationId))] },
        },
        select: { subjectRefId: true, organizationId: true, status: true },
      });
      const holds = await tx.archiveLegalHold.findMany({
        where: {
          status: 'active',
          organizationId: { in: [...new Set(incidents.map((i) => i.organizationId))] },
        },
        distinct: ['organizationId'],
        select: { organizationId: true },
      });
      const held = new Set(holds.map((h) => h.organizationId));
      const keep = new Set<bigint>();
      for (const i of incidents) {
        if (isActiveSecurityIncidentStatus(i.status) || held.has(i.organizationId)) {
          keep.add(i.subjectRefId);
        }
      }
      const doomed = rows.filter((r) => !keep.has(r.id)).map((r) => r.id);
      skippedIds.push(...keep);
      const deleted =
        doomed.length > 0
          ? (await tx.threatCampaign.deleteMany({ where: { id: { in: doomed } } })).count
          : 0;
      return { seen: rows.length, deleted, skipped: keep.size };
    });
  }

  private async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      await this.runOnce();
      const slept = await this.sleepFn(this.options.intervalMs, signal);
      if (!slept) break;
    }
  }
}
