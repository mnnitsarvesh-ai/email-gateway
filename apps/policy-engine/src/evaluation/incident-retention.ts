import { sleep as defaultSleep, withTransactionDefaults } from '@email-gateway/common';
import type { PrismaClient } from '@email-gateway/database';
import type { Logger } from '@email-gateway/logger';
import {
  EMAIL_THREAT_INCIDENT_CATEGORY,
  type IncidentStore,
} from '@email-gateway/security-incidents';
import type { LeaderLock } from '../quarantine/sweeper';

/** One cluster-wide leader of the ATP incident retention (step ATP-4 A10). */
export const ATP_INCIDENT_RETENTION_LOCK = 'eg:policy-atp-incident-retention';
/** Incidents per purge transaction and transactions per pass (bounded work; the next pass continues). */
export const ATP_INCIDENT_RETENTION_BATCH = 500;
const MAX_BATCHES = 20;
const DAY_MS = 86_400_000;

/** The `policy_atp_incident_retention_total{result}` sink. */
export interface IncidentRetentionMetrics {
  incidentRetention: { inc(labels: { result: string }, value?: number): void };
}

export interface AtpIncidentRetentionOptions {
  prisma: PrismaClient;
  locks: LeaderLock;
  store: Pick<IncidentStore, 'purgeClosedIncidents'>;
  metrics: IncidentRetentionMetrics;
  logger: Logger;
  /** POLICY_ATP_INCIDENT_RETENTION_DAYS (30–3650). */
  retentionDays: number;
  /** POLICY_ATP_INCIDENT_RETENTION_INTERVAL_MS. */
  intervalMs: number;
  /** POLICY_DB_TX_TIMEOUT_MS. */
  txTimeoutMs: number;
  /** Lock name (default `eg:policy-atp-incident-retention`; tests use a per-run name). */
  lockName?: string;
  now?: () => Date;
  sleep?: (ms: number, signal: AbortSignal) => Promise<boolean>;
}

export interface RetentionReport {
  outcome: 'not_leader' | 'error' | 'ok';
  deleted: number;
}

/**
 * The retention of closed `email_threat` incidents (step ATP-4 A10, design §7; product-owner
 * decision D5 approved 2026-12-03): while this process holds
 * `GET_LOCK('eg:policy-atp-incident-retention')` (a dedicated connection, like the quarantine
 * sweeper), every POLICY_ATP_INCIDENT_RETENTION_INTERVAL_MS it deletes, in bounded batches of one
 * writer transaction each, the closed incidents (`false_positive`, `resolved`) resolved more than
 * POLICY_ATP_INCIDENT_RETENTION_DAYS ago with their events and links
 * (`IncidentStore.purgeClosedIncidents`; organizations under an active legal hold are skipped).
 * Active incidents are never purged. Failures are logged (no ids) and retried next pass.
 */
export class AtpIncidentRetention {
  readonly lockName: string;
  private readonly logger: Logger;
  private readonly now: () => Date;
  private readonly sleepFn: (ms: number, signal: AbortSignal) => Promise<boolean>;
  private readonly tx: PrismaClient;
  private abort = new AbortController();
  private loop: Promise<void> | undefined;

  constructor(private readonly options: AtpIncidentRetentionOptions) {
    this.lockName = options.lockName ?? ATP_INCIDENT_RETENTION_LOCK;
    this.logger = options.logger.child({ component: 'atp-incident-retention' });
    this.now = options.now ?? (() => new Date());
    this.sleepFn = options.sleep ?? defaultSleep;
    this.tx = withTransactionDefaults(options.prisma, { timeoutMs: options.txTimeoutMs });
  }

  get running(): boolean {
    return this.loop !== undefined;
  }

  start(): void {
    if (this.loop) return;
    this.abort = new AbortController();
    this.loop = this.run(this.abort.signal);
    this.logger.info(
      {
        intervalMs: this.options.intervalMs,
        retentionDays: this.options.retentionDays,
        lock: this.lockName,
      },
      'atp incident retention started',
    );
  }

  async stop(): Promise<void> {
    this.abort.abort();
    await this.loop;
    this.loop = undefined;
    await this.options.locks.release(this.lockName).catch(() => undefined);
  }

  /** One pass: the lock, then up to `MAX_BATCHES` purge transactions. */
  async runOnce(): Promise<RetentionReport> {
    const { metrics } = this.options;
    let leader: boolean;
    try {
      leader = await this.options.locks.ensure(this.lockName);
    } catch (err) {
      metrics.incidentRetention.inc({ result: 'error' });
      this.logger.warn(
        { errName: (err as Error).name },
        'atp incident retention lock check failed',
      );
      return { outcome: 'error', deleted: 0 };
    }
    if (!leader) {
      metrics.incidentRetention.inc({ result: 'skipped_not_leader' });
      return { outcome: 'not_leader', deleted: 0 };
    }
    const before = new Date(this.now().getTime() - this.options.retentionDays * DAY_MS);
    let deleted = 0;
    try {
      for (let batch = 0; batch < MAX_BATCHES; batch += 1) {
        const result = await this.tx.$transaction((tx) =>
          this.options.store.purgeClosedIncidents(tx, {
            category: EMAIL_THREAT_INCIDENT_CATEGORY,
            before,
            limit: ATP_INCIDENT_RETENTION_BATCH,
          }),
        );
        deleted += result.deleted;
        if (result.deleted < ATP_INCIDENT_RETENTION_BATCH) break;
      }
    } catch (err) {
      if (deleted > 0) metrics.incidentRetention.inc({ result: 'deleted' }, deleted);
      metrics.incidentRetention.inc({ result: 'error' });
      this.logger.warn(
        { errName: (err as Error).name, errCode: (err as { code?: string }).code, deleted },
        'atp incident retention failed; retried next pass',
      );
      return { outcome: 'error', deleted };
    }
    if (deleted > 0) {
      metrics.incidentRetention.inc({ result: 'deleted' }, deleted);
      this.logger.info({ deleted, before: before.toISOString() }, 'atp incident retention');
    }
    metrics.incidentRetention.inc({ result: 'ok' });
    return { outcome: 'ok', deleted };
  }

  private async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      await this.runOnce();
      const slept = await this.sleepFn(this.options.intervalMs, signal);
      if (!slept) break;
    }
  }
}
