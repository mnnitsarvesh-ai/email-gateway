import type { Logger } from '@email-gateway/logger';
import {
  ThreatIntelCredentialCipher,
  type FeedHttpClient,
  type SightingsFlushRedisLike,
} from '@email-gateway/threat-intel';
import { DEFAULT_FEED_LIMITS } from '@email-gateway/threat-intel';
import type { DnsBackendFactory } from '@email-gateway/url-security';
import { protectedDomainsOf, thresholdsOf, type IntelWorkerConfig } from './config';
import { Maintenance } from './maintenance/maintenance';
import type { IntelMetrics, LeaderJobName } from './metrics/intel-metrics';
import { RspamdMapService } from './rspamd/map-service';
import { LeaderJob, Periodic, type LeaderLock } from './shared/loops';
import { SightingsFlusher } from './sightings/sightings-flush';
import { createFeedHttpClient } from './sync/feed-http';
import { LOCK_MAINTENANCE, LOCK_SCHEDULER, LOCK_SIGHTINGS } from './sync/policy';
import { Scheduler, SourceLocks } from './sync/scheduler';
import { SourceGauges } from './sync/source-gauges';
import { SqlSyncRepository, type IntelPrisma, type IntelSql } from './sync/sql-repository';
import { SyncRunner } from './sync/sync-runner';

/** Maintenance interval (TI10: hourly). */
export const MAINTENANCE_INTERVAL_MS = 3_600_000;
/** Gauge refresh interval of every replica. */
export const GAUGE_INTERVAL_MS = 30_000;

export interface IntelComponentsDeps {
  config: Readonly<IntelWorkerConfig>;
  prisma: IntelPrisma;
  redis: SightingsFlushRedisLike;
  locks: LeaderLock;
  metrics: IntelMetrics;
  logger: Logger;
  /** Tests: the feed client (default: the guarded client of the config). */
  http?: FeedHttpClient;
  /** Tests: DNS answers of the default guarded client. */
  dnsBackendFactory?: DnsBackendFactory;
  now?: () => Date;
}

/**
 * The intel-worker's components (TI10): the leader-elected scheduler, maintenance and sightings
 * flush, the per-replica source gauges and the optional Rspamd map. `start()` / `stop()` own the
 * loops; `stop()` waits for runs in flight.
 */
export class IntelComponents {
  readonly repo: SqlSyncRepository;
  readonly runner: SyncRunner<IntelSql>;
  readonly sourceLocks: SourceLocks;
  readonly scheduler: Scheduler;
  readonly maintenance: Maintenance;
  readonly sightings: SightingsFlusher;
  readonly gauges: SourceGauges;
  readonly map: RspamdMapService;
  private readonly jobs: LeaderJob[] = [];
  private readonly loops: Periodic[] = [];

  constructor(private readonly deps: IntelComponentsDeps) {
    const { config, prisma, metrics, logger } = deps;
    const thresholds = thresholdsOf(config);
    this.repo = new SqlSyncRepository(prisma);
    const http =
      deps.http ??
      createFeedHttpClient(config, {
        ...(deps.dnsBackendFactory ? { dnsBackendFactory: deps.dnsBackendFactory } : {}),
        onResult: (result) => metrics.fetches.inc({ outcome: result.outcome }),
      });
    this.runner = new SyncRunner({
      repo: this.repo,
      cipher: ThreatIntelCredentialCipher.fromConfig(config),
      http,
      metrics,
      logger,
      config: {
        staleMinutes: config.TI_RUN_STALE_MINUTES,
        maxRemovalPercent: config.TI_MAX_REMOVAL_PERCENT,
        protectedDomains: protectedDomainsOf(config),
        thresholds,
        limits: {
          ...DEFAULT_FEED_LIMITS,
          maxBytes: config.TI_MAX_FEED_BYTES,
          maxJsonBytes: config.TI_MAX_JSON_BYTES,
          maxEntries: config.TI_MAX_INDICATORS_PER_SOURCE,
          maxPages: config.TI_MAX_PAGES,
          maxMispEvents: config.TI_MISP_MAX_EVENTS,
        },
      },
      ...(deps.now ? { now: deps.now } : {}),
    });
    this.sourceLocks = new SourceLocks(deps.locks);
    this.scheduler = new Scheduler({
      dueSources: (now, limit) => this.repo.dueSources(now, limit),
      runner: this.runner,
      sourceLocks: this.sourceLocks,
      concurrency: config.TI_SYNC_CONCURRENCY,
      logger,
      ...(deps.now ? { now: deps.now } : {}),
    });
    this.maintenance = new Maintenance({
      prisma,
      sourceLocks: this.sourceLocks,
      metrics,
      logger,
      config: {
        expiredRetentionDays: config.TI_EXPIRED_RETENTION_DAYS,
        syncRunRetentionDays: config.TI_SYNC_RUN_RETENTION_DAYS,
        staleMinutes: config.TI_RUN_STALE_MINUTES,
      },
      ...(deps.now ? { now: deps.now } : {}),
    });
    this.sightings = new SightingsFlusher({
      redis: deps.redis,
      sql: prisma,
      metrics,
      logger,
      ...(deps.now ? { now: deps.now } : {}),
    });
    this.gauges = new SourceGauges({
      sourceHealth: () => this.repo.sourceHealth(),
      metrics,
      ...(deps.now ? { now: deps.now } : {}),
    });
    this.map = new RspamdMapService({
      sql: prisma,
      metrics,
      logger,
      enabled: config.TI_RSPAMD_MAP_ENABLED,
      maxEntries: config.TI_RSPAMD_MAP_MAX_ENTRIES,
      thresholds,
      ...(deps.now ? { now: deps.now } : {}),
    });

    const leader = (job: LeaderJobName) => (isLeader: boolean) =>
      metrics.leader.set({ job }, isLeader ? 1 : 0);
    this.jobs.push(
      new LeaderJob(
        'scheduler',
        LOCK_SCHEDULER,
        config.TI_SCHEDULER_TICK_SECONDS * 1000,
        async () => {
          await this.scheduler.tick();
        },
        { locks: deps.locks, logger, onLeadership: leader('scheduler') },
      ),
      new LeaderJob(
        'maintenance',
        LOCK_MAINTENANCE,
        MAINTENANCE_INTERVAL_MS,
        async () => {
          await this.maintenance.runOnce();
        },
        { locks: deps.locks, logger, onLeadership: leader('maintenance') },
      ),
    );
    if (config.TI_SIGHTINGS_ENABLED) {
      this.jobs.push(
        new LeaderJob(
          'sightings',
          LOCK_SIGHTINGS,
          config.TI_SIGHTINGS_FLUSH_SECONDS * 1000,
          async () => {
            await this.sightings.runOnce();
          },
          { locks: deps.locks, logger, onLeadership: leader('sightings') },
        ),
      );
    }
    this.loops.push(
      new Periodic(
        'gauges',
        GAUGE_INTERVAL_MS,
        async () => {
          await this.gauges.refresh();
        },
        logger,
      ),
    );
    if (config.TI_RSPAMD_MAP_ENABLED) {
      this.loops.push(
        new Periodic(
          'rspamd-map',
          config.TI_RSPAMD_MAP_REFRESH_SECONDS * 1000,
          async () => {
            await this.map.refresh();
          },
          logger,
        ),
      );
    }
  }

  start(): void {
    for (const loop of this.loops) loop.start();
    for (const job of this.jobs) job.start();
    this.deps.logger.info(
      {
        jobs: this.jobs.map((j) => j.name),
        concurrency: this.deps.config.TI_SYNC_CONCURRENCY,
        rspamdMap: this.deps.config.TI_RSPAMD_MAP_ENABLED,
        proxy: this.deps.config.TI_EGRESS_PROXY_URL !== undefined,
      },
      'intel-worker components started',
    );
  }

  async stop(): Promise<void> {
    await Promise.all(this.jobs.map((job) => job.stop()));
    await this.scheduler.stop();
    await Promise.all(this.loops.map((loop) => loop.stop()));
  }
}
