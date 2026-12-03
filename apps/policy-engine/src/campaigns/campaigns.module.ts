import {
  type DynamicModule,
  Inject,
  Injectable,
  Module,
  type OnApplicationBootstrap,
  type OnModuleDestroy,
} from '@nestjs/common';
import {
  AdvisoryLocks,
  AMQP_MESSAGING_METRICS,
  AmqpConnection,
  ConfirmPublisher,
  type MessagingMetrics,
  MetricsService,
  PrismaService,
  RedisService,
} from '@email-gateway/common';
import type { Logger } from '@email-gateway/logger';
import {
  emailThreatIncidentHandler,
  IncidentCategoryRegistry,
  IncidentStore,
} from '@email-gateway/security-incidents';
import type { WorkerConfig } from '../config';
import { CampaignMetrics } from '../metrics/campaign-metrics';
import { CampaignsConsumer, createCampaignsFeed } from './campaigns.consumer';
import { CampaignCorrelator } from './correlator';
import { CampaignFactsReader } from './facts';
import { CampaignPersistence } from './persistence';
import { CampaignRetention } from './retention';
import { CampaignWindowStore } from './window-store';

/** The lifecycle job's advisory locks (a dedicated connection; tests override it). */
export const CAMPAIGN_RETENTION_LOCKS = Symbol('CAMPAIGN_RETENTION_LOCKS');
const CAMPAIGN_INCIDENTS = Symbol('CAMPAIGN_INCIDENT_STORE');

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

/** Starts the consumer and the lifecycle job after bootstrap; stops them before the clients close. */
@Injectable()
export class CampaignsRuntime implements OnApplicationBootstrap, OnModuleDestroy {
  constructor(
    @Inject(CampaignsConsumer) private readonly consumer: CampaignsConsumer,
    @Inject(CampaignRetention) private readonly retention: CampaignRetention,
    @Inject(CAMPAIGN_RETENTION_LOCKS) private readonly locks: AdvisoryLocks,
  ) {}

  onApplicationBootstrap(): void {
    this.consumer.start();
    this.retention.start();
  }

  async onModuleDestroy(): Promise<void> {
    await this.consumer.stop();
    await this.retention.stop();
    await this.locks.close().catch(() => undefined);
  }
}

/**
 * The `campaigns` role (step ATP-5 C4, C10; docs/plan/steps/45-atp-campaign-correlation.md,
 * ADR-0117): the consumer of `email.campaigns` (ledger `policy-engine.campaigns`) with the
 * correlator (writer facts, per-organization Redis windows and lock, decision, one writer
 * transaction with members, indicators, events, outbox and the incident hand-off) and the
 * leader-locked lifecycle job (dormant transition and purge). Needs the global `AmqpModule`,
 * `RedisModule`, `DatabaseModule` and `MetricsModule`.
 */
@Module({})
export class CampaignsModule {
  static forRoot(config: Readonly<WorkerConfig>, logger: Logger): DynamicModule {
    return {
      module: CampaignsModule,
      providers: [
        {
          provide: CampaignMetrics,
          useFactory: (metrics: MetricsService) => new CampaignMetrics(metrics),
          inject: [MetricsService],
        },
        {
          provide: CAMPAIGN_INCIDENTS,
          useFactory: () =>
            new IncidentStore({
              registry: new IncidentCategoryRegistry([emailThreatIncidentHandler()]),
            }),
        },
        {
          provide: CampaignCorrelator,
          useFactory: (
            prisma: PrismaService,
            redis: RedisService,
            incidents: IncidentStore,
            metrics: CampaignMetrics,
          ) =>
            new CampaignCorrelator({
              prisma,
              facts: new CampaignFactsReader(),
              windows: new CampaignWindowStore(redis.client, {
                windowMs: config.CAMPAIGN_WINDOW_HOURS * HOUR_MS,
                maxMembers: config.CAMPAIGN_MAX_WINDOW_MEMBERS,
                campaignTtlMs: config.CAMPAIGN_ACTIVE_DAYS * DAY_MS,
                lockTtlMs: config.CAMPAIGN_LOCK_TTL_MS,
                lockWaitMs: config.CAMPAIGN_LOCK_WAIT_MS,
              }),
              persistence: new CampaignPersistence({
                incidents,
                maxIndicators: config.CAMPAIGN_MAX_INDICATORS,
                incidentMinSeverity: config.CAMPAIGN_INCIDENT_MIN_SEVERITY,
              }),
              metrics,
              logger,
              enabled: config.CAMPAIGN_CORRELATION_ENABLED,
              minMessages: config.CAMPAIGN_MIN_MESSAGES,
              minThreatMessages: config.CAMPAIGN_MIN_THREAT_MESSAGES,
              backfillMax: config.CAMPAIGN_BACKFILL_MAX,
              txTimeoutMs: config.CAMPAIGN_DB_TX_TIMEOUT_MS,
            }),
          inject: [PrismaService, RedisService, CAMPAIGN_INCIDENTS, CampaignMetrics],
        },
        {
          provide: CampaignsConsumer,
          useFactory: (
            connection: AmqpConnection,
            publisher: ConfirmPublisher,
            messaging: MessagingMetrics | null,
            correlator: CampaignCorrelator,
          ) =>
            new CampaignsConsumer(
              createCampaignsFeed({
                connection,
                publisher,
                prefetch: config.CAMPAIGN_PREFETCH,
                logger,
                ...(messaging ? { metrics: messaging } : {}),
              }),
              correlator,
            ),
          inject: [AmqpConnection, ConfirmPublisher, AMQP_MESSAGING_METRICS, CampaignCorrelator],
        },
        // GET_LOCK on its own connection, like the quarantine sweeper.
        {
          provide: CAMPAIGN_RETENTION_LOCKS,
          useFactory: () => new AdvisoryLocks(config.DATABASE_URL),
        },
        {
          provide: CampaignRetention,
          useFactory: (prisma: PrismaService, locks: AdvisoryLocks, metrics: CampaignMetrics) =>
            new CampaignRetention({
              prisma,
              locks,
              metrics,
              logger,
              activeDays: config.CAMPAIGN_ACTIVE_DAYS,
              retentionDays: config.CAMPAIGN_RETENTION_DAYS,
              intervalMs: config.CAMPAIGN_RETENTION_INTERVAL_MS,
              txTimeoutMs: config.CAMPAIGN_DB_TX_TIMEOUT_MS,
            }),
          inject: [PrismaService, CAMPAIGN_RETENTION_LOCKS, CampaignMetrics],
        },
        CampaignsRuntime,
      ],
      exports: [CampaignsConsumer, CampaignRetention, CampaignCorrelator],
    };
  }
}
