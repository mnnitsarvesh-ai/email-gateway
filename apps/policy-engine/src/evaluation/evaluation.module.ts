import {
  atoFactsRepositoryFor,
  DirectoryRepository,
  FactsRepository,
  SnapshotRepository,
} from '@email-gateway/policy-runtime';
import {
  type DynamicModule,
  Inject,
  Injectable,
  Module,
  type OnApplicationBootstrap,
  type OnModuleDestroy,
} from '@nestjs/common';
import {
  emailThreatIncidentHandler,
  IncidentCategoryRegistry,
  IncidentStore,
} from '@email-gateway/security-incidents';
import {
  AdvisoryLocks,
  AMQP_MESSAGING_METRICS,
  AmqpConnection,
  ConfirmPublisher,
  type MessagingMetrics,
  PrismaConsumerProgress,
  PrismaService,
} from '@email-gateway/common';
import type { Logger } from '@email-gateway/logger';
import type { WorkerConfig } from '../config';
import { URL_REWRITE_CONFIG } from '../core.module';
import { S3PolicyCopyWriter } from '../delivery/policy-copy';
import { CopyFactsReader, type PolicyUrlRewriteConfig } from '../delivery/policy-url-rewrite';
import { PolicyMetrics } from '../metrics/policy-metrics';
import { QuarantineMetrics } from '../metrics/quarantine-metrics';
import { QuarantineSettingsRepository } from '../quarantine/settings.repository';
import { QuarantineStoreWriter } from '../quarantine/store-writer';
import { PolicyEvaluationService } from './evaluation.service';
import { AtpIncidentRetention } from './incident-retention';
import { createPolicyEvaluateFeed, PolicyEvaluateConsumer } from './policy-evaluate.consumer';

/** The retention job's advisory locks (a dedicated connection; tests override it). */
export const RETENTION_LOCKS = Symbol('ATP_INCIDENT_RETENTION_LOCKS');

/**
 * Step ATP-4 A5: the incident store of the evaluation (category `email_threat`; the policy-engine
 * opens and links those incidents only).
 */
export function createEvaluationIncidentStore(): IncidentStore {
  return new IncidentStore({
    registry: new IncidentCategoryRegistry([emailThreatIncidentHandler()]),
  });
}

/**
 * Starts the consumer and the ATP incident retention job after bootstrap and stops them before
 * the clients close.
 */
@Injectable()
export class EvaluationRuntime implements OnApplicationBootstrap, OnModuleDestroy {
  constructor(
    @Inject(PolicyEvaluateConsumer) private readonly consumer: PolicyEvaluateConsumer,
    @Inject(AtpIncidentRetention) private readonly retention: AtpIncidentRetention,
    @Inject(RETENTION_LOCKS) private readonly locks: AdvisoryLocks,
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
 * The evaluation pipeline (role `evaluate`, step 5.2 P13; step 5.3 Q2–Q6, Q22, Q23):
 * `email.policy.evaluate` → `PolicyEvaluationService` (facts, snapshot, directory, per-recipient
 * evaluation, policy copy with banner and URL rewrite, decision row, lifecycle, recipients,
 * quarantine entries, outbox; step ATP-4: ESCALATE incidents and `atp_severity`) with the P24 and
 * Q29 metrics, and the leader-locked retention of closed `email_threat` incidents (ATP-4 A10). Needs the global `AmqpModule`,
 * `S3Module`, `MetricsModule` and `PolicyEngineCoreModule`.
 */
@Module({})
export class EvaluationModule {
  static forRoot(config: Readonly<WorkerConfig>, logger: Logger): DynamicModule {
    return {
      module: EvaluationModule,
      providers: [
        { provide: IncidentStore, useFactory: createEvaluationIncidentStore },
        // GET_LOCK on its own connection, like the quarantine sweeper.
        { provide: RETENTION_LOCKS, useFactory: () => new AdvisoryLocks(config.DATABASE_URL) },
        {
          provide: AtpIncidentRetention,
          useFactory: (
            prisma: PrismaService,
            locks: AdvisoryLocks,
            store: IncidentStore,
            metrics: PolicyMetrics,
          ) =>
            new AtpIncidentRetention({
              prisma,
              locks,
              store,
              metrics,
              logger,
              retentionDays: config.POLICY_ATP_INCIDENT_RETENTION_DAYS,
              intervalMs: config.POLICY_ATP_INCIDENT_RETENTION_INTERVAL_MS,
              txTimeoutMs: config.POLICY_DB_TX_TIMEOUT_MS,
            }),
          inject: [PrismaService, RETENTION_LOCKS, IncidentStore, PolicyMetrics],
        },
        {
          provide: PolicyEvaluationService,
          useFactory: (
            metrics: PolicyMetrics,
            facts: FactsRepository,
            snapshots: SnapshotRepository,
            directory: DirectoryRepository,
            copies: S3PolicyCopyWriter,
            store: QuarantineStoreWriter,
            settings: QuarantineSettingsRepository,
            copyFacts: CopyFactsReader,
            urlRewrite: PolicyUrlRewriteConfig,
            incidents: IncidentStore,
          ) =>
            new PolicyEvaluationService({
              incidents,
              facts,
              // Step 8.4 D23: ATO facts of authenticated outbound/internal senders.
              atoFacts: atoFactsRepositoryFor(metrics),
              snapshots,
              directory,
              copies,
              quarantine: {
                store,
                settings,
                copyFacts,
                urlRewrite,
                bannerMaxPartBytes: config.POLICY_BANNER_MAX_PART_BYTES,
                bounds: {
                  maxHoldDays: config.QUARANTINE_MAX_HOLD_DAYS,
                  maxReviewDays: config.QUARANTINE_MAX_REVIEW_DAYS,
                },
              },
              metrics,
              logger,
              copyTimeoutMs: Math.floor(config.POLICY_DB_TX_TIMEOUT_MS / 2),
            }),
          inject: [
            PolicyMetrics,
            FactsRepository,
            SnapshotRepository,
            DirectoryRepository,
            S3PolicyCopyWriter,
            QuarantineStoreWriter,
            QuarantineSettingsRepository,
            CopyFactsReader,
            URL_REWRITE_CONFIG,
            IncidentStore,
          ],
        },
        {
          provide: PolicyEvaluateConsumer,
          useFactory: (
            prisma: PrismaService,
            connection: AmqpConnection,
            publisher: ConfirmPublisher,
            messaging: MessagingMetrics | null,
            service: PolicyEvaluationService,
            metrics: PolicyMetrics,
            quarantine: QuarantineMetrics,
          ) =>
            new PolicyEvaluateConsumer(
              createPolicyEvaluateFeed({
                connection,
                publisher,
                prefetch: config.POLICY_EVALUATE_PREFETCH,
                logger,
                ...(messaging ? { metrics: messaging } : {}),
                progress: new PrismaConsumerProgress(prisma),
              }),
              service,
              prisma,
              metrics,
              config.POLICY_DB_TX_TIMEOUT_MS,
              undefined,
              quarantine,
            ),
          inject: [
            PrismaService,
            AmqpConnection,
            ConfirmPublisher,
            AMQP_MESSAGING_METRICS,
            PolicyEvaluationService,
            PolicyMetrics,
            QuarantineMetrics,
          ],
        },
        EvaluationRuntime,
      ],
      exports: [PolicyEvaluateConsumer],
    };
  }
}
