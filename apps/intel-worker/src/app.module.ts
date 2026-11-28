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
  CorrelationModule,
  DatabaseModule,
  HealthModule,
  MetricsModule,
  MetricsService,
  PrismaService,
  RedisModule,
  RedisService,
} from '@email-gateway/common';
import { createLogger, type Logger } from '@email-gateway/logger';
import { IntelComponents } from './components';
import type { IntelWorkerConfig } from './config';
import { IntelMetrics } from './metrics/intel-metrics';
import { RSPAMD_MAP_SERVICE, RspamdMapController } from './rspamd/map.controller';

export const SERVICE_NAME = 'intel-worker';
export const INTEL_COMPONENTS = Symbol('INTEL_COMPONENTS');
/** The leader / source lock connection (GET_LOCK on its own connection). */
export const INTEL_LOCKS = Symbol('INTEL_LOCKS');

/** Starts the loops after bootstrap; stops them (waiting for runs) on shutdown. */
@Injectable()
export class IntelRuntime implements OnApplicationBootstrap, OnModuleDestroy {
  constructor(
    @Inject(INTEL_COMPONENTS) private readonly components: IntelComponents,
    @Inject(INTEL_LOCKS) private readonly locks: AdvisoryLocks,
  ) {}

  onApplicationBootstrap(): void {
    this.components.start();
  }

  async onModuleDestroy(): Promise<void> {
    await this.components.stop();
    await this.locks.close().catch(() => undefined);
  }
}

/**
 * intel-worker (step ATP-1 TI10, ADR-0108; docs/deployment/intel-worker.md): feed syncs
 * (leader-elected scheduler `eg:intel:scheduler`, per-source locks `eg:intel:source:<id>`), the
 * hourly maintenance (`eg:intel:maintenance`), the sightings flush (`eg:intel:sightings`) and the
 * optional Rspamd host map. Data plane: the MySQL writer through `gateway_intel` (the
 * threat-intelligence tables only) and Redis (sightings buckets); no broker, no S3, no event.
 * HTTP `INTEL_WORKER_HTTP_PORT` (3088): `/health/live`, `/health/ready` (MySQL, Redis), `/metrics`
 * and `/maps/eg-bad-url-hosts.map` (404 unless `TI_RSPAMD_MAP_ENABLED`).
 */
@Module({})
export class AppModule {
  static forRoot(config: Readonly<IntelWorkerConfig>): DynamicModule {
    const logger: Logger = createLogger({
      service: SERVICE_NAME,
      level: config.LOG_LEVEL,
      version: config.SERVICE_VERSION,
    });
    return {
      module: AppModule,
      imports: [
        CorrelationModule,
        DatabaseModule.forRoot({
          url: config.INTEL_DATABASE_URL,
          // Concurrent syncs (one transaction each), maintenance, the flush, gauges and the map.
          connectionLimit: config.TI_SYNC_CONCURRENCY + 4,
          poolTimeoutSeconds: 30,
        }),
        RedisModule.forRoot({ url: config.REDIS_URL }),
        MetricsModule.forRoot({ service: SERVICE_NAME }),
        HealthModule.forRoot({
          service: { name: SERVICE_NAME, version: config.SERVICE_VERSION },
          indicators: [PrismaService, RedisService],
        }),
      ],
      controllers: [RspamdMapController],
      providers: [
        {
          provide: IntelMetrics,
          useFactory: (metrics: MetricsService) => new IntelMetrics(metrics),
          inject: [MetricsService],
        },
        { provide: INTEL_LOCKS, useFactory: () => new AdvisoryLocks(config.INTEL_DATABASE_URL) },
        {
          provide: INTEL_COMPONENTS,
          useFactory: (
            prisma: PrismaService,
            redis: RedisService,
            locks: AdvisoryLocks,
            metrics: IntelMetrics,
          ) =>
            new IntelComponents({
              config,
              prisma,
              redis: redis.client,
              locks,
              metrics,
              logger,
            }),
          inject: [PrismaService, RedisService, INTEL_LOCKS, IntelMetrics],
        },
        {
          provide: RSPAMD_MAP_SERVICE,
          useFactory: (components: IntelComponents) => components.map,
          inject: [INTEL_COMPONENTS],
        },
        IntelRuntime,
      ],
    };
  }
}
