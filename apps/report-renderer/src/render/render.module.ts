import {
  type DynamicModule,
  Inject,
  Injectable,
  Module,
  type OnApplicationBootstrap,
  type OnApplicationShutdown,
} from '@nestjs/common';
import type { Logger } from '@email-gateway/logger';
import type { RendererConfig } from '../config';
import { BrowserPool } from './browser-pool';
import { RenderController } from './render.controller';
import { RenderMetrics } from './render-metrics';
import { RenderService } from './render.service';

/** Launches the browser at start (readiness waits for it) and closes it at shutdown. */
@Injectable()
class BrowserLifecycle implements OnApplicationBootstrap, OnApplicationShutdown {
  constructor(@Inject(BrowserPool) private readonly pool: BrowserPool) {}

  onApplicationBootstrap(): void {
    void this.pool.launch().catch(() => undefined);
  }

  async onApplicationShutdown(): Promise<void> {
    await this.pool.close();
  }
}

/** The render endpoint, its browser and metrics (design D1). */
@Module({})
export class RenderModule {
  static forRoot(config: Readonly<RendererConfig>, logger: Logger): DynamicModule {
    return {
      module: RenderModule,
      controllers: [RenderController],
      providers: [
        RenderMetrics,
        {
          provide: BrowserPool,
          inject: [RenderMetrics],
          useFactory: (metrics: RenderMetrics) =>
            new BrowserPool({
              maxRendersPerBrowser: config.REPORT_RENDER_MAX_RENDERS_PER_BROWSER,
              logger,
              onRestart: (reason) => metrics.restart(reason),
            }),
        },
        {
          provide: RenderService,
          inject: [BrowserPool, RenderMetrics],
          useFactory: (pool: BrowserPool, metrics: RenderMetrics) =>
            new RenderService({ config, pool, logger, metrics }),
        },
        BrowserLifecycle,
      ],
      exports: [BrowserPool],
    };
  }
}
