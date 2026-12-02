import { type DynamicModule, Module } from '@nestjs/common';
import { HealthModule, MetricsModule } from '@email-gateway/common';
import { createLogger } from '@email-gateway/logger';
import type { RendererConfig } from './config';
import { BrowserPool } from './render/browser-pool';
import { RenderModule } from './render/render.module';

export const SERVICE_NAME = 'report-renderer';

/**
 * report-renderer (step AI-7b D1, ADR-0112): renders the stored assistant report HTML to PDF in
 * an inert headless Chromium (JavaScript off, every request aborted except the in-memory
 * document). No data credential (refused at start); its only network peer is the api. Health
 * (`browser` with the sandbox mode) and metrics on REPORT_RENDER_HTTP_PORT, next to
 * `POST /v1/render/pdf`.
 */
@Module({})
export class AppModule {
  static forRoot(config: Readonly<RendererConfig>): DynamicModule {
    const logger = createLogger({
      service: SERVICE_NAME,
      level: config.LOG_LEVEL,
      version: config.SERVICE_VERSION,
    });
    // One module object for both imports: Nest deduplicates it, so there is ONE BrowserPool.
    const renderModule = RenderModule.forRoot(config, logger);
    return {
      module: AppModule,
      imports: [
        MetricsModule.forRoot({ service: SERVICE_NAME }),
        renderModule,
        HealthModule.forRoot({
          service: { name: SERVICE_NAME, version: config.SERVICE_VERSION },
          indicators: [BrowserPool],
          imports: [renderModule],
        }),
      ],
    };
  }
}
