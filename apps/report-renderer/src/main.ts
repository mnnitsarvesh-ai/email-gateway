import { bootstrapService } from '@email-gateway/common';
import { AppModule, SERVICE_NAME } from './app.module';
import { loadRendererConfig } from './config';
import { renderBodyReader } from './render/body-reader';
import { bodyLimitBytes } from './render/contract';

// Refuses to start when a database, Redis, S3, broker, assistant, auth, MySQL, archive or URL
// token/cache key is present (step AI-7b D1, I33).
const config = loadRendererConfig();

void bootstrapService({
  name: SERVICE_NAME,
  version: config.SERVICE_VERSION,
  logLevel: config.LOG_LEVEL,
  rootModule: AppModule.forRoot(config),
  port: config.REPORT_RENDER_HTTP_PORT,
  host: config.HTTP_HOST,
  configure: (app) => {
    // The render route's own bounded body reader, ahead of Nest's global JSON parser (which keeps
    // its default limit for every other route and skips the already consumed request).
    app.use(
      '/v1/render/pdf',
      renderBodyReader(bodyLimitBytes(config.REPORT_RENDER_MAX_HTML_BYTES)),
    );
  },
});
