import { Module } from '@nestjs/common';
import { IdempotencyModule } from '../../http/idempotency/idempotency.module';
import { TenantDataModule } from '../tenant-data/tenant-data.module';
import { MessageHeadersController } from './controllers/message-headers.controller';
import { MessageLifecycleController } from './controllers/message-lifecycle.controller';
import { MessageRevealController } from './controllers/message-reveal.controller';
import { MessageScansController } from './controllers/message-scans.controller';
import { MessagesController } from './controllers/messages.controller';
import { ApiLifecycleMetrics } from './lifecycle-metrics';
import { MessageRevealRateLimitGuard } from './message-reveal-rate-limit';
import { MessageDataRepository } from './repositories/message-data.repository';
import { MessageHeadersRepository } from './repositories/message-headers.repository';
import { MessageLifecycleReadRepository } from './repositories/message-lifecycle-read.repository';
import { MessageLifecycleRepository } from './repositories/message-lifecycle.repository';
import { MessageRevealRepository } from './repositories/message-reveal.repository';
import { MessageScansReadRepository } from './repositories/message-scans-read.repository';
import { LifecycleGateway } from './services/lifecycle-gateway';
import { MessageDataService } from './services/message-data.service';
import { MessageHeadersService } from './services/message-headers.service';
import { MessageLifecycleReadService } from './services/message-lifecycle-read.service';
import { MessageLifecycleService } from './services/message-lifecycle.service';
import { MessageRevealService } from './services/message-reveal.service';
import { MessageScansReadService } from './services/message-scans-read.service';

/**
 * Message lifecycle (step 3.3 L10, L12, docs/plan/steps/08-message-lifecycle.md): the lifecycle
 * and history reads (replica, PrismaReadService) and the administrative rescan and quarantine
 * release (writer, Idempotency-Key, audited), and the security scan results of step 4.1 S16
 * (replica), and (step 6.1 WP2) the message list, detail and recipients (replica, v1 cursors),
 * and (step 7.2 WP2, ADR-0062) the stored headers with the safe subset and the audited reveal
 * operations (`message:reveal`, rate limited, audit rows committed before any value is returned).
 * Every lifecycle write goes through
 * `@email-gateway/message-lifecycle` (LifecycleGateway). The shared building blocks (audit,
 * transactions, MetricsService) are global.
 */
@Module({
  imports: [IdempotencyModule, TenantDataModule],
  controllers: [
    MessagesController,
    MessageLifecycleController,
    MessageScansController,
    MessageHeadersController,
    MessageRevealController,
  ],
  providers: [
    MessageDataRepository,
    MessageDataService,
    MessageHeadersRepository,
    MessageHeadersService,
    MessageRevealRepository,
    MessageRevealService,
    MessageRevealRateLimitGuard,
    ApiLifecycleMetrics,
    LifecycleGateway,
    MessageLifecycleRepository,
    MessageLifecycleReadRepository,
    MessageLifecycleService,
    MessageLifecycleReadService,
    MessageScansReadRepository,
    MessageScansReadService,
  ],
  // Step 5.3: the quarantine module applies its lifecycle edges through the same door.
  // Step 6.1: the attachments and URL protection modules resolve messages through the data service.
  exports: [
    ApiLifecycleMetrics,
    LifecycleGateway,
    MessageLifecycleRepository,
    MessageDataService,
    MessageDataRepository,
    // Step ATP-8 (A1): the AI-assisted analysis reads the newest scan round as message facts.
    MessageScansReadService,
  ],
})
export class MessagesModule {}
