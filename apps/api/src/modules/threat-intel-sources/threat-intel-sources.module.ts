import { Module } from '@nestjs/common';
import { IdempotencyModule } from '../../http/idempotency/idempotency.module';
import { IntelSharedModule } from '../threat-intelligence/shared/intel-shared.module';
import { ThreatIntelSearchController } from './controllers/threat-intel-search.controller';
import { ThreatIntelSourcesController } from './controllers/threat-intel-sources.controller';
import { ThreatIntelSearchRepository } from './repositories/threat-intel-search.repository';
import { ThreatIntelSourcesRepository } from './repositories/threat-intel-sources.repository';
import { ThreatIntelSearchService } from './services/threat-intel-search.service';
import { ThreatIntelSourcesService } from './services/threat-intel-sources.service';
import { ThreatIntelSourceRateLimitGuard } from './threat-intel-rate-limit';

/**
 * Step ATP-1 (docs/plan/steps/39-atp-threat-intelligence.md §3.1, §6.2, TI5, TI11, D2): platform
 * threat-intelligence sources (licence-gated, disabled by default, write-only credentials),
 * sync requests and run history, and the cross-source search of platform rows. The intel-worker
 * syncs; the api never fetches a feed. Audit, transactions, idempotency, cursors and the database
 * clients are global.
 */
@Module({
  imports: [IdempotencyModule, IntelSharedModule],
  controllers: [ThreatIntelSourcesController, ThreatIntelSearchController],
  providers: [
    ThreatIntelSourcesRepository,
    ThreatIntelSourcesService,
    ThreatIntelSearchRepository,
    ThreatIntelSearchService,
    ThreatIntelSourceRateLimitGuard,
  ],
  exports: [ThreatIntelSourcesRepository],
})
export class ThreatIntelSourcesModule {}
