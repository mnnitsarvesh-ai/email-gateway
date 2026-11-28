import { Module } from '@nestjs/common';
import { IdempotencyModule } from '../../http/idempotency/idempotency.module';
import { ThreatIntelSourcesModule } from '../threat-intel-sources/threat-intel-sources.module';
import { ThreatIntelIndicatorsController } from './indicators/threat-intel-indicators.controller';
import { ThreatIntelIndicatorsRepository } from './indicators/threat-intel-indicators.repository';
import { ThreatIntelIndicatorsService } from './indicators/threat-intel-indicators.service';
import { IntelSharedModule } from './shared/intel-shared.module';
import { ThreatIntelligenceController } from './threat-intelligence.controller';
import { ThreatIntelligenceRepository } from './threat-intelligence.repository';
import { ThreatIntelligenceService } from './threat-intelligence.service';

/**
 * Step 6.1 (docs/plan/steps/18-rest-api.md §3.3): the tenant lookup over threat intelligence
 * (`GET /threat-intelligence/lookup`); step ATP-1 (docs/plan/steps/39-atp-threat-intelligence.md
 * TI4, §6.2): the organization's own threat indicators and the summary, and the confidence gate
 * in the lookup answer.
 */
@Module({
  imports: [IdempotencyModule, IntelSharedModule, ThreatIntelSourcesModule],
  controllers: [ThreatIntelligenceController, ThreatIntelIndicatorsController],
  providers: [
    ThreatIntelligenceRepository,
    ThreatIntelligenceService,
    ThreatIntelIndicatorsRepository,
    ThreatIntelIndicatorsService,
  ],
})
export class ThreatIntelligenceModule {}
