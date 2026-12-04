import { Module } from '@nestjs/common';
import { TenantDataModule } from '../tenant-data/tenant-data.module';
import { FalsePositivesController } from './controllers/false-positives.controller';
import { FalsePositiveCandidatesRepository } from './repositories/false-positive-candidates.repository';
import { FalsePositiveReviewsRepository } from './repositories/false-positive-reviews.repository';
import { FalsePositiveMetrics } from './services/false-positive-metrics';
import { FalsePositivesService } from './services/false-positives.service';

/**
 * False-positive signals and review decisions, api side (step ATP-9 M3–M5,
 * docs/plan/steps/48-atp-monitoring-acceptance.md): candidates computed on read (replica) from
 * BEC false-positive feedback, policy-quarantine releases and URL warn-continue clicks; the
 * analyst's decision stored in `false_positive_reviews` (migration 55, writer, audited,
 * `fp_reviews_total`). Routes `GET /false-positives` and `PUT
 * /false-positives/{source}/{sourceId}/review` (FalsePositivesController); the per-tenant rates
 * are `GET /reports/false-positives` (reports module).
 */
@Module({
  imports: [TenantDataModule],
  controllers: [FalsePositivesController],
  providers: [
    FalsePositiveCandidatesRepository,
    FalsePositiveReviewsRepository,
    FalsePositiveMetrics,
    FalsePositivesService,
  ],
  exports: [FalsePositivesService],
})
export class FalsePositivesModule {}
