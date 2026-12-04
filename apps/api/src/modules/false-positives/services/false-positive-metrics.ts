import { Injectable } from '@nestjs/common';
import { type Counter, MetricsService } from '@email-gateway/common';
import { FALSE_POSITIVE_SOURCES, FALSE_POSITIVE_VERDICTS } from '../dto/false-positives.schemas';

/**
 * The api's false-positive review series (step ATP-9 M3, M4): `fp_reviews_total{source,verdict}`
 * counts stored review decisions that changed (an identical re-submission is not counted). The
 * recording rule `atp:fp_confirmed_ratio:7d` (infrastructure/monitoring/rules/atp.rules.yml)
 * reads it. Bounded labels; never a tenant, a user or an id.
 */
@Injectable()
export class FalsePositiveMetrics {
  readonly reviews: Counter<'source' | 'verdict'>;

  constructor(metrics: MetricsService) {
    this.reviews = metrics.counter(
      'fp_reviews_total',
      'False-positive review decisions stored or changed, by source (bec_feedback, quarantine_release, url_warn_continue) and verdict',
      ['source', 'verdict'],
    );
    // Zero series so the recording rule sees them before the first review.
    for (const source of FALSE_POSITIVE_SOURCES) {
      for (const verdict of FALSE_POSITIVE_VERDICTS) this.reviews.inc({ source, verdict }, 0);
    }
  }
}
