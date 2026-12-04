import { Injectable } from '@nestjs/common';
import { type Counter, MetricsService } from '@email-gateway/common';

/**
 * Series of the AI-assisted analysis (step ATP-8 A9). No label carries an organization, a user,
 * a target id or any text.
 */
@Injectable()
export class AiAnalysisMetrics {
  /** `outcome`: `ok`, a fallback reason, or `rate_limited` / `busy`. */
  readonly requests: Counter<'feature' | 'generated_by' | 'outcome'>;
  /** Sentences and recommendations dropped (or answers rejected) by the validator, by reason. */
  readonly drops: Counter<'reason'>;

  constructor(metrics: MetricsService) {
    this.requests = metrics.counter(
      'ai_analysis_requests_total',
      'AI-assisted analyses by feature, generator (ai or template) and outcome',
      ['feature', 'generated_by', 'outcome'],
    );
    this.drops = metrics.counter(
      'ai_analysis_output_drops_total',
      'Model output dropped or rejected by the server-side validator, by reason',
      ['reason'],
    );
  }
}
