import { Injectable } from '@nestjs/common';
import { MetricsService } from '@email-gateway/common';
import type { RestartReason } from './browser-pool';

/** What the render service reports (implemented by RenderMetrics; a fake in unit tests). */
export interface RenderMetricsSink {
  /** One finished request: `outcome` = `ok` or the bounded error code (or `aborted`). */
  request(outcome: string, seconds: number): void;
  blocked(count: number): void;
  restart(reason: RestartReason): void;
  admission(inflight: number, queued: number): void;
}

/**
 * report-renderer series (design D1). Labels are bounded tokens; no organization, user or report
 * label exists (the renderer never learns them).
 */
@Injectable()
export class RenderMetrics implements RenderMetricsSink {
  private readonly requests;
  private readonly duration;
  private readonly blockedRequests;
  private readonly restarts;
  private readonly inflight;
  private readonly queueDepth;

  constructor(metrics: MetricsService) {
    this.requests = metrics.counter(
      'report_render_requests_total',
      'Render requests by outcome (ok or the error code)',
      ['outcome'],
    );
    this.duration = metrics.histogram(
      'report_render_duration_seconds',
      'Duration of render requests (admission, navigation and PDF)',
      [],
      [0.25, 0.5, 1, 2, 3, 5, 8, 12, 20, 30, 60],
    );
    this.blockedRequests = metrics.counter(
      'report_render_blocked_requests_total',
      'Requests of rendered documents aborted by the router',
    );
    this.restarts = metrics.counter(
      'report_render_browser_restarts_total',
      'Browser restarts by reason',
      ['reason'],
    );
    this.inflight = metrics.gauge('report_render_inflight', 'Renders running');
    this.queueDepth = metrics.gauge('report_render_queue_depth', 'Renders waiting for a slot');
  }

  request(outcome: string, seconds: number): void {
    this.requests.inc({ outcome });
    this.duration.observe(seconds);
  }

  blocked(count: number): void {
    if (count > 0) this.blockedRequests.inc(count);
  }

  restart(reason: RestartReason): void {
    this.restarts.inc({ reason });
  }

  admission(inflight: number, queued: number): void {
    this.inflight.set(inflight);
    this.queueDepth.set(queued);
  }
}
