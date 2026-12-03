import {
  type AmqpConnection,
  type ConfirmPublisher,
  type ConsumerProgressRecorder,
  type EventHandler,
  type EventFeed,
  type MessagingMetrics,
  QueueConsumer,
} from '@email-gateway/common';
import { EventTypes, type RetryPolicy } from '@email-gateway/event-contracts';
import type { Logger } from '@email-gateway/logger';
import { CAMPAIGNS_CONSUMER, type CampaignCorrelator } from './correlator';

/** The queue of the `campaigns` role (topology v20, lossy without dead-lettered heads, C8). */
export const CAMPAIGNS_QUEUE = 'email.campaigns';
export const CAMPAIGN_EVENT_TYPES = [EventTypes.MessageScanned];

/**
 * The `QueueConsumer` of `email.campaigns`: `mail.message.scanned.v1`, prefetch
 * `CAMPAIGN_PREFETCH`, the topology's retry policy (`hold`, 5 attempts, 2 s – 1 min, 6 h),
 * default classification (a lock timeout, Redis or database outage is transient;
 * `NonRetryableError` → dead letter).
 */
export function createCampaignsFeed(options: {
  connection: AmqpConnection;
  publisher: ConfirmPublisher;
  prefetch: number;
  logger: Logger;
  metrics?: MessagingMetrics;
  consumer?: string;
  retry?: Partial<RetryPolicy>;
  progress?: ConsumerProgressRecorder;
}): QueueConsumer<unknown> {
  return new QueueConsumer<unknown>({
    connection: options.connection,
    publisher: options.publisher,
    queue: CAMPAIGNS_QUEUE,
    consumer: options.consumer ?? CAMPAIGNS_CONSUMER,
    eventTypes: CAMPAIGN_EVENT_TYPES,
    prefetch: options.prefetch,
    logger: options.logger,
    ...(options.metrics ? { metrics: options.metrics } : {}),
    ...(options.retry ? { retry: options.retry } : {}),
    ...(options.progress ? { progress: options.progress } : {}),
  });
}

/**
 * Consumer `policy-engine.campaigns` (step ATP-5 C4): each event runs the correlator; the
 * correlator writes its own ledger row in the correlation transaction (a redelivery is
 * `duplicate`). Integration suites may restrict it to their own organizations.
 */
export class CampaignsConsumer {
  readonly handler: EventHandler<unknown>;

  constructor(
    private readonly feed: EventFeed<unknown>,
    correlator: CampaignCorrelator,
    organizationIds?: readonly bigint[],
  ) {
    this.handler = async (event) => {
      if (
        organizationIds !== undefined &&
        !organizationIds.includes(BigInt(event.organizationId))
      ) {
        return 'handled';
      }
      const result = await correlator.handle(event);
      return result === 'duplicate' ? 'duplicate' : 'handled';
    };
  }

  start(): void {
    this.feed.start(this.handler);
  }

  stop(): Promise<void> {
    return this.feed.stop();
  }
}
