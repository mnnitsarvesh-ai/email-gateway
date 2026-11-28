import {
  applyDecorators,
  type CanActivate,
  type ExecutionContext,
  HttpStatus,
  Injectable,
  Logger,
  ServiceUnavailableException,
  SetMetadata,
  UseGuards,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request, Response } from 'express';
import { ApiConventionMetrics } from '../../http/api-metrics';
import { CodedHttpException } from '../../http/coded-exception';
import { KeyValueStore } from '../../kv/key-value-store';

/** Metadata key of the per-source limit (read by the route-security suite). */
export const TI_SOURCE_RATE_LIMIT_KEY = 'threatIntel:sourceRateLimit';

/** Step ATP-1 §6.2: "sync now" at most 10 times per source per hour (whoever asks). */
export const TI_SOURCE_SYNC_RATE = {
  bucket: 'ti-source-sync',
  limit: 10,
  windowSeconds: 3600,
} as const;

/** The counter suffix: the source public id of the path (an invalid id is counted as `-`). */
export function tiSourceRateIdentifier(req: Request): string {
  const id = (req.params as Record<string, string | undefined>).publicId;
  return typeof id === 'string' && /^[0-9a-f-]{36}$/i.test(id) ? id.toLowerCase() : '-';
}

/**
 * Fixed-window counter `rl:ti-source-sync:<publicId>` in addition to the platform bucket and the
 * rate classes. Over the limit: `429 rate_limited` (`scope: route`) with `Retry-After`; store
 * unavailable: `503` (fail closed).
 */
@Injectable()
export class ThreatIntelSourceRateLimitGuard implements CanActivate {
  private readonly logger = new Logger(ThreatIntelSourceRateLimitGuard.name);

  constructor(
    private readonly reflector: Reflector,
    private readonly kv: KeyValueStore,
    private readonly metrics: ApiConventionMetrics,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const rate = this.reflector.get<typeof TI_SOURCE_SYNC_RATE | undefined>(
      TI_SOURCE_RATE_LIMIT_KEY,
      context.getHandler(),
    );
    if (rate === undefined) return true;
    const req = context.switchToHttp().getRequest<Request>();
    const key = `rl:${rate.bucket}:${tiSourceRateIdentifier(req)}`;
    let count: number;
    try {
      count = await this.kv.incrWithTtl(key, rate.windowSeconds);
    } catch (err) {
      this.metrics.rateLimitStoreErrors.inc();
      this.logger.error({ message: 'Rate-limit store unavailable', err, bucket: rate.bucket });
      throw new ServiceUnavailableException('Service temporarily unavailable');
    }
    if (count > rate.limit) {
      let retryAfter: number = rate.windowSeconds;
      try {
        const ttl = await this.kv.ttl(key);
        if (ttl > 0) retryAfter = ttl;
      } catch {
        // keep the window
      }
      context.switchToHttp().getResponse<Response>().setHeader('Retry-After', String(retryAfter));
      this.metrics.rateLimited.inc({ scope: 'route' });
      throw new CodedHttpException(
        HttpStatus.TOO_MANY_REQUESTS,
        'rate_limited',
        'Too many requests',
        { scope: 'route' },
      );
    }
    return true;
  }
}

/** "Sync now" limit per source. */
export const ThreatIntelSourceSyncRateLimit = (): MethodDecorator =>
  applyDecorators(
    SetMetadata(TI_SOURCE_RATE_LIMIT_KEY, TI_SOURCE_SYNC_RATE),
    UseGuards(ThreatIntelSourceRateLimitGuard),
  );
