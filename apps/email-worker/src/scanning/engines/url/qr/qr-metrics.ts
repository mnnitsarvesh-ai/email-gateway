import type { Counter, Gauge, Histogram, MetricsService } from '@email-gateway/common';
import {
  QR_IMAGE_STATUSES,
  QR_LIMIT_CODES,
  QR_PAYLOAD_KINDS,
} from '@email-gateway/security-contracts';
import type { KillReason, PoolState } from '../../attachment/inspector/pool';

/**
 * The QR-code series of the url engine (step ATP-2 QR12; a contract for
 * docs/runbooks/url-scanning.md), registered once per worker registry. Labels are bounded enums
 * only (image statuses, payload kinds, limit codes, pool states, kill reasons); never a URL, a
 * payload, a hash or an id. A value outside its enum is dropped.
 */

const DECODE_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10];
const KILL_REASONS: readonly KillReason[] = ['cpu', 'memory', 'wall', 'crash'];

const STATUSES: ReadonlySet<string> = new Set(QR_IMAGE_STATUSES);
const KINDS: ReadonlySet<string> = new Set(QR_PAYLOAD_KINDS);
const LIMITS: ReadonlySet<string> = new Set(QR_LIMIT_CODES);

const registries = new WeakMap<MetricsService, QrMetrics>();

export class QrMetrics {
  readonly images: Counter<'status'>;
  readonly symbols: Counter<'payload_kind'>;
  readonly decodeDuration: Histogram;
  readonly limits: Counter<'limit'>;
  readonly pool: Gauge<'state'>;
  readonly kills: Counter<'reason'>;

  /** One instance per registry. */
  static for(registry: MetricsService): QrMetrics {
    let metrics = registries.get(registry);
    if (!metrics) {
      metrics = new QrMetrics(registry);
      registries.set(registry, metrics);
    }
    return metrics;
  }

  private constructor(registry: MetricsService) {
    this.images = registry.counter(
      'scan_qr_images_total',
      'Images considered by the url engine QR decoding, by status (decoded, no_code, too_small, unsupported, invalid, limit, error, duplicate, skipped)',
      ['status'],
    );
    this.symbols = registry.counter(
      'scan_qr_symbols_total',
      'Decoded QR symbols, by payload kind (url, text, wifi, tel, sms, email, contact, geo, other)',
      ['payload_kind'],
    );
    this.decodeDuration = registry.histogram(
      'scan_qr_decode_duration_seconds',
      'Round trip of one image through the QR decoder pool',
      [],
      DECODE_BUCKETS,
    );
    this.limits = registry.counter(
      'scan_qr_limit_total',
      'QR decoding limits hit, by limit code (per image and per message)',
      ['limit'],
    );
    this.pool = registry.gauge(
      'qr_decoder_pool_children',
      'QR decoder children by state (idle, busy) and waiting jobs (waiting)',
      ['state'],
    );
    this.kills = registry.counter(
      'qr_decoder_kills_total',
      'QR decoder children killed or lost during a job, by reason (cpu, memory, wall, crash)',
      ['reason'],
    );
    // Zero series so the alert rules see them before the first event.
    for (const status of QR_IMAGE_STATUSES) this.images.inc({ status }, 0);
    for (const limit of QR_LIMIT_CODES) this.limits.inc({ limit }, 0);
    for (const reason of KILL_REASONS) this.kills.inc({ reason }, 0);
  }

  image(status: string, count = 1): void {
    if (count > 0 && STATUSES.has(status)) this.images.inc({ status }, count);
  }

  symbol(kind: string): void {
    if (KINDS.has(kind)) this.symbols.inc({ payload_kind: kind });
  }

  decoded(seconds: number): void {
    this.decodeDuration.observe(Math.max(0, seconds));
  }

  limit(code: string): void {
    if (LIMITS.has(code)) this.limits.inc({ limit: code });
  }

  kill(reason: KillReason): void {
    this.kills.inc({ reason });
  }

  poolState(state: PoolState): void {
    this.pool.set({ state: 'idle' }, state.idle);
    this.pool.set({ state: 'busy' }, state.busy);
    this.pool.set({ state: 'waiting' }, state.waiting);
  }
}
