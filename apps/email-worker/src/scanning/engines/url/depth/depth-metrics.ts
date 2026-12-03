import type { Counter, Gauge, MetricsService } from '@email-gateway/common';
import type { KillReason, PoolState } from '../../attachment/inspector/pool';

/**
 * Series of the url engine's depth stages (step ATP-3 SA6, SA10; registered once per worker
 * registry). Labels are bounded enums only (results, pool names, pool states, kill reasons);
 * never a URL, a host, a hash or an id.
 */

export const DEPTH_POOLS = ['document_extractor', 'download_inspector'] as const;
export type DepthPool = (typeof DEPTH_POOLS)[number];
export const DOCUMENT_RESULTS = ['extracted', 'incomplete', 'skipped', 'budget'] as const;
export type DocumentResult = (typeof DOCUMENT_RESULTS)[number];
export const DOWNLOAD_RESULTS = [
  'clean',
  'suspicious',
  'malicious',
  'incomplete',
  'not_scanned',
  'skipped',
] as const;
export type DownloadResultLabel = (typeof DOWNLOAD_RESULTS)[number];

const registries = new WeakMap<MetricsService, UrlDepthMetrics>();

export class UrlDepthMetrics {
  readonly documents: Counter<'result'>;
  readonly documentUrls: Counter;
  readonly downloads: Counter<'result'>;
  readonly downloadBytes: Counter;
  readonly pool: Gauge<'pool' | 'state'>;
  readonly kills: Counter<'pool' | 'reason'>;

  static for(registry: MetricsService): UrlDepthMetrics {
    let metrics = registries.get(registry);
    if (!metrics) {
      metrics = new UrlDepthMetrics(registry);
      registries.set(registry, metrics);
    }
    return metrics;
  }

  private constructor(registry: MetricsService) {
    this.documents = registry.counter(
      'scan_url_documents_total',
      'PDF/Office attachments considered for URL extraction (step ATP-3 SA6), by result (extracted, incomplete, skipped, budget: not extracted within URL_DOCUMENT_MESSAGE_BUDGET_MS)',
      ['result'],
    );
    this.documentUrls = registry.counter(
      'scan_url_document_urls_total',
      'URL candidates (text and links) handed to the extractor from documents (SA6)',
    );
    this.downloads = registry.counter(
      'scan_url_downloads_total',
      'Downloaded final responses of fetched URLs (SA10), by result (clean, suspicious, malicious, incomplete, not_scanned, skipped)',
      ['result'],
    );
    this.downloadBytes = registry.counter(
      'scan_url_download_bytes_total',
      'Bytes of downloaded final responses scanned (SA10; never stored)',
    );
    this.pool = registry.gauge(
      'scan_url_depth_pool',
      'Children of the url engine depth pools (document_extractor, download_inspector) by state (idle, busy, waiting)',
      ['pool', 'state'],
    );
    this.kills = registry.counter(
      'scan_url_depth_pool_kills_total',
      'Children of the url engine depth pools killed or lost during a job, by pool and reason (cpu, memory, wall, crash)',
      ['pool', 'reason'],
    );
    for (const result of DOCUMENT_RESULTS) this.documents.inc({ result }, 0);
    for (const result of DOWNLOAD_RESULTS) this.downloads.inc({ result }, 0);
    for (const pool of DEPTH_POOLS) {
      for (const reason of ['cpu', 'memory', 'wall', 'crash'] as const) {
        this.kills.inc({ pool, reason }, 0);
      }
    }
  }

  document(result: DocumentResult, count = 1): void {
    if (count > 0) this.documents.inc({ result }, count);
  }

  download(result: DownloadResultLabel, count = 1): void {
    if (count > 0) this.downloads.inc({ result }, count);
  }

  poolState(pool: DepthPool, state: PoolState): void {
    this.pool.set({ pool, state: 'idle' }, state.idle);
    this.pool.set({ pool, state: 'busy' }, state.busy);
    this.pool.set({ pool, state: 'waiting' }, state.waiting);
  }

  kill(pool: DepthPool, reason: KillReason): void {
    this.kills.inc({ pool, reason });
  }
}
