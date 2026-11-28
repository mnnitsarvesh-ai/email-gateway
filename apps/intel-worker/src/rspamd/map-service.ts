import { Prisma } from '@email-gateway/database';
import type { Logger } from '@email-gateway/logger';
import { TRUST_CEILING, type IntelThresholds } from '@email-gateway/security-contracts';
import type { IntelMetrics } from '../metrics/intel-metrics';
import type { IntelSql } from '../sync/sql-repository';
import { buildRspamdMap, type MapCandidate, type RspamdMap } from './map-builder';

export interface MapSnapshot extends RspamdMap {
  lastModified: Date;
  builtAt: Date;
}

/**
 * The optional Rspamd host map of every replica (TI16, ATP1-9; off unless
 * `TI_RSPAMD_MAP_ENABLED=true`): rebuilt every `TI_RSPAMD_MAP_REFRESH_SECONDS` from the
 * **platform** `domain` indicators that are active, unexpired and gated `malicious` (severity
 * high/critical, trust authoritative/high, effective confidence = min(confidence, trust ceiling)
 * ≥ `TI_MALICIOUS_MIN_CONFIDENCE`) whose source is the analyst source or an enabled, active feed
 * with `rspamd_export = true`; at most `TI_RSPAMD_MAP_MAX_ENTRIES` (newest `listed_at` first).
 * Tenant rows, URLs, IPs and CIDRs are never exported.
 */
export class RspamdMapService {
  private snapshot: MapSnapshot | null = null;

  constructor(
    private readonly deps: {
      sql: IntelSql;
      metrics: IntelMetrics;
      logger: Logger;
      enabled: boolean;
      maxEntries: number;
      thresholds: IntelThresholds;
      now?: () => Date;
    },
  ) {}

  get enabled(): boolean {
    return this.deps.enabled;
  }

  current(): MapSnapshot | null {
    return this.snapshot;
  }

  /** The gated candidates (one row per host, newest listing first). */
  async candidates(now: Date): Promise<MapCandidate[]> {
    const min = this.deps.thresholds.maliciousMin;
    const rows = await this.deps.sql.$queryRaw<{ value: string; listed_at: Date }[]>(Prisma.sql`
      SELECT ti.value AS value, MAX(ti.listed_at) AS listed_at
        FROM threat_indicators ti
        LEFT JOIN threat_intel_sources s ON s.id = ti.source_id
       WHERE ti.organization_id IS NULL AND ti.indicator_type = 'domain' AND ti.status = 'active'
         AND (ti.expires_at IS NULL OR ti.expires_at > ${now})
         AND ti.severity IN ('high', 'critical')
         AND (
           (ti.source = 'analyst' AND ti.source_id IS NULL
             AND LEAST(ti.confidence, ${TRUST_CEILING.authoritative}) >= ${min})
           OR (s.enabled = 1 AND s.status = 'active' AND s.rspamd_export = 1
             AND s.trust IN ('authoritative', 'high')
             AND LEAST(ti.confidence, IF(s.trust = 'high', ${TRUST_CEILING.high}, ${TRUST_CEILING.authoritative})) >= ${min})
         )
       GROUP BY ti.value
       ORDER BY listed_at DESC, value
       LIMIT ${this.deps.maxEntries + 1}`);
    return rows.map((r) => ({
      value: r.value,
      listedAt: r.listed_at instanceof Date ? r.listed_at : new Date(String(r.listed_at)),
    }));
  }

  async refresh(): Promise<MapSnapshot | null> {
    if (!this.deps.enabled) return null;
    const now = this.deps.now?.() ?? new Date();
    const map = buildRspamdMap(await this.candidates(now), this.deps.maxEntries);
    const previous = this.snapshot;
    this.snapshot = {
      ...map,
      builtAt: now,
      lastModified: previous && previous.etag === map.etag ? previous.lastModified : now,
    };
    this.deps.metrics.mapEntries.set(map.entries);
    this.deps.metrics.mapCapped.set(map.capped ? 1 : 0);
    if (map.capped)
      this.deps.logger.warn(
        { entries: map.entries },
        'ti rspamd map capped at TI_RSPAMD_MAP_MAX_ENTRIES',
      );
    return this.snapshot;
  }
}
