import { Injectable } from '@nestjs/common';
import { PrismaService } from '@email-gateway/common';
import type { IndicatorType, Severity, ThreatCategory } from '@email-gateway/database';
import type { TiScope, TiSourceKind, TiTrustTier } from '@email-gateway/security-contracts';
import {
  IntelRepository,
  InconsistentReadError as IntelInconsistentReadError,
} from '@email-gateway/threat-intel';
import { InconsistentReadError } from '../../http/listing/echo-check';

export interface IndicatorMatchRow {
  id: bigint;
  scope: TiScope;
  sourceKind: TiSourceKind;
  sourceId: bigint | null;
  trust: TiTrustTier | null;
  valueSha256: string;
  severity: Severity;
  category: ThreatCategory | null;
  confidence: number;
  firstSeenAt: Date;
  lastSeenAt: Date;
  expiresAt: Date | null;
}

export interface SignatureMatchRow {
  id: bigint;
  sourceKind: Exclude<TiSourceKind, 'tenant'>;
  sourceId: bigint | null;
  trust: TiTrustTier;
  severity: Severity;
  confidence: number;
  firstSeenAt: Date;
  lastSeenAt: Date;
  expiresAt: Date | null;
}

/** At most this many keys per lookup kind (a domain expands to itself and its parents). */
export const MAX_LOOKUP_HASHES = 16;

/**
 * Threat intelligence as the engines read it (step 6.1 §3.3; step ATP-1 TI9, ADR-0110): through
 * `IntelRepository` of `@email-gateway/threat-intel` — the engines' own query, on the writer, no
 * cache — `threat_indicators` of the platform (`org_scope = 0`) and of the caller's organization
 * only (`org_scope IN (0, org)`, TI-I3), active, unexpired, of enabled sources, with their kind,
 * trust and confidence; and the hash catalogue `malware_signatures` (platform). Dates are read by
 * id in a second query. Analyst reasons, user ids and source names are never selected. Every row
 * is echo-checked.
 */
@Injectable()
export class ThreatIntelligenceRepository {
  private readonly intel: IntelRepository;

  constructor(private readonly writer: PrismaService) {
    this.intel = new IntelRepository(writer);
  }

  async indicators(
    keys: ReadonlyArray<{ kind: IndicatorType; hashes: readonly string[] }>,
    organizationId: bigint,
    now: Date,
  ): Promise<IndicatorMatchRow[]> {
    const rows = [];
    for (const { kind, hashes } of keys) {
      if (hashes.length === 0) continue;
      if (hashes.length > MAX_LOOKUP_HASHES) throw new Error('too many lookup hashes');
      try {
        // `file_sha256` is not a lookup kind of the URL engine but the same query (sha256 lookups).
        rows.push(...(await this.intel.indicatorRows(kind as 'url', hashes, organizationId, now)));
      } catch (error) {
        if (error instanceof IntelInconsistentReadError) {
          throw new InconsistentReadError('threat_indicators');
        }
        throw error;
      }
    }
    if (rows.length === 0) return [];
    const dates = await this.writer.threatIndicator.findMany({
      where: { id: { in: rows.map((r) => r.id) } },
      select: { id: true, organizationId: true, firstSeenAt: true, lastSeenAt: true },
    });
    const byId = new Map(dates.map((d) => [d.id, d]));
    return rows.map((row) => {
      const date = byId.get(row.id);
      if (
        !date ||
        (row.scope === 'tenant'
          ? date.organizationId !== organizationId
          : date.organizationId !== null)
      ) {
        throw new InconsistentReadError('threat_indicators');
      }
      return {
        id: row.id,
        scope: row.scope,
        sourceKind: row.sourceKind,
        sourceId: row.sourceId,
        trust: row.trust,
        valueSha256: row.valueSha256,
        severity: row.severity as Severity,
        category: row.category as ThreatCategory | null,
        confidence: row.confidence,
        firstSeenAt: date.firstSeenAt,
        lastSeenAt: date.lastSeenAt,
        expiresAt: row.expiresAt,
      };
    });
  }

  async signatures(sha256: string, now: Date): Promise<SignatureMatchRow[]> {
    let rows;
    try {
      rows = await this.intel.hashRows([sha256], now);
    } catch (error) {
      if (error instanceof IntelInconsistentReadError) {
        throw new InconsistentReadError('malware_signatures');
      }
      throw error;
    }
    if (rows.length === 0) return [];
    const dates = await this.writer.malwareSignature.findMany({
      where: { id: { in: rows.map((r) => r.id) } },
      select: { id: true, sha256: true, firstSeenAt: true, lastSeenAt: true },
    });
    const byId = new Map(dates.map((d) => [d.id, d]));
    return rows.map((row) => {
      const date = byId.get(row.id);
      if (!date || date.sha256 !== sha256) throw new InconsistentReadError('malware_signatures');
      return {
        id: row.id,
        sourceKind: row.sourceKind,
        sourceId: row.sourceId,
        trust: row.trust,
        severity: row.severity as Severity,
        confidence: row.confidence,
        firstSeenAt: date.firstSeenAt,
        lastSeenAt: date.lastSeenAt,
        expiresAt: row.expiresAt,
      };
    });
  }
}
