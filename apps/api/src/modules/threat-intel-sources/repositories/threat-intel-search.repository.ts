import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import type { IndicatorType, Prisma } from '@email-gateway/database';
import { InconsistentReadError } from '../../../http/listing/echo-check';

const sourceRef = {
  select: {
    publicId: true,
    sourceKey: true,
    displayName: true,
    trust: true,
    enabled: true,
    status: true,
  },
} as const;

const indicatorSelect = {
  id: true,
  organizationId: true,
  orgScope: true,
  indicatorType: true,
  value: true,
  valueSha256: true,
  source: true,
  sourceId: true,
  severity: true,
  category: true,
  confidence: true,
  status: true,
  expiresAt: true,
  firstSeenAt: true,
  lastSeenAt: true,
  listedAt: true,
  hitCount: true,
  lastHitAt: true,
  tags: true,
  intelSource: sourceRef,
} satisfies Prisma.ThreatIndicatorSelect;

const hashSelect = {
  id: true,
  sha256: true,
  source: true,
  sourceId: true,
  severity: true,
  confidence: true,
  status: true,
  expiresAt: true,
  firstSeenAt: true,
  lastSeenAt: true,
  listedAt: true,
  hitCount: true,
  lastHitAt: true,
  tags: true,
  intelSource: sourceRef,
} satisfies Prisma.MalwareSignatureSelect;

export type SearchIndicatorRow = Prisma.ThreatIndicatorGetPayload<{
  select: typeof indicatorSelect;
}>;
export type SearchHashRow = Prisma.MalwareSignatureGetPayload<{ select: typeof hashSelect }>;

/** At most this many rows per table and search. */
export const SEARCH_MAX_ROWS = 200;

/**
 * The cross-source search of platform rows (step ATP-1 §6.2): every platform row of
 * `threat_indicators` (`org_scope = 0`, any status, expired included) of one type matching the
 * given value hashes, and every `malware_signatures` row of a SHA-256, each with its source. Never
 * tenant rows (TI-I7). Replica; echo-checked.
 */
@Injectable()
export class ThreatIntelSearchRepository {
  constructor(private readonly reader: PrismaReadService) {}

  async indicators(
    kinds: ReadonlyArray<{ type: IndicatorType; hashes: readonly string[] }>,
  ): Promise<SearchIndicatorRow[]> {
    const out: SearchIndicatorRow[] = [];
    for (const { type, hashes } of kinds) {
      if (hashes.length === 0) continue;
      const rows = await this.reader.client.threatIndicator.findMany({
        where: { orgScope: 0n, indicatorType: type, valueSha256: { in: [...hashes] } },
        select: indicatorSelect,
        orderBy: { id: 'desc' },
        take: SEARCH_MAX_ROWS,
      });
      const requested = new Set(hashes);
      for (const row of rows) {
        if (
          row.organizationId !== null ||
          (row.orgScope !== null && row.orgScope !== 0n) ||
          row.indicatorType !== type ||
          !requested.has(row.valueSha256)
        ) {
          throw new InconsistentReadError('threat_indicators');
        }
      }
      out.push(...rows);
    }
    return out;
  }

  async hashes(sha256: string): Promise<SearchHashRow[]> {
    const rows = await this.reader.client.malwareSignature.findMany({
      where: { sha256 },
      select: hashSelect,
      orderBy: { id: 'desc' },
      take: SEARCH_MAX_ROWS,
    });
    for (const row of rows) {
      if (row.sha256 !== sha256) throw new InconsistentReadError('malware_signatures');
    }
    return rows;
  }
}
