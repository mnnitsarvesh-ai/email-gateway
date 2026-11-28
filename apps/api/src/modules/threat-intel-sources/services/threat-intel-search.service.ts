import { BadRequestException, Injectable } from '@nestjs/common';
import type { IndicatorType } from '@email-gateway/database';
import { aggregateIntelRows, intelGateRank } from '@email-gateway/security-contracts';
import { normalizeFeedEntry } from '@email-gateway/threat-intel';
import { feedLookupKeys, sha256Hex } from '@email-gateway/url-security';
import { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import type { ClientContext } from '../../auth/services/session.service';
import { assertPlatformUser } from '../../scans/services/threat-hashes.service';
import { IntelGate, platformRowKind } from '../../threat-intelligence/shared/intel-gate.service';
import {
  INTEL_VALUE_MESSAGES,
  normalizeIntelValue,
} from '../../threat-intelligence/shared/intel-values';
import type {
  SearchQuery,
  SearchResponse,
  SearchRow,
  SearchType,
} from '../dto/threat-intel-sources.schemas';
import {
  type SearchHashRow,
  type SearchIndicatorRow,
  ThreatIntelSearchRepository,
} from '../repositories/threat-intel-search.repository';

export const TI_SEARCH_AUDIT = 'threat_intel.searched';

interface SearchPlan {
  value: string;
  valueSha256: string;
  indicatorKeys: Array<{ type: IndicatorType; hashes: string[] }>;
  sha256: string | null;
}

const iso = (value: Date | null): string | null => (value === null ? null : value.toISOString());
const tagsOf = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((t): t is string => typeof t === 'string') : [];

function invalid(message: string): never {
  throw new BadRequestException([`value: ${message}`]);
}

/** The value normalized like the engines and the `(type, value_sha256)` keys to match (TI2, TI9). */
export function searchPlan(type: SearchType, raw: string): SearchPlan {
  const text = raw.trim();
  if (type === 'sha256') {
    const value = text.toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(value)) invalid('must be 64 hexadecimal characters');
    const valueSha256 = sha256Hex(value);
    return {
      value,
      valueSha256,
      indicatorKeys: [{ type: 'file_sha256', hashes: [valueSha256] }],
      sha256: value,
    };
  }
  if (type === 'email') {
    const outcome = normalizeFeedEntry(
      { value: text, typeHint: 'email' },
      {
        protectedDomains: [],
        now: new Date(),
        defaults: { severity: 'medium', confidence: 0, category: null, ttlDays: null },
        allowedTypes: ['email'],
      },
    );
    if (!outcome.ok) invalid('not a valid e-mail address');
    const { value, valueSha256 } = outcome.indicator;
    return {
      value,
      valueSha256,
      indicatorKeys: [{ type: 'email', hashes: [valueSha256] }],
      sha256: null,
    };
  }
  const normalized = normalizeIntelValue(type, text);
  if (!normalized.ok) invalid(INTEL_VALUE_MESSAGES[normalized.code]);
  const keys = new Map<IndicatorType, Set<string>>();
  const add = (kind: IndicatorType, hash: string) => {
    const set = keys.get(kind) ?? new Set<string>();
    set.add(hash);
    keys.set(kind, set);
  };
  add(normalized.type, normalized.valueSha256);
  if (normalized.type === 'domain' || normalized.type === 'ip') {
    // A domain also finds its parents; an IP the networks covering it (the engines' expansion).
    for (const key of feedLookupKeys({ kind: normalized.type, value: normalized.value })) {
      add(key.kind, key.sha256);
    }
  }
  return {
    value: normalized.value,
    valueSha256: normalized.valueSha256,
    indicatorKeys: [...keys].map(([kind, hashes]) => ({ type: kind, hashes: [...hashes] })),
    sha256: null,
  };
}

/**
 * `GET /platform/threat-intel/search` (step ATP-1 §6.2): every platform row listing a value —
 * indicators and hashes, every source, every status — with source name and kind, trust, stored and
 * effective confidence, gate, whether the engines use it (`matching`: active, unexpired, of an
 * enabled source) and sightings; the aggregate over the matching rows (deciding gate, reputation
 * score, source count). Tenant rows are never read (TI-I7). Audited `threat_intel.searched` with
 * the value's SHA-256 only. Platform users only.
 */
@Injectable()
export class ThreatIntelSearchService {
  constructor(
    private readonly repository: ThreatIntelSearchRepository,
    private readonly gate: IntelGate,
    private readonly audit: AuditService,
  ) {}

  async search(
    principal: UserPrincipal,
    query: SearchQuery,
    client: ClientContext,
    now: Date = new Date(),
  ): Promise<SearchResponse> {
    assertPlatformUser(principal);
    const plan = searchPlan(query.type, query.value);
    const [indicators, hashes] = await Promise.all([
      this.repository.indicators(plan.indicatorKeys),
      plan.sha256 === null ? Promise.resolve([]) : this.repository.hashes(plan.sha256),
    ]);
    const rows = [
      ...indicators.map((r) => this.row(r, 'indicator', now)),
      ...hashes.map((r) => this.row(r, 'hash', now)),
    ];
    const matching = rows.filter((r) => r.matching);
    const aggregate = aggregateIntelRows(
      matching.map((r) => ({
        scope: 'platform' as const,
        severity: r.severity,
        confidence: r.confidence,
        trust: r.trust,
        source: r.source,
      })),
      this.gate.thresholds,
    );
    rows.sort(
      (a, b) =>
        Number(b.matching) - Number(a.matching) ||
        intelGateRank(b.gate) - intelGateRank(a.gate) ||
        b.effectiveConfidence - a.effectiveConfidence,
    );
    const response: SearchResponse = {
      type: query.type,
      valueSha256: plan.valueSha256,
      gate: aggregate.best?.gate ?? null,
      reputationScore: aggregate.reputationScore,
      sources: aggregate.sources,
      rows,
    };
    await this.audit.record({
      organizationId: null,
      actor: this.audit.actorFrom(principal),
      action: TI_SEARCH_AUDIT,
      resourceType: 'threat_intelligence',
      resourceId: null,
      sourceIp: client.ip,
      metadata: {
        type: query.type,
        valueSha256: plan.valueSha256,
        rowCount: rows.length,
        gate: response.gate,
      },
    });
    return response;
  }

  private row(
    row: SearchIndicatorRow | SearchHashRow,
    table: 'indicator' | 'hash',
    now: Date,
  ): SearchRow {
    const source = row.intelSource;
    const kind = platformRowKind({
      source: row.source,
      sourceId: row.sourceId,
      sourceTrust: source?.trust ?? null,
    });
    const evaluated = this.gate.evaluate({
      scope: 'platform',
      severity: row.severity,
      confidence: row.confidence,
      trust: kind.trust,
    });
    const sourceLive =
      row.sourceId === null || (source !== null && source.enabled && source.status === 'active');
    const unexpired = row.expiresAt === null || row.expiresAt.getTime() > now.getTime();
    const isIndicator = table === 'indicator';
    const indicator = row as SearchIndicatorRow;
    return {
      table,
      id: isIndicator ? indicator.id.toString() : null,
      type: isIndicator ? indicator.indicatorType : 'sha256',
      value: isIndicator ? indicator.value : (row as SearchHashRow).sha256,
      sourceKind: kind.sourceKind,
      source: row.source,
      sourceId: source?.publicId ?? null,
      sourceName: source?.displayName ?? null,
      sourceEnabled: source ? source.enabled && source.status === 'active' : null,
      trust: kind.trust,
      severity: row.severity,
      category: isIndicator ? indicator.category : null,
      confidence: row.confidence,
      effectiveConfidence: evaluated.effectiveConfidence,
      gate: evaluated.gate,
      status: row.status,
      matching: row.status === 'active' && unexpired && sourceLive,
      expiresAt: iso(row.expiresAt),
      firstSeenAt: row.firstSeenAt.toISOString(),
      lastSeenAt: row.lastSeenAt.toISOString(),
      listedAt: row.listedAt.toISOString(),
      hitCount: row.hitCount,
      lastHitAt: iso(row.lastHitAt),
      tags: tagsOf(row.tags),
    };
  }
}
