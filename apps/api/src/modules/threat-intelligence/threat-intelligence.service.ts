import { BadRequestException, Injectable } from '@nestjs/common';
import {
  aggregateIntelRows,
  compareEvaluatedIntelRows,
  type TiGate,
  type TiScope,
  type TiSourceKind,
  type TiTrustTier,
} from '@email-gateway/security-contracts';
import { AuditService } from '../../audit/audit.service';
import type { Principal } from '../../auth-contracts/principal';
import type { TenantScope } from '../../auth-contracts/tenant-scope';
import type { ClientContext } from '../auth/services/session.service';
import { normalizeLookup } from './domain/lookup-value';
import { IntelGate } from './shared/intel-gate.service';
import { ThreatIntelligenceRepository } from './threat-intelligence.repository';
import type { ThreatLookupQuery, ThreatLookupResponse } from './threat-intelligence.schemas';

type Match = ThreatLookupResponse['matches'][number];
/** A match as the service builds it: every step ATP-1 field present. */
type FullMatch = Match & {
  scope: TiScope;
  sourceKind: TiSourceKind;
  trust: TiTrustTier | null;
  effectiveConfidence: number;
  gate: TiGate;
};

/**
 * `GET /threat-intelligence/lookup` (step 6.1 §3.3, §8; step ATP-1 §6.2, TI5, TI-I3, TI-I7): is a
 * value known to the threat intelligence the engines use for the caller's organization?
 * Normalized with the engines' functions, matched through `IntelRepository` against platform
 * indicators and the caller's own tenant indicators (an IP also by the networks covering it) and,
 * for `sha256`, the hash catalogue — active, unexpired rows of enabled sources only. Each match
 * carries its scope, source kind (never a source name), trust, effective confidence and gate;
 * the answer the strongest gate, the number of platform sources and the display-only reputation
 * score. Another organization's indicators are never read. Every lookup is audited
 * (`threat_intel.looked_up` with the value's SHA-256 and the result), because a lookup is an
 * oracle (§8); invalid values are `400 validation_failed`.
 */
@Injectable()
export class ThreatIntelligenceService {
  constructor(
    private readonly repository: ThreatIntelligenceRepository,
    private readonly audit: AuditService,
    private readonly gate: IntelGate,
  ) {}

  async lookup(
    principal: Principal,
    scope: TenantScope,
    query: ThreatLookupQuery,
    client: ClientContext,
    now: Date = new Date(),
  ): Promise<ThreatLookupResponse> {
    const normalized = normalizeLookup(query.type, query.value);
    if (!normalized.ok) {
      throw new BadRequestException([`value: not a valid ${query.type} (${normalized.reason})`]);
    }
    const { lookup } = normalized;
    const [indicators, signatures] = await Promise.all([
      this.repository.indicators(lookup.lookupKeys, scope.organizationId, now),
      lookup.type === 'sha256' ? this.repository.signatures(lookup.value, now) : [],
    ]);
    const evaluated: Array<FullMatch & { key: string }> = [];
    for (const row of indicators) {
      const result = this.gate.evaluate({
        scope: row.scope,
        severity: row.severity,
        confidence: row.confidence,
        trust: row.trust,
      });
      evaluated.push({
        key:
          row.scope === 'tenant'
            ? 'tenant'
            : row.sourceId !== null
              ? `feed:${row.sourceId}`
              : row.sourceKind,
        source: row.scope === 'tenant' ? 'tenant_indicator' : 'platform_indicator',
        scope: row.scope,
        sourceKind: row.sourceKind,
        trust: row.scope === 'tenant' ? null : row.trust,
        effectiveConfidence: result.effectiveConfidence,
        gate: result.gate,
        severity: row.severity,
        category: row.category,
        firstSeenAt: row.firstSeenAt.toISOString(),
        lastSeenAt: row.lastSeenAt.toISOString(),
        expiresAt: row.expiresAt?.toISOString() ?? null,
      });
    }
    for (const row of signatures) {
      const result = this.gate.evaluate({
        scope: 'platform',
        severity: row.severity,
        confidence: row.confidence,
        trust: row.trust,
      });
      evaluated.push({
        key: row.sourceId !== null ? `feed:${row.sourceId}` : row.sourceKind,
        source: 'hash_catalog',
        scope: 'platform',
        sourceKind: row.sourceKind,
        trust: row.trust,
        effectiveConfidence: result.effectiveConfidence,
        gate: result.gate,
        severity: row.severity,
        // The catalogue has no category.
        category: null,
        firstSeenAt: row.firstSeenAt.toISOString(),
        lastSeenAt: row.lastSeenAt.toISOString(),
        expiresAt: row.expiresAt?.toISOString() ?? null,
      });
    }
    evaluated.sort(compareEvaluatedIntelRows);
    const platformRows = [...indicators.filter((r) => r.scope === 'platform'), ...signatures].map(
      (row) => ({
        scope: 'platform' as const,
        severity: row.severity,
        confidence: row.confidence,
        trust: row.trust,
        source: row.sourceId !== null ? `feed:${row.sourceId}` : row.sourceKind,
      }),
    );
    const platform = aggregateIntelRows(platformRows, this.gate.thresholds);
    const gate: TiGate | null = evaluated[0]?.gate ?? null;
    const matches: Match[] = evaluated.map(({ key: _key, ...match }) => match);
    const response: ThreatLookupResponse = {
      type: lookup.type,
      valueSha256: lookup.valueSha256,
      known: matches.length > 0,
      gate,
      sources: platform.sources,
      reputationScore: platform.reputationScore,
      matches,
    };
    await this.audit.record({
      organizationId: scope.organizationId,
      actor: this.audit.actorFrom(principal),
      action: 'threat_intel.looked_up',
      resourceType: 'threat_intelligence',
      resourceId: null,
      sourceIp: client.ip,
      metadata: {
        type: lookup.type,
        valueSha256: lookup.valueSha256,
        known: response.known,
        matchCount: matches.length,
        gate,
      },
    });
    return response;
  }
}
