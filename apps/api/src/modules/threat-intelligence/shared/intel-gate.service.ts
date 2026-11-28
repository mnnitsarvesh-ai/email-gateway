import { Inject, Injectable } from '@nestjs/common';
import type { Prisma } from '@email-gateway/database';
import {
  evaluateIntelGate,
  type IntelGateResult,
  type IntelThresholds,
  TI_SOURCE_ANALYST,
  TI_SOURCE_SANDBOX,
  type TiScope,
  type TiSeverity,
  type TiSourceKind,
  type TiTrustTier,
  trustOfSourceKind,
} from '@email-gateway/security-contracts';
import { bumpGeneration, orgScopeKey, PLATFORM_SCOPE_KEY } from '@email-gateway/threat-intel';
import { API_CONFIG } from '../../../api-config.token';
import type { ApiConfig } from '../../../config';

type GateConfig = Pick<ApiConfig, 'TI_MALICIOUS_MIN_CONFIDENCE' | 'TI_SUSPICIOUS_MIN_CONFIDENCE'>;

/** The source of a platform row as the gate sees it (TI5). */
export interface PlatformRowSource {
  /** `analyst`, `sandbox`, `feed:<key>` or a legacy name. */
  source: string;
  sourceId: bigint | null;
  /** The joined source's trust (feed rows), else null. */
  sourceTrust: TiTrustTier | null;
}

/**
 * Kind and trust of a platform row (TI5), the same rules as `IntelRepository`: a row with a
 * `source_id` is a feed row with its source's trust (capped at `high`); `analyst` is
 * authoritative; `sandbox` high; any other legacy source without a source row is a feed of trust
 * `low` (never malicious on its own).
 */
export function platformRowKind(row: PlatformRowSource): {
  sourceKind: Exclude<TiSourceKind, 'tenant'>;
  trust: TiTrustTier;
} {
  if (row.sourceId !== null) {
    return {
      sourceKind: 'feed',
      trust: trustOfSourceKind('feed', row.sourceTrust ?? 'low') as TiTrustTier,
    };
  }
  if (row.source === TI_SOURCE_ANALYST) return { sourceKind: 'analyst', trust: 'authoritative' };
  if (row.source === TI_SOURCE_SANDBOX) return { sourceKind: 'sandbox', trust: 'high' };
  return { sourceKind: 'feed', trust: 'low' };
}

/**
 * The confidence and source-trust gate of the api (TI5): `evaluateIntelGate` of
 * `@email-gateway/security-contracts` with the platform thresholds
 * (`TI_MALICIOUS_MIN_CONFIDENCE`, `TI_SUSPICIOUS_MIN_CONFIDENCE`). Display and API views only:
 * verdicts are decided by the engines with the same function and thresholds.
 */
@Injectable()
export class IntelGate {
  readonly thresholds: IntelThresholds;

  constructor(@Inject(API_CONFIG) config: GateConfig) {
    this.thresholds = {
      maliciousMin: config.TI_MALICIOUS_MIN_CONFIDENCE,
      suspiciousMin: config.TI_SUSPICIOUS_MIN_CONFIDENCE,
    };
  }

  evaluate(row: {
    scope: TiScope;
    severity: string;
    confidence: number;
    trust: TiTrustTier | null;
  }): IntelGateResult {
    return evaluateIntelGate(
      {
        scope: row.scope,
        severity: (['low', 'medium', 'high', 'critical'].includes(row.severity)
          ? row.severity
          : 'medium') as TiSeverity,
        confidence: row.confidence,
        trust: row.trust,
      },
      this.thresholds,
    );
  }
}

/**
 * Cache generations of the writers (TI9, ADR-0110): `bumpGeneration` of
 * `@email-gateway/threat-intel` inside the caller's transaction, so the invalidation commits with
 * the change (`platform` for platform rows and sources, `org:<id>` for an organization's own
 * indicators; the first tenant write creates the organization's row).
 */
@Injectable()
export class IntelGenerationWriter {
  bumpPlatform(tx: Prisma.TransactionClient): Promise<void> {
    return bumpGeneration(tx, PLATFORM_SCOPE_KEY);
  }

  bumpOrganization(tx: Prisma.TransactionClient, organizationId: bigint): Promise<void> {
    return bumpGeneration(tx, orgScopeKey(organizationId));
  }
}
