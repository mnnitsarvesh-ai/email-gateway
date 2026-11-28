import { z } from 'zod';

/**
 * Contracts of the threat-intelligence platform (docs/plan/steps/39-atp-threat-intelligence.md
 * §6.1, TI1–TI5, TI12; ADR-0108, ADR-0109): the vocabularies of sources, sync runs, rejections
 * and indicators, and the one pure implementation of the confidence and source-trust gate
 * (`evaluateIntelGate`), the per-value aggregation (`aggregateIntelRows`) and the display-only
 * reputation score (`reputationScore`). Used by url-security (`local_feed/2`, `url-map/2`), the
 * attachment mapper (`attachment-map/2`), `@email-gateway/threat-intel`, the mailbox-worker
 * sweep and the api. Never indicator values, credentials or licence text.
 */

/** Feed formats of `threat_intel_sources.format` (TI10). */
export const TI_SOURCE_FORMATS = ['plain_list', 'csv', 'json', 'stix_taxii', 'misp_feed'] as const;
export type TiSourceFormat = (typeof TI_SOURCE_FORMATS)[number];

/** Source trust tiers (TI5), strongest first. `authoritative` is the built-in analyst source only. */
export const TI_TRUST_TIERS = ['authoritative', 'high', 'medium', 'low'] as const;
export type TiTrustTier = (typeof TI_TRUST_TIERS)[number];

/** The trust tiers a feed source may be set to (`authoritative` is refused, TI5). */
export const TI_FEED_TRUST_TIERS = [
  'high',
  'medium',
  'low',
] as const satisfies readonly TiTrustTier[];

/** Highest effective confidence of a row of each trust tier (TI5). */
export const TRUST_CEILING: Readonly<Record<TiTrustTier, number>> = Object.freeze({
  authoritative: 100,
  high: 90,
  medium: 70,
  low: 50,
});

/** Gate results (TI5), strongest first. */
export const TI_GATES = ['malicious', 'suspicious', 'informational'] as const;
export type TiGate = (typeof TI_GATES)[number];

/** Scope of an indicator row: platform (`organization_id` NULL) or the organization's own (D9). */
export const TI_SCOPES = ['platform', 'tenant'] as const;
export type TiScope = (typeof TI_SCOPES)[number];

/** Where a row comes from (TI5): the analyst source, the sandbox, a feed source, a tenant. */
export const TI_SOURCE_KINDS = ['analyst', 'sandbox', 'feed', 'tenant'] as const;
export type TiSourceKind = (typeof TI_SOURCE_KINDS)[number];

/** `threat_intel_sources.removal_mode` (TI3). */
export const TI_REMOVAL_MODES = ['expire_missing', 'keep_until_expiry'] as const;
export type TiRemovalMode = (typeof TI_REMOVAL_MODES)[number];

/** `threat_intel_sources.auth_kind` (TI11). */
export const TI_AUTH_KINDS = ['none', 'header', 'basic', 'bearer'] as const;
export type TiAuthKind = (typeof TI_AUTH_KINDS)[number];

/** `threat_intel_sync_runs.status` (TI3). */
export const TI_SYNC_STATUSES = ['running', 'succeeded', 'partial', 'failed', 'cancelled'] as const;
export type TiSyncStatus = (typeof TI_SYNC_STATUSES)[number];

/** `threat_intel_sync_runs.trigger` (TI10). */
export const TI_SYNC_TRIGGERS = ['schedule', 'manual', 'retry'] as const;
export type TiSyncTrigger = (typeof TI_SYNC_TRIGGERS)[number];

/** Error codes of a failed run (TI3); also the outcome codes of the guarded GET client (TI10). */
export const TI_SYNC_ERROR_CODES = [
  'http_status',
  'timeout',
  'dns_error',
  'connection_error',
  'tls_error',
  'blocked',
  'too_large',
  'parse_error',
  'auth_error',
  'credential_unavailable',
  'config_invalid',
  'worker_lost',
  'internal',
] as const;
export type TiSyncErrorCode = (typeof TI_SYNC_ERROR_CODES)[number];

/** Warnings of a run (≤ 10 per run, TI3). */
export const TI_SYNC_WARNING_CODES = [
  'removal_guard',
  'entry_limit',
  'page_limit',
  'byte_limit',
  'cursor_reset',
  'rejected_ratio_high',
] as const;
export type TiSyncWarningCode = (typeof TI_SYNC_WARNING_CODES)[number];

/** Why a raw feed entry (or a tenant submission) was not stored (TI1). */
export const TI_REJECT_REASONS = [
  'invalid_value',
  'unsupported_type',
  'unsupported_hash',
  'public_suffix',
  'protected_value',
  'too_long',
  'unsupported_pattern',
  'not_ids',
  'duplicate',
  'expired',
  'limit_reached',
] as const;
export type TiRejectReason = (typeof TI_REJECT_REASONS)[number];

/** `threat_indicators.status` / `malware_signatures.status` (TI13). */
export const TI_INDICATOR_STATUSES = ['active', 'suppressed'] as const;
export type TiIndicatorStatus = (typeof TI_INDICATOR_STATUSES)[number];

/** Indicator types of `threat_indicators.indicator_type` (Prisma `IndicatorType` + `cidr`, TI2). */
export const TI_INDICATOR_TYPES = ['ip', 'domain', 'url', 'email', 'file_sha256', 'cidr'] as const;
export type TiIndicatorType = (typeof TI_INDICATOR_TYPES)[number];

/** Types a tenant may add (TI4). */
export const TI_TENANT_INDICATOR_TYPES = [
  'url',
  'domain',
  'ip',
  'cidr',
] as const satisfies readonly TiIndicatorType[];
export type TiTenantIndicatorType = (typeof TI_TENANT_INDICATOR_TYPES)[number];

/** The lookup kinds of `threat_indicators` (TI9; hashes live in `malware_signatures`). */
export const TI_LOOKUP_KINDS = [
  'url',
  'domain',
  'ip',
  'cidr',
  'email',
] as const satisfies readonly TiIndicatorType[];
export type TiLookupKind = (typeof TI_LOOKUP_KINDS)[number];

/** Severities (Prisma `Severity`), weakest first. */
export const TI_SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type TiSeverity = (typeof TI_SEVERITIES)[number];

/** Allowed CIDR prefix lengths (TI2): IPv4 /16–/31, IPv6 /32–/120 in multiples of 8. */
export const TI_CIDR_IPV4_PREFIXES: readonly number[] = Object.freeze(
  Array.from({ length: 16 }, (_, i) => 16 + i),
);
export const TI_CIDR_IPV6_PREFIXES: readonly number[] = Object.freeze(
  Array.from({ length: 12 }, (_, i) => 32 + i * 8),
);

/** A tag of an indicator (`tlp:green`, `family:<name>`; prefix `campaign:` reserved for ATP-5). */
export const TI_TAG_PATTERN = /^[a-z0-9][a-z0-9:._-]{0,63}$/;
/** At most this many tags per indicator. */
export const TI_MAX_TAGS = 20;
/** Tag prefix reserved for ATP-5 (campaign links); feeds and tenants never write it. */
export const TI_RESERVED_TAG_PREFIX = 'campaign:';

export const tiTagSchema = z.string().regex(TI_TAG_PATTERN, 'Expected a tag');
export const tiTagsSchema = z
  .array(tiTagSchema)
  .max(TI_MAX_TAGS)
  .refine((tags) => new Set(tags).size === tags.length, { message: 'Duplicate tag' });

/** A source key (`threat_intel_sources.source_key`); the indicator `source` is `feed:<key>`. */
export const TI_SOURCE_KEY_PATTERN = /^[a-z0-9][a-z0-9-]{1,39}$/;

/** Indicator `source` of a feed row. */
export const feedSourceName = (sourceKey: string): string => `feed:${sourceKey}`;

/** Indicator `source` values of the built-in kinds. */
export const TI_SOURCE_ANALYST = 'analyst';
export const TI_SOURCE_SANDBOX = 'sandbox';
export const TI_SOURCE_TENANT = 'tenant';

// ---------------------------------------------------------------------------------------------
// Gate (TI5)
// ---------------------------------------------------------------------------------------------

/** Default thresholds (ATP1-2): `TI_MALICIOUS_MIN_CONFIDENCE` / `TI_SUSPICIOUS_MIN_CONFIDENCE`. */
export const TI_DEFAULT_MALICIOUS_MIN_CONFIDENCE = 80;
export const TI_DEFAULT_SUSPICIOUS_MIN_CONFIDENCE = 40;

export interface IntelThresholds {
  /** 50–100. */
  maliciousMin: number;
  /** 0–`maliciousMin`. */
  suspiciousMin: number;
}

export const DEFAULT_INTEL_THRESHOLDS: Readonly<IntelThresholds> = Object.freeze({
  maliciousMin: TI_DEFAULT_MALICIOUS_MIN_CONFIDENCE,
  suspiciousMin: TI_DEFAULT_SUSPICIOUS_MIN_CONFIDENCE,
});

/** The bounded thresholds (malicious 50–100, suspicious 0–malicious). */
export const intelThresholdsSchema = z
  .strictObject({
    maliciousMin: z.number().int().min(50).max(100).default(TI_DEFAULT_MALICIOUS_MIN_CONFIDENCE),
    suspiciousMin: z.number().int().min(0).max(100).default(TI_DEFAULT_SUSPICIOUS_MIN_CONFIDENCE),
  })
  .refine((t) => t.suspiciousMin <= t.maliciousMin, {
    message: 'suspiciousMin must not exceed maliciousMin',
    path: ['suspiciousMin'],
  });

/** Throws when the thresholds are outside their bounds; returns them unchanged otherwise. */
export function validateIntelThresholds(thresholds: IntelThresholds): IntelThresholds {
  const parsed = intelThresholdsSchema.safeParse(thresholds);
  if (!parsed.success) {
    throw new Error(
      `invalid threat-intelligence thresholds: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  return parsed.data;
}

/** The fields of one indicator or hash row the gate reads. */
export interface IntelGateRow {
  scope: TiScope;
  severity: TiSeverity;
  /** The row's confidence 0–100 (clamped; anything non-finite counts as 0). */
  confidence: number;
  /** Platform rows: the row's trust (analyst → authoritative, sandbox → high, feed → its source). */
  trust: TiTrustTier | null;
}

export interface IntelGateResult {
  gate: TiGate;
  /** `min(confidence, TRUST_CEILING[trust])` for platform rows; the clamped confidence for tenant rows. */
  effectiveConfidence: number;
}

const SEVERITY_RANK: Readonly<Record<TiSeverity, number>> = Object.freeze({
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});
const GATE_RANK: Readonly<Record<TiGate, number>> = Object.freeze({
  informational: 1,
  suspicious: 2,
  malicious: 3,
});

/** Rank of a gate (malicious 3 > suspicious 2 > informational 1). */
export const intelGateRank = (gate: TiGate): number => GATE_RANK[gate];
/** Rank of a severity (critical 4 … low 1); an unknown value ranks as medium. */
export const intelSeverityRank = (severity: string): number =>
  SEVERITY_RANK[severity as TiSeverity] ?? SEVERITY_RANK.medium;

const clampConfidence = (value: number): number =>
  Number.isFinite(value) ? Math.min(100, Math.max(0, Math.round(value))) : 0;

const isHighSeverity = (severity: string): boolean =>
  severity === 'high' || severity === 'critical';

/**
 * The confidence and source-trust gate (TI5, ADR-0109), pure:
 *
 * - tenant rows are not gated: severity high/critical → `malicious`, low/medium → `suspicious`;
 * - platform rows: effective = min(confidence, TRUST_CEILING[trust]); `malicious` iff severity is
 *   high/critical, trust is authoritative/high and effective ≥ `maliciousMin`; else `suspicious`
 *   iff effective ≥ `suspiciousMin`; else `informational`.
 *
 * A platform row without a trust is treated as `low` (it can never be malicious).
 */
export function evaluateIntelGate(
  row: IntelGateRow,
  thresholds: IntelThresholds = DEFAULT_INTEL_THRESHOLDS,
): IntelGateResult {
  const confidence = clampConfidence(row.confidence);
  if (row.scope === 'tenant') {
    return {
      gate: isHighSeverity(row.severity) ? 'malicious' : 'suspicious',
      effectiveConfidence: confidence,
    };
  }
  const trust: TiTrustTier = row.trust ?? 'low';
  const effective = Math.min(confidence, TRUST_CEILING[trust] ?? TRUST_CEILING.low);
  if (
    isHighSeverity(row.severity) &&
    (trust === 'authoritative' || trust === 'high') &&
    effective >= thresholds.maliciousMin
  ) {
    return { gate: 'malicious', effectiveConfidence: effective };
  }
  if (effective >= thresholds.suspiciousMin) {
    return { gate: 'suspicious', effectiveConfidence: effective };
  }
  return { gate: 'informational', effectiveConfidence: effective };
}

/** A row of the aggregation: the gate fields plus the identity of its source. */
export interface IntelAggregateRow extends IntelGateRow {
  /** Distinctness key of the source (`analyst`, `sandbox`, `feed:<key>`, `tenant`, …). */
  source: string;
}

export type EvaluatedIntelRow<R extends IntelAggregateRow = IntelAggregateRow> = R &
  IntelGateResult;

export interface IntelAggregate<R extends IntelAggregateRow = IntelAggregateRow> {
  /** The deciding row (gate rank, then severity rank, then effective confidence), or null. */
  best: EvaluatedIntelRow<R> | null;
  /** Every row with its gate, in the deciding order (best first). */
  rows: EvaluatedIntelRow<R>[];
  /** Number of distinct sources listing the value. */
  sources: number;
  /** Display-only score (never used by a gate). */
  reputationScore: number;
}

/** Orders evaluated rows: gate rank, severity rank, effective confidence (all descending). */
export function compareEvaluatedIntelRows(
  a: Pick<EvaluatedIntelRow, 'gate' | 'severity' | 'effectiveConfidence'>,
  b: Pick<EvaluatedIntelRow, 'gate' | 'severity' | 'effectiveConfidence'>,
): number {
  return (
    GATE_RANK[b.gate] - GATE_RANK[a.gate] ||
    intelSeverityRank(b.severity) - intelSeverityRank(a.severity) ||
    b.effectiveConfidence - a.effectiveConfidence
  );
}

/**
 * Reputation score (TI5, display only, 0–100): the best row's effective confidence + 5 for every
 * additional distinct **platform** source (other than the best row's) whose gate is at least
 * `suspicious`, capped at 100. No rows → 0.
 */
export function reputationScore(rows: readonly EvaluatedIntelRow[]): number {
  if (rows.length === 0) return 0;
  const best = [...rows].sort(compareEvaluatedIntelRows)[0] as EvaluatedIntelRow;
  const extra = new Set<string>();
  for (const row of rows) {
    if (row.scope !== 'platform' || row.source === best.source) continue;
    if (GATE_RANK[row.gate] >= GATE_RANK.suspicious) extra.add(row.source);
  }
  return Math.min(100, best.effectiveConfidence + 5 * extra.size);
}

/** Aggregates the rows listing one value (TI5): the best row decides; sources and score are shown. */
export function aggregateIntelRows<R extends IntelAggregateRow>(
  rows: readonly R[],
  thresholds: IntelThresholds = DEFAULT_INTEL_THRESHOLDS,
): IntelAggregate<R> {
  const evaluated = rows
    .map((row) => ({ ...row, ...evaluateIntelGate(row, thresholds) }))
    .sort(compareEvaluatedIntelRows);
  return {
    best: evaluated[0] ?? null,
    rows: evaluated,
    sources: new Set(rows.map((row) => row.source)).size,
    reputationScore: reputationScore(evaluated),
  };
}

/** The stronger of two gates (null = none). */
export function strongerGate(a: TiGate | null, b: TiGate | null): TiGate | null {
  if (a === null) return b;
  if (b === null) return a;
  return GATE_RANK[b] > GATE_RANK[a] ? b : a;
}

/**
 * Trust of a platform row by its source kind (TI5); feed rows take their source's trust, at most
 * `high` (a feed stored as `authoritative` is capped: that tier is the analyst source's alone).
 */
export function trustOfSourceKind(
  kind: TiSourceKind,
  feedTrust: TiTrustTier | null,
): TiTrustTier | null {
  switch (kind) {
    case 'analyst':
      return 'authoritative';
    case 'sandbox':
      return 'high';
    case 'feed':
      return feedTrust === 'authoritative' ? 'high' : (feedTrust ?? 'low');
    case 'tenant':
      return null;
  }
}
