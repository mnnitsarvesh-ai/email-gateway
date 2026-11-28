import {
  DEFAULT_INTEL_THRESHOLDS,
  evaluateIntelGate,
  intelGateRank,
  type IntelThresholds,
  type ThreatCategory,
  type TiIndicatorStatus,
  type TiSeverity,
  type TiTrustTier,
} from '@email-gateway/security-contracts';
import type { NormalizedIndicator } from './normalize';

/**
 * The diff planner of a sync batch (docs/plan/steps/39-atp-threat-intelligence.md TI3, TI14),
 * pure: given the batch's normalized entries and the source's existing rows for those values, it
 * classifies every entry as insert, update, unchanged or reactivate, and says which rows get
 * `listed_at = now`:
 *
 * - no row → **insert** (`listed_at = now`); a revoked entry without a row is skipped;
 * - a row → **update** when severity, confidence, category, expiry, tags or external id differ
 *   (`last_seen_at = run start`); **reactivate** (an update with `listed_at = now`) when the row
 *   was expired/removed and is active again; an update whose gate result rises (TI5, with the
 *   source's trust) also sets `listed_at = now` (the API-mode sweep re-checks it, TI14);
 * - otherwise **unchanged** (`last_seen_at = run start` only, one statement per batch);
 * - a revoked entry expires an active row now (an update); an already inactive row is unchanged.
 *
 * A sync never changes `status` (suppression, TI13). A TTL-derived expiry (sliding) is refreshed
 * only once less than half of the TTL remains, so a listed row is not rewritten on every run.
 */

/** The existing row of the source for one value (selected by `(indicator_type, value_sha256)`). */
export interface ExistingIntelRow {
  id: bigint;
  indicatorType: string;
  valueSha256: string;
  severity: TiSeverity;
  confidence: number;
  category: ThreatCategory | null;
  expiresAt: Date | null;
  tags: readonly string[] | null;
  externalId: string | null;
  status: TiIndicatorStatus;
}

export interface DiffInput {
  entries: readonly NormalizedIndicator[];
  existing: readonly ExistingIntelRow[];
  /** The source's trust (the gate-rise rule). */
  trust: TiTrustTier;
  thresholds?: IntelThresholds;
  now: Date;
}

export interface PlannedUpdate {
  id: bigint;
  indicator: NormalizedIndicator;
  /** `listed_at = now` (re-listed after removal/expiry, or the gate result rose). */
  relist: boolean;
  /** Counted as reactivated (was expired or removed, active again). */
  reactivated: boolean;
}

export interface DiffPlan {
  inserts: NormalizedIndicator[];
  updates: PlannedUpdate[];
  /** Rows only listed again: `last_seen_at = run start`. */
  unchanged: bigint[];
  /** Revoked entries without a row (nothing to write). */
  skipped: number;
  counts: { inserted: number; updated: number; unchanged: number; reactivated: number };
}

const keyOf = (type: string, sha256: string): string => `${type}:${sha256}`;

const sameTags = (a: readonly string[] | null, b: readonly string[]): boolean => {
  const left = [...(a ?? [])].sort();
  const right = [...b].sort();
  return left.length === right.length && left.every((t, i) => t === right[i]);
};

function sameExpiry(row: ExistingIntelRow, entry: NormalizedIndicator, now: number): boolean {
  const current = row.expiresAt?.getTime() ?? null;
  const next = entry.expiresAt?.getTime() ?? null;
  if (current === next) return true;
  // Sliding TTL: keep the stored expiry while at least half of the TTL remains.
  if (
    entry.ttlMs !== null &&
    current !== null &&
    current > now &&
    current - now >= entry.ttlMs / 2
  ) {
    return true;
  }
  return false;
}

/** Plans the writes of one batch (pure). */
export function planIntelDiff(input: DiffInput): DiffPlan {
  const thresholds = input.thresholds ?? DEFAULT_INTEL_THRESHOLDS;
  const now = input.now.getTime();
  const existing = new Map(
    input.existing.map((row) => [keyOf(row.indicatorType, row.valueSha256), row]),
  );
  const plan: DiffPlan = {
    inserts: [],
    updates: [],
    unchanged: [],
    skipped: 0,
    counts: { inserted: 0, updated: 0, unchanged: 0, reactivated: 0 },
  };
  const gate = (severity: TiSeverity, confidence: number) =>
    evaluateIntelGate({ scope: 'platform', severity, confidence, trust: input.trust }, thresholds)
      .gate;

  for (const entry of input.entries) {
    const row = existing.get(keyOf(entry.indicatorType, entry.valueSha256));
    if (!row) {
      if (entry.revoked) {
        plan.skipped += 1;
        continue;
      }
      plan.inserts.push(entry);
      plan.counts.inserted += 1;
      continue;
    }
    const wasActive = row.expiresAt === null || row.expiresAt.getTime() > now;
    if (entry.revoked) {
      if (wasActive) {
        plan.updates.push({ id: row.id, indicator: entry, relist: false, reactivated: false });
        plan.counts.updated += 1;
      } else {
        plan.unchanged.push(row.id);
        plan.counts.unchanged += 1;
      }
      continue;
    }
    const changed =
      row.severity !== entry.severity ||
      row.confidence !== entry.confidence ||
      row.category !== entry.category ||
      !sameExpiry(row, entry, now) ||
      !sameTags(row.tags, entry.tags) ||
      row.externalId !== entry.externalId;
    const reactivated = !wasActive;
    const gateRose =
      intelGateRank(gate(entry.severity, entry.confidence)) >
      intelGateRank(gate(row.severity, row.confidence));
    if (!changed && !reactivated) {
      plan.unchanged.push(row.id);
      plan.counts.unchanged += 1;
      continue;
    }
    // Keep the stored sliding expiry when it is still fresh enough (no expiry-only churn).
    const indicator =
      sameExpiry(row, entry, now) && row.expiresAt !== null && entry.ttlMs !== null && !reactivated
        ? { ...entry, expiresAt: row.expiresAt }
        : entry;
    plan.updates.push({ id: row.id, indicator, relist: reactivated || gateRose, reactivated });
    if (reactivated) plan.counts.reactivated += 1;
    else plan.counts.updated += 1;
  }
  return plan;
}
