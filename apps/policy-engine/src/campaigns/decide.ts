import {
  CAMPAIGN_STRONG_KEY_KINDS,
  type CampaignStrongKeyKind,
} from '@email-gateway/security-contracts';

/**
 * The correlator's decision (step ATP-5 C4 step 4, docs/plan/steps/45-atp-campaign-correlation.md),
 * pure:
 *
 * (a) a strong key of the message maps to an existing campaign (Redis map, else the MySQL
 *     indicator fallback) → **join** the smallest campaign id (matched kind: the first key in kind
 *     order that maps to it);
 * (b) else the strong key with the highest window count (ties: kind order of C3, then hash) whose
 *     window has ≥ `minMessages` messages and ≥ `minThreatMessages` threat messages → **seed**;
 * (c) else nothing.
 */

export interface KeyWindow {
  kind: CampaignStrongKeyKind;
  hash: string;
  /** Messages in the key's window (this message included). */
  count: number;
  /** Threat messages in the key's window. */
  threatCount: number;
  /** The campaign the key maps to (Redis map or indicator fallback), null when none. */
  campaignId: bigint | null;
}

export interface DecideThresholds {
  minMessages: number;
  minThreatMessages: number;
}

export type CampaignDecision =
  | { action: 'join'; campaignId: bigint; matchedKind: CampaignStrongKeyKind }
  | { action: 'seed'; kind: CampaignStrongKeyKind; hash: string; count: number }
  | { action: 'none' };

const kindOrder = (kind: CampaignStrongKeyKind): number => CAMPAIGN_STRONG_KEY_KINDS.indexOf(kind);

export function decideCampaign(
  keys: readonly KeyWindow[],
  thresholds: DecideThresholds,
): CampaignDecision {
  const mapped = keys.filter((k) => k.campaignId !== null);
  if (mapped.length > 0) {
    let campaignId = mapped[0]!.campaignId!;
    for (const k of mapped) if (k.campaignId! < campaignId) campaignId = k.campaignId!;
    const matched = mapped
      .filter((k) => k.campaignId === campaignId)
      .sort((a, b) => kindOrder(a.kind) - kindOrder(b.kind) || (a.hash < b.hash ? -1 : 1))[0]!;
    return { action: 'join', campaignId, matchedKind: matched.kind };
  }
  const eligible = keys
    .filter(
      (k) => k.count >= thresholds.minMessages && k.threatCount >= thresholds.minThreatMessages,
    )
    .sort(
      (a, b) =>
        b.count - a.count ||
        kindOrder(a.kind) - kindOrder(b.kind) ||
        (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0),
    );
  const best = eligible[0];
  if (!best) return { action: 'none' };
  return { action: 'seed', kind: best.kind, hash: best.hash, count: best.count };
}
