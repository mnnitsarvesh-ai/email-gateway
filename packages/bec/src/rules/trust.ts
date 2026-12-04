import { normalizeDomainInput } from '@email-gateway/url-security';
import { parseEnvelopeAddress } from '../identity/mailbox';
import { BEC_TRUST_NEUTRALIZED_RULE_IDS, type BecRuleId } from './codes';
import type { FiredRule, RuleEvidence, TrustedRelationship, TrustedSender } from './types';

/**
 * Trusted senders (B7). Match: the exact lower-case From address, or a domain entry equal to
 * the From registrable domain (no suffix wildcards). Only when the message authenticates as
 * From (T1) are the listed categories neutralized (weight 0, `suppressed: 'trust'`); A*, L*,
 * R3, X*, K*, E rules never are. Without authentication T2 fires and nothing is neutralized.
 */

export interface TrustContext {
  fromAddress: string | null;
  fromReg: string | null;
  authenticated: boolean;
  now: Date;
}

export function findTrustedSender(
  entries: readonly TrustedSender[],
  context: Pick<TrustContext, 'fromAddress' | 'fromReg' | 'now'>,
): TrustedSender | null {
  for (const entry of entries) {
    if (entry.expiresAt !== null && entry.expiresAt.getTime() <= context.now.getTime()) continue;
    if (entry.kind === 'address') {
      if (
        context.fromAddress !== null &&
        entry.value.trim().toLowerCase() === context.fromAddress
      ) {
        return entry;
      }
    } else {
      const normalized = normalizeDomainInput(entry.value);
      if (
        normalized.ok &&
        normalized.domain === normalized.registrableDomain &&
        context.fromReg !== null &&
        normalized.registrableDomain === context.fromReg
      ) {
        return entry;
      }
    }
  }
  return null;
}

export function applyTrust(
  fired: Map<BecRuleId, FiredRule>,
  entries: readonly TrustedSender[],
  context: TrustContext,
  fire: (id: BecRuleId, evidence: RuleEvidence) => void,
): TrustedSender | null {
  const entry = findTrustedSender(entries, context);
  if (!entry) return null;
  if (!context.authenticated) {
    fire('T2', {
      header: 'From',
      address: context.fromAddress,
      domain: context.fromReg,
      trusted: { id: entry.publicId },
    });
    return entry;
  }
  // Neutralized rules stay in the result with `suppressed: 'trust'` (B7 "listed as
  // suppressed-by-trust in evidence").
  for (const rule of fired.values()) {
    if (rule.suppressed === null && BEC_TRUST_NEUTRALIZED_RULE_IDS.has(rule.id)) {
      rule.suppressed = 'trust';
    }
  }
  fire('T1', {
    header: 'From',
    address: context.fromAddress,
    domain: context.fromReg,
    trusted: { id: entry.publicId },
  });
  return entry;
}

/**
 * Trusted relationships (step ATP-7 G2, rules T3/T4): evaluated only when T1 did not fire. A
 * message matches when **every** envelope recipient (1 … `BEC_RELATIONSHIP_MAX_RECIPIENTS`,
 * de-duplicated, lower case) has an unexpired relationship whose external side is the exact From
 * address (`address`) or the From registrable domain (`domain`) and whose internal side is that
 * recipient. More recipients than the bound never match (they could not all be checked).
 * Authenticated as From → T3 neutralizes exactly `BEC_TRUST_NEUTRALIZED_RULE_IDS`
 * (`suppressed: 'trust'`); otherwise T4 fires and nothing is neutralized.
 */
export const BEC_RELATIONSHIP_MAX_RECIPIENTS = 50;

export interface RelationshipMatch {
  /** The first matching relationship (recipient order). */
  first: TrustedRelationship;
  recipients: number;
}

export function findTrustedRelationship(
  entries: readonly TrustedRelationship[],
  recipients: readonly string[],
  context: Pick<TrustContext, 'fromAddress' | 'fromReg' | 'now'>,
): RelationshipMatch | null {
  if (entries.length === 0 || (context.fromAddress === null && context.fromReg === null)) {
    return null;
  }
  const list: string[] = [];
  for (const raw of recipients) {
    const address = parseEnvelopeAddress(raw)?.address?.toLowerCase() ?? null;
    if (address === null || list.includes(address)) continue;
    list.push(address);
  }
  if (list.length === 0 || list.length > BEC_RELATIONSHIP_MAX_RECIPIENTS) return null;
  const senderMatches = (entry: TrustedRelationship): boolean => {
    if (entry.senderKind === 'address') {
      return (
        context.fromAddress !== null &&
        entry.senderValue.trim().toLowerCase() === context.fromAddress
      );
    }
    const normalized = normalizeDomainInput(entry.senderValue);
    return (
      normalized.ok &&
      normalized.domain === normalized.registrableDomain &&
      context.fromReg !== null &&
      normalized.registrableDomain === context.fromReg
    );
  };
  const live = entries.filter(
    (e) => e.expiresAt.getTime() > context.now.getTime() && senderMatches(e),
  );
  let first: TrustedRelationship | null = null;
  for (const recipient of list) {
    const match = live.find((e) => e.recipientAddress.trim().toLowerCase() === recipient);
    if (!match) return null;
    first ??= match;
  }
  return first === null ? null : { first, recipients: list.length };
}

export function applyRelationships(
  fired: Map<BecRuleId, FiredRule>,
  entries: readonly TrustedRelationship[],
  recipients: readonly string[],
  context: TrustContext,
  fire: (id: BecRuleId, evidence: RuleEvidence) => void,
): RelationshipMatch | null {
  if (fired.has('T1')) return null;
  const match = findTrustedRelationship(entries, recipients, context);
  if (!match) return null;
  const evidence: RuleEvidence = {
    header: 'From',
    address: context.fromAddress,
    domain: context.fromReg,
    relationship: { id: match.first.publicId, recipients: match.recipients },
  };
  if (!context.authenticated) {
    fire('T4', evidence);
    return match;
  }
  for (const rule of fired.values()) {
    if (rule.suppressed === null && BEC_TRUST_NEUTRALIZED_RULE_IDS.has(rule.id)) {
      rule.suppressed = 'trust';
    }
  }
  fire('T3', evidence);
  return match;
}
