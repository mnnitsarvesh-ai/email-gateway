import { createHash } from 'node:crypto';
import { registrableDomainOf } from '@email-gateway/url-security';
import { ipNetwork } from '../history/keys';
import type { FiredRule } from '../rules/types';
import type { Deadline } from '../text/deadline';
import { simhashHex, type TemplateInput, templateSimhash } from './simhash';

/**
 * Content-free campaign fingerprints `fp/1` of one inbound message (step ATP-5 C2,
 * docs/plan/steps/45-atp-campaign-correlation.md; ADR-0117 §2), written by the email-worker BEC
 * engine as `message_fingerprints` rows. Kinds (in emission order, at most 8 rows):
 *
 * - `template`: the 16-hex `tpl-simhash/1` (no display value);
 * - `sender_network`: the client IP network (IPv4 /24, IPv6 /48, CIDR text);
 * - `sender_domain`: the registrable domain of the envelope sender;
 * - `from_domain`: the registrable domain of the header From, only when it differs from the
 *   envelope sender's;
 * - `reply_to_domain`: the registrable domains of Reply-To (≤ 2), only when they differ from the
 *   From registrable domain;
 * - `dkim_domain`: the aligned DKIM `d=` registrable domain of the auth alignment;
 * - `impersonation_target`: from the evidence of fired (not suppressed) rules only: the
 *   lookalike target `domain:<d>`, an executive or vendor profile `executive:<id>` /
 *   `vendor:<id>`.
 *
 * Tenant domains are never emitted as `sender_domain` / `from_domain` (internal spoofing is BEC's
 * job). `value_hash` = hex SHA-256 of `fp/1|<kind>|<value>`. Pure (no I/O).
 */

export const FINGERPRINT_ROW_VERSION = 'fp/1';
export const MAX_FINGERPRINT_ROWS = 8;
export const MAX_REPLY_TO_DOMAINS = 2;
export const MAX_FINGERPRINT_DISPLAY_CHARS = 253;

export type CampaignFingerprintKind =
  | 'template'
  | 'sender_network'
  | 'sender_domain'
  | 'from_domain'
  | 'reply_to_domain'
  | 'dkim_domain'
  | 'impersonation_target';

export interface CampaignFingerprintRow {
  kind: CampaignFingerprintKind;
  /** Hex SHA-256 of `fp/1|<kind>|<value>`. */
  valueHash: string;
  /** The template SimHash (`template` only). */
  simhash: bigint | null;
  /** The value for every kind except `template` (null). */
  displayValue: string | null;
}

export interface CampaignFingerprintInput {
  template: TemplateInput;
  clientIp: string | null;
  /** Domain of the envelope sender (MAIL FROM); null for the null sender. */
  envelopeFromDomain: string | null;
  /** Domain of the header From. */
  fromDomain: string | null;
  /** Domains of the Reply-To mailboxes, in header order. */
  replyToDomains: readonly string[];
  /** Registrable domain of the first aligned passing DKIM signature. */
  dkimAlignedDomain: string | null;
  /** The organization's own domains (never emitted as sender/from domain). */
  tenantDomains: readonly string[];
  /** The fired rules of `bec-map/2` (their evidence names impersonation targets). */
  firedRules: readonly Pick<FiredRule, 'suppressed' | 'evidence'>[];
}

export interface CampaignFingerprintOptions {
  deadline?: Deadline;
  maxChars?: number;
}

/** Hex SHA-256 of `fp/1|<kind>|<value>`. */
export const fingerprintValueHash = (kind: CampaignFingerprintKind, value: string): string =>
  createHash('sha256').update(`${FINGERPRINT_ROW_VERSION}|${kind}|${value}`, 'utf8').digest('hex');

const clean = (domain: string | null | undefined): string | null => {
  if (!domain) return null;
  const value = domain.trim().toLowerCase().replace(/\.+$/, '');
  return value === '' ? null : value;
};

const registrable = (domain: string | null | undefined): string | null => {
  const value = clean(domain);
  return value ? (registrableDomainOf(value) ?? value) : null;
};

/** True when `domain` (registrable) is or belongs to one of the organization's domains. */
export function isTenantDomain(domain: string, tenantDomains: readonly string[]): boolean {
  for (const raw of tenantDomains) {
    const tenant = clean(raw);
    if (!tenant) continue;
    if (domain === tenant || domain.endsWith(`.${tenant}`) || tenant.endsWith(`.${domain}`)) {
      return true;
    }
    if (registrable(tenant) === domain) return true;
  }
  return false;
}

/** Impersonation targets named by the evidence of fired, not suppressed rules (C2). */
export function impersonationTargets(
  firedRules: readonly Pick<FiredRule, 'suppressed' | 'evidence'>[],
): string[] {
  const targets: string[] = [];
  for (const rule of firedRules) {
    if (rule.suppressed !== null) continue;
    for (const evidence of rule.evidence) {
      const domain = clean(evidence.lookalike?.targetDomain);
      if (domain) targets.push(`domain:${domain}`);
      if (evidence.profile) targets.push(`${evidence.profile.kind}:${evidence.profile.id}`);
    }
  }
  return [...new Set(targets)];
}

/**
 * The `fp/1` rows of one inbound message (≤ 8, deduplicated by kind and value). Throws
 * `BecTextTimeoutError` past the deadline (template computation).
 */
export function campaignFingerprints(
  input: CampaignFingerprintInput,
  options: CampaignFingerprintOptions = {},
): CampaignFingerprintRow[] {
  const rows: CampaignFingerprintRow[] = [];
  const seen = new Set<string>();
  const push = (
    kind: CampaignFingerprintKind,
    value: string | null,
    simhash: bigint | null = null,
  ): void => {
    if (value === null || value === '' || value.length > MAX_FINGERPRINT_DISPLAY_CHARS) return;
    const key = `${kind}|${value}`;
    if (seen.has(key)) return;
    seen.add(key);
    rows.push({
      kind,
      valueHash: fingerprintValueHash(kind, value),
      simhash,
      displayValue: kind === 'template' ? null : value,
    });
  };

  const template = templateSimhash(input.template, options);
  if (template) push('template', simhashHex(template.simhash), template.simhash);
  push('sender_network', ipNetwork(input.clientIp));

  const senderDomain = registrable(input.envelopeFromDomain);
  const fromDomain = registrable(input.fromDomain);
  const external = (domain: string | null): string | null =>
    domain !== null && !isTenantDomain(domain, input.tenantDomains) ? domain : null;
  push('sender_domain', external(senderDomain));
  if (fromDomain !== senderDomain) push('from_domain', external(fromDomain));
  const replyTo = [
    ...new Set(input.replyToDomains.map(registrable).filter((d): d is string => d !== null)),
  ]
    .filter((d) => d !== fromDomain)
    .slice(0, MAX_REPLY_TO_DOMAINS);
  for (const domain of replyTo) push('reply_to_domain', domain);
  push('dkim_domain', registrable(input.dkimAlignedDomain));
  for (const target of impersonationTargets(input.firedRules)) {
    push('impersonation_target', target);
  }
  return rows.slice(0, MAX_FINGERPRINT_ROWS);
}
