import { createHash } from 'node:crypto';
import {
  type AtpSeverity,
  atpSeverityOfLevel,
  atpSeverityRank,
  CAMPAIGN_STRONG_KEY_KINDS,
  type CampaignIndicatorKind,
  type CampaignIndicatorVerdict,
  type CampaignStrongKeyKind,
  type FingerprintKind,
  templateBands,
} from '@email-gateway/security-contracts';

/**
 * Correlation keys of one message (step ATP-5 C3, docs/plan/steps/45-atp-campaign-correlation.md):
 * pure derivation from the facts the reader loaded. Strong keys seed and join campaigns; weak
 * keys are campaign indicators only. Every key is identified by `(kind, hash)`: the hash is a hex
 * SHA-256 (fingerprint `value_hash`, `url_sha256`, the file SHA-256, or SHA-256 of
 * `cmp/1|<kind>|<value>` for template bands and URL domains). Nothing here leaves the
 * organization: Redis keys and indicator rows are per organization.
 */

/** Strong URLs and attachments read per message (C3). */
export const CAMPAIGN_MAX_URLS = 16;
export const CAMPAIGN_MAX_ATTACHMENTS = 16;
/** URL display values stored on indicators (C11). */
export const CAMPAIGN_URL_DISPLAY_MAX = 512;
/**
 * Largest Hamming distance between two template SimHashes that counts as the same template (C3).
 * A shared 16-bit band only finds candidates: a band window member counts, and a band join is
 * allowed, only when the full 64-bit distance is within this bound (review of ATP-5).
 */
export const CAMPAIGN_TEMPLATE_MAX_DISTANCE = 3;

export type UrlVerdict = 'clean' | 'suspicious' | 'malicious' | 'unknown';

/** The stored facts of one message round, as the correlator reads them (C4 step 1). */
export interface MessageFacts {
  organizationId: bigint;
  messageId: bigint;
  receivedAt: Date;
  /** email_scans.id and lifecycle round of the facts. */
  scanId: bigint;
  lifecycleRound: number;
  recipientCount: number;
  /** email_scans.scan_verdict (null while running). */
  scanVerdict: string | null;
  /** Revision-0 risk row of the round (null without one or with an error row). */
  risk: {
    level: 'none' | 'low' | 'medium' | 'high' | 'critical';
    score: number;
    hardBlocks: number;
  } | null;
  fingerprints: readonly {
    kind: FingerprintKind;
    valueHash: string;
    simhash: bigint | null;
    displayValue: string | null;
  }[];
  /** URLs by url_seq (≤ 16) with this round's verdict (null when the URL has no result). */
  urls: readonly {
    urlSha256: string;
    registrableDomain: string | null;
    url: string;
    verdict: UrlVerdict | null;
  }[];
  /** Attachment results of the round (≤ 16). */
  attachments: readonly { sha256: string; typeFamily: string; verdict: UrlVerdict }[];
}

export interface StrongKey {
  kind: CampaignStrongKeyKind;
  hash: string;
}

export interface IndicatorKey {
  kind: CampaignIndicatorKind;
  hash: string;
  displayValue: string | null;
  verdict: CampaignIndicatorVerdict | null;
}

/** Hex SHA-256 of `cmp/1|<kind>|<value>` (template bands and URL domains). */
export const campaignKeyHash = (kind: string, value: string): string =>
  createHash('sha256').update(`cmp/1|${kind}|${value}`, 'utf8').digest('hex');

const VERDICT_RANK: Readonly<Record<CampaignIndicatorVerdict, number>> = {
  clean: 0,
  unknown: 1,
  suspicious: 2,
  malicious: 3,
};

/** The worse of two indicator verdicts (null = none). */
export function worseVerdict(
  a: CampaignIndicatorVerdict | null,
  b: CampaignIndicatorVerdict | null,
): CampaignIndicatorVerdict | null {
  if (a === null) return b;
  if (b === null) return a;
  return VERDICT_RANK[b] > VERDICT_RANK[a] ? b : a;
}

const isTenantDomain = (domain: string, tenantDomains: readonly string[]): boolean =>
  tenantDomains.some((t) => domain === t || domain.endsWith(`.${t}`) || t.endsWith(`.${domain}`));

/** A URL of one of the organization's own domains (never a correlation key or indicator). */
const isTenantUrl = (
  url: { registrableDomain: string | null },
  tenantDomains: readonly string[],
): boolean => {
  const domain = url.registrableDomain?.toLowerCase() ?? null;
  return domain !== null && isTenantDomain(domain, tenantDomains);
};

/** A verdict that flags the URL or attachment (strong keys need one; review of ATP-5). */
const isFlagged = (verdict: UrlVerdict | null): boolean =>
  verdict === 'suspicious' || verdict === 'malicious';

/** Population count of the XOR of two unsigned 64-bit SimHashes. */
export function hammingDistance64(a: bigint, b: bigint): number {
  let x = BigInt.asUintN(64, a) ^ BigInt.asUintN(64, b);
  let n = 0;
  while (x > 0n) {
    x &= x - 1n;
    n += 1;
  }
  return n;
}

/** Whether two SimHashes are the same template (distance ≤ `CAMPAIGN_TEMPLATE_MAX_DISTANCE`). */
export const sameTemplate = (a: bigint, b: bigint): boolean =>
  hammingDistance64(a, b) <= CAMPAIGN_TEMPLATE_MAX_DISTANCE;

/** The message's template SimHash (unsigned), null without a template fingerprint. */
export function templateSimhash(facts: Pick<MessageFacts, 'fingerprints'>): bigint | null {
  const template = facts.fingerprints.find((f) => f.kind === 'template' && f.simhash !== null);
  return template?.simhash === null || template?.simhash === undefined
    ? null
    : BigInt.asUintN(64, template.simhash);
}

/** 16 lower-hex digits of an unsigned SimHash. */
export const simhashHex = (simhash: bigint): string =>
  BigInt.asUintN(64, simhash).toString(16).padStart(16, '0');

/** ATP severity of the round's risk row (null without risk). */
export const memberAtpSeverity = (facts: Pick<MessageFacts, 'risk'>): AtpSeverity | null =>
  facts.risk ? atpSeverityOfLevel(facts.risk.level) : null;

/**
 * C3: a threat = revision-0 risk level ≥ medium (ATP severity ≥ medium) or a scan verdict of
 * suspicious / malicious.
 */
export function isThreat(facts: Pick<MessageFacts, 'risk' | 'scanVerdict'>): boolean {
  const severity = memberAtpSeverity(facts);
  if (severity !== null && atpSeverityRank(severity) >= atpSeverityRank('medium')) return true;
  return facts.scanVerdict === 'suspicious' || facts.scanVerdict === 'malicious';
}

/** C5 input: a malicious member (scan verdict malicious, or a risk hard block). */
export const isMalicious = (facts: Pick<MessageFacts, 'risk' | 'scanVerdict'>): boolean =>
  facts.scanVerdict === 'malicious' || (facts.risk !== null && facts.risk.hardBlocks > 0);

/**
 * The strong keys of a message (C3), in kind order then first occurrence: four template bands and
 * the exact template (when the message has a template fingerprint), the identities (≤ 16) and
 * registrable domains of the round's **flagged** URLs (verdict suspicious / malicious; never a URL
 * of a tenant domain), and the SHA-256 of the round's flagged attachments (≤ 16). Clean or
 * unscanned URLs and attachments (signature links, vendor footers, common documents) are
 * indicators only: they never seed or join a campaign (review of ATP-5).
 */
export function strongKeys(facts: MessageFacts, tenantDomains: readonly string[]): StrongKey[] {
  const keys: StrongKey[] = [];
  const seen = new Set<string>();
  const push = (kind: CampaignStrongKeyKind, hash: string): void => {
    const id = `${kind}:${hash}`;
    if (seen.has(id)) return;
    seen.add(id);
    keys.push({ kind, hash });
  };
  const template = facts.fingerprints.find((f) => f.kind === 'template' && f.simhash !== null);
  const simhash = templateSimhash(facts);
  if (template !== undefined && simhash !== null) {
    for (const band of templateBands(simhashHex(simhash)))
      push('template_band', campaignKeyHash('template_band', band));
    push('template', template.valueHash);
  }
  const urls = facts.urls
    .slice(0, CAMPAIGN_MAX_URLS)
    .filter((url) => isFlagged(url.verdict) && !isTenantUrl(url, tenantDomains));
  for (const url of urls) push('url', url.urlSha256);
  for (const url of urls) {
    const domain = url.registrableDomain?.toLowerCase() ?? null;
    if (domain !== null) push('url_domain', campaignKeyHash('url_domain', domain));
  }
  for (const a of facts.attachments.slice(0, CAMPAIGN_MAX_ATTACHMENTS)) {
    if (isFlagged(a.verdict)) push('attachment_sha256', a.sha256);
  }
  const order = (kind: CampaignStrongKeyKind) => CAMPAIGN_STRONG_KEY_KINDS.indexOf(kind);
  return keys.sort((a, b) => order(a.kind) - order(b.kind));
}

/**
 * The indicator rows of a message (C4 step 5): its template, weak fingerprint keys, URLs (any
 * verdict, never a tenant-domain URL), flagged URL domains and attachments (clean images left
 * out), with display values and (url / attachment) the round's verdict. Indicators describe a
 * campaign; only flagged ones (and the template) are looked up for joins (`strongKeys`).
 */
export function indicatorKeys(
  facts: MessageFacts,
  tenantDomains: readonly string[],
): IndicatorKey[] {
  const out = new Map<string, IndicatorKey>();
  const put = (key: IndicatorKey): void => {
    const id = `${key.kind}:${key.hash}`;
    const existing = out.get(id);
    if (existing) existing.verdict = worseVerdict(existing.verdict, key.verdict);
    else out.set(id, key);
  };
  for (const f of facts.fingerprints) {
    if (f.kind === 'template') {
      if (f.simhash === null) continue;
      put({
        kind: 'template',
        hash: f.valueHash,
        displayValue: simhashHex(f.simhash),
        verdict: null,
      });
    } else {
      put({ kind: f.kind, hash: f.valueHash, displayValue: f.displayValue, verdict: null });
    }
  }
  for (const url of facts.urls.slice(0, CAMPAIGN_MAX_URLS)) {
    if (isTenantUrl(url, tenantDomains)) continue;
    put({
      kind: 'url',
      hash: url.urlSha256,
      displayValue: url.url.slice(0, CAMPAIGN_URL_DISPLAY_MAX),
      verdict: url.verdict ?? 'unknown',
    });
    const domain = url.registrableDomain?.toLowerCase() ?? null;
    if (domain !== null && isFlagged(url.verdict)) {
      put({
        kind: 'url_domain',
        hash: campaignKeyHash('url_domain', domain),
        displayValue: domain,
        verdict: url.verdict,
      });
    }
  }
  for (const a of facts.attachments.slice(0, CAMPAIGN_MAX_ATTACHMENTS)) {
    if (a.typeFamily === 'image' && a.verdict === 'clean') continue;
    put({ kind: 'attachment_sha256', hash: a.sha256, displayValue: a.sha256, verdict: a.verdict });
  }
  return [...out.values()];
}
