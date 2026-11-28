import {
  aggregateIntelRows,
  DEFAULT_INTEL_THRESHOLDS,
  intelGateRank,
  validateIntelThresholds,
  type IntelThresholds,
  type TiScope,
  type TiSourceKind,
  type TiTrustTier,
} from '@email-gateway/security-contracts';
import { cidrCandidates } from '../normalize/cidr';
import { canonicalIp } from '../normalize/ip';
import { normalizeUrl, registrableDomainOf, sha256Hex } from '../normalize/url';
import {
  clearAnswer,
  errorAnswer,
  THREAT_CATEGORIES,
  THREAT_SEVERITIES,
  type ProviderAnswer,
  type ReputationItem,
  type ReputationLookupContext,
  type ReputationProvider,
  type ThreatCategory,
  type ThreatSeverity,
} from './types';

/**
 * `local_feed/2` (U6; step ATP-1 docs/plan/steps/39-atp-threat-intelligence.md TI5, TI6, TI9):
 * the indicators of `threat_indicators` — platform rows (analyst, sandbox, feed sources) and the
 * looked-up organization's own tenant rows — through an injected query function (no Prisma here;
 * `@email-gateway/threat-intel` provides the cached repository). One call per kind with the
 * SHA-256 hashes of the normalized values, in chunks of 500. The provider itself is not cached by
 * the reputation service: the injected query owns the generation-invalidated cache (TI9).
 *
 * Values: url → identity form; domain → the host and every parent down to the registrable
 * domain; ip → canonical text, plus its covering CIDR values (`cidr` kind, TI2).
 *
 * Platform and tenant rows of an item are evaluated separately with `evaluateIntelGate` (via
 * `aggregateIntelRows`) and the stronger answer is returned (malicious > suspicious >
 * informational; a tie goes to the tenant, its explicit decision) with its `scope`, `gate`,
 * effective `confidence` and (platform) `trust`; `detail` is `feed` or `tenant`. A failing query
 * is `error` for every item (never `clear`).
 */

export const LOCAL_FEED_VERSION = 'local_feed/2';
export const LOCAL_FEED_CHUNK = 500;

/** Kinds the injected query is called with (`cidr` for the covering prefixes of ip items). */
export const LOCAL_FEED_QUERY_KINDS = ['url', 'domain', 'ip', 'cidr'] as const;
export type LocalFeedQueryKind = (typeof LOCAL_FEED_QUERY_KINDS)[number];

/** One matching indicator row (TI9 `indicatorRows`). */
export interface IntelFeedRow {
  id: bigint;
  scope: TiScope;
  valueSha256: string;
  indicatorType: LocalFeedQueryKind;
  severity: string;
  category: string | null;
  /** The row's own confidence 0–100 (the gate applies the trust ceiling). */
  confidence: number;
  /** Platform rows: analyst → authoritative, sandbox → high, feed → its source's; tenant rows null. */
  trust: TiTrustTier | null;
  sourceKind: TiSourceKind;
}

/**
 * `indicatorRows(kind, hashes, organizationId, …)`: active, unexpired rows with
 * `org_scope IN (0, organizationId)` (platform only for a null organization), of enabled sources.
 */
export type IntelFeedQuery = (
  kind: LocalFeedQueryKind,
  hashes: readonly string[],
  organizationId: bigint | null,
  signal: AbortSignal,
) => Promise<IntelFeedRow[]>;

export interface LocalFeedOptions {
  /** TI_MALICIOUS_MIN_CONFIDENCE / TI_SUSPICIOUS_MIN_CONFIDENCE (default 80 / 40). */
  thresholds?: IntelThresholds;
}

/** The normalized feed values an item expands to (the hash input of `value_sha256`). */
export function feedValues(item: ReputationItem): string[] {
  switch (item.kind) {
    case 'url': {
      const result = normalizeUrl(item.value);
      return result.ok ? [result.url.identity] : [];
    }
    case 'ip': {
      const ip = canonicalIp(item.value);
      return ip === null ? [] : [ip];
    }
    case 'domain': {
      const host = item.value.toLowerCase().replace(/\.+$/, '');
      const registrable = registrableDomainOf(host);
      if (registrable === null) return host ? [host] : [];
      const values: string[] = [];
      const labels = host.split('.');
      const stop = registrable.split('.').length;
      for (let i = 0; labels.length - i >= stop; i += 1) values.push(labels.slice(i).join('.'));
      return values;
    }
  }
}

/** The `(kind, sha256)` pairs an item is matched by: its feed values, and CIDRs for ip items. */
export function feedLookupKeys(
  item: ReputationItem,
): Array<{ kind: LocalFeedQueryKind; sha256: string }> {
  const keys: Array<{ kind: LocalFeedQueryKind; sha256: string }> = feedValues(item).map(
    (value) => ({ kind: item.kind, sha256: sha256Hex(value) }),
  );
  if (item.kind === 'ip') {
    for (const cidr of cidrCandidates(item.value))
      keys.push({ kind: 'cidr', sha256: sha256Hex(cidr) });
  }
  return keys;
}

const SEVERITIES: ReadonlySet<string> = new Set(THREAT_SEVERITIES);
const CATEGORIES: ReadonlySet<string> = new Set(THREAT_CATEGORIES);

type ScopedAnswer = ProviderAnswer & { scope: TiScope; gate: NonNullable<ProviderAnswer['gate']> };

export class LocalFeedProvider implements ReputationProvider {
  readonly id = 'local_feed';
  readonly version = LOCAL_FEED_VERSION;
  readonly kinds = ['url', 'domain', 'ip'] as const;
  /** The reputation service never caches it; the injected query owns the TI9 cache. */
  readonly cacheable = false;
  private readonly thresholds: IntelThresholds;

  constructor(
    private readonly query: IntelFeedQuery,
    options: LocalFeedOptions = {},
  ) {
    this.thresholds = validateIntelThresholds(options.thresholds ?? DEFAULT_INTEL_THRESHOLDS);
  }

  async lookup(
    items: readonly ReputationItem[],
    signal: AbortSignal,
    context: ReputationLookupContext,
  ): Promise<ProviderAnswer[]> {
    const organizationId = context.organizationId;
    const expanded = items.map((item) => feedLookupKeys(item));
    const rows = new Map<string, IntelFeedRow[]>();
    try {
      for (const kind of LOCAL_FEED_QUERY_KINDS) {
        const hashes = [
          ...new Set(
            expanded.flatMap((keys) => keys.filter((k) => k.kind === kind).map((k) => k.sha256)),
          ),
        ];
        const requested = new Set(hashes);
        for (let i = 0; i < hashes.length; i += LOCAL_FEED_CHUNK) {
          const chunk = hashes.slice(i, i + LOCAL_FEED_CHUNK);
          for (const row of await this.query(kind, chunk, organizationId, signal)) {
            // A row outside the request (kind, hash, tenant without an organization) is a wrong read.
            if (
              row.indicatorType !== kind ||
              !requested.has(row.valueSha256) ||
              (row.scope === 'tenant' && organizationId === null)
            ) {
              throw new Error('local_feed: row outside the request');
            }
            const key = `${kind}:${row.valueSha256}`;
            const list = rows.get(key);
            if (list) list.push(row);
            else rows.set(key, [row]);
          }
        }
      }
    } catch {
      return items.map((item) => errorAnswer(item, 'query_failed'));
    }
    return items.map((item, index) => {
      const hits = (expanded[index] ?? []).flatMap((k) => rows.get(`${k.kind}:${k.sha256}`) ?? []);
      if (hits.length === 0) return clearAnswer(item);
      const platform = this.answerFor(
        item,
        hits.filter((h) => h.scope === 'platform'),
        'platform',
      );
      const tenant = this.answerFor(
        item,
        hits.filter((h) => h.scope === 'tenant'),
        'tenant',
      );
      if (platform === null) return tenant ?? clearAnswer(item);
      if (tenant === null) return platform;
      // Stronger gate wins; a tie goes to the tenant (its explicit decision, TI6).
      return intelGateRank(platform.gate) > intelGateRank(tenant.gate) ? platform : tenant;
    });
  }

  private answerFor(
    item: ReputationItem,
    hits: readonly IntelFeedRow[],
    scope: TiScope,
  ): ScopedAnswer | null {
    if (hits.length === 0) return null;
    const aggregate = aggregateIntelRows(
      hits.map((hit) => ({
        hit,
        source: `${hit.sourceKind}:${hit.id}`,
        scope,
        // A severity outside the enum counts as medium (never dropped).
        severity: (SEVERITIES.has(hit.severity) ? hit.severity : 'medium') as ThreatSeverity,
        confidence: hit.confidence,
        trust: scope === 'tenant' ? null : hit.trust,
      })),
      this.thresholds,
    );
    const best = aggregate.best;
    if (best === null) return null;
    const category = CATEGORIES.has(best.hit.category ?? '')
      ? (best.hit.category as ThreatCategory)
      : null;
    return {
      kind: item.kind,
      value: item.value,
      status: 'listed',
      category,
      severity: best.severity,
      detail: scope === 'tenant' ? 'tenant' : 'feed',
      scope,
      gate: best.gate,
      confidence: best.effectiveConfidence,
      ...(scope === 'platform' && best.trust !== null ? { trust: best.trust } : {}),
    };
  }
}
