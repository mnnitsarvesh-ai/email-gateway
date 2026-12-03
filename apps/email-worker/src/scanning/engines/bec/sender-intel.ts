import type { ParsedMailbox } from '@email-gateway/bec';
import {
  BEC_SENDER_TI_CODE_OF_GATE,
  BEC_SENDER_TI_MAX_KEYS,
  type BecSenderIntelEvidence,
  type BecSenderTiKeyKind,
  evaluateIntelGate,
  intelGateRank,
  type IntelThresholds,
  type TiGate,
  type TiLookupKind,
  type TiScope,
  type TiSeverity,
  type TiTrustTier,
} from '@email-gateway/security-contracts';
import { normalizeFeedEntry, type RawTypeHint } from '@email-gateway/threat-intel';
import { cidrCandidates, registrableDomainOf, sha256Hex } from '@email-gateway/url-security';

/**
 * Sender threat intelligence of the bec engine (step ATP-4 A3, docs/plan/steps/
 * 44-atp-score-response-incidents.md; ADR-0115): for inbound mail one bounded batch (≤ 5 keys) of
 * the client IP (and its CIDR candidates), the envelope-sender and header-From addresses and their
 * registrable domains, normalized exactly as the threat-intel package stores indicators
 * (`normalizeFeedEntry`) and hashed (`value_sha256`). Platform rows go through the confidence and
 * trust gate (`evaluateIntelGate`, the configured thresholds); the organization's own indicators
 * are high/critical → malicious, low/medium → suspicious (ATP-1 rule; the lookup only returns the
 * calling organization's tenant rows).
 *
 * The result is engine-level reason codes (`bec.sender.ti_*`, the strongest gate decides) and a
 * bounded evidence summary `{ keyKind, gate, scope }` per hit — never the indicator value, its
 * hash or a source name. A lookup error or timeout yields `bec.sender.ti_unavailable` and never
 * fails the BEC attempt (the deterministic BEC verdict is not affected either way).
 */

/** The lookup the sender check calls (the `CachedIntelQuery.lookupIndicators` of consumer `bec`). */
export type SenderIntelQuery = (
  kind: TiLookupKind,
  hashes: readonly string[],
  organizationId: bigint,
  signal: AbortSignal,
) => Promise<
  ReadonlyArray<{
    scope: TiScope;
    severity: string;
    confidence: number;
    trust: TiTrustTier | null;
    valueSha256: string;
  }>
>;

/** The `ti_gate_total{consumer="bec"}` sink. */
export interface SenderIntelMetrics {
  gate(gate: TiGate, scope: TiScope): void;
}

export interface SenderIntelOptions {
  query: SenderIntelQuery;
  thresholds: IntelThresholds;
  metrics: SenderIntelMetrics;
  /** Bound of the whole batch (cache and MySQL); a slower lookup counts as unavailable. */
  timeoutMs: number;
}

/** The sender identities of one inbound message (trusted envelope + parsed header From). */
export interface SenderIdentities {
  clientIp: string | null;
  envelopeFrom: ParsedMailbox | null;
  headerFrom: ParsedMailbox | null;
}

export interface SenderIntelKey {
  keyKind: BecSenderTiKeyKind;
  /** Lookup kind and the hashes of this key (the IP key adds its CIDR candidates). */
  lookups: Array<{ kind: TiLookupKind; sha256: string; keyKind: BecSenderTiKeyKind }>;
}

export interface SenderIntelOutcome {
  /** At most one gate code, the tenant marker and/or `bec.sender.ti_unavailable`. */
  codes: string[];
  evidence: BecSenderIntelEvidence;
}

/** No organization-specific defaults are needed to normalize a lookup value. */
const NORMALIZE_CONTEXT = Object.freeze({
  protectedDomains: [] as readonly string[],
  now: new Date(0),
  defaults: Object.freeze({
    severity: 'medium' as const,
    confidence: 0,
    category: null,
    ttlDays: null,
  }),
});

/** The stored `value_sha256` of a raw value of `type`, or null when it does not normalize. */
export function intelValueSha256(type: Exclude<RawTypeHint, 'auto'>, raw: string): string | null {
  const outcome = normalizeFeedEntry({ value: raw, typeHint: type }, NORMALIZE_CONTEXT);
  return outcome.ok && outcome.indicator.indicatorType === type
    ? outcome.indicator.valueSha256
    : null;
}

/**
 * The bounded keys of one message: the client IP, the two sender addresses and their
 * registrable domains, de-duplicated, in that order, at most `BEC_SENDER_TI_MAX_KEYS`.
 */
export function senderIntelKeys(identities: SenderIdentities): SenderIntelKey[] {
  const keys: SenderIntelKey[] = [];
  const seen = new Set<string>();
  const push = (key: SenderIntelKey) => {
    const id = `${key.keyKind}:${key.lookups[0]!.sha256}`;
    if (seen.has(id) || keys.length >= BEC_SENDER_TI_MAX_KEYS) return;
    seen.add(id);
    keys.push(key);
  };
  if (identities.clientIp) {
    const ip = intelValueSha256('ip', identities.clientIp);
    if (ip !== null) {
      push({
        keyKind: 'ip',
        lookups: [
          { kind: 'ip', sha256: ip, keyKind: 'ip' },
          ...cidrCandidates(identities.clientIp).map((cidr) => ({
            kind: 'cidr' as const,
            sha256: sha256Hex(cidr),
            keyKind: 'cidr' as const,
          })),
        ],
      });
    }
  }
  const mailboxes = [identities.envelopeFrom, identities.headerFrom].filter(
    (m): m is ParsedMailbox => m !== null && m.address !== null,
  );
  for (const mailbox of mailboxes) {
    const email = intelValueSha256('email', mailbox.address!);
    if (email !== null)
      push({ keyKind: 'email', lookups: [{ kind: 'email', sha256: email, keyKind: 'email' }] });
  }
  for (const mailbox of mailboxes) {
    const registrable = mailbox.domain ? registrableDomainOf(mailbox.domain) : null;
    const domain = registrable ? intelValueSha256('domain', registrable) : null;
    if (domain !== null)
      push({ keyKind: 'domain', lookups: [{ kind: 'domain', sha256: domain, keyKind: 'domain' }] });
  }
  return keys;
}

class SenderIntelTimeout extends Error {}

export class SenderIntel {
  constructor(private readonly options: SenderIntelOptions) {}

  /** Looks up the keys of one message (one call per lookup kind, concurrently). */
  async check(
    organizationId: bigint,
    identities: SenderIdentities,
    signal: AbortSignal,
  ): Promise<SenderIntelOutcome> {
    const keys = senderIntelKeys(identities);
    if (keys.length === 0) {
      return { codes: [], evidence: { v: 1, status: 'no_keys', keys: 0, hits: [] } };
    }
    const byKind = new Map<TiLookupKind, Map<string, BecSenderTiKeyKind>>();
    for (const key of keys) {
      for (const l of key.lookups) {
        const kind = byKind.get(l.kind) ?? new Map<string, BecSenderTiKeyKind>();
        kind.set(l.sha256, l.keyKind);
        byKind.set(l.kind, kind);
      }
    }
    const controller = new AbortController();
    const abort = () => controller.abort();
    signal.addEventListener('abort', abort, { once: true });
    let timer: NodeJS.Timeout | undefined;
    try {
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(new SenderIntelTimeout('sender TI lookup timed out'));
        }, this.options.timeoutMs);
      });
      const lookups = Promise.all(
        [...byKind.entries()].map(async ([kind, hashes]) => {
          const rows = await this.options.query(
            kind,
            [...hashes.keys()],
            organizationId,
            controller.signal,
          );
          return rows
            .filter((r) => hashes.has(r.valueSha256))
            .map((r) => ({ row: r, keyKind: hashes.get(r.valueSha256)! }));
        }),
      );
      const found = (await Promise.race([lookups, timeout])).flat();
      return this.outcome(keys.length, found);
    } catch {
      return {
        codes: ['bec.sender.ti_unavailable'],
        evidence: { v: 1, status: 'unavailable', keys: keys.length, hits: [] },
      };
    } finally {
      if (timer) clearTimeout(timer);
      signal.removeEventListener('abort', abort);
    }
  }

  private outcome(
    keyCount: number,
    found: ReadonlyArray<{
      row: Awaited<ReturnType<SenderIntelQuery>>[number];
      keyKind: BecSenderTiKeyKind;
    }>,
  ): SenderIntelOutcome {
    const hits = new Map<string, BecSenderIntelEvidence['hits'][number]>();
    let best: { gate: TiGate; tenant: boolean } | null = null;
    for (const { row, keyKind } of found) {
      const { gate } = evaluateIntelGate(
        {
          scope: row.scope,
          severity: row.severity as TiSeverity,
          confidence: row.confidence,
          trust: row.trust,
        },
        this.options.thresholds,
      );
      this.options.metrics.gate(gate, row.scope);
      const id = `${keyKind}:${gate}:${row.scope}`;
      if (!hits.has(id)) hits.set(id, { keyKind, gate, scope: row.scope });
      const tenant = row.scope === 'tenant';
      if (
        best === null ||
        intelGateRank(gate) > intelGateRank(best.gate) ||
        (intelGateRank(gate) === intelGateRank(best.gate) && tenant && !best.tenant)
      ) {
        best = { gate, tenant };
      }
    }
    const codes: string[] = [];
    if (best !== null) {
      codes.push(BEC_SENDER_TI_CODE_OF_GATE[best.gate]);
      if (best.tenant) codes.push('bec.sender.ti_tenant_indicator');
    }
    const ordered = [...hits.values()].sort(
      (a, b) =>
        intelGateRank(b.gate) - intelGateRank(a.gate) ||
        (a.keyKind < b.keyKind ? -1 : a.keyKind > b.keyKind ? 1 : 0) ||
        (a.scope < b.scope ? -1 : a.scope > b.scope ? 1 : 0),
    );
    return {
      codes,
      evidence: {
        v: 1,
        status: 'checked',
        keys: keyCount,
        hits: ordered.slice(0, BEC_SENDER_TI_MAX_KEYS * 2),
      },
    };
  }
}
