import 'server-only';
import { createHash, randomUUID } from 'node:crypto';
import type { ListItem, SuccessBody } from '@/lib/api/types';
import { SeededRandom, fixtureAnchor, paginate } from '../generator';
import { apiError, noContent, ok, type FixtureHandlers, type FixtureRequest } from '../types';
import { bodyOf, withPrincipal, str } from './reports';
import { resolveFixturePrincipal } from './session';

export { DEV_MOCK_MARKER } from '../types';

/**
 * Threat intelligence (WP3 of step 7.1; step ATP-1): a known-threat hash catalogue and platform
 * indicators with sources, trust, confidence and the gate (synthetic `*.example.test` values),
 * feed sources with sync runs, the cross-source search, the tenant's own indicators and the
 * lookup that matches against all of them. Try the lookup with `login.evil-example.test`
 * (domain, known) or `example.com` (not known). Every source starts disabled; enabling needs the
 * licence confirmation (as the api). "Sync now" records a synthetic succeeded run at once.
 */

type Hash = ListItem<'ThreatHashesController_list_v1'>;
type Indicator = ListItem<'ThreatIndicatorsController_list_v1'>;
type Source = SuccessBody<'ThreatIntelSourcesController_get_v1'>;
type Run = ListItem<'ThreatIntelSourcesController_listRuns_v1'>;
type TenantIndicator = ListItem<'ThreatIntelIndicatorsController_list_v1'>;
type Gate = 'malicious' | 'suspicious' | 'informational';
type Trust = 'authoritative' | 'high' | 'medium' | 'low';

const sha = (value: string) => createHash('sha256').update(value).digest('hex');
const anchor = fixtureAnchor();
const at = (daysAgo: number) => new Date(anchor - daysAgo * 86_400_000).toISOString();
const CEILING: Record<Trust, number> = { authoritative: 100, high: 90, medium: 70, low: 50 };

/** The TI5 gate with the default thresholds (80 / 40). */
function gateOf(severity: string, trust: Trust, confidence: number): Gate {
  const effective = Math.min(confidence, CEILING[trust]);
  if (
    (severity === 'high' || severity === 'critical') &&
    (trust === 'authoritative' || trust === 'high') &&
    effective >= 80
  )
    return 'malicious';
  return effective >= 40 ? 'suspicious' : 'informational';
}
const RANK: Record<Gate, number> = { malicious: 3, suspicious: 2, informational: 1 };

interface TiState {
  hashes: Map<string, Hash>;
  indicators: Map<string, Indicator>;
  sources: Map<string, Source>;
  runs: Run[];
  tenant: Map<string, Map<string, TenantIndicator>>;
  nextId: number;
}
const store = globalThis as typeof globalThis & { __egDevFixtureThreatIntel2?: TiState };

function withGate<T extends Hash | Indicator>(row: T, trust: Trust, confidence: number): T {
  const effective = Math.min(confidence, CEILING[trust]);
  return {
    ...row,
    confidence,
    trust,
    effectiveConfidence: effective,
    gate: gateOf(row.severity, trust, confidence),
    status: row.status ?? 'active',
    suppressedAt: row.suppressedAt ?? null,
    suppressionReason: row.suppressionReason ?? null,
    tags: row.tags ?? [],
    listedAt: row.listedAt ?? row.createdAt,
    hitCount: row.hitCount ?? 0,
    lastHitAt: row.lastHitAt ?? null,
  };
}

function newSource(key: string, overrides: Partial<Source>): Source {
  const id = randomUUID();
  return {
    id,
    sourceKey: key,
    displayName: key,
    description: null,
    format: 'plain_list',
    url: `https://feeds.example.test/${key}.txt`,
    config: { indicatorType: 'auto' },
    authKind: 'none',
    authHeaderName: null,
    hasCredential: false,
    credentialSetAt: null,
    trust: 'low',
    defaultConfidence: 50,
    defaultSeverity: 'medium',
    defaultCategory: null,
    defaultTtlDays: null,
    removalMode: 'expire_missing',
    scheduleMinutes: 360,
    enabled: false,
    status: 'active',
    rspamdExport: false,
    licenceName: null,
    licenceUrl: null,
    termsNote: null,
    licence: {
      termsSha256: sha(`\n\n\nhttps://feeds.example.test/${key}.txt`),
      confirmed: false,
      confirmedAt: null,
      confirmedByUserId: null,
    },
    nextRunAt: null,
    syncRequestedAt: null,
    lastSuccessAt: null,
    lastFailureAt: null,
    consecutiveFailures: 0,
    lastErrorCode: null,
    activeIndicatorCount: 0,
    stale: false,
    lastRun: null,
    version: 1,
    createdAt: at(20),
    updatedAt: at(20),
    ...overrides,
  };
}

/** Mirrors the api's licenceTermsSha256: licence fields and the feed URL (ATP-1 review round 1). */
const termsHash = (s: Pick<Source, 'licenceName' | 'licenceUrl' | 'termsNote' | 'url'>) =>
  sha(`${s.licenceName ?? ''}\n${s.licenceUrl ?? ''}\n${s.termsNote ?? ''}\n${s.url}`);

function tiState(): TiState {
  if (store.__egDevFixtureThreatIntel2) return store.__egDevFixtureThreatIntel2;
  const r = new SeededRandom('threat-intel');
  const synthetic = newSource('synthetic-feed', {
    displayName: 'Synthetic phishing feed',
    description: 'A synthetic CSV feed of the dev fixtures',
    format: 'csv',
    url: 'https://feeds.example.test/synthetic.csv',
    config: { delimiter: ',', quote: '"', header: true, columns: { value: 'indicator' } },
    trust: 'high',
    defaultConfidence: 85,
    defaultSeverity: 'high',
    enabled: true,
    licenceName: 'Synthetic licence 1.0',
    licenceUrl: 'https://licences.example.test/synthetic',
    termsNote: 'Synthetic data for development only',
    lastSuccessAt: at(0.1),
    nextRunAt: at(-0.2),
    activeIndicatorCount: 12,
  });
  synthetic.licence = {
    termsSha256: termsHash(synthetic),
    confirmed: true,
    confirmedAt: at(19),
    confirmedByUserId: null,
  };
  const stale = newSource('stale-list', {
    displayName: 'Stale low-trust list',
    trust: 'low',
    enabled: true,
    stale: true,
    consecutiveFailures: 3,
    lastErrorCode: 'http_status',
    lastFailureAt: at(0.05),
    lastSuccessAt: at(9),
    licenceName: 'Example terms',
    termsNote: 'Checked',
  });
  stale.licence = {
    termsSha256: termsHash(stale),
    confirmed: true,
    confirmedAt: at(15),
    confirmedByUserId: null,
  };
  const sources = new Map(
    [
      synthetic,
      stale,
      newSource('new-taxii', {
        displayName: 'New TAXII collection (not confirmed)',
        format: 'stix_taxii',
        config: { mode: 'taxii' },
        removalMode: 'keep_until_expiry',
      }),
    ].map((s) => [s.id, s]),
  );
  const runs: Run[] = [];
  let runId = 9000;
  const addRun = (s: Source, daysAgo: number, status: Run['status'], extra: Partial<Run> = {}) => {
    runId += 1;
    const run: Run = {
      id: String(runId),
      sourceId: s.id,
      trigger: 'schedule',
      requestedByUserId: null,
      status,
      startedAt: at(daysAgo),
      finishedAt: at(daysAgo - 0.0001),
      durationMs: 3500,
      httpStatus: status === 'failed' ? 500 : 200,
      bytesDownloaded: status === 'failed' ? 0 : 4096,
      pages: 1,
      entriesTotal: status === 'failed' ? 0 : 14,
      entriesAccepted: status === 'failed' ? 0 : 12,
      entriesRejected: status === 'failed' ? 0 : 2,
      inserted: status === 'failed' ? 0 : 2,
      updated: 0,
      unchanged: status === 'failed' ? 0 : 10,
      reactivated: 0,
      removed: 0,
      rejectedByReason: status === 'failed' ? {} : { public_suffix: 1, protected_value: 1 },
      errorCode: status === 'failed' ? 'http_status' : null,
      warnings: [],
      createdAt: at(daysAgo),
      ...extra,
    };
    runs.unshift(run);
    s.lastRun = {
      id: run.id,
      trigger: run.trigger,
      status: run.status,
      startedAt: run.startedAt,
      finishedAt: run.finishedAt,
      errorCode: run.errorCode,
    };
  };
  for (let d = 5; d >= 1; d -= 1)
    addRun(
      synthetic,
      d * 0.25,
      d === 3 ? 'partial' : 'succeeded',
      d === 3 ? { warnings: ['removal_guard'] } : {},
    );
  for (let d = 3; d >= 1; d -= 1) addRun(stale, d * 0.02, 'failed');

  const hashes = new Map<string, Hash>();
  for (let i = 0; i < 40; i += 1) {
    const h = sha(`synthetic-sample-${i}`);
    const source =
      i % 5 === 0 ? 'sandbox' : i % 7 === 0 ? `feed:${synthetic.sourceKey}` : 'analyst';
    const row: Hash = {
      sha256: h,
      md5: i % 3 === 0 ? createHash('md5').update(`synthetic-sample-${i}`).digest('hex') : null,
      severity: r.pick(['medium', 'high', 'critical'] as const),
      family:
        i % 4 === 0
          ? null
          : r.pick(['agenttesla-like', 'qakbot-like', 'emotet-like', 'invoice-dropper']),
      source,
      reason: i % 5 === 0 ? 'Sandbox verdict malicious' : 'Seen in a synthetic campaign',
      expiresAt: i % 6 === 0 ? at(-30) : null,
      addedByUserId: null,
      firstSeenAt: at(40 - i),
      lastSeenAt: at(Math.max(0, 10 - i)),
      createdAt: at(40 - i),
      updatedAt: at(40 - i),
      sourceKind: source === 'analyst' ? 'analyst' : source === 'sandbox' ? 'sandbox' : 'feed',
      sourcePublicId: source.startsWith('feed:') ? synthetic.id : null,
    };
    const trust: Trust = source === 'analyst' ? 'authoritative' : 'high';
    hashes.set(`${h}|${source}`, withGate(row, trust, source === 'analyst' ? 100 : 90));
  }
  const indicators = new Map<string, Indicator>();
  const values: [Indicator['type'], string, Indicator['category']][] = [
    ['domain', 'login.evil-example.test', 'phishing'],
    ['domain', 'invoice-portal.bad-example.test', 'phishing'],
    ['url', 'https://cdn.bad-example.test/payload.bin', 'malware'],
    ['ip', '192.0.2.66', 'c2'],
    ['cidr', '198.51.100.0/24', 'c2'],
    ['domain', 'giftcards.scam-example.test', 'scam'],
    ...Array.from(
      { length: 30 },
      (_, i) =>
        ['domain', `tracker${i}.spam-example.test`, 'spam'] as [
          Indicator['type'],
          string,
          Indicator['category'],
        ],
    ),
  ];
  values.forEach(([type, value, category], i) => {
    const id = String(700 + i);
    const feed = i % 4 === 0 ? (i % 8 === 0 ? synthetic : stale) : null;
    const row: Indicator = {
      id,
      type,
      value,
      valueSha256: sha(value),
      severity: category === 'spam' ? 'low' : category === 'c2' ? 'critical' : 'high',
      category,
      source: feed ? `feed:${feed.sourceKey}` : 'analyst',
      reason: feed ? null : `Synthetic ${category} indicator`,
      expiresAt: i % 3 === 0 ? at(-60) : null,
      addedByUserId: null,
      firstSeenAt: at(30 - (i % 30)),
      lastSeenAt: at(i % 5),
      createdAt: at(30 - (i % 30)),
      updatedAt: at(30 - (i % 30)),
      sourceKind: feed ? 'feed' : 'analyst',
      sourcePublicId: feed?.id ?? null,
      tags: feed ? ['tlp:green'] : [],
      hitCount: (i * 7) % 23,
    };
    indicators.set(id, withGate(row, feed ? feed.trust : 'authoritative', feed ? 85 : 100));
  });
  store.__egDevFixtureThreatIntel2 = {
    hashes,
    indicators,
    sources,
    runs,
    tenant: new Map(),
    nextId: 900,
  };
  return store.__egDevFixtureThreatIntel2;
}

function normalize(type: string, value: string): string {
  if (type === 'domain' || type === 'email') return value.toLowerCase().replace(/\.$/, '');
  if (type === 'sha256') return value.toLowerCase();
  return value;
}

function principal(request: FixtureRequest) {
  const p = resolveFixturePrincipal(request.token);
  if (!p) throw new Error('fixture principal missing after the guard');
  return p;
}

function tenantRows(request: FixtureRequest): Map<string, TenantIndicator> {
  const state = tiState();
  const org = principal(request).organizationId;
  let rows = state.tenant.get(org);
  if (!rows) {
    rows = new Map();
    const seed: [TenantIndicator['type'], string, TenantIndicator['severity']][] = [
      ['domain', 'tenant-only.example.test', 'high'],
      ['url', 'https://share.example.test/doc/fake-invoice', 'critical'],
      ['ip', '203.0.113.77', 'medium'],
    ];
    seed.forEach(([type, value, severity], i) => {
      const id = String(3100 + i);
      rows!.set(id, {
        id,
        type,
        value,
        valueSha256: sha(value),
        severity,
        confidence: 100,
        category: type === 'url' ? 'phishing' : null,
        reason: 'Reported by our SOC',
        tags: i === 0 ? ['tlp:green'] : [],
        status: 'active',
        expiresAt: i === 2 ? at(2) : null,
        expired: i === 2,
        hitCount: i * 3,
        lastHitAt: i > 0 ? at(0.5) : null,
        addedByUserId: null,
        createdAt: at(10 - i),
        updatedAt: at(10 - i),
        version: Date.parse(at(10 - i)),
      });
    });
    state.tenant.set(org, rows);
  }
  return rows;
}

function mfa(request: FixtureRequest) {
  return principal(request).mfaAuthenticated
    ? null
    : apiError(403, 'mfa_required', 'This operation requires an MFA-authenticated session');
}

const DOMAIN = /^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$/i;
const TENANT_TYPES = new Set(['url', 'domain', 'ip', 'cidr']);

/** Validates one tenant entry like the api (protected `example.com` refused as a demo). */
function tenantEntry(
  raw: Record<string, unknown>,
): { ok: true; type: TenantIndicator['type']; value: string } | { ok: false; reason: string } {
  const type = str(raw, 'type');
  if (!TENANT_TYPES.has(type)) return { ok: false, reason: 'type_not_allowed' };
  const value = normalize(type, str(raw, 'value').trim());
  if (!value) return { ok: false, reason: 'invalid_value' };
  if (type === 'domain' && !DOMAIN.test(value)) return { ok: false, reason: 'invalid_value' };
  if (['co.uk', 'com', 'example'].includes(value)) return { ok: false, reason: 'public_suffix' };
  if (value === 'mail-gateway.example.test') return { ok: false, reason: 'protected_value' };
  return { ok: true, type: type as TenantIndicator['type'], value };
}

function sourceOr404(request: FixtureRequest) {
  const s = tiState().sources.get(request.params.publicId ?? '');
  return s ?? null;
}
const notFound = () =>
  apiError(404, 'ti_source_not_found', 'No threat-intelligence source with that id');
const bump = (s: Source) => {
  s.version += 1;
  s.updatedAt = new Date().toISOString();
};

export const fixtures: FixtureHandlers = {
  ThreatIntelligenceController_lookup_v1: (request) =>
    withPrincipal(request, () => {
      const type = request.query.get('type');
      const raw = request.query.get('value') ?? '';
      if (!type || !['sha256', 'url', 'domain', 'ip'].includes(type) || !raw)
        return apiError(400, 'validation_failed', ['value: required']);
      const value = normalize(type, raw);
      const state = tiState();
      type Match = SuccessBody<'ThreatIntelligenceController_lookup_v1'>['matches'][number];
      const matches: Match[] = [];
      const platformSources = new Set<string>();
      if (type === 'sha256') {
        for (const h of state.hashes.values())
          if (h.sha256 === value && h.status !== 'suppressed') {
            platformSources.add(h.source);
            matches.push({
              source: 'hash_catalog',
              scope: 'platform',
              sourceKind: h.sourceKind,
              trust: h.trust,
              effectiveConfidence: h.effectiveConfidence,
              gate: h.gate,
              severity: h.severity,
              category: 'malware',
              firstSeenAt: h.firstSeenAt,
              lastSeenAt: h.lastSeenAt,
              expiresAt: h.expiresAt,
            });
          }
      } else {
        const hits = (i: { type: string; value: string }) =>
          (i.type === type && i.value === value) ||
          (type === 'domain' && i.type === 'domain' && value.endsWith(`.${i.value}`));
        for (const i of state.indicators.values()) {
          if (!hits(i) || i.status === 'suppressed') continue;
          platformSources.add(i.source);
          matches.push({
            source: 'platform_indicator',
            scope: 'platform',
            sourceKind: i.sourceKind,
            trust: i.trust,
            effectiveConfidence: i.effectiveConfidence,
            gate: i.gate,
            severity: i.severity,
            category: i.category,
            firstSeenAt: i.firstSeenAt,
            lastSeenAt: i.lastSeenAt,
            expiresAt: i.expiresAt,
          });
        }
        for (const t of tenantRows(request).values()) {
          if (!hits(t) || t.expired) continue;
          matches.push({
            source: 'tenant_indicator',
            scope: 'tenant',
            sourceKind: 'tenant',
            trust: null,
            effectiveConfidence: t.confidence,
            gate: t.severity === 'high' || t.severity === 'critical' ? 'malicious' : 'suspicious',
            severity: t.severity,
            category: t.category,
            firstSeenAt: t.createdAt,
            lastSeenAt: t.updatedAt,
            expiresAt: t.expiresAt,
          });
        }
      }
      const best = matches.reduce<Gate | null>(
        (g, m) => (m.gate && (!g || RANK[m.gate] > RANK[g]) ? m.gate : g),
        null,
      );
      const top = Math.max(
        0,
        ...matches.filter((m) => m.scope === 'platform').map((m) => m.effectiveConfidence ?? 0),
      );
      return ok('ThreatIntelligenceController_lookup_v1', {
        type: type as 'sha256' | 'url' | 'domain' | 'ip',
        valueSha256: sha(value),
        known: matches.length > 0,
        gate: best,
        sources: platformSources.size,
        reputationScore: Math.min(100, top + 5 * Math.max(0, platformSources.size - 1)),
        matches,
      });
    }),

  /* ------------------------------------------------------------- hashes ---------------- */

  ThreatHashesController_list_v1: (request) =>
    withPrincipal(request, () => {
      const q = request.query;
      const rows = [...tiState().hashes.values()].filter(
        (h) =>
          (!q.get('source') || h.source === q.get('source')) &&
          (!q.get('sha256') || h.sha256 === q.get('sha256')) &&
          (!q.get('sourceId') || h.sourcePublicId === q.get('sourceId')) &&
          (!q.get('status') || h.status === q.get('status')),
      );
      return { status: 200, body: paginate(rows, q) };
    }),

  ThreatHashesController_add_v1: (request) =>
    withPrincipal(request, () => {
      const b = bodyOf(request);
      const h = str(b, 'sha256', '');
      if (!/^[0-9a-f]{64}$/.test(h))
        return apiError(400, 'validation_failed', ['sha256: 64 lower-case hexadecimal characters']);
      const state = tiState();
      if (state.hashes.has(`${h}|analyst`))
        return apiError(409, 'hash_exists', 'This hash is already in the catalogue');
      const now = new Date().toISOString();
      const row = withGate(
        {
          sha256: h,
          md5: typeof b.md5 === 'string' ? b.md5 : null,
          severity: b.severity as Hash['severity'],
          family: typeof b.family === 'string' ? b.family : null,
          source: 'analyst',
          reason: str(b, 'reason', ''),
          expiresAt: typeof b.expiresAt === 'string' ? b.expiresAt : null,
          addedByUserId: null,
          firstSeenAt: now,
          lastSeenAt: now,
          createdAt: now,
          updatedAt: now,
          sourceKind: 'analyst',
          sourcePublicId: null,
        },
        'authoritative',
        typeof b.confidence === 'number' ? b.confidence : 100,
      );
      state.hashes.set(`${h}|analyst`, row);
      return ok('ThreatHashesController_add_v1', row, 201);
    }),

  ThreatHashesController_remove_v1: (request) =>
    withPrincipal(request, () => {
      if (!request.query.get('reason'))
        return apiError(400, 'validation_failed', ['reason: required']);
      const state = tiState();
      const sha256 = request.params.sha256 ?? '';
      if (state.hashes.delete(`${sha256}|analyst`)) return noContent();
      return [...state.hashes.values()].some((h) => h.sha256 === sha256)
        ? apiError(
            409,
            'ti_hash_feed_managed',
            'Only feed or sandbox rows list the hash: suppress them instead',
          )
        : apiError(404, 'threat_hash_not_found', 'Hash not found');
    }),

  ThreatHashesController_suppress_v1: (request) => hashSuppression(request, true),
  ThreatHashesController_unsuppress_v1: (request) => hashSuppression(request, false),

  /* ------------------------------------------------------------- platform indicators --- */

  ThreatIndicatorsController_list_v1: (request) =>
    withPrincipal(request, () => {
      const q = request.query;
      if (q.get('value') && !q.get('type'))
        return apiError(400, 'validation_failed', ['value: requires type']);
      const min = Number(q.get('minConfidence') ?? '0');
      const rows = [...tiState().indicators.values()].filter(
        (i) =>
          (!q.get('type') || i.type === q.get('type')) &&
          (!q.get('source') || i.source === q.get('source')) &&
          (!q.get('value') || i.value === normalize(i.type, q.get('value') ?? '')) &&
          (!q.get('sourceId') || i.sourcePublicId === q.get('sourceId')) &&
          (!q.get('status') || i.status === q.get('status')) &&
          (i.confidence ?? 100) >= min,
      );
      return { status: 200, body: paginate(rows, q) };
    }),

  ThreatIndicatorsController_get_v1: (request) =>
    withPrincipal(request, () => {
      const row = tiState().indicators.get(request.params.id ?? '');
      return row
        ? ok('ThreatIndicatorsController_get_v1', row)
        : apiError(404, 'threat_indicator_not_found', 'No platform threat indicator with that id');
    }),

  ThreatIndicatorsController_add_v1: (request) =>
    withPrincipal(request, () => {
      const b = bodyOf(request);
      const state = tiState();
      const type = b.type as Indicator['type'];
      const value = normalize(type, str(b, 'value', ''));
      if (
        [...state.indicators.values()].some(
          (i) => i.type === type && i.value === value && i.source === 'analyst',
        )
      )
        return apiError(409, 'indicator_exists', 'This indicator already exists');
      const now = new Date().toISOString();
      const id = String((state.nextId += 1));
      const row = withGate(
        {
          id,
          type,
          value,
          valueSha256: sha(value),
          severity: b.severity as Indicator['severity'],
          category: b.category as Indicator['category'],
          source: 'analyst',
          reason: str(b, 'reason', ''),
          expiresAt: typeof b.expiresAt === 'string' ? b.expiresAt : null,
          addedByUserId: null,
          firstSeenAt: now,
          lastSeenAt: now,
          createdAt: now,
          updatedAt: now,
          sourceKind: 'analyst',
          sourcePublicId: null,
          tags: Array.isArray(b.tags) ? (b.tags as string[]) : [],
        },
        'authoritative',
        100,
      );
      state.indicators.set(id, row);
      return ok('ThreatIndicatorsController_add_v1', row, 201);
    }),

  ThreatIndicatorsController_remove_v1: (request) =>
    withPrincipal(request, () => {
      if (!request.query.get('reason'))
        return apiError(400, 'validation_failed', ['reason: required']);
      const state = tiState();
      const row = state.indicators.get(request.params.id ?? '');
      if (!row) return apiError(404, 'threat_indicator_not_found', 'Indicator not found');
      if (row.sourceKind === 'feed')
        return apiError(
          409,
          'ti_indicator_feed_managed',
          'The indicator belongs to a feed: suppress it instead',
          { source: row.source },
        );
      state.indicators.delete(row.id);
      return noContent();
    }),

  ThreatIndicatorsController_suppress_v1: (request) => indicatorSuppression(request, true),
  ThreatIndicatorsController_unsuppress_v1: (request) => indicatorSuppression(request, false),

  /* ------------------------------------------------------------- sources ---------------- */

  ThreatIntelSourcesController_list_v1: (request) =>
    withPrincipal(request, () => {
      const q = request.query;
      const rows = [...tiState().sources.values()]
        .filter(
          (s) =>
            (!q.get('enabled') || String(s.enabled) === q.get('enabled')) &&
            (!q.get('format') || s.format === q.get('format')),
        )
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
      return { status: 200, body: paginate(rows, q) };
    }),

  ThreatIntelSourcesController_get_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      return s ? ok('ThreatIntelSourcesController_get_v1', s) : notFound();
    }),

  ThreatIntelSourcesController_create_v1: (request) =>
    withPrincipal(request, () => {
      const b = bodyOf(request);
      const key = str(b, 'sourceKey');
      if (!/^[a-z0-9][a-z0-9-]{1,39}$/.test(key))
        return apiError(400, 'validation_failed', ['sourceKey: expected 2–40 of a-z, 0-9 and "-"']);
      const state = tiState();
      if ([...state.sources.values()].some((s) => s.sourceKey === key))
        return apiError(409, 'ti_source_exists', 'The source key is taken');
      const s = newSource(key, {
        displayName: str(b, 'displayName', key),
        description: str(b, 'description') || null,
        format: b.format as Source['format'],
        url: str(b, 'url'),
        config: (b.config as Source['config']) ?? {},
        authKind: (b.authKind as Source['authKind']) ?? 'none',
        authHeaderName: str(b, 'authHeaderName') || null,
        hasCredential: Boolean(b.credential),
        credentialSetAt: b.credential ? new Date().toISOString() : null,
        trust: (b.trust as Source['trust']) ?? 'low',
        defaultConfidence: typeof b.defaultConfidence === 'number' ? b.defaultConfidence : 50,
        defaultSeverity: (b.defaultSeverity as Source['defaultSeverity']) ?? 'medium',
        defaultCategory: (b.defaultCategory as Source['defaultCategory']) ?? null,
        defaultTtlDays: typeof b.defaultTtlDays === 'number' ? b.defaultTtlDays : null,
        removalMode: (b.removalMode as Source['removalMode']) ?? 'expire_missing',
        scheduleMinutes: typeof b.scheduleMinutes === 'number' ? b.scheduleMinutes : 360,
        rspamdExport: b.rspamdExport === true,
        licenceName: str(b, 'licenceName') || null,
        licenceUrl: str(b, 'licenceUrl') || null,
        termsNote: str(b, 'termsNote') || null,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
      s.licence.termsSha256 = termsHash(s);
      state.sources.set(s.id, s);
      return ok('ThreatIntelSourcesController_create_v1', s, 201);
    }),

  ThreatIntelSourcesController_update_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      const b = bodyOf(request);
      if (b.version !== s.version)
        return apiError(409, 'ti_source_conflict', 'The source changed meanwhile', {
          currentVersion: s.version,
        });
      const fields = [
        'displayName',
        'description',
        'url',
        'config',
        'authKind',
        'authHeaderName',
        'trust',
        'defaultConfidence',
        'defaultSeverity',
        'defaultCategory',
        'defaultTtlDays',
        'removalMode',
        'scheduleMinutes',
        'rspamdExport',
        'licenceName',
        'licenceUrl',
        'termsNote',
      ] as const;
      const before = termsHash(s);
      const target = s as unknown as Record<string, unknown>;
      for (const f of fields) if (f in b) target[f] = b[f];
      const after = termsHash(s);
      if (after !== before) {
        s.licence = {
          termsSha256: after,
          confirmed: false,
          confirmedAt: null,
          confirmedByUserId: null,
        };
        s.enabled = false;
      }
      bump(s);
      return ok('ThreatIntelSourcesController_update_v1', s);
    }),

  ThreatIntelSourcesController_setCredential_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      const b = bodyOf(request);
      if (!b.credential || typeof b.credential !== 'object')
        return apiError(400, 'validation_failed', ['credential: required']);
      if (typeof b.authHeaderName === 'string') s.authHeaderName = b.authHeaderName;
      s.hasCredential = true;
      s.credentialSetAt = new Date().toISOString();
      return ok('ThreatIntelSourcesController_setCredential_v1', s);
    }),

  ThreatIntelSourcesController_clearCredential_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      s.hasCredential = false;
      s.credentialSetAt = null;
      return noContent();
    }),

  ThreatIntelSourcesController_confirmLicence_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      if (!s.licenceName && !s.termsNote)
        return apiError(
          422,
          'ti_source_licence_missing',
          'Add a licence name or a terms note first',
        );
      if (bodyOf(request).termsSha256 !== termsHash(s))
        return apiError(409, 'ti_source_licence_changed', 'The licence fields changed');
      s.licence = {
        termsSha256: termsHash(s),
        confirmed: true,
        confirmedAt: new Date().toISOString(),
        confirmedByUserId: principal(request).userId,
      };
      return ok('ThreatIntelSourcesController_confirmLicence_v1', s);
    }),

  ThreatIntelSourcesController_enable_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      if (!s.licence.confirmed)
        return apiError(409, 'ti_source_licence_unconfirmed', 'Confirm the licence first');
      if (s.authKind !== 'none' && !s.hasCredential)
        return apiError(422, 'ti_source_credential_missing', 'Set the credential first');
      s.enabled = true;
      s.nextRunAt = new Date().toISOString();
      bump(s);
      return ok('ThreatIntelSourcesController_enable_v1', s);
    }),

  ThreatIntelSourcesController_disable_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      s.enabled = false;
      bump(s);
      return ok('ThreatIntelSourcesController_disable_v1', s);
    }),

  ThreatIntelSourcesController_requestSync_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      if (!s.enabled) return apiError(409, 'ti_source_disabled', 'Enable the source first');
      const state = tiState();
      const now = new Date().toISOString();
      const run: Run = {
        id: String((state.nextId += 1) + 10_000),
        sourceId: s.id,
        trigger: 'manual',
        requestedByUserId: principal(request).userId,
        status: 'succeeded',
        startedAt: now,
        finishedAt: now,
        durationMs: 1200,
        httpStatus: 200,
        bytesDownloaded: 1024,
        pages: 1,
        entriesTotal: 3,
        entriesAccepted: 3,
        entriesRejected: 0,
        inserted: 0,
        updated: 0,
        unchanged: 3,
        reactivated: 0,
        removed: 0,
        rejectedByReason: {},
        errorCode: null,
        warnings: [],
        createdAt: now,
      };
      state.runs.unshift(run);
      s.lastRun = {
        id: run.id,
        trigger: 'manual',
        status: 'succeeded',
        startedAt: now,
        finishedAt: now,
        errorCode: null,
      };
      s.lastSuccessAt = now;
      s.consecutiveFailures = 0;
      s.stale = false;
      return ok('ThreatIntelSourcesController_requestSync_v1', s, 202);
    }),

  ThreatIntelSourcesController_remove_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      if (s.enabled) return apiError(409, 'ti_source_enabled', 'Disable it first');
      s.status = 'deleting';
      const state = tiState();
      setTimeout(() => state.sources.delete(s.id), 5000).unref?.();
      return ok('ThreatIntelSourcesController_remove_v1', s, 202);
    }),

  ThreatIntelSourcesController_listRuns_v1: (request) =>
    withPrincipal(request, () => {
      const s = sourceOr404(request);
      if (!s) return notFound();
      const status = request.query.get('status');
      const rows = tiState().runs.filter(
        (r) => r.sourceId === s.id && (!status || r.status === status),
      );
      return { status: 200, body: paginate(rows, request.query) };
    }),

  ThreatIntelSourcesController_getRun_v1: (request) =>
    withPrincipal(request, () => {
      const run = tiState().runs.find((r) => r.id === request.params.id);
      return run
        ? ok('ThreatIntelSourcesController_getRun_v1', run)
        : apiError(404, 'ti_sync_run_not_found', 'No sync run with that id');
    }),

  ThreatIntelSearchController_search_v1: (request) =>
    withPrincipal(request, () => {
      const type = request.query.get('type') ?? '';
      const value = normalize(type, request.query.get('value') ?? '');
      if (!type || !value) return apiError(400, 'validation_failed', ['value: required']);
      const state = tiState();
      const sourceOf = (id: string | null | undefined) =>
        id ? [...state.sources.values()].find((s) => s.id === id) : undefined;
      type Row = SuccessBody<'ThreatIntelSearchController_search_v1'>['rows'][number];
      const rows: Row[] = [];
      const push = (
        r: Hash | Indicator,
        table: 'indicator' | 'hash',
        id: string | null,
        t: string,
        v: string,
      ) => {
        const s = sourceOf(r.sourcePublicId);
        rows.push({
          table,
          id,
          type: t,
          value: v,
          sourceKind: r.sourceKind ?? 'analyst',
          source: r.source,
          sourceId: s?.id ?? null,
          sourceName: s?.displayName ?? null,
          sourceEnabled: s ? s.enabled : null,
          trust: r.trust ?? 'authoritative',
          severity: r.severity,
          category: 'category' in r ? r.category : 'malware',
          confidence: r.confidence ?? 100,
          effectiveConfidence: r.effectiveConfidence ?? 100,
          gate: r.gate ?? 'malicious',
          status: r.status ?? 'active',
          matching: (r.status ?? 'active') === 'active' && (!s || s.enabled),
          expiresAt: r.expiresAt,
          firstSeenAt: r.firstSeenAt,
          lastSeenAt: r.lastSeenAt,
          listedAt: r.listedAt ?? r.createdAt,
          hitCount: r.hitCount ?? 0,
          lastHitAt: r.lastHitAt ?? null,
          tags: r.tags ?? [],
        });
      };
      if (type === 'sha256') {
        for (const h of state.hashes.values())
          if (h.sha256 === value) push(h, 'hash', null, 'sha256', h.sha256);
      } else {
        for (const i of state.indicators.values())
          if (i.type === type && i.value === value) push(i, 'indicator', i.id, i.type, i.value);
      }
      const matching = rows.filter((r) => r.matching);
      const best = matching.reduce<Gate | null>(
        (g, r) => (!g || RANK[r.gate] > RANK[g] ? r.gate : g),
        null,
      );
      const sources = new Set(matching.map((r) => r.source)).size;
      const top = Math.max(0, ...matching.map((r) => r.effectiveConfidence));
      return ok('ThreatIntelSearchController_search_v1', {
        type: type as Row['type'] extends string
          ? SuccessBody<'ThreatIntelSearchController_search_v1'>['type']
          : never,
        valueSha256: sha(value),
        gate: best,
        reputationScore: matching.length ? Math.min(100, top + 5 * Math.max(0, sources - 1)) : 0,
        sources,
        rows,
      });
    }),

  /* ------------------------------------------------------------- tenant indicators ----- */

  ThreatIntelIndicatorsController_list_v1: (request) =>
    withPrincipal(request, () => {
      const q = request.query;
      const rows = [...tenantRows(request).values()]
        .filter(
          (t) =>
            (!q.get('type') || t.type === q.get('type')) &&
            (!q.get('status') || t.status === q.get('status')) &&
            (!q.get('expired') || String(t.expired) === q.get('expired')) &&
            (!q.get('value') || t.value === normalize(t.type, q.get('value') ?? '')),
        )
        .sort((a, b) => Number(b.id) - Number(a.id));
      return { status: 200, body: paginate(rows, q) };
    }),

  ThreatIntelIndicatorsController_get_v1: (request) =>
    withPrincipal(request, () => {
      const row = tenantRows(request).get(request.params.id ?? '');
      return row
        ? ok('ThreatIntelIndicatorsController_get_v1', row)
        : apiError(
            404,
            'threat_indicator_not_found',
            'No indicator of your organization with that id',
          );
    }),

  ThreatIntelIndicatorsController_summary_v1: (request) =>
    withPrincipal(request, () => {
      const rows = [...tenantRows(request).values()];
      const count = (f: (t: TenantIndicator) => boolean) => rows.filter(f).length;
      const enabled = [...tiState().sources.values()].filter(
        (s) => s.enabled && s.status === 'active',
      );
      const latest =
        enabled
          .map((s) => s.lastSuccessAt)
          .filter((v): v is string => Boolean(v))
          .sort()
          .at(-1) ?? null;
      return ok('ThreatIntelIndicatorsController_summary_v1', {
        total: rows.length,
        limit: 10_000,
        byType: {
          url: count((t) => t.type === 'url'),
          domain: count((t) => t.type === 'domain'),
          ip: count((t) => t.type === 'ip'),
          cidr: count((t) => t.type === 'cidr'),
        },
        byStatus: {
          active: count((t) => t.status === 'active'),
          suppressed: count((t) => t.status === 'suppressed'),
        },
        expired: count((t) => t.expired),
        platform: { enabledSources: enabled.length, latestSuccessAt: latest },
      });
    }),

  ThreatIntelIndicatorsController_add_v1: (request) =>
    withPrincipal(request, () => {
      const refused = mfa(request);
      if (refused) return refused;
      const b = bodyOf(request);
      const entry = tenantEntry(b);
      if (!entry.ok)
        return entry.reason === 'protected_value'
          ? apiError(422, 'ti_value_protected', 'The value is a protected platform host')
          : entry.reason === 'type_not_allowed'
            ? apiError(
                422,
                'ti_type_not_allowed',
                'Tenants may add URL, domain, IP and CIDR indicators',
              )
            : apiError(422, 'ti_value_invalid', 'The value is not valid', { reason: entry.reason });
      const rows = tenantRows(request);
      const existing = [...rows.values()].find(
        (t) => t.type === entry.type && t.value === entry.value,
      );
      if (existing)
        return apiError(409, 'indicator_exists', 'Your organization already lists it', {
          id: existing.id,
        });
      const row = tenantRow(b, entry.type, entry.value);
      rows.set(row.id, row);
      return ok('ThreatIntelIndicatorsController_add_v1', row, 201);
    }),

  ThreatIntelIndicatorsController_bulkAdd_v1: (request) =>
    withPrincipal(request, () => {
      const refused = mfa(request);
      if (refused) return refused;
      const entries = Array.isArray(bodyOf(request).entries)
        ? (bodyOf(request).entries as Record<string, unknown>[])
        : [];
      if (entries.length > 500)
        return apiError(422, 'ti_bulk_too_large', 'At most 500 entries', { max: 500 });
      const rows = tenantRows(request);
      const seen = new Set<string>();
      const results = entries.map((raw, index) => {
        const entry = tenantEntry(raw);
        if (!entry.ok) return { index, result: `invalid:${entry.reason}`, id: null };
        const key = `${entry.type}:${entry.value}`;
        if (seen.has(key)) return { index, result: 'invalid:duplicate', id: null };
        seen.add(key);
        const existing = [...rows.values()].find(
          (t) => t.type === entry.type && t.value === entry.value,
        );
        if (existing) return { index, result: 'exists', id: existing.id };
        const row = tenantRow(raw, entry.type, entry.value);
        rows.set(row.id, row);
        return { index, result: 'created', id: row.id };
      });
      const n = (p: (r: { result: string }) => boolean) => results.filter(p).length;
      return ok('ThreatIntelIndicatorsController_bulkAdd_v1', {
        created: n((r) => r.result === 'created'),
        exists: n((r) => r.result === 'exists'),
        invalid: n((r) => r.result.startsWith('invalid:')),
        results,
      });
    }),

  ThreatIntelIndicatorsController_update_v1: (request) =>
    withPrincipal(request, () => {
      const refused = mfa(request);
      if (refused) return refused;
      const rows = tenantRows(request);
      const row = rows.get(request.params.id ?? '');
      if (!row)
        return apiError(
          404,
          'threat_indicator_not_found',
          'No indicator of your organization with that id',
        );
      const b = bodyOf(request);
      if (b.version !== row.version)
        return apiError(409, 'ti_indicator_conflict', 'The indicator changed meanwhile', {
          currentVersion: row.version,
        });
      const target = row as unknown as Record<string, unknown>;
      for (const f of [
        'severity',
        'confidence',
        'category',
        'expiresAt',
        'reason',
        'tags',
      ] as const)
        if (f in b) target[f] = b[f];
      row.expired = row.expiresAt !== null && Date.parse(row.expiresAt) <= Date.now();
      row.updatedAt = new Date().toISOString();
      row.version = Math.max(row.version + 1, Date.parse(row.updatedAt));
      return ok('ThreatIntelIndicatorsController_update_v1', row);
    }),

  ThreatIntelIndicatorsController_remove_v1: (request) =>
    withPrincipal(request, () => {
      const refused = mfa(request);
      if (refused) return refused;
      return tenantRows(request).delete(request.params.id ?? '')
        ? noContent()
        : apiError(
            404,
            'threat_indicator_not_found',
            'No indicator of your organization with that id',
          );
    }),
};

function tenantRow(
  b: Record<string, unknown>,
  type: TenantIndicator['type'],
  value: string,
): TenantIndicator {
  const state = tiState();
  const now = new Date().toISOString();
  return {
    id: String((state.nextId += 1) + 3000),
    type,
    value,
    valueSha256: sha(value),
    severity: (b.severity as TenantIndicator['severity']) ?? 'high',
    confidence: typeof b.confidence === 'number' ? b.confidence : 100,
    category: (b.category as TenantIndicator['category']) ?? null,
    reason: typeof b.reason === 'string' ? b.reason : null,
    tags: Array.isArray(b.tags) ? (b.tags as string[]) : [],
    status: 'active',
    expiresAt: typeof b.expiresAt === 'string' ? b.expiresAt : null,
    expired: false,
    hitCount: 0,
    lastHitAt: null,
    addedByUserId: null,
    createdAt: now,
    updatedAt: now,
    version: Date.parse(now),
  };
}

function setSuppression<T extends Hash | Indicator>(row: T, on: boolean, reason: string): T {
  const now = new Date().toISOString();
  return {
    ...row,
    status: on ? 'suppressed' : 'active',
    suppressedAt: on ? now : null,
    suppressionReason: on ? reason : null,
    listedAt: on ? row.listedAt : now,
    updatedAt: now,
  };
}

function indicatorSuppression(request: FixtureRequest, on: boolean) {
  return withPrincipal(request, () => {
    const state = tiState();
    const row = state.indicators.get(request.params.id ?? '');
    if (!row)
      return apiError(
        404,
        'threat_indicator_not_found',
        'No platform threat indicator with that id',
      );
    const reason = str(bodyOf(request), 'reason');
    if (!reason) return apiError(400, 'validation_failed', ['reason: required']);
    const next = setSuppression(row, on, reason);
    state.indicators.set(row.id, next);
    return ok('ThreatIndicatorsController_suppress_v1', next);
  });
}

function hashSuppression(request: FixtureRequest, on: boolean) {
  return withPrincipal(request, () => {
    const state = tiState();
    const key = `${request.params.sha256 ?? ''}|${request.params.source ?? ''}`;
    const row = state.hashes.get(key);
    if (!row) return apiError(404, 'threat_hash_not_found', 'The SHA-256 is not in the catalog');
    const reason = str(bodyOf(request), 'reason');
    if (!reason) return apiError(400, 'validation_failed', ['reason: required']);
    const next = setSuppression(row, on, reason);
    state.hashes.set(key, next);
    return ok('ThreatHashesController_suppress_v1', next);
  });
}

/** Drops the in-memory threat-intelligence state (tests). */
export function resetThreatIntelFixtures(): void {
  delete store.__egDevFixtureThreatIntel2;
}
