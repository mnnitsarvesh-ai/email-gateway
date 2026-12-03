import { createHash } from 'node:crypto';
import { Readable, Writable } from 'node:stream';
import { MetricsService } from '@email-gateway/common';
import { createLogger } from '@email-gateway/logger';
import type { DlpExtraction } from '@email-gateway/dlp/extract';
import { eicarTestString } from '@email-gateway/static-analysis';
import { buildPe } from '@email-gateway/static-analysis/test-support';
import {
  DEFAULT_INTEL_THRESHOLDS,
  effectiveSuspiciousTlds,
  resolveUrlSettings,
  urlDownloadResultSchema,
  URL_MAPPING_VERSION,
  URL_PLATFORM_DEFAULTS,
  type UrlEffectiveSettings,
} from '@email-gateway/security-contracts';
import {
  type FetchResult,
  type IntelFeedQuery,
  type IntelFeedRow,
  LocalFeedProvider,
  loadBrands,
  normalizeUrl,
  type ProviderAnswer,
  type ReputationItem,
  type ReputationProvider,
  ReputationService,
  type RewriteResult,
  URL_TLD_LIST,
  verifyToken,
} from '@email-gateway/url-security';
import { describe, expect, it } from 'vitest';
import {
  EmlUnavailableError,
  type EngineDefinite,
  type EngineFailure,
  type EngineScanContext,
} from '../../engine';
import { IntelMetrics } from '../../intel/intel-lookup';
import type { PartRead, PartSource } from '../../parts/part-reader';
import type { QrDecodeOutcome, QrDecoder } from './qr/decoder/pool';
import { QrMetrics } from './qr/qr-metrics';
import { QrScanner } from './qr/qr-scanner';
import type { RewriteStore } from './rewrite-store';
import { UrlMetrics } from './url-metrics';
import type { InspectLimits } from '../attachment/content';
import { BUNDLED_RULES_DIR } from '../attachment/inspector/bundle';
import { inspectBytes } from '../attachment/inspector/inspect';
import type { InspectOutcome, PoolOutcome } from '../attachment/inspector/pool';
import { YaraXScanner } from '../attachment/inspector/yara-scanner';
import { UrlDepthMetrics } from './depth/depth-metrics';
import { type DocumentExtractor, DocumentUrlScanner } from './depth/document-scanner';
import {
  type DownloadClamd,
  type DownloadInspector,
  DownloadScanner,
} from './depth/download-scanner';
import { FeedErrorScope, UrlEngine, type UrlEngineLimits } from './url.engine';
import {
  InconsistentUrlReadError,
  type StoredUrlRow,
  type UrlAttachmentRow,
  type UrlParseRow,
  type UrlStore,
} from './url-store';

const ORG = 7n;
const MESSAGE = 55n;
const AT = new Date('2026-11-05T10:00:00.123Z');
const NOW = new Date('2026-11-06T08:00:00.000Z');
const KEY = { id: 3, key: Buffer.alloc(32, 7) };
const sha = (text: string | Buffer): string => createHash('sha256').update(text).digest('hex');
const HTML_KEY = 'org/7/part/2026/11/05/55/0.html';

const LIMITS: UrlEngineLimits = {
  maxUrls: 200,
  maxOccurrences: 5_000,
  maxLength: 2_048,
  maxPartBytes: 10_485_760,
  maxExtraParts: 5,
  extraPartMaxBytes: 2_097_152,
  extractTimeoutMs: 5_000,
  fetchMaxPerMessage: 10,
  suspiciousHops: 4,
  dynamicMaxPerMessage: 3,
  dynamicPendingTtlSeconds: 3_600,
  rewriteMaxMessageBytes: 26_214_400,
  rewriteMaxPartBytes: 5_242_880,
  maxHeadSize: 262_144,
  maxExpiryDays: 90,
};

const htmlOf = (...urls: string[]): string =>
  `<html><body>${urls.map((u) => `<a href="${u}">x</a>`).join(' ')}</body></html>`;
const emlOf = (html: string, headers = ''): Buffer =>
  Buffer.from(
    [
      'From: a@b.test',
      'To: c@d.test',
      'Subject: s',
      ...(headers ? [headers] : []),
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      'Content-Transfer-Encoding: 8bit',
      '',
      html,
      '',
    ].join('\r\n'),
  );

class FakeStore implements UrlStore {
  parse: UrlParseRow | null | Error;
  attachments: UrlAttachmentRow[] = [];
  urls: StoredUrlRow[] = [];
  domains: string[] = [];
  /** Indicator rows; tenant rows carry their organization (only that organization sees them). */
  feedRows: Array<IntelFeedRow & { organizationId: bigint | null }> = [];
  feedError: Error | null = null;
  readonly feedOrganizations: Array<bigint | null> = [];
  readonly feedQuery: IntelFeedQuery = (kind, hashes, organizationId) => {
    this.feedOrganizations.push(organizationId);
    if (this.feedError) return Promise.reject(this.feedError);
    return Promise.resolve(
      this.feedRows
        .filter(
          (r) =>
            r.indicatorType === kind &&
            hashes.includes(r.valueSha256) &&
            (r.organizationId === null || r.organizationId === organizationId),
        )
        .map(({ organizationId: _org, ...row }) => row),
    );
  };

  constructor(html: string | null) {
    this.parse = {
      status: 'parsed',
      limitsExceeded: [],
      attachmentCount: 0,
      textBody: { key: null, sha256: null, sizeBytes: null, charset: null },
      htmlBody:
        html === null
          ? { key: null, sha256: null, sizeBytes: null, charset: null }
          : {
              key: HTML_KEY,
              sha256: sha(html),
              sizeBytes: Buffer.byteLength(html),
              charset: 'utf-8',
            },
      structure: [{ index: 0, contentType: 'text/html', charset: 'utf-8' }],
    };
  }

  loadParse(): Promise<UrlParseRow | null> {
    return this.parse instanceof Error ? Promise.reject(this.parse) : Promise.resolve(this.parse);
  }
  loadAttachments(): Promise<UrlAttachmentRow[]> {
    return Promise.resolve(this.attachments);
  }
  loadMessageUrls(): Promise<StoredUrlRow[]> {
    return Promise.resolve(this.urls);
  }
  activeDomains(): Promise<string[]> {
    return Promise.resolve(this.domains);
  }
}

class FakeParts implements PartSource {
  readonly objects = new Map<string, PartRead>();
  reads: string[] = [];
  read(key: string): Promise<PartRead> {
    this.reads.push(key);
    return Promise.resolve(this.objects.get(key) ?? { kind: 'missing' });
  }
}

/** A DNSBL-like provider answering from a table (or failing as a whole). */
class TableProvider implements ReputationProvider {
  readonly id = 'dnsbl';
  readonly version = 'dnsbl/1;test';
  readonly kinds = ['domain', 'ip'] as const;
  readonly cacheable = false;
  fail = false;
  constructor(readonly listed: Record<string, ProviderAnswer['category']> = {}) {}
  lookup(items: readonly ReputationItem[]): Promise<ProviderAnswer[]> {
    return Promise.resolve(
      items.map((item) => {
        if (this.fail) {
          return {
            ...item,
            status: 'error',
            category: null,
            severity: null,
            detail: 'dns_timeout',
          };
        }
        const category = this.listed[item.value];
        return category
          ? { ...item, status: 'listed', category, severity: 'high', detail: '127.0.1.4' }
          : { ...item, status: 'clear', category: null, severity: null, detail: null };
      }),
    );
  }
}

class FakeFetcher {
  calls: string[] = [];
  /** Step ATP-3 SA10: whether each call asked for downloads. */
  downloadAsked: boolean[] = [];
  results = new Map<string, FetchResult>();
  fetchChain(
    input: string,
    options?: { download?: { maxBytes: number; admit?: () => boolean } },
  ): Promise<FetchResult> {
    this.calls.push(input);
    this.downloadAsked.push(options?.download !== undefined);
    const result = this.results.get(input);
    if (result?.download) {
      // As the real fetcher: a download body is read only when asked and admitted.
      const admitted = options?.download !== undefined && (options.download.admit?.() ?? true);
      return Promise.resolve({ ...result, download: admitted ? result.download : null });
    }
    return Promise.resolve(
      result ?? {
        status: 'completed',
        error: null,
        blockedReason: null,
        hops: [
          {
            host: new URL(input).hostname,
            port: null,
            status: 200,
            kind: 'initial',
            blocked: null,
          },
        ],
        finalUrl: input,
        finalStatus: 200,
        landing: null,
        durationMs: 3,
      },
    );
  }
}

/** Host → addresses (the HostAddressResolver contract: public answers only, absent = none). */
class FakeAddresses {
  calls: string[][] = [];
  constructor(readonly table: Record<string, string[]> = {}) {}
  resolve(hosts: Iterable<string>): Promise<Map<string, string[]>> {
    const list = [...hosts];
    this.calls.push(list);
    const out = new Map<string, string[]>();
    for (const host of list) if (this.table[host]) out.set(host, this.table[host]);
    return Promise.resolve(out);
  }
}

class MemoryRewriteStore implements RewriteStore {
  objects = new Map<string, Buffer>();
  fail: Error | null = null;
  async write(
    key: string,
    produce: (sink: Writable) => Promise<RewriteResult>,
  ): Promise<RewriteResult> {
    const chunks: Buffer[] = [];
    const sink = new Writable({
      write(chunk: Buffer, _enc, done) {
        chunks.push(chunk);
        done();
      },
    });
    const result = await produce(sink);
    if (this.fail) throw this.fail;
    if (result.status === 'rewritten') this.objects.set(key, Buffer.concat(chunks));
    return result;
  }
}

function capturedLogger() {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk: Buffer, _enc, done) {
      lines.push(chunk.toString('utf8'));
      done();
    },
  });
  return {
    logger: createLogger({ service: 'url-engine-test', level: 'debug', destination }),
    lines,
  };
}

interface Setup {
  html?: string | null;
  /** Builds the QR scanner over the setup's parts (ATP-2); default: QR decoding off. */
  qr?: (parts: PartSource, registry: MetricsService) => QrScanner;
  limits?: Partial<UrlEngineLimits>;
  tokenKey?: typeof KEY | null;
  listed?: Record<string, ProviderAnswer['category']>;
  addresses?: Record<string, string[]>;
  /** Step ATP-3: heuristics switch, document scanner and download scanner (default off). */
  heuristics?: boolean;
  documents?: (parts: PartSource, registry: MetricsService) => DocumentUrlScanner;
  downloads?: (registry: MetricsService) => DownloadScanner;
}

function setup(options: Setup = {}) {
  const html = options.html === undefined ? htmlOf('http://clean-site.test/a') : options.html;
  const store = new FakeStore(html);
  const parts = new FakeParts();
  if (html !== null) parts.objects.set(HTML_KEY, { kind: 'ok', bytes: Buffer.from(html) });
  const scope = new FeedErrorScope();
  const dnsbl = new TableProvider(options.listed ?? {});
  const registry = new MetricsService({ service: 'url-engine-test' });
  const metrics = UrlMetrics.for(registry);
  const reputation = new ReputationService(
    [new LocalFeedProvider(scope.wrap(store.feedQuery)), dnsbl],
    { timeoutMs: 1_000, breakerThreshold: 5, breakerResetMs: 30_000 },
  );
  const fetcher = new FakeFetcher();
  const addresses = new FakeAddresses(options.addresses ?? {});
  const rewrites = new MemoryRewriteStore();
  const { logger, lines } = capturedLogger();
  const engine = new UrlEngine({
    store,
    parts,
    reputation,
    fetcher,
    addresses,
    cache: null,
    rewriteStore: rewrites,
    feedErrors: scope,
    brands: loadBrands(),
    extraDomains: ['examplebank.test'],
    shorteners: ['short-link.test', 'bit.ly'],
    lookalike: {
      minLabel: 5,
      longLabel: 9,
      maxDistanceShort: 1,
      maxDistanceLong: 2,
      highScore: 0.85,
    },
    limits: { ...LIMITS, ...options.limits },
    tokenKey: options.tokenKey === undefined ? KEY : options.tokenKey,
    clickBaseUrl: 'https://protect.example.com',
    engineVersion: 'url/1;url-fetch/1;abcdef12;12345678',
    probes: { redis: null, dns: () => Promise.resolve('ok'), mode: 'direct' },
    metrics,
    intelMetrics: new IntelMetrics(registry, 'url'),
    qr: options.qr ? options.qr(parts, registry) : null,
    heuristics: options.heuristics ?? false,
    documents: options.documents ? options.documents(parts, registry) : null,
    downloads: options.downloads ? options.downloads(registry) : null,
    logger,
    now: () => NOW,
  });
  return { engine, store, parts, dnsbl, fetcher, addresses, rewrites, registry, lines, html };
}

function ctx(
  html: string | null,
  override: Record<string, unknown> | null = null,
  extra: Partial<EngineScanContext> = {},
): EngineScanContext {
  const resolved = resolveUrlSettings(URL_PLATFORM_DEFAULTS, override);
  if (!resolved.ok) throw new Error('invalid test settings');
  const eml = emlOf(html ?? '<p>none</p>');
  return {
    organizationId: ORG,
    messageId: MESSAGE,
    receivedAt: AT,
    round: 0,
    scanId: 1n,
    scanKind: 'initial',
    direction: 'inbound',
    envelope: {
      clientIp: null,
      clientHelo: null,
      clientName: null,
      envelopeFrom: 'a@b.test',
      recipients: ['c@d.test'],
      queueId: null,
    },
    eml: {
      key: 'org/7/eml/2026/11/05/x.eml',
      sizeBytes: eml.length,
      open: () => Promise.resolve(Readable.from([eml])),
    },
    settings: resolved.settings satisfies UrlEffectiveSettings,
    settingsVersion: `${URL_MAPPING_VERSION};p=000000000000;t=none`,
    ...extra,
  };
}

const definite = (outcome: unknown): EngineDefinite => {
  expect(outcome).toMatchObject({ kind: 'definite' });
  return outcome as EngineDefinite;
};
const failure = (outcome: unknown): EngineFailure => {
  expect(outcome).toMatchObject({ kind: 'failure' });
  return outcome as EngineFailure;
};
const signal = (): AbortSignal => AbortSignal.timeout(30_000);

describe('url engine (step 4.3 U3)', () => {
  it('maps every URL, aggregates, rewrites with verifiable tokens and requests inspections', async () => {
    const html = htmlOf(
      'http://clean-site.test/a',
      'http://examplebank-login.test/verify',
      'http://evil-dbl.test/x',
    );
    const s = setup({ html, listed: { 'evil-dbl.test': 'phishing' } });
    const result = definite(await s.engine.scan(ctx(html), signal()));
    expect(result.result).toMatchObject({
      engine: 'url',
      outcome: 'malicious',
      engineVersion: 'url/1;url-fetch/1;abcdef12;12345678',
      mappingVersion: URL_MAPPING_VERSION,
      score: null,
      requiredScore: null,
      action: null,
    });
    expect(result.result.reasonCodes).toEqual(
      expect.arrayContaining(['url.dnsbl_phishing', 'url.lookalike_combosquat']),
    );
    expect(result.result.reasonCodes).not.toContain('clean.no_findings');
    expect(result.result.signals.find((g) => g.name === 'url:url.dnsbl_phishing')).toEqual({
      name: 'url:url.dnsbl_phishing',
      score: 0,
      options: ['seq 2'],
    });
    const rows = result.childRows!.urls!;
    expect(
      rows.messageUrls.map((u) => [u.urlSeq, u.url, u.firstLifecycleRound, u.extractorVersion]),
    ).toEqual([
      [0, 'http://clean-site.test/a', 0, 'url-extract/3'],
      [1, 'http://examplebank-login.test/verify', 0, 'url-extract/3'],
      [2, 'http://evil-dbl.test/x', 0, 'url-extract/3'],
    ]);
    expect(rows.results.map((r) => [r.urlSeq, r.verdict])).toEqual([
      [0, 'clean'],
      [1, 'suspicious'],
      [2, 'malicious'],
    ]);
    // The lookalike (risk > 0) and the listed URL were fetched; the clean one was not.
    expect(s.fetcher.calls.sort()).toEqual([
      'http://evil-dbl.test/x',
      'http://examplebank-login.test/verify',
    ]);
    expect(rows.results[0]).toMatchObject({ fetchStatus: 'not_attempted', fetchCache: 'none' });
    expect(rows.results[1]!.lookalike![0]).toMatchObject({
      rule: 'L3',
      targetDomain: 'examplebank.test',
    });

    // Rewrite: every eligible link points at the click host; tokens verify with the key.
    expect(rows.rewrite).toMatchObject({
      status: 'rewritten',
      linksRewritten: 3,
      tokenKid: 3,
      expiresAt: new Date(NOW.getTime() + 30 * 86_400_000),
    });
    expect(rows.rewrite.objectKey).toMatch(
      /^org\/7\/rewrite\/2026\/11\/05\/55\/r0-[0-9a-f-]{36}\.eml$/,
    );
    const object = s.rewrites.objects.get(rows.rewrite.objectKey!)!;
    expect(sha(object)).toBe(rows.rewrite.objectSha256);
    const tokens = [
      ...object.toString().matchAll(/https:\/\/protect\.example\.com\/c\/([A-Za-z0-9_-]{62})/g),
    ].map((m) => m[1]!);
    expect(tokens).toHaveLength(3);
    const seqs = tokens.map((t) => {
      const v = verifyToken(t, { current: KEY }, Math.floor(NOW.getTime() / 1000));
      expect(v.outcome).toBe('ok');
      return v.outcome === 'ok' ? v.claims : null;
    });
    expect(seqs.map((c) => c?.urlSeq)).toEqual([0, 1, 2]);
    expect(seqs[0]).toMatchObject({
      organizationId: ORG,
      messageId: MESSAGE,
      receivedAtMs: AT.getTime(),
    });
    expect(rows.results.every((r) => r.rewritten)).toBe(true);

    // Inspections: suspicious/unknown only (the malicious and clean URLs are not inspected).
    expect(rows.inspections).toEqual([
      {
        urlSeq: 1,
        urlSha256: (
          normalizeUrl('http://examplebank-login.test/verify') as {
            ok: true;
            url: { sha256: string };
          }
        ).url.sha256,
        url: 'http://examplebank-login.test/verify',
        requestedAt: NOW,
        deadlineAt: new Date(NOW.getTime() + 3_600_000),
      },
    ]);
    expect(rows.results[1]).toMatchObject({ dynamicRequested: true });
    const metrics = await s.registry.metrics();
    expect(metrics).toMatch(/scan_url_urls_total\{[^}]*verdict="malicious"[^}]*\} 1/);
    expect(metrics).toMatch(/scan_url_extracted_total\{[^}]*source="html_href"[^}]*\} 3/);
    expect(metrics).toMatch(/scan_url_findings_total\{[^}]*code="url.dnsbl_phishing"[^}]*\} 1/);
    expect(metrics).toMatch(/scan_url_rewritten_links_total\{[^}]*part="html"[^}]*\} 3/);
    expect(metrics).toMatch(/scan_url_dynamic_inspections_total\{[^}]*status="requested"[^}]*\} 1/);
    // Never a URL in the logs (hash prefixes only).
    expect(s.lines.join('')).not.toMatch(/clean-site|examplebank|evil-dbl/);
  });

  it('keeps the seqs of earlier rounds on a rescan and writes only new message_urls', async () => {
    const html = htmlOf('http://clean-site.test/a', 'http://clean-site.test/b');
    const s = setup({ html });
    const shaB = (normalizeUrl('http://clean-site.test/b') as { ok: true; url: { sha256: string } })
      .url.sha256;
    s.store.urls = [{ urlSeq: 5, urlSha256: shaB }];
    const rows = definite(await s.engine.scan(ctx(html, null, { round: 1 }), signal())).childRows!
      .urls!;
    expect(rows.messageUrls.map((u) => [u.urlSeq, u.url, u.firstLifecycleRound])).toEqual([
      [6, 'http://clean-site.test/a', 1],
    ]);
    expect(rows.results.map((r) => r.urlSeq)).toEqual([6, 5]);
    expect(rows.rewrite.objectKey).toMatch(/\/r1-/);
  });

  it('U0: no URLs → skipped url.none with a skipped rewrite row, no EML read', async () => {
    const html = '<p>no links</p>';
    const s = setup({ html });
    let opened = false;
    const c = ctx(html);
    c.eml.open = () => {
      opened = true;
      return Promise.resolve(Readable.from([Buffer.alloc(0)]));
    };
    const result = definite(await s.engine.scan(c, signal()));
    expect(result.result).toMatchObject({
      outcome: 'skipped',
      reasonCodes: ['url.none'],
      signals: [],
    });
    expect(result.childRows!.urls).toMatchObject({
      messageUrls: [],
      results: [],
      inspections: [],
      rewrite: { status: 'skipped', skipReason: 'no_urls', objectKey: null },
    });
    expect(opened).toBe(false);
  });

  it('E1: a body not stored (body_size) → suspicious url.content_incomplete; dangerous schemes raise too', async () => {
    const s = setup({ html: null });
    (s.store.parse as UrlParseRow).limitsExceeded = ['body_size'];
    const result = definite(await s.engine.scan(ctx(null), signal()));
    expect(result.result).toMatchObject({
      outcome: 'suspicious',
      reasonCodes: ['url.content_incomplete'],
    });
    expect(result.childRows!.urls!.rewrite).toMatchObject({ skipReason: 'parse_incomplete' });

    const html = '<a href="javascript:alert(1)">x</a>';
    const t = setup({ html });
    const script = definite(await t.engine.scan(ctx(html), signal()));
    expect(script.result).toMatchObject({
      outcome: 'suspicious',
      reasonCodes: ['url.script_scheme'],
    });

    // A body above URL_MAX_PART_BYTES is not scanned: incomplete as well.
    const big = setup({ html: htmlOf('http://clean-site.test/a'), limits: { maxPartBytes: 10 } });
    const bigResult = definite(await big.engine.scan(ctx(big.html), signal()));
    expect(bigResult.result.reasonCodes).toContain('url.content_incomplete');
    expect(big.parts.reads).toEqual([]);
  });

  it('extracts html/text attachment parts (charset from structure), never rewriting them', async () => {
    const s = setup({ html: null });
    const parse = s.store.parse as UrlParseRow;
    parse.attachmentCount = 1;
    parse.structure = [
      { index: 0, contentType: 'multipart/mixed', charset: null },
      { index: 1, contentType: 'text/html', charset: 'iso-8859-1' },
    ];
    const bytes = Buffer.from('<a href="http://clean-site.test/café">x</a>', 'latin1');
    const key = 'org/7/part/2026/11/05/55/1.att';
    s.store.attachments = [
      {
        partIndex: 1,
        filename: 'invoice.html',
        declaredContentType: 'text/html',
        detectedContentType: 'text/html',
        sizeBytes: bytes.length,
        sha256: sha(bytes),
        objectKey: key,
        disposition: 'attachment',
      },
    ];
    s.parts.objects.set(key, { kind: 'ok', bytes });
    const rows = definite(await s.engine.scan(ctx(null), signal())).childRows!.urls!;
    expect(rows.messageUrls).toHaveLength(1);
    expect(rows.messageUrls[0]).toMatchObject({
      url: 'http://clean-site.test/caf%C3%A9',
      sources: { attachment: 1 },
    });
    expect(rows.messageUrls[0]!.flags).toContain('url.in_attachment');
    expect(rows.rewrite).toMatchObject({ status: 'skipped', skipReason: 'no_urls' });
  });

  it('an external provider outage is a definite unknown (never clean, never a failure)', async () => {
    const s = setup();
    s.dnsbl.fail = true;
    const result = definite(await s.engine.scan(ctx(s.html), signal()));
    expect(result.result.outcome).toBe('unknown');
    expect(result.childRows!.urls!.results[0]).toMatchObject({ verdict: 'unknown' });
    expect(result.childRows!.urls!.results[0]!.reasonCodes).toContain('url.reputation_unavailable');
    const answers = result.childRows!.urls!.results[0]!.reputation;
    expect(answers.some((a) => a.provider === 'dnsbl' && a.status === 'error')).toBe(true);
  });

  it('IP reputation of resolved addresses: a domain on a listed IP is flagged (brief item 4)', async () => {
    const html = htmlOf('http://bad-ip-host.test/x', 'http://clean-site.test/a');
    const s = setup({
      html,
      listed: { '203.0.113.66': 'spam' },
      addresses: { 'bad-ip-host.test': ['203.0.113.66'], 'clean-site.test': ['203.0.113.10'] },
    });
    const rows = definite(await s.engine.scan(ctx(html), signal())).childRows!.urls!;
    const bySeq = (url: string) =>
      rows.results.find((r) => r.urlSeq === rows.messageUrls.find((u) => u.url === url)!.urlSeq)!;
    const bad = bySeq('http://bad-ip-host.test/x');
    expect(bad.verdict).toBe('suspicious');
    expect(bad.reasonCodes).toContain('url.dnsbl_spam');
    expect(bad.reputation).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ kind: 'ip', provider: 'dnsbl', status: 'listed' }),
      ]),
    );
    expect(bySeq('http://clean-site.test/a').verdict).toBe('clean');
    expect(s.addresses.calls[0]).toEqual(['bad-ip-host.test', 'clean-site.test']);
  });

  it('chain hops and the final host are resolved too; their listed address flags the URL', async () => {
    const html = htmlOf('http://short-link.test/s/1');
    const s = setup({
      html,
      listed: { '198.51.100.7': 'malware' },
      addresses: { 'final.test': ['198.51.100.7'] },
    });
    s.fetcher.results.set('http://short-link.test/s/1', {
      status: 'completed',
      error: null,
      blockedReason: null,
      hops: [
        { host: 'short-link.test', port: null, status: 302, kind: 'initial', blocked: null },
        { host: 'final.test', port: null, status: 200, kind: 'http', blocked: null },
      ],
      finalUrl: 'http://final.test/landing',
      finalStatus: 200,
      landing: null,
      durationMs: 3,
    });
    const rows = definite(await s.engine.scan(ctx(html), signal())).childRows!.urls!;
    expect(rows.results[0]!.verdict).toBe('malicious');
    expect(rows.results[0]!.reasonCodes).toContain('url.dnsbl_malware');
    expect(s.addresses.calls).toEqual([['short-link.test'], ['final.test']]);
  });

  it('an unresolved shortener (over the fetch limit) is unknown with fetch_not_performed', async () => {
    const html = htmlOf('https://bit.ly/abc');
    const s = setup({ html, limits: { fetchMaxPerMessage: 0 } });
    const rows = definite(await s.engine.scan(ctx(html), signal())).childRows!.urls!;
    expect(rows.results[0]).toMatchObject({ verdict: 'unknown', fetchStatus: 'not_attempted' });
    expect(rows.results[0]!.reasonCodes).toEqual(
      expect.arrayContaining([
        'url.fetch_not_performed',
        'url.fetch_skipped_limit',
        'url.shortened',
      ]),
    );
    expect(s.fetcher.calls).toEqual([]);
  });

  it('applies the tenant lists: blocked → malicious, allowed never rewritten', async () => {
    const html = htmlOf('http://clean-site.test/a', 'http://partner.test/b');
    const s = setup({ html });
    const rows = definite(
      await s.engine.scan(
        ctx(html, { blockedDomains: ['clean-site.test'], allowedDomains: ['partner.test'] }),
        signal(),
      ),
    ).childRows!.urls!;
    expect(rows.results[0]).toMatchObject({ verdict: 'malicious' });
    expect(rows.results[0]!.reasonCodes).toContain('url.tenant_blocked');
    expect(rows.results[1]!.reasonCodes).toContain('url.allowlisted');
    expect(rows.results[1]).toMatchObject({ rewritten: false });
    expect(rows.rewrite).toMatchObject({ linksRewritten: 1 });
  });

  it('skips the rewrite when disabled (tenant) or without a token key, without reading the EML', async () => {
    const s = setup();
    const c = ctx(s.html, { rewrite: { enabled: false } });
    c.eml.open = () => Promise.reject(new Error('must not be read'));
    expect(definite(await s.engine.scan(c, signal())).childRows!.urls!.rewrite).toMatchObject({
      status: 'skipped',
      skipReason: 'disabled',
    });
    const noKey = setup({ tokenKey: null });
    expect(
      definite(await noKey.engine.scan(ctx(noKey.html), signal())).childRows!.urls!.rewrite,
    ).toMatchObject({
      skipReason: 'disabled',
    });
    const outbound = setup();
    expect(
      definite(
        await outbound.engine.scan(ctx(outbound.html, null, { direction: 'outbound' }), signal()),
      ).childRows!.urls!.rewrite,
    ).toMatchObject({ skipReason: 'direction' });
  });

  it('dynamic inspections: at most N, suspicious first, never a URL the content guard refuses, off when disabled', async () => {
    const longToken = 'A'.repeat(600);
    const html = htmlOf(
      'http://new.example-unknown.test/a',
      `http://examplebank-login.test/${longToken}`,
      'http://examplebank-pay.test/x',
      'http://examplebank-help.test/y',
    );
    const s = setup({ html, limits: { dynamicMaxPerMessage: 2 } });
    s.dnsbl.listed['new.example-unknown.test'] = null;
    const rows = definite(await s.engine.scan(ctx(html), signal())).childRows!.urls!;
    expect(rows.inspections.map((i) => i.urlSeq)).toEqual([2, 3]);
    const off = setup({ html });
    expect(
      definite(await off.engine.scan(ctx(html, { dynamicInspection: false }), signal())).childRows!
        .urls!.inspections,
    ).toEqual([]);
  });
});

describe('url engine failures (U3 failure classes, U10)', () => {
  it('a missing parse row is final (parse_row_missing, not retryable, not the engine fault)', async () => {
    const s = setup();
    s.store.parse = null;
    expect(failure(await s.engine.scan(ctx(s.html), signal()))).toMatchObject({
      outcome: 'error',
      errorCode: 'parse_row_missing',
      retryable: false,
      engineFault: false,
    });
  });

  it('an inconsistent writer read is the retryable attempt failure inconsistent_read', async () => {
    const s = setup();
    s.store.parse = new InconsistentUrlReadError('parse', 'identity echo');
    expect(failure(await s.engine.scan(ctx(s.html), signal()))).toMatchObject({
      errorCode: 'inconsistent_read',
      retryable: true,
      engineFault: false,
    });
    expect(await s.registry.metrics()).toMatch(
      /scan_url_inconsistent_reads_total\{[^}]*read="parse"[^}]*\} 1/,
    );
    // An attachment row count that differs from the parse row is a wrong read too.
    const t = setup();
    (t.store.parse as UrlParseRow).attachmentCount = 2;
    expect(failure(await t.engine.scan(ctx(t.html), signal())).errorCode).toBe('inconsistent_read');
    // A local-feed read of another request (thrown by the store) as well.
    const u = setup();
    u.store.feedError = new InconsistentUrlReadError('feed', 'indicator echo');
    expect(failure(await u.engine.scan(ctx(u.html), signal())).errorCode).toBe('inconsistent_read');
  });

  it('part objects: key outside the organization, missing, wrong hash → final, not retryable', async () => {
    const outside = setup();
    (outside.store.parse as UrlParseRow).htmlBody.key = 'org/8/part/2026/11/05/55/0.html';
    expect(failure(await outside.engine.scan(ctx(outside.html), signal()))).toMatchObject({
      errorCode: 'part_key_mismatch',
      retryable: false,
    });
    const missing = setup();
    missing.parts.objects.clear();
    expect(failure(await missing.engine.scan(ctx(missing.html), signal()))).toMatchObject({
      errorCode: 'part_unavailable',
      retryable: false,
    });
    const corrupt = setup();
    corrupt.parts.objects.set(HTML_KEY, { kind: 'integrity' });
    expect(failure(await corrupt.engine.scan(ctx(corrupt.html), signal()))).toMatchObject({
      errorCode: 'part_integrity',
      retryable: false,
    });
  });

  it('infrastructure errors are thrown (transient): the feed database and the rewrite upload', async () => {
    const feed = setup();
    const outage = Object.assign(new Error('db down'), {
      name: 'PrismaClientKnownRequestError',
      code: 'P1001',
    });
    feed.store.feedError = outage;
    await expect(feed.engine.scan(ctx(feed.html), signal())).rejects.toBe(outage);
    const upload = setup();
    const s3 = new Error('S3 unavailable');
    upload.rewrites.fail = s3;
    await expect(upload.engine.scan(ctx(upload.html), signal())).rejects.toBe(s3);
  });

  it('a missing EML (rewrite) is final eml_unavailable', async () => {
    const s = setup();
    const c = ctx(s.html);
    c.eml.open = () => Promise.reject(new EmlUnavailableError());
    expect(failure(await s.engine.scan(c, signal()))).toMatchObject({
      errorCode: 'eml_unavailable',
      retryable: false,
    });
  });

  it('an extraction over its budget is the retryable extract_timeout; an aborted call is timeout', async () => {
    const s = setup({ limits: { extractTimeoutMs: -1 } });
    expect(failure(await s.engine.scan(ctx(s.html), signal()))).toMatchObject({
      outcome: 'timeout',
      errorCode: 'extract_timeout',
      retryable: true,
      engineFault: false,
    });
    const t = setup();
    const aborted = new AbortController();
    aborted.abort();
    expect(failure(await t.engine.scan(ctx(t.html), aborted.signal))).toMatchObject({
      outcome: 'timeout',
      errorCode: 'timeout',
      retryable: true,
    });
  });
});

const feedRow = (
  value: string,
  over: Partial<IntelFeedRow> & { organizationId?: bigint | null } = {},
): IntelFeedRow & { organizationId: bigint | null } => ({
  id: 1n,
  scope: 'platform',
  valueSha256: sha(value),
  indicatorType: 'domain',
  severity: 'high',
  category: 'phishing',
  confidence: 90,
  trust: 'high',
  sourceKind: 'feed',
  organizationId: null,
  ...over,
});

describe('url engine threat intelligence (step ATP-1 TI6, url-map/2)', () => {
  const html = htmlOf('http://evil-site.test/a');
  const run = async (rows: Array<IntelFeedRow & { organizationId: bigint | null }>) => {
    const s = setup({ html });
    s.store.feedRows = rows;
    const result = definite(await s.engine.scan(ctx(html), signal()));
    const row = result.childRows!.urls!.results[0]!;
    return { s, result, row };
  };

  it('passes the round organization to the local feed (TI-I3)', async () => {
    const { s } = await run([]);
    expect(new Set(s.store.feedOrganizations)).toEqual(new Set([ORG]));
  });

  it('platform rows of each trust tier map through the gate', async () => {
    const high = await run([feedRow('evil-site.test', { trust: 'high', confidence: 90 })]);
    expect(high.row.verdict).toBe('malicious');
    expect(high.row.reasonCodes).toContain('url.feed_malicious');
    expect(high.result.result.mappingVersion).toBe('url-map/3');
    expect(await high.s.registry.metrics()).toMatch(
      /ti_gate_total\{[^}]*consumer="url"[^}]*gate="malicious"[^}]*scope="platform"[^}]*\} 1/,
    );
    // An analyst row (authoritative, 100) behaves exactly as url-map/1 did.
    const analyst = await run([
      feedRow('evil-site.test', { trust: 'authoritative', sourceKind: 'analyst', confidence: 100 }),
    ]);
    expect(analyst.row.reasonCodes).toContain('url.feed_malicious');
    // Medium and low trust can never be malicious on their own (B11.24).
    for (const trust of ['medium', 'low'] as const) {
      const listed = await run([
        feedRow('evil-site.test', { trust, confidence: 100, severity: 'critical' }),
      ]);
      expect(listed.row.reasonCodes).toContain('url.feed_suspicious');
      expect(listed.row.reasonCodes).not.toContain('url.feed_malicious');
      expect(listed.row.verdict).not.toBe('malicious');
    }
    // Below the suspicious threshold: informational only.
    const weak = await run([feedRow('evil-site.test', { trust: 'low', confidence: 20 })]);
    expect(weak.row.reasonCodes).toContain('url.intel_low_confidence');
    expect(weak.row.reasonCodes).not.toContain('url.feed_suspicious');
    expect(weak.row.reasonCodes).not.toContain('url.feed_malicious');
  });

  it('a tenant indicator affects only its own organization', async () => {
    const rows = [
      feedRow('evil-site.test', {
        scope: 'tenant',
        trust: null,
        sourceKind: 'tenant',
        confidence: 100,
        organizationId: ORG,
      }),
    ];
    const own = await run(rows);
    expect(own.row.verdict).toBe('malicious');
    expect(own.row.reasonCodes).toContain('url.tenant_indicator_malicious');
    // The same row owned by another organization does not reach this round.
    const other = await run([{ ...rows[0]!, organizationId: ORG + 1n }]);
    expect(other.row.reasonCodes).not.toContain('url.tenant_indicator_malicious');
    expect(other.row.reasonCodes).not.toContain('url.tenant_indicator_suspicious');
    const low = await run([{ ...rows[0]!, severity: 'medium' }]);
    expect(low.row.reasonCodes).toContain('url.tenant_indicator_suspicious');
  });
});

describe('url engine readiness (U3)', () => {
  it('reports the cache, the DNS resolver and the egress mode', async () => {
    const { engine } = setup();
    const [check] = engine.healthChecks();
    expect(check!.name).toBe('url-engine');
    await expect(check!.check()).resolves.toEqual({
      cache: 'disabled',
      dns: 'ok',
      egress: 'direct',
    });
  });
});

/** A decoder answering by image bytes (the real pool is covered by qr/decoder/pool.test.ts). */
class TableDecoder implements QrDecoder {
  readonly calls: string[] = [];
  readyCount = 2;
  rlimitMode = 'prlimit' as const;
  permissionModel = true;
  started = 0;
  stopped = 0;
  constructor(readonly table = new Map<string, QrDecodeOutcome>()) {}
  start(): Promise<void> {
    this.started += 1;
    return Promise.resolve();
  }
  stop(): Promise<void> {
    this.stopped += 1;
    return Promise.resolve();
  }
  decode(bytes: Buffer): Promise<QrDecodeOutcome> {
    this.calls.push(sha(bytes));
    return Promise.resolve(
      this.table.get(sha(bytes)) ?? {
        kind: 'result',
        result: {
          status: 'no_code',
          limit: null,
          imageType: 'png',
          width: 100,
          height: 100,
          frames: 1,
          symbols: [],
          symbolsCapped: false,
        },
      },
    );
  }
}

const qrDecoded = (text: string): QrDecodeOutcome => ({
  kind: 'result',
  result: {
    status: 'decoded',
    limit: null,
    imageType: 'png',
    width: 132,
    height: 132,
    frames: 1,
    symbols: [{ symbology: 'qr', text, length: text.length, truncated: false, sha256: sha(text) }],
    symbolsCapped: false,
  },
});

/** A distinct PNG-looking image of 64 px (the table decoder decides what it holds). */
const pngImage = (n: number): Buffer => {
  const bytes = Buffer.alloc(40 + n);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(bytes, 0);
  bytes.writeUInt32BE(13, 8);
  bytes.write('IHDR', 12, 'latin1');
  bytes.writeUInt32BE(64, 16);
  bytes.writeUInt32BE(64, 20);
  bytes[39] = n;
  return bytes;
};

function qrSetup(options: Setup & { decoder?: TableDecoder } = {}) {
  const decoder = options.decoder ?? new TableDecoder();
  const s = setup({
    ...options,
    qr: (parts, registry) =>
      new QrScanner({
        decoder,
        parts,
        limits: {
          maxImageBytes: 8_388_608,
          maxImagePixels: 36_000_000,
          minDimension: 21,
          maxFrames: 100,
          maxImages: 20,
          maxTotalBytes: 33_554_432,
          messageBudgetMs: 15_000,
          maxSymbols: 8,
          maxPayloadChars: 4_096,
          concurrency: 2,
        },
        metrics: QrMetrics.for(registry),
        logger: createLogger({ service: 'url-engine-qr-test', level: 'silent' }),
      }),
  });
  const attach = (
    partIndex: number,
    bytes: Buffer,
    disposition: 'inline' | 'attachment' = 'inline',
  ): void => {
    const key = `org/7/part/2026/11/05/55/${String(partIndex)}.img`;
    s.parts.objects.set(key, { kind: 'ok', bytes });
    s.store.attachments.push({
      partIndex,
      filename: null,
      declaredContentType: 'image/png',
      detectedContentType: 'image/png',
      sizeBytes: bytes.length,
      sha256: sha(bytes),
      objectKey: key,
      disposition,
    });
    (s.store.parse as UrlParseRow).attachmentCount = s.store.attachments.length;
  };
  return { ...s, decoder, attach };
}

describe('url engine QR decoding (step ATP-2)', () => {
  it('turns a QR URL into a message URL with source qr, url.from_qr, a finding row and evidence', async () => {
    const html = htmlOf('http://clean-site.test/a');
    const s = qrSetup({ html });
    const image = pngImage(1);
    s.attach(1, image);
    s.decoder.table.set(sha(image), qrDecoded('https://qr-landing.test/pay?x=1'));
    const result = definite(await s.engine.scan(ctx(html), signal()));
    const rows = result.childRows!.urls!;
    const qrUrl = rows.messageUrls.find((u) => u.host === 'qr-landing.test')!;
    expect(qrUrl.sources).toEqual({ qr: 1 });
    expect(qrUrl.flags).toEqual(['url.from_qr']);
    expect(qrUrl.extractorVersion).toBe('url-extract/3');
    const qrResult = rows.results.find((r) => r.urlSeq === qrUrl.urlSeq)!;
    expect(qrResult.reasonCodes).toContain('url.from_qr');
    // Fetched at scan time in the default mode (no click-time check for a phone scan).
    expect(s.fetcher.calls).toContain(qrUrl.url);
    expect(qrResult.rewritten).toBe(false);
    expect(rows.qr).toEqual([
      expect.objectContaining({
        imageIndex: 0,
        symbolIndex: 0,
        imageOrigin: 'inline_image',
        partIndex: 1,
        imageSha256: sha(image),
        status: 'decoded',
        symbology: 'qr',
        payloadKind: 'url',
        urlSeq: qrUrl.urlSeq,
        urlSha256: qrUrl.urlSha256,
        decoderVersion: 'qr-decode/1;zxing-wasm=3.1.7',
      }),
    ]);
    expect(result.evidence?.qr).toMatchObject({ v: 1, enabled: true, images: 1, decoded: 1 });
    expect(result.result.reasonCodes).not.toContain('qr.url_threat');
    expect(result.result.reasonCodes).not.toContain('qr.decode_incomplete');
  });

  it('qr.url_threat when a QR URL is suspicious or malicious', async () => {
    const s = qrSetup({ html: null, listed: { 'quish.test': 'phishing' } });
    const image = pngImage(2);
    s.attach(1, image, 'attachment');
    s.decoder.table.set(sha(image), qrDecoded('http://quish.test/login'));
    const result = definite(await s.engine.scan(ctx(null), signal()));
    expect(result.result.outcome).toBe('malicious');
    expect(result.result.reasonCodes).toEqual(
      expect.arrayContaining(['url.dnsbl_phishing', 'qr.url_threat']),
    );
    expect(result.result.signals.map((x) => x.name)).toContain('url:qr.url_threat');
    const url = result.childRows!.urls!.messageUrls[0]!;
    // An attachment-disposition image: url.in_attachment too.
    expect(url.flags).toEqual(['url.from_qr', 'url.in_attachment']);
  });

  it('no URL but an incomplete image → unknown qr.decode_incomplete, never skipped', async () => {
    const s = qrSetup({ html: '<p>no links</p>' });
    const image = pngImage(3);
    s.attach(1, image);
    s.decoder.table.set(sha(image), { kind: 'limit', code: 'limit.memory' });
    const result = definite(await s.engine.scan(ctx('<p>no links</p>'), signal()));
    expect(result.result).toMatchObject({
      outcome: 'unknown',
      reasonCodes: ['qr.decode_incomplete'],
    });
    const rows = result.childRows!.urls!;
    expect(rows.qr).toEqual([
      expect.objectContaining({
        status: 'limit',
        limitCode: 'limit.memory',
        symbolIndex: 0,
        urlSeq: null,
        urlSha256: null,
      }),
    ]);
    expect(result.evidence?.qr).toMatchObject({ incomplete: 1, limits: ['limit.memory'] });
  });

  it('no URL and only a tracking pixel → skipped url.none, no rows', async () => {
    const s = qrSetup({ html: '<p>hi</p>' });
    const pixel = Buffer.concat([
      Buffer.from('GIF89a'),
      Buffer.from([1, 0, 1, 0, 0, 0, 0]),
      Buffer.from([0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3b]),
    ]);
    s.attach(1, pixel);
    s.store.attachments[0]!.detectedContentType = 'image/gif';
    const result = definite(await s.engine.scan(ctx('<p>hi</p>'), signal()));
    expect(result.result).toMatchObject({ outcome: 'skipped', reasonCodes: ['url.none'] });
    expect(result.childRows!.urls!.qr).toEqual([]);
    expect(result.evidence?.qr).toMatchObject({ images: 1, tooSmall: 1, incomplete: 0 });
    expect(s.decoder.calls).toEqual([]);
  });

  it('decodes HTML data images; a URL in the body and in the QR is one row with both sources', async () => {
    const image = pngImage(4);
    const html = `<a href="http://both.test/x">x</a><img src="data:image/png;base64,${image.toString('base64')}">`;
    const s = qrSetup({ html });
    s.decoder.table.set(sha(image), qrDecoded('http://both.test/x'));
    const rows = definite(await s.engine.scan(ctx(html), signal())).childRows!.urls!;
    expect(rows.messageUrls).toHaveLength(1);
    expect(rows.messageUrls[0]).toMatchObject({ sources: { html_href: 1, qr: 1 } });
    expect(rows.qr[0]).toMatchObject({ imageOrigin: 'html_data_image', partIndex: null });
    expect(rows.qr[0]!.urlSeq).toBe(rows.messageUrls[0]!.urlSeq);
  });

  it('fetch mode off: the tenant choice stands for QR URLs', async () => {
    const s = qrSetup({ html: null });
    const image = pngImage(5);
    s.attach(1, image);
    s.decoder.table.set(sha(image), qrDecoded('https://qr-only.test/'));
    await s.engine.scan(ctx(null, { scanTimeFetch: 'off' }), signal());
    expect(s.fetcher.calls).toEqual([]);
  });

  it('an unavailable decoder pool is a retryable attempt failure; a missing image is not', async () => {
    const s = qrSetup({ html: null });
    const image = pngImage(6);
    s.attach(1, image);
    s.decoder.table.set(sha(image), { kind: 'failure', reason: 'unavailable' });
    expect(failure(await s.engine.scan(ctx(null), signal()))).toMatchObject({
      errorCode: 'qr_decoder_unavailable',
      retryable: true,
    });
    const m = qrSetup({ html: null });
    m.attach(1, pngImage(7));
    m.parts.objects.clear();
    expect(failure(await m.engine.scan(ctx(null), signal()))).toMatchObject({
      errorCode: 'part_unavailable',
      retryable: false,
    });
  });

  it('QR decoding off: evidence enabled false, no decode, no code', async () => {
    const s = setup({ html: null });
    const result = definite(await s.engine.scan(ctx(null), signal()));
    expect(result.evidence?.qr).toMatchObject({ enabled: false, images: 0 });
    expect(result.childRows!.urls!.qr).toEqual([]);
  });

  it('starts and stops the pool and reports its readiness', async () => {
    const s = qrSetup();
    await s.engine.start();
    await s.engine.stop();
    expect([s.decoder.started, s.decoder.stopped]).toEqual([1, 1]);
    const check = s.engine.healthChecks().find((c) => c.name === 'qr-decoder')!;
    await expect(check.check()).resolves.toEqual({
      ready: 2,
      rlimits: 'prlimit',
      permissionModel: true,
      decoderVersion: 'qr-decode/1;zxing-wasm=3.1.7',
    });
    s.decoder.readyCount = 0;
    await expect(check.check()).rejects.toThrow(/no QR decoder child/);
  });
});

// ---------------------------------------------------------------------------------------------
// Step ATP-3: heuristics, HTML-body structure, document URLs and download scanning
// ---------------------------------------------------------------------------------------------

const withTlds = (c: EngineScanContext): EngineScanContext => ({
  ...c,
  settings: {
    ...(c.settings as UrlEffectiveSettings),
    suspiciousTlds: effectiveSuspiciousTlds(URL_TLD_LIST),
  },
});

describe('url engine heuristics and HTML structure (step ATP-3 SA7–SA9)', () => {
  const html = `<html><body><a href="http://invoice.zip/view">a</a> <a href="http://cdn-site.test/files/setup.exe">b</a>
    <a href="http://portal-site.test/secure/login?e=c@d.test">c</a> <a href="http://clean-site.test/a">d</a>
    <form action="https://collector-site.test/p"><input type="password" name="p"></form>
    <div style="display:none">hidden text that the reader never sees at all</div></body></html>`;

  it('appends the heuristic flags (stored, re-mapped with url-map/3) and the structure codes', async () => {
    const s = setup({ html, heuristics: true });
    const result = definite(await s.engine.scan(withTlds(ctx(html)), signal()));
    expect(result.result.mappingVersion).toBe('url-map/3');
    const rows = result.childRows!.urls!;
    const byHost = (host: string) => rows.messageUrls.find((u) => u.host === host)!;
    const verdictOf = (host: string) => rows.results.find((r) => r.urlSeq === byHost(host).urlSeq)!;
    expect(byHost('invoice.zip').flags).toEqual(['url.tld_high_risk']);
    expect(verdictOf('invoice.zip')).toMatchObject({
      verdict: 'suspicious',
      reasonCodes: expect.arrayContaining(['url.tld_high_risk']),
    });
    expect(byHost('cdn-site.test').flags).toEqual(['url.path_executable_file']);
    expect(verdictOf('cdn-site.test').verdict).toBe('suspicious');
    // Credential keywords + the recipient address in the query: the combination raises.
    expect(byHost('portal-site.test').flags).toEqual([
      'url.heuristics_combined',
      'url.path_credential_keywords',
      'url.query_recipient_address',
    ]);
    expect(verdictOf('portal-site.test').verdict).toBe('suspicious');
    expect(byHost('clean-site.test').flags).toEqual([]);
    // SA9: engine-level codes; a password form in the body raises the round.
    expect(result.result.reasonCodes).toEqual(
      expect.arrayContaining(['html.password_form', 'html.external_form', 'html.hidden_text']),
    );
    expect(result.evidence?.html).toEqual({
      v: 1,
      forms: 1,
      passwordInputs: 1,
      externalForms: 1,
      hiddenTextBlocks: 1,
      scripts: 0,
      remoteImages: 0,
      textChars: 4,
    });
    expect(result.evidence?.documents).toMatchObject({ enabled: false });
    expect(result.evidence?.downloads).toMatchObject({ enabled: false });
  });

  it('adds no heuristic flag when switched off, and no structure without an HTML body', async () => {
    const off = setup({ html, heuristics: false });
    const rows = definite(await off.engine.scan(withTlds(ctx(html)), signal())).childRows!.urls!;
    expect(rows.messageUrls.every((u) => !u.flags.some((f) => f.startsWith('url.tld')))).toBe(true);
    const none = setup({ html: null, heuristics: true });
    const result = definite(await none.engine.scan(ctx(null), signal()));
    expect(result.evidence?.html).toBeUndefined();
  });
});

class FakeDocumentExtractor implements DocumentExtractor {
  readonly readyCount = 1;
  readonly rlimitMode = 'none' as const;
  readonly permissionModel = false;
  calls: Array<{ hint: unknown }> = [];
  next: Array<PoolOutcome<DlpExtraction>> = [];
  start() {
    return Promise.resolve();
  }
  stop() {
    return Promise.resolve();
  }
  extract(_bytes: Buffer, _limits: unknown, hint: unknown): Promise<PoolOutcome<DlpExtraction>> {
    this.calls.push({ hint });
    return Promise.resolve(this.next.shift() ?? { kind: 'failure', reason: 'crash' as const });
  }
}

/** An extractor whose jobs never finish until their signal aborts (a slow document). */
class HangingDocumentExtractor extends FakeDocumentExtractor {
  override extract(
    _bytes: Buffer,
    _limits: unknown,
    hint: unknown,
    jobSignal?: AbortSignal,
  ): Promise<PoolOutcome<DlpExtraction>> {
    this.calls.push({ hint });
    return new Promise((resolve) => {
      const done = () => resolve({ kind: 'failure', reason: 'aborted' });
      if (jobSignal?.aborted) done();
      else jobSignal?.addEventListener('abort', done, { once: true });
    });
  }
}

const extraction = (text: string, links: string[], over: Partial<DlpExtraction> = {}) => ({
  kind: 'result' as const,
  result: {
    extractorVersion: 'dlp-extract/1' as const,
    status: 'extracted' as const,
    format: 'pdf' as const,
    reasons: [],
    segments: [
      { path: 'attachment', format: 'pdf' as const, kind: 'text' as const, text, truncated: false },
    ],
    entriesVisited: 0,
    links,
    ...over,
  },
});

describe('url engine document URLs (step ATP-3 SA6)', () => {
  const docRow = (
    partIndex: number,
    bytes: Buffer,
    contentType = 'application/pdf',
  ): UrlAttachmentRow => ({
    partIndex,
    filename: `invoice-${String(partIndex)}.pdf`,
    declaredContentType: 'application/octet-stream',
    detectedContentType: contentType,
    sizeBytes: bytes.length,
    sha256: sha(bytes),
    objectKey: `org/7/part/2026/11/05/55/${String(partIndex)}.att`,
    disposition: 'attachment',
  });
  const documents =
    (extractor: FakeDocumentExtractor, maxAttachments = 5, budgetMs = 30_000) =>
    (parts: PartSource, registry: MetricsService) =>
      new DocumentUrlScanner({
        extractor,
        parts,
        limits: {
          maxAttachments,
          maxBytes: 1024,
          budgetMs,
          job: { walk: {} as never, extract: {} as never },
        },
        metrics: UrlDepthMetrics.for(registry),
        logger: createLogger({ service: 'doc-test', level: 'silent' }),
      });

  it('extracts the text and links of PDF/Office attachments as source document', async () => {
    const extractor = new FakeDocumentExtractor();
    extractor.next.push(
      extraction('Pay here: http://doc-text.test/pay and again', ['http://doc-link.test/annot']),
    );
    const s = setup({ documents: documents(extractor) });
    const pdf = Buffer.from('%PDF-1.7 synthetic');
    s.store.attachments = [docRow(1, pdf)];
    s.store.parse = { ...(s.store.parse as UrlParseRow), attachmentCount: 1 };
    s.parts.objects.set(docRow(1, pdf).objectKey!, { kind: 'ok', bytes: pdf });
    const result = definite(await s.engine.scan(ctx(s.html), signal()));
    expect(extractor.calls[0]?.hint).toMatchObject({ links: true, filenameExt: 'pdf' });
    const rows = result.childRows!.urls!;
    const doc = rows.messageUrls.filter((u) => u.sources.document);
    expect(doc.map((u) => u.host).sort()).toEqual(['doc-link.test', 'doc-text.test']);
    for (const u of doc) expect(u.flags).toEqual(['url.from_document', 'url.in_attachment']);
    expect(result.evidence?.documents).toEqual({
      v: 1,
      enabled: true,
      attachments: 1,
      extracted: 1,
      incomplete: 0,
      urls: 2,
      links: 1,
    });
    expect(result.result.reasonCodes).not.toContain('url.document_incomplete');
    // Never rewritten: only the body link counts for the rewrite.
    expect(rows.results.filter((r) => r.rewritten)).toHaveLength(1);
  });

  it('marks incomplete extractions (encrypted, crash, caps) with url.document_incomplete', async () => {
    const extractor = new FakeDocumentExtractor();
    extractor.next.push(
      extraction('', [], { status: 'not_extracted', reasons: ['encrypted'], segments: [] }),
    );
    // The second document crashes the child (no queued outcome); the third is beyond the cap.
    const s = setup({ documents: documents(extractor, 2) });
    const bytes = [1, 2, 3].map((i) => Buffer.from(`%PDF-1.7 doc ${String(i)}`));
    s.store.attachments = bytes.map((b, i) => docRow(i + 1, b));
    s.store.parse = { ...(s.store.parse as UrlParseRow), attachmentCount: 3 };
    bytes.forEach((b, i) =>
      s.parts.objects.set(docRow(i + 1, b).objectKey!, { kind: 'ok', bytes: b }),
    );
    const result = definite(await s.engine.scan(ctx(s.html), signal()));
    expect(result.evidence?.documents).toMatchObject({
      attachments: 3,
      extracted: 0,
      incomplete: 3,
    });
    expect(result.result.reasonCodes).toContain('url.document_incomplete');
    // Coverage only: the round stays clean.
    expect(result.result.outcome).toBe('clean');
  });

  it('documents not extracted within the stage budget are incomplete, never an engine timeout', async () => {
    const extractor = new HangingDocumentExtractor();
    const s = setup({ documents: documents(extractor, 5, 50) });
    const bytes = [1, 2, 3].map((i) => Buffer.from(`%PDF-1.7 slow ${String(i)}`));
    s.store.attachments = bytes.map((b, i) => docRow(i + 1, b));
    s.store.parse = { ...(s.store.parse as UrlParseRow), attachmentCount: 3 };
    bytes.forEach((b, i) =>
      s.parts.objects.set(docRow(i + 1, b).objectKey!, { kind: 'ok', bytes: b }),
    );
    const result = definite(await s.engine.scan(ctx(s.html), signal()));
    // The first extraction is aborted by the budget; the other two are never started.
    expect(extractor.calls).toHaveLength(1);
    expect(result.evidence?.documents).toMatchObject({
      attachments: 3,
      extracted: 0,
      incomplete: 3,
    });
    expect(result.result.reasonCodes).toContain('url.document_incomplete');
    expect(result.result.outcome).toBe('clean');
    expect(await s.registry.metrics()).toMatch(
      /scan_url_documents_total\{result="budget"[^}]*\} 3/,
    );
  });

  it('the engine timeout during an extraction is still the engine timeout', async () => {
    const s = setup({ documents: documents(new HangingDocumentExtractor(), 5, 30_000) });
    const pdf = Buffer.from('%PDF-1.7 slow');
    s.store.attachments = [docRow(1, pdf)];
    s.store.parse = { ...(s.store.parse as UrlParseRow), attachmentCount: 1 };
    s.parts.objects.set(docRow(1, pdf).objectKey!, { kind: 'ok', bytes: pdf });
    expect(failure(await s.engine.scan(ctx(s.html), AbortSignal.timeout(50)))).toMatchObject({
      errorCode: 'timeout',
    });
  });

  it('a missing document part is an attempt failure, as for the extra parts', async () => {
    const s = setup({ documents: documents(new FakeDocumentExtractor()) });
    const pdf = Buffer.from('%PDF-1.7 missing');
    s.store.attachments = [docRow(1, pdf)];
    s.store.parse = { ...(s.store.parse as UrlParseRow), attachmentCount: 1 };
    expect(failure(await s.engine.scan(ctx(s.html), signal()))).toMatchObject({
      errorCode: 'part_unavailable',
      retryable: false,
    });
  });
});

class FakeClamd implements DownloadClamd {
  fail = false;
  scan(input: Uint8Array) {
    if (this.fail) return Promise.reject(new Error('clamd down'));
    const found = Buffer.from(input).includes(Buffer.from(eicarTestString()));
    return Promise.resolve({
      ...(found
        ? { status: 'found' as const, signature: 'Win.Test.EICAR_HDB-1' }
        : { status: 'clean' as const }),
      engine: '1.4.6',
      dbVersion: 28174,
      dbTime: new Date('2026-11-05T00:00:00Z'),
      bytes: input.length,
      durationMs: 1,
    });
  }
}

class InProcessInspector implements DownloadInspector {
  readonly readyCount = 1;
  readonly rlimitMode = 'none' as const;
  private readonly yara = new YaraXScanner(BUNDLED_RULES_DIR, 10_000);
  start() {
    return Promise.resolve();
  }
  stop() {
    return Promise.resolve();
  }
  async inspect(bytes: Buffer, limits: InspectLimits): Promise<InspectOutcome> {
    return { kind: 'result', result: await inspectBytes(bytes, limits, this.yara) };
  }
}

/** An inspector whose jobs never finish until their signal aborts (a slow download). */
class HangingInspector extends InProcessInspector {
  override inspect(_bytes: Buffer, _limits: InspectLimits, jobSignal?: AbortSignal) {
    return new Promise<InspectOutcome>((resolve) => {
      const done = () => resolve({ kind: 'failure', reason: 'aborted' });
      if (jobSignal?.aborted) done();
      else jobSignal?.addEventListener('abort', done, { once: true });
    });
  }
}

describe('url engine download scanning (step ATP-3 SA10)', () => {
  const INSPECT: InspectLimits = {
    archiveMaxDepth: 3,
    archiveMaxEntries: 1000,
    maxEntryBytes: 26_214_400,
    maxDecompressedBytes: 104_857_600,
    maxCompressionRatio: 100,
    maxEntryFindings: 20,
    yaraTimeoutMs: 10_000,
    cpuSeconds: 10,
    maxRssMb: 384,
    static: {
      maxBytes: 16_777_216,
      maxEntries: 20,
      maxTotalBytes: 67_108_864,
      budgetMs: 5_000,
      inflateBytes: 33_554_432,
    },
  };
  const scanner =
    (
      clamd: FakeClamd,
      maxPerMessage = 3,
      hashRows: unknown[] = [],
      budgetMs = 30_000,
      inspector: DownloadInspector = new InProcessInspector(),
    ) =>
    (registry: MetricsService) =>
      new DownloadScanner({
        inspector,
        clamd,
        intel: {
          hashRows: () => Promise.resolve(hashRows as never[]),
          thresholds: DEFAULT_INTEL_THRESHOLDS,
        },
        limits: { maxPerMessage, maxBytes: 1_048_576, budgetMs, inspect: INSPECT },
        metrics: UrlDepthMetrics.for(registry),
        logger: createLogger({ service: 'dl-test', level: 'silent' }),
      });
  const downloaded = (input: string, bytes: Buffer, truncated = false): FetchResult => ({
    status: 'completed',
    error: null,
    blockedReason: null,
    hops: [
      { host: new URL(input).hostname, port: null, status: 200, kind: 'initial', blocked: null },
    ],
    finalUrl: input,
    finalStatus: 200,
    landing: null,
    durationMs: 2,
    finalContentType: 'application/octet-stream',
    download: { bytes, truncated, contentType: 'application/octet-stream' },
  });
  // Shorteners are always fetched (required), whatever the tenant's fetch mode.
  const links = [
    'http://short-link.test/e',
    'http://short-link.test/x',
    'http://short-link.test/t',
  ];
  const html = htmlOf(...links);

  it('maps EICAR to url.download_malicious, a PE to url.download_executable, a truncated file to incomplete', async () => {
    const clamd = new FakeClamd();
    const s = setup({ html, downloads: scanner(clamd) });
    const eicar = Buffer.from(eicarTestString());
    const pe = buildPe();
    s.fetcher.results.set(links[0]!, downloaded(links[0]!, eicar));
    s.fetcher.results.set(links[1]!, downloaded(links[1]!, pe));
    s.fetcher.results.set(links[2]!, downloaded(links[2]!, Buffer.alloc(512, 0x41), true));
    const result = definite(await s.engine.scan(ctx(html), signal()));
    expect(s.fetcher.downloadAsked.every(Boolean)).toBe(true);
    const rows = result.childRows!.urls!;
    const bySeq = (url: string) => {
      const seq = rows.messageUrls.find((u) => u.url === url)!.urlSeq;
      return rows.results.find((r) => r.urlSeq === seq)!;
    };
    expect(bySeq(links[0]!)).toMatchObject({
      verdict: 'malicious',
      reasonCodes: expect.arrayContaining(['url.download_malicious']),
      download: {
        v: 1,
        sha256: sha(eicar),
        sizeBytes: 68,
        truncated: false,
        clamavSignature: 'Win.Test.EICAR_HDB-1',
        verdict: 'malicious',
        knownHash: null,
      },
    });
    expect(bySeq(links[1]!)).toMatchObject({
      verdict: 'suspicious',
      reasonCodes: expect.arrayContaining(['url.download_executable']),
      download: { detectedType: 'pe_executable', typeFamily: 'executable' },
    });
    expect(bySeq(links[2]!).reasonCodes).toContain('url.download_incomplete');
    expect(bySeq(links[2]!).download).toMatchObject({ sha256: null, truncated: true });
    expect(urlResultSchemaOk(bySeq(links[0]!).download)).toBe(true);
    expect(result.evidence?.downloads).toEqual({
      v: 1,
      enabled: true,
      scanned: 3,
      malicious: 1,
      suspicious: 1,
      incomplete: 1,
      notScanned: 0,
      skipped: 0,
    });
    expect(result.result.outcome).toBe('malicious');
  });

  it('a scan failure is url.download_not_scanned (unknown, never clean); downloads beyond the cap are skipped', async () => {
    const clamd = new FakeClamd();
    clamd.fail = true;
    const s = setup({ html, downloads: scanner(clamd, 2) });
    for (const link of links)
      s.fetcher.results.set(link, downloaded(link, Buffer.from('plain data')));
    const result = definite(await s.engine.scan(ctx(html), signal()));
    const rows = result.childRows!.urls!;
    const scanned = rows.results.filter((r) => r.download);
    expect(scanned).toHaveLength(2);
    for (const r of scanned) {
      expect(r.verdict).toBe('unknown');
      expect(r.reasonCodes).toContain('url.download_not_scanned');
      expect(r.download).toMatchObject({ verdict: 'unknown', sha256: null });
    }
    expect(result.evidence?.downloads).toMatchObject({ scanned: 0, notScanned: 2, skipped: 1 });
  });

  it('downloads not scanned within the stage budget are url.download_not_scanned, never an engine timeout', async () => {
    const s = setup({
      html,
      downloads: scanner(new FakeClamd(), 3, [], 50, new HangingInspector()),
    });
    for (const link of links)
      s.fetcher.results.set(link, downloaded(link, Buffer.from('slow synthetic data')));
    const result = definite(await s.engine.scan(ctx(html), signal()));
    const scanned = result.childRows!.urls!.results.filter((r) => r.download);
    expect(scanned).toHaveLength(3);
    for (const r of scanned) {
      expect(r.verdict).toBe('unknown');
      expect(r.reasonCodes).toContain('url.download_not_scanned');
    }
    expect(result.evidence?.downloads).toMatchObject({ scanned: 0, notScanned: 3 });
  });

  it('a known hash with gate malicious makes the download malicious', async () => {
    const data = Buffer.from('benign looking synthetic payload');
    const s = setup({
      html,
      downloads: scanner(new FakeClamd(), 3, [
        {
          id: 1n,
          sha256: sha(data),
          source: 'analyst',
          sourceId: null,
          severity: 'high',
          confidence: 100,
          family: 'Synthetic',
          trust: 'authoritative',
          sourceKind: 'analyst',
        },
      ]),
    });
    s.fetcher.results.set(links[0]!, downloaded(links[0]!, data));
    const rows = definite(await s.engine.scan(ctx(html), signal())).childRows!.urls!;
    const first = rows.results.find((r) => r.download)!;
    expect(first.download).toMatchObject({ knownHash: { gate: 'malicious', severity: 'high' } });
    expect(first.reasonCodes).toContain('url.download_malicious');
  });
});

const urlResultSchemaOk = (download: unknown): boolean =>
  urlDownloadResultSchema.safeParse(download).success;
