import { BadRequestException } from '@nestjs/common';
import { Prisma } from '@email-gateway/database';
import { describe, expect, it } from 'vitest';
import type {
  AttachmentResultRow,
  AuthResultRow,
  EngineResultRow,
  MessageUrlRow,
  QrFindingRow,
  ScanRoundRow,
  UrlInspectionRow,
  UrlResultRow,
} from '../repositories/message-scans-read.repository';
import {
  attachmentOf,
  attachmentsOf,
  decodeScanCursor,
  encodeScanCursor,
  engineOf,
  qrFindingOf,
  qrOf,
  rewriteOf,
  roundOf,
  stringArray,
  symbolsOf,
  sourcesOf,
  type UrlInputs,
  urlDepthOf,
  urlsOf,
} from './message-scans';
import { QrScanViewSchema, ScanEngineResultSchema } from '../dto/message-scans.schemas';

const at = (s: number) => new Date(Date.UTC(2026, 10, 5, 8, 0, s));

const scan = (id: bigint, round: number, overrides: Partial<ScanRoundRow> = {}): ScanRoundRow => ({
  id,
  lifecycleRound: round,
  scanKind: round === 0 ? 'initial' : 'rescan',
  status: 'running',
  scanVerdict: null,
  reasonCodes: null,
  requiredEngines: ['rspamd'],
  startedAt: at(0),
  completedAt: null,
  deadlineAt: at(59),
  ...overrides,
});

const row = (overrides: Partial<EngineResultRow>): EngineResultRow => ({
  scanId: 1n,
  engine: 'rspamd',
  engineVersion: '3.12.1',
  outcome: 'error',
  score: null,
  requiredScore: null,
  action: null,
  reasonCodes: ['engine.error'],
  errorCode: 'unavailable',
  settingsVersion: null,
  durationMs: 10,
  evidence: null,
  attempt: 1,
  isFinal: false,
  completedAt: at(1),
  ...overrides,
});

describe('message scans mapping (step 4.1 S16)', () => {
  it('parses stored JSON defensively', () => {
    expect(stringArray(['a.b', 'c.d'])).toEqual(['a.b', 'c.d']);
    expect(stringArray(null)).toEqual([]);
    expect(stringArray([1, 'x'])).toEqual([]);
    expect(symbolsOf(null)).toEqual([]);
    expect(symbolsOf({ signals: 'x' })).toEqual([]);
    expect(
      symbolsOf({
        signals: [
          { name: 'R_SPF_FAIL', score: 1, options: ['-all'] },
          { name: '', score: 1 },
          { name: 'NO_OPTIONS', score: -0.5 },
          { name: 'BAD', score: 'x' },
        ],
      }),
    ).toEqual([
      { name: 'R_SPF_FAIL', score: 1, options: ['-all'] },
      { name: 'NO_OPTIONS', score: -0.5, options: [] },
    ]);
    const many = { signals: Array.from({ length: 250 }, (_, i) => ({ name: `S${i}`, score: 0 })) };
    expect(symbolsOf(many)).toHaveLength(200);
  });

  it('masks the local part of addresses inside symbol options (step 7.2 §2 E9)', () => {
    expect(
      symbolsOf({
        signals: [
          {
            name: 'FROM_NEQ_ENVFROM',
            score: 0.1,
            options: ['billing@vendor.example', 'Billing.Team@vendor.example'],
          },
          { name: 'TO_DN_SOME', score: 0, options: ['<alice@acme.example>,bob@acme.example'] },
          { name: 'DMARC_POLICY_ALLOW', score: -0.5, options: ['vendor.example', 'none'] },
        ],
      }),
    ).toEqual([
      {
        name: 'FROM_NEQ_ENVFROM',
        score: 0.1,
        options: ['b***@vendor.example', 'B***@vendor.example'],
      },
      { name: 'TO_DN_SOME', score: 0, options: ['<a***@acme.example>,b***@acme.example'] },
      { name: 'DMARC_POLICY_ALLOW', score: -0.5, options: ['vendor.example', 'none'] },
    ]);
  });

  it('shows an engine without a final row as not final, with its attempts', () => {
    const view = engineOf('rspamd', [row({ attempt: 2, completedAt: at(3) }), row({})]);
    expect(view).toMatchObject({
      engine: 'rspamd',
      final: false,
      outcome: null,
      score: null,
      reasonCodes: [],
      symbols: [],
      completedAt: null,
      engineVersion: '3.12.1',
    });
    expect(view.attempts.map((a) => a.attempt)).toEqual([1, 2]);
  });

  it('uses the final row as the result and converts decimals', () => {
    const final = row({
      attempt: 2,
      isFinal: true,
      outcome: 'suspicious',
      score: new Prisma.Decimal('4.25'),
      requiredScore: new Prisma.Decimal('15'),
      action: 'no action',
      reasonCodes: ['spam.suspicious_score'],
      errorCode: null,
      settingsVersion: 'rspamd-map/1;p=0123456789ab;t=2',
      evidence: { signals: [{ name: 'BAYES_SPAM', score: 3, options: ['99%'] }] },
      completedAt: at(4),
    });
    const view = engineOf('rspamd', [row({}), final]);
    expect(view).toMatchObject({
      final: true,
      outcome: 'suspicious',
      score: 4.25,
      requiredScore: 15,
      reasonCodes: ['spam.suspicious_score'],
      symbols: [{ name: 'BAYES_SPAM', score: 3, options: ['99%'] }],
      settingsVersion: 'rspamd-map/1;p=0123456789ab;t=2',
      completedAt: at(4).toISOString(),
    });
    expect(view.attempts.map((a) => [a.attempt, a.outcome, a.errorCode])).toEqual([
      [1, 'error', 'unavailable'],
      [2, 'suspicious', null],
    ]);
  });

  it('withholds the attachment engine timing and rounds its times to the second (cross-tenant cache)', () => {
    const ms = (s: number, milli: number) => new Date(at(s).getTime() + milli);
    const rows = [
      row({ engine: 'attachment', durationMs: 7, completedAt: ms(2, 345) }),
      row({
        engine: 'attachment',
        attempt: 2,
        isFinal: true,
        outcome: 'clean',
        errorCode: null,
        durationMs: 4,
        completedAt: ms(5, 999),
      }),
    ];
    const view = engineOf('attachment', rows);
    expect(view).toMatchObject({ durationMs: null, completedAt: at(5).toISOString() });
    expect(view.attempts).toEqual([
      expect.objectContaining({ attempt: 1, durationMs: null, at: at(2).toISOString() }),
      expect.objectContaining({ attempt: 2, durationMs: null, at: at(5).toISOString() }),
    ]);
    // Other engines keep their exact values.
    const rspamd = engineOf('rspamd', [row({ completedAt: ms(2, 345), durationMs: 7 })]);
    expect(rspamd.attempts[0]).toMatchObject({ durationMs: 7, at: ms(2, 345).toISOString() });
  });

  it('builds a round from its own rows only, engines in catalog order, auth of the first engine', () => {
    const auth: AuthResultRow = {
      scanId: 2n,
      engine: 'rspamd',
      spf: 'pass',
      spfDomain: 'clean.scan.test',
      dkim: 'pass',
      dkimSignatures: [
        { domain: 'clean.scan.test', result: 'pass', selector: 'eg2026' },
        { garbage: true },
      ],
      dmarc: 'pass',
      dmarcPolicy: 'reject',
      dmarcDomain: 'clean.scan.test',
      arc: 'none',
    };
    const view = roundOf(
      scan(2n, 1, {
        status: 'completed',
        scanVerdict: 'clean',
        reasonCodes: ['clean.below_threshold'],
      }),
      [
        row({ scanId: 2n, engine: 'zzz_future', isFinal: true, outcome: 'clean' }),
        row({ scanId: 2n, isFinal: true, outcome: 'clean' }),
        row({ scanId: 1n, isFinal: true, outcome: 'spam' }),
      ],
      [auth, { ...auth, scanId: 1n, spf: 'fail' }],
    );
    expect(view).toMatchObject({
      round: 1,
      scanKind: 'rescan',
      status: 'completed',
      verdict: 'clean',
      reasonCodes: ['clean.below_threshold'],
      requiredEngines: ['rspamd'],
      auth: {
        spf: 'pass',
        dkimSignatures: [{ domain: 'clean.scan.test', result: 'pass', selector: 'eg2026' }],
      },
    });
    expect(view.engines.map((e) => [e.engine, e.outcome])).toEqual([
      ['rspamd', 'clean'],
      ['zzz_future', 'clean'],
    ]);
    expect(roundOf(scan(3n, 2), [], []).auth).toBeNull();
  });

  it('round-trips the cursor and refuses anything else', () => {
    for (const round of [0, 1, 42, 65_535]) {
      expect(decodeScanCursor(encodeScanCursor(round))).toBe(round);
    }
    for (const bad of ['bogus', Buffer.from('r65536').toString('base64url'), 'cjAx', '']) {
      expect(() => decodeScanCursor(bad)).toThrow(BadRequestException);
    }
  });
});

describe('attachment results (step 4.2 A16)', () => {
  const base: AttachmentResultRow = {
    scanId: 7n,
    attachmentId: 900n,
    partIndex: 2,
    sha256: 'b'.repeat(64),
    sizeBytes: 1024,
    detectedType: 'zip',
    typeFamily: 'archive',
    typeMismatch: false,
    verdict: 'suspicious',
    reasonCodes: ['archive.encrypted', 'not.a.code', 7],
    clamavSignature: null,
    clamavEngineVersion: '1.4.6',
    clamavDbVersion: 28173,
    yaraBundleId: 'yara-1-462fab6e5cc4',
    yaraMatches: [{ rule: 'EG_Test_Marker_Medium', severity: 'medium', scope: '0' }],
    archive: {
      format: 'zip',
      supported: true,
      entries: 1,
      depthReached: 1,
      decompressedBytes: 10,
      maxRatio: 1.5,
      encrypted: true,
      findings: [{ path: '0', type: 'pdf', reasonCodes: ['archive.encrypted'] }],
    },
    staticAnalysis: null,
    knownHashSeverity: 'medium',
  };

  it('step ATP-3 SA13: shows the stored static analysis; null for older rows and malformed JSON', () => {
    const stored = {
      v: 1,
      analyzerVersion: 'sandbox-static/1',
      partial: false,
      findings: [
        { code: 'static.office_dde', confidence: 'high', count: 1, scope: '0' },
        { code: 'static.embedded_urls', confidence: 'low', count: 3, scope: 'attachment' },
      ],
    };
    expect(attachmentOf({ ...base, staticAnalysis: stored }, undefined, undefined)).toMatchObject({
      staticAnalysis: stored,
    });
    expect(attachmentOf(base, undefined, undefined).staticAnalysis).toBeNull();
    // A frozen archive round captured before ATP-3 has no such key.
    const { staticAnalysis: _omit, ...older } = base;
    expect(
      attachmentOf(older as AttachmentResultRow, undefined, undefined).staticAnalysis,
    ).toBeNull();
    // A wrong confidence or an unknown code is never passed through.
    expect(
      attachmentOf(
        {
          ...base,
          staticAnalysis: {
            ...stored,
            findings: [{ code: 'static.office_dde', confidence: 'low', count: 1, scope: '0' }],
          },
        },
        undefined,
        undefined,
      ).staticAnalysis,
    ).toBeNull();
  });

  it('maps a row with its part metadata and sandbox submission; unknown codes are dropped', () => {
    const view = attachmentOf(
      base,
      { partIndex: 2, filename: 'a.zip', declaredContentType: 'application/zip' },
      {
        id: 55n,
        scanId: 7n,
        attachmentId: 900n,
        partIndex: 2,
        sha256: 'b'.repeat(64),
        status: 'pending',
        skipReason: null,
        sandboxVerdict: null,
        sandboxReasonCodes: null,
        completedAt: null,
        analysisId: null,
        externalRef: null,
      },
    );
    expect(view).toMatchObject({
      partIndex: 2,
      filename: 'a.zip',
      reasonCodes: ['archive.encrypted'],
      clamav: { signature: null, engineVersion: '1.4.6', dbVersion: 28173 },
      yara: { bundleId: 'yara-1-462fab6e5cc4', matches: [{ rule: 'EG_Test_Marker_Medium' }] },
      archive: { format: 'zip', encrypted: true },
      knownHash: { severity: 'medium', family: null },
      sandbox: {
        submissionId: '55',
        status: 'pending',
        skipReason: null,
        verdict: null,
        reasonCodes: [],
        executed: null,
        isolation: null,
        completedAt: null,
      },
    });
    // The cross-tenant content cache outcome and the per-file timing are never shown.
    expect(view).not.toHaveProperty('cache');
    expect(view).not.toHaveProperty('durationMs');
  });

  it('shows malformed stored JSON as null, never raw', () => {
    const view = attachmentOf(
      {
        ...base,
        yaraMatches: [{ rule: 'bad rule name', severity: 'x' }],
        archive: { format: 'zip', entryNames: ['secret.txt'] },
        clamavDbVersion: null,
      },
      undefined,
      undefined,
    );
    expect(view).toMatchObject({
      yara: null,
      archive: null,
      clamav: null,
      filename: null,
      sandbox: null,
    });
    expect(JSON.stringify(view)).not.toContain('secret.txt');
  });

  it('attaches the rows of the round only, by part index, to the attachment engine entry', () => {
    const rows = [
      { ...base, partIndex: 3, attachmentId: 901n },
      { ...base, partIndex: 1, attachmentId: 902n },
      { ...base, scanId: 8n },
    ];
    expect(
      attachmentsOf(7n, { results: rows, parts: [], submissions: [] }).map((a) => a.partIndex),
    ).toEqual([1, 3]);
  });
});

describe('url results (step 4.3 U16)', () => {
  const URL_SHA = 'b'.repeat(64);
  const messageUrl = (overrides: Partial<MessageUrlRow> = {}): MessageUrlRow => ({
    urlSeq: 0,
    url: 'https://clean-site.test/landing#top',
    urlSha256: URL_SHA,
    host: 'clean-site.test',
    unicodeHost: null,
    registrableDomain: 'clean-site.test',
    hostKind: 'domain',
    flags: ['url.idn', 'url.none', 'bogus'],
    sources: { html_href: 2, text: 1, nonsense: 4 },
    ...overrides,
  });
  const result = (overrides: Partial<UrlResultRow> = {}): UrlResultRow => ({
    scanId: 5n,
    urlSeq: 0,
    urlSha256: URL_SHA,
    verdict: 'suspicious',
    reasonCodes: ['url.redirect_blocked_internal', 'engine.error'],
    reputation: [
      {
        provider: 'local_feed',
        version: 'local_feed/1',
        kind: 'domain',
        status: 'listed',
        category: 'phishing',
        severity: 'high',
        cache: 'none',
      },
      {
        provider: 'dnsbl',
        version: 'dnsbl/1;x',
        kind: 'url',
        status: 'clear',
        category: null,
        cache: 'hit',
      },
      { bad: true },
    ],
    lookalike: [
      { rule: 'L1', targetKind: 'brand', targetDomain: 'paypal.com', score: 1, distance: 0 },
      { rule: 'L6', targetKind: null, targetDomain: null, score: 0, distance: null },
    ],
    fetchStatus: 'blocked',
    fetchError: 'loopback',
    hopCount: 1,
    redirectChain: [
      { host: 'short-link.test', port: 80, status: 302, kind: 'initial', blocked: null },
      { host: '127.0.0.1', port: 80, status: null, kind: 'http', blocked: 'loopback' },
    ],
    finalUrl: null,
    finalStatus: null,
    landing: null,
    download: null,
    rewritten: true,
    ...overrides,
  });
  const inputs = (over: Partial<UrlInputs> = {}): UrlInputs => ({
    urls: [messageUrl()],
    results: [result()],
    rewrites: [],
    inspections: [],
    clicks: [],
    ...over,
  });

  it('maps a URL: picked reputation without cache, chain without ports, codes filtered', () => {
    const [view] = urlsOf(5n, inputs());
    expect(view).toEqual({
      urlSeq: 0,
      url: 'https://clean-site.test/landing#top',
      host: 'clean-site.test',
      unicodeHost: null,
      registrableDomain: 'clean-site.test',
      hostKind: 'domain',
      sources: { html_href: 2, text: 1 },
      flags: ['url.idn'],
      verdict: 'suspicious',
      reasonCodes: ['url.redirect_blocked_internal'],
      reputation: [
        { provider: 'local_feed', kind: 'domain', status: 'listed', category: 'phishing' },
        { provider: 'dnsbl', kind: 'url', status: 'clear', category: null },
      ],
      lookalike: [
        { rule: 'L1', targetKind: 'brand', targetDomain: 'paypal.com', score: 1 },
        { rule: 'L6', targetKind: null, targetDomain: null, score: 0 },
      ],
      fetch: {
        status: 'blocked',
        error: null,
        hops: 1,
        chain: [
          { host: 'short-link.test', status: 302, kind: 'initial', blocked: null },
          { host: '127.0.0.1', status: null, kind: 'http', blocked: 'loopback' },
        ],
        finalUrl: null,
        finalStatus: null,
      },
      landing: null,
      download: null,
      dynamic: null,
      rewritten: true,
      clicks: { total: 0, lastDecision: null, lastAt: null },
    });
    expect(JSON.stringify(view)).not.toMatch(/cache|durationMs|distance|severity/);
  });

  it('step ATP-3 SA13: shows the stored download summary and the document source; null when invalid', () => {
    const download = {
      v: 1,
      sha256: 'c'.repeat(64),
      sizeBytes: 1024,
      truncated: false,
      contentType: 'application/octet-stream',
      detectedType: 'pe_executable',
      typeFamily: 'executable',
      clamavSignature: null,
      yaraRules: [],
      knownHash: null,
      staticCodes: ['static.pe_packed'],
      verdict: 'suspicious',
    };
    const [view] = urlsOf(
      5n,
      inputs({
        urls: [messageUrl({ sources: { document: 1 } })],
        results: [result({ download })],
      }),
    );
    expect(view?.download).toEqual(download);
    expect(view?.sources).toEqual({ document: 1 });
    // A truncated download must not carry a hash: the stored value is refused, never raw.
    const [bad] = urlsOf(
      5n,
      inputs({ results: [result({ download: { ...download, truncated: true } })] }),
    );
    expect(bad?.download).toBeNull();
  });

  it('step ATP-3 SA13: the url engine entry carries the documents, downloads and html summaries', () => {
    const final = {
      documents: {
        v: 1,
        enabled: true,
        attachments: 2,
        extracted: 1,
        incomplete: 1,
        urls: 3,
        links: 1,
      },
      downloads: {
        v: 1,
        enabled: true,
        scanned: 1,
        malicious: 0,
        suspicious: 1,
        incomplete: 0,
        notScanned: 0,
        skipped: 0,
      },
      html: {
        v: 1,
        forms: 1,
        passwordInputs: 1,
        externalForms: 1,
        hiddenTextBlocks: 0,
        scripts: 0,
        remoteImages: 2,
        textChars: 120,
      },
    };
    expect(urlDepthOf({ evidence: final } as never)).toEqual(final);
    expect(urlDepthOf({ evidence: { qr: {} } } as never)).toEqual({
      documents: null,
      downloads: null,
      html: null,
    });
    expect(urlDepthOf(null)).toEqual({ documents: null, downloads: null, html: null });
    expect(
      urlDepthOf({ evidence: { ...final, html: { ...final.html, extra: 1 } } } as never).html,
    ).toBeNull();
  });

  it('adds landing, dynamic inspection (eleven signal keys) and clicks rounded to the second', () => {
    const [view] = urlsOf(
      5n,
      inputs({
        results: [
          result({
            fetchStatus: 'completed',
            fetchError: null,
            landing: {
              passwordFields: 1,
              forms: 1,
              crossOriginFormAction: true,
              formActionHosts: ['collector-site.test'],
              titleBrandMatches: [],
            },
          }),
        ],
        inspections: [
          {
            scanId: 5n,
            urlSeq: 0,
            urlSha256: URL_SHA,
            status: 'completed',
            verdict: 'malicious',
            reasonCodes: ['url.dynamic_phishing'],
            signals: {
              passwordFields: 1,
              forms: 1,
              crossOriginFormAction: false,
              formActionHosts: [],
              downloadAttempted: false,
              blockedRequests: 2,
              requests: 9,
              bytes: 1000,
              titleBrandMatches: ['paypal'],
              jsRedirect: true,
              dialogs: 0,
              navigations: [{ host: 'x.test' }],
            },
          },
          { ...({} as UrlInspectionRow), scanId: 6n, urlSeq: 0 },
        ],
        clicks: [
          {
            urlSeq: 0,
            total: 3,
            lastDecision: 'blocked',
            lastAt: new Date('2026-11-05T08:00:09.987Z'),
          },
        ],
      }),
    );
    expect(view!.landing).toEqual({
      passwordFields: 1,
      forms: 1,
      crossOriginFormAction: true,
      titleBrandMatches: [],
    });
    expect(view!.fetch).toMatchObject({ status: 'completed', error: null });
    expect(view!.dynamic).toEqual({
      status: 'completed',
      verdict: 'malicious',
      reasonCodes: ['url.dynamic_phishing'],
      signals: expect.objectContaining({ blockedRequests: 2, jsRedirect: true }),
    });
    expect(view!.dynamic!.signals).not.toHaveProperty('navigations');
    expect(view!.clicks).toEqual({
      total: 3,
      lastDecision: 'blocked',
      lastAt: '2026-11-05T08:00:09.000Z',
    });
  });

  it('drops results of other rounds and results whose URL row is missing or another URL', () => {
    const views = urlsOf(
      5n,
      inputs({
        urls: [messageUrl(), messageUrl({ urlSeq: 1, urlSha256: 'c'.repeat(64) })],
        results: [result({ urlSeq: 1 }), result({ urlSeq: 2 }), result({ scanId: 6n }), result()],
      }),
    );
    expect(views.map((v) => v.urlSeq)).toEqual([0]);
  });

  it('maps the round rewrite (unknown skip reasons shown as error) and times to the second', () => {
    const expiresAt = new Date('2026-12-05T08:00:00.456Z');
    expect(
      rewriteOf(
        5n,
        inputs({
          rewrites: [
            {
              scanId: 5n,
              lifecycleRound: 0,
              status: 'rewritten',
              skipReason: null,
              linksRewritten: 3,
              partsRewritten: 2,
              dkimSigned: true,
              expiresAt,
            },
          ],
        }),
      ),
    ).toEqual({
      status: 'rewritten',
      skipReason: null,
      linksRewritten: 3,
      partsRewritten: 2,
      dkimSigned: true,
      expiresAt: '2026-12-05T08:00:00.000Z',
    });
    const skipped = (skipReason: string) =>
      rewriteOf(
        5n,
        inputs({
          rewrites: [
            {
              scanId: 5n,
              lifecycleRound: 0,
              status: 'skipped',
              skipReason,
              linksRewritten: 0,
              partsRewritten: 0,
              dkimSigned: false,
              expiresAt: null,
            },
          ],
        }),
      );
    expect(skipped('signed_smime')!.skipReason).toBe('signed_smime');
    expect(skipped('weird')!.skipReason).toBe('error');
    expect(rewriteOf(9n, inputs())).toBeNull();
  });

  it('withholds the url engine timing and attaches urls and rewrite to its entry', () => {
    const final = row({
      scanId: 5n,
      engine: 'url',
      outcome: 'suspicious',
      reasonCodes: ['url.redirect_blocked_internal'],
      errorCode: null,
      durationMs: 1234,
      isFinal: true,
      completedAt: new Date('2026-11-05T08:00:03.789Z'),
    });
    const view = engineOf('url', [final]);
    expect(view.durationMs).toBeNull();
    expect(view.completedAt).toBe('2026-11-05T08:00:03.000Z');
    expect(view.attempts[0]).toMatchObject({ durationMs: null, at: '2026-11-05T08:00:03.000Z' });
    const round = roundOf(scan(5n, 0), [final, row({ scanId: 5n })], [], undefined, inputs());
    const urlEntry = round.engines.find((e) => e.engine === 'url')!;
    expect(urlEntry.urls).toHaveLength(1);
    expect(urlEntry.rewrite).toBeNull();
    expect(round.engines.find((e) => e.engine === 'rspamd')).not.toHaveProperty('urls');
  });

  describe('QR codes (step ATP-2 QR14)', () => {
    const qrEvidence = {
      v: 1,
      enabled: true,
      images: 3,
      decoded: 1,
      noCode: 0,
      tooSmall: 1,
      unsupported: 0,
      invalid: 0,
      incomplete: 1,
      duplicates: 0,
      skipped: 0,
      symbols: 1,
      limits: ['limit.pixels'],
    };
    const finding = (overrides: Partial<QrFindingRow> = {}): QrFindingRow => ({
      scanId: 5n,
      imageIndex: 0,
      symbolIndex: 0,
      imageOrigin: 'inline_image',
      partIndex: 2,
      imageType: 'png',
      width: 180,
      height: 180,
      frameCount: 1,
      status: 'decoded',
      limitCode: null,
      errorCode: null,
      symbology: 'qr',
      payloadKind: 'url',
      payloadLength: 42,
      payloadTruncated: false,
      urlSeq: 0,
      ...overrides,
    });
    const limited = finding({
      imageIndex: 1,
      imageOrigin: 'attachment_image',
      partIndex: 3,
      width: 9000,
      height: 9000,
      frameCount: null,
      status: 'limit',
      limitCode: 'limit.pixels',
      symbology: null,
      payloadKind: null,
      payloadLength: null,
      urlSeq: null,
    });
    const urlFinal = (evidence: unknown) =>
      row({
        scanId: 5n,
        engine: 'url',
        outcome: 'unknown',
        reasonCodes: ['qr.decode_incomplete'],
        errorCode: null,
        isFinal: true,
        evidence: evidence as EngineResultRow['evidence'],
      });

    it('maps a finding row to the whitelisted view (renamed columns)', () => {
      expect(qrFindingOf(limited)).toEqual({
        imageIndex: 1,
        symbolIndex: 0,
        origin: 'attachment_image',
        partIndex: 3,
        imageType: 'png',
        width: 9000,
        height: 9000,
        frames: null,
        status: 'limit',
        limit: 'limit.pixels',
        error: null,
        symbology: null,
        payloadKind: null,
        payloadLength: null,
        payloadTruncated: false,
        urlSeq: null,
      });
      expect(qrFindingOf(finding({ limitCode: 'limit.unknown' }))).toBeNull();
      expect(qrFindingOf(finding({ imageType: 'webp' }))).toBeNull();
    });

    it('builds the summary without the version and the round findings by image and symbol', () => {
      const view = qrOf(
        5n,
        urlFinal({ signals: [], qr: qrEvidence }),
        inputs({
          qrFindings: [
            limited,
            finding({ scanId: 6n }),
            finding({ payloadKind: 'nonsense' as QrFindingRow['payloadKind'] }),
            finding({ symbolIndex: 1, urlSeq: null, payloadKind: 'wifi' }),
            finding(),
          ],
        }),
      );
      expect(view).toEqual({
        enabled: true,
        images: 3,
        decoded: 1,
        noCode: 0,
        tooSmall: 1,
        unsupported: 0,
        invalid: 0,
        incomplete: 1,
        duplicates: 0,
        skipped: 0,
        symbols: 1,
        limits: ['limit.pixels'],
        findings: [
          expect.objectContaining({ imageIndex: 0, symbolIndex: 0, urlSeq: 0 }),
          expect.objectContaining({ imageIndex: 0, symbolIndex: 1, payloadKind: 'wifi' }),
          expect.objectContaining({ imageIndex: 1, status: 'limit', limit: 'limit.pixels' }),
        ],
      });
      expect(QrScanViewSchema.safeParse(view).success).toBe(true);
      expect(JSON.stringify(view)).not.toMatch(/sha256|decoderVersion|durationMs|"v":/);
    });

    it('is null without a final row or a valid evidence.qr (rounds before ATP-2)', () => {
      expect(qrOf(5n, null, inputs({ qrFindings: [finding()] }))).toBeNull();
      expect(qrOf(5n, urlFinal({ signals: [] }), inputs())).toBeNull();
      expect(qrOf(5n, urlFinal(null), inputs())).toBeNull();
      expect(qrOf(5n, urlFinal({ qr: { ...qrEvidence, images: -1 } }), inputs())).toBeNull();
      expect(qrOf(5n, urlFinal({ qr: { ...qrEvidence, extra: 1 } }), inputs())).toBeNull();
    });

    it('shows a disabled round with no findings', () => {
      const view = qrOf(
        5n,
        urlFinal({ qr: { ...qrEvidence, enabled: false, images: 0, incomplete: 0, limits: [] } }),
        inputs(),
      );
      expect(view).toMatchObject({ enabled: false, images: 0, findings: [] });
    });

    it('attaches qr to the url engine entry only and keeps the qr source', () => {
      const round = roundOf(
        scan(5n, 0),
        [urlFinal({ signals: [], qr: qrEvidence }), row({ scanId: 5n })],
        [],
        undefined,
        inputs({
          urls: [messageUrl({ sources: { qr: 1, html_href: 1, bogus: 3 } })],
          qrFindings: [finding()],
        }),
      );
      const urlEntry = round.engines.find((e) => e.engine === 'url')!;
      expect(urlEntry.qr?.findings).toHaveLength(1);
      expect(urlEntry.urls![0]!.sources).toEqual({ qr: 1, html_href: 1 });
      expect(ScanEngineResultSchema.safeParse(urlEntry).success).toBe(true);
      expect(round.engines.find((e) => e.engine === 'rspamd')).not.toHaveProperty('qr');
      expect(sourcesOf({ qr: 2 })).toEqual({ qr: 2 });
    });
  });
});
