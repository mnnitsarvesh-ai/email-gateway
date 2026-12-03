import { createHash } from 'node:crypto';
import { MetricsService } from '@email-gateway/common';
import { createLogger } from '@email-gateway/logger';
import { qrEvidenceSchema } from '@email-gateway/security-contracts';
import { describe, expect, it } from 'vitest';
import type { PartRead, PartSource } from '../../../parts/part-reader';
import type { UrlAttachmentRow } from '../url-store';
import { blankRaster, gifOf, pngClaiming, webpHeader } from './decoder/images.test-support';
import type { QrDecodeOutcome, QrDecoder } from './decoder/pool';
import type { QrDecodeJobLimits, QrDecodeReply } from './decoder/result';
import { QrMetrics } from './qr-metrics';
import {
  isImageAttachment,
  QrScanAborted,
  QrScanFailure,
  QrScanner,
  type QrScanLimits,
} from './qr-scanner';

const ORG = 7n;
const sha = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');
const logger = createLogger({ service: 'qr-scanner-test', level: 'silent' });

const LIMITS: QrScanLimits = {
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
};

/** A distinct decodable-looking image (a PNG header of `n` px; the fake decoder decides). */
const image = (n: number): Buffer => pngClaiming(40 + n, 40 + n);

const decoded = (...texts: string[]): QrDecodeOutcome => ({
  kind: 'result',
  result: {
    status: 'decoded',
    limit: null,
    imageType: 'png',
    width: 100,
    height: 100,
    frames: 1,
    symbols: texts.map((text) => ({
      symbology: 'qr',
      text,
      length: text.length,
      truncated: false,
      sha256: sha(Buffer.from(text)),
    })),
    symbolsCapped: false,
  },
});
const reply = (over: Partial<QrDecodeReply>): QrDecodeOutcome => ({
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
    ...over,
  },
});

class FakeDecoder implements QrDecoder {
  readonly calls: string[] = [];
  inFlight = 0;
  maxInFlight = 0;
  readyCount = 1;
  rlimitMode = 'none' as const;
  permissionModel = false;
  delayMs = 0;
  constructor(readonly outcomes = new Map<string, QrDecodeOutcome | (() => QrDecodeOutcome)>()) {}
  start(): Promise<void> {
    return Promise.resolve();
  }
  stop(): Promise<void> {
    return Promise.resolve();
  }
  async decode(bytes: Buffer, _limits: QrDecodeJobLimits, signal: AbortSignal) {
    const key = sha(bytes);
    this.calls.push(key);
    this.inFlight += 1;
    this.maxInFlight = Math.max(this.maxInFlight, this.inFlight);
    try {
      if (this.delayMs > 0) {
        const aborted = await new Promise<boolean>((done) => {
          const timer = setTimeout(() => done(false), this.delayMs);
          signal.addEventListener('abort', () => {
            clearTimeout(timer);
            done(true);
          });
        });
        if (aborted) return { kind: 'failure', reason: 'aborted' } as const;
      }
      const outcome = this.outcomes.get(key);
      return typeof outcome === 'function' ? outcome() : (outcome ?? reply({}));
    } finally {
      this.inFlight -= 1;
    }
  }
}

class FakeParts implements PartSource {
  readonly objects = new Map<string, PartRead>();
  readonly reads: string[] = [];
  read(key: string): Promise<PartRead> {
    this.reads.push(key);
    return Promise.resolve(this.objects.get(key) ?? { kind: 'missing' });
  }
}

let partSeq = 0;
function row(
  parts: FakeParts,
  bytes: Buffer,
  over: Partial<UrlAttachmentRow> = {},
): UrlAttachmentRow {
  partSeq += 1;
  const key = `org/7/part/2026/12/03/55/${String(partSeq)}.att`;
  parts.objects.set(key, { kind: 'ok', bytes });
  return {
    partIndex: partSeq,
    filename: null,
    declaredContentType: 'image/png',
    detectedContentType: 'image/png',
    sizeBytes: bytes.length,
    sha256: sha(bytes),
    objectKey: key,
    disposition: 'attachment',
    ...over,
  };
}

function setup(limits: Partial<QrScanLimits> = {}, clock?: () => number) {
  const decoder = new FakeDecoder();
  const parts = new FakeParts();
  const registry = new MetricsService({ service: 'qr-scanner-test' });
  const scanner = new QrScanner({
    decoder,
    parts,
    limits: { ...LIMITS, ...limits },
    metrics: QrMetrics.for(registry),
    logger,
    ...(clock ? { clock } : {}),
  });
  const scan = (
    attachments: UrlAttachmentRow[],
    html: string | null = null,
    signal?: AbortSignal,
  ) =>
    scanner.scan({
      organizationId: ORG,
      messageId: 55n,
      round: 0,
      attachments,
      html,
      signal: signal ?? AbortSignal.timeout(10_000),
    });
  return { decoder, parts, scanner, scan, registry };
}

const dataUri = (bytes: Buffer): string => `data:image/png;base64,${bytes.toString('base64')}`;

describe('image selection (ATP-2 QR5)', () => {
  it('treats detected image types, else declared types when the sniffer did not know', () => {
    const r = (detected: string | null, declared: string | null) =>
      isImageAttachment({ detectedContentType: detected, declaredContentType: declared });
    expect(r('image/png', 'application/pdf')).toBe(true);
    expect(r('application/octet-stream', 'image/heic; name=a')).toBe(true);
    expect(r(null, 'IMAGE/JPEG')).toBe(true);
    expect(r('application/pdf', 'image/png')).toBe(false);
    expect(r('text/html', null)).toBe(false);
  });

  it('orders inline images first, then attachments by part, then HTML data images', async () => {
    const s = setup();
    const a = row(s.parts, image(1), { disposition: 'attachment' });
    const b = row(s.parts, image(2), { disposition: 'inline' });
    const c = row(s.parts, image(3), { disposition: null });
    const d = row(s.parts, image(4), { disposition: 'inline' });
    const pdf = row(s.parts, Buffer.from('%PDF'), {
      declaredContentType: 'application/pdf',
      detectedContentType: 'application/pdf',
    });
    const data = image(5);
    s.decoder.outcomes.set(sha(image(2)), decoded('https://inline.test/'));
    s.decoder.outcomes.set(sha(data), decoded('https://data.test/'));
    s.decoder.outcomes.set(sha(image(1)), decoded('https://attached.test/'));
    const result = await s.scan([a, b, c, d, pdf], `<p><img src="${dataUri(data)}"></p>`);
    expect(s.parts.reads).not.toContain(pdf.objectKey);
    expect(result.findings.map((f) => [f.imageIndex, f.imageOrigin, f.partIndex])).toEqual([
      [0, 'inline_image', b.partIndex],
      [2, 'attachment_image', a.partIndex],
      [4, 'html_data_image', null],
    ]);
    expect(result.parts).toEqual([
      { kind: 'qr', origin: 'body', content: 'https://inline.test/' },
      { kind: 'qr', origin: 'attachment', content: 'https://attached.test/' },
      { kind: 'qr', origin: 'body', content: 'https://data.test/' },
    ]);
    expect(result.evidence).toMatchObject({ images: 5, decoded: 3, noCode: 2, incomplete: 0 });
    expect(result.incomplete).toBe(false);
    expect(qrEvidenceSchema.parse(result.evidence)).toEqual(result.evidence);
  });

  it('dedupes by SHA-256 (attachments and data images), skips tiny and unsupported images', async () => {
    const s = setup();
    const png = image(1);
    const tiny = gifOf(blankRaster(1, 1));
    const a = row(s.parts, png);
    const b = row(s.parts, png);
    const t = row(s.parts, tiny, { detectedContentType: 'image/gif' });
    const w = row(s.parts, webpHeader(), { detectedContentType: 'image/webp' });
    s.decoder.outcomes.set(sha(png), decoded('https://once.test/'));
    const result = await s.scan([a, b, t, w], `<img src="${dataUri(png)}">`);
    expect(s.decoder.calls).toEqual([sha(png)]);
    expect(s.parts.reads).not.toContain(b.objectKey);
    expect(result.evidence).toMatchObject({
      images: 5,
      decoded: 1,
      duplicates: 2,
      tooSmall: 1,
      unsupported: 1,
      symbols: 1,
      incomplete: 0,
      limits: [],
    });
    expect(result.findings).toHaveLength(1);
    expect(result.incomplete).toBe(false);
  });
});

describe('limits (ATP-2 QR4)', () => {
  it('limit.bytes without any read: oversize rows, unstored parts and oversize data URIs', async () => {
    const s = setup({ maxImageBytes: 1_000 });
    const big = row(s.parts, Buffer.alloc(1_001, 1));
    const unstored = row(s.parts, image(1), { objectKey: null });
    const html = `<img src="data:image/png;base64,${Buffer.alloc(2_000, 3).toString('base64')}">`;
    const result = await s.scan([big, unstored], html);
    expect(s.parts.reads).toEqual([]);
    expect(s.decoder.calls).toEqual([]);
    expect(
      result.findings.map((f) => [f.imageOrigin, f.status, f.limitCode, f.imageSha256]),
    ).toEqual([
      ['attachment_image', 'limit', 'limit.bytes', big.sha256],
      ['attachment_image', 'limit', 'limit.bytes', unstored.sha256],
      ['html_data_image', 'limit', 'limit.bytes', null],
    ]);
    // Estimated from the encoded length (the value was never decoded).
    expect(result.findings[2]!.sizeBytes).toBeGreaterThanOrEqual(2_000);
    expect(result.findings[2]!.sizeBytes).toBeLessThanOrEqual(2_002);
    expect(result.evidence).toMatchObject({ incomplete: 3, limits: ['limit.bytes'] });
    expect(result.incomplete).toBe(true);
  });

  it('limit.images: images beyond the count are not read, counted skipped, no rows', async () => {
    const s = setup({ maxImages: 2 });
    const rows = [1, 2, 3, 4].map((n) => row(s.parts, image(n)));
    const result = await s.scan(rows);
    expect(s.parts.reads).toEqual([rows[0]!.objectKey, rows[1]!.objectKey]);
    expect(result.findings).toEqual([]);
    expect(result.evidence).toMatchObject({
      images: 4,
      noCode: 2,
      skipped: 2,
      incomplete: 0,
      limits: ['limit.images'],
    });
    expect(result.incomplete).toBe(true);
  });

  it('limit.message_bytes: an image over the remaining total is not read (row)', async () => {
    const one = image(1);
    const s = setup({ maxTotalBytes: one.length + 10, maxImageBytes: one.length + 10 });
    const rows = [row(s.parts, one), row(s.parts, image(2)), row(s.parts, image(3))];
    const result = await s.scan(rows);
    expect(s.parts.reads).toEqual([rows[0]!.objectKey]);
    expect(result.findings.map((f) => [f.imageIndex, f.limitCode])).toEqual([
      [1, 'limit.message_bytes'],
      [2, 'limit.message_bytes'],
    ]);
    expect(result.evidence.limits).toEqual(['limit.message_bytes']);
  });

  it('limit.message_time: the budget bounds reads and in-flight decodes', async () => {
    let now = 0;
    const s = setup({ messageBudgetMs: 100, concurrency: 1 }, () => now);
    const rows = [row(s.parts, image(1)), row(s.parts, image(2))];
    s.decoder.outcomes.set(sha(image(1)), () => {
      now = 500;
      return reply({});
    });
    const first = await s.scan(rows);
    expect(first.findings.map((f) => [f.imageIndex, f.limitCode])).toEqual([
      [1, 'limit.message_time'],
    ]);
    // A decode still running when the budget expires is aborted: limit.message_time too.
    const real = setup({ messageBudgetMs: 50 });
    real.decoder.delayMs = 2_000;
    const slow = await real.scan([row(real.parts, image(7))]);
    expect(slow.findings.map((f) => f.limitCode)).toEqual(['limit.message_time']);
    expect(slow.incomplete).toBe(true);
  });

  it('runs at most the pool size in flight and keeps the result order', async () => {
    const s = setup({ concurrency: 2 });
    s.decoder.delayMs = 20;
    const rows = [1, 2, 3, 4, 5].map((n) => row(s.parts, image(n)));
    for (const n of [1, 2, 3, 4, 5]) {
      s.decoder.outcomes.set(sha(image(n)), decoded(`https://u${String(n)}.test/`));
    }
    const result = await s.scan(rows);
    expect(s.decoder.maxInFlight).toBe(2);
    expect(result.findings.map((f) => f.imageIndex)).toEqual([0, 1, 2, 3, 4]);
    expect(result.parts.map((p) => p.content)).toEqual(
      [1, 2, 3, 4, 5].map((n) => `https://u${String(n)}.test/`),
    );
  });
});

describe('outcome mapping (ATP-2 QR4)', () => {
  it('maps child limits, pool kills, the wall clock and crashes to definite image results', async () => {
    const s = setup();
    const outcomes: QrDecodeOutcome[] = [
      reply({ status: 'limit', limit: 'limit.pixels', width: 50_000, height: 50_000 }),
      reply({ status: 'limit', limit: 'limit.frames', imageType: 'gif', frames: 101 }),
      { kind: 'limit', code: 'limit.cpu_time' },
      { kind: 'limit', code: 'limit.memory' },
      { kind: 'failure', reason: 'wall' },
      { kind: 'failure', reason: 'crash' },
      reply({ status: 'invalid' }),
      reply({ status: 'too_small', width: 10, height: 10 }),
      reply({ status: 'unsupported', imageType: 'webp', width: null, height: null }),
    ];
    const rows = outcomes.map((outcome, n) => {
      s.decoder.outcomes.set(sha(image(n)), outcome);
      return row(s.parts, image(n));
    });
    const result = await s.scan(rows);
    expect(
      result.findings.map((f) => [f.status, f.limitCode, f.errorCode, f.imageType, f.width]),
    ).toEqual([
      ['limit', 'limit.pixels', null, 'png', 50_000],
      ['limit', 'limit.frames', null, 'gif', 100],
      ['limit', 'limit.cpu_time', null, 'png', 40 + 2],
      ['limit', 'limit.memory', null, 'png', 40 + 3],
      ['limit', 'limit.time', null, 'png', 40 + 4],
      ['error', null, 'decoder_crash', 'png', 40 + 5],
    ]);
    expect(result.findings[1]!.frameCount).toBe(101);
    expect(result.evidence).toMatchObject({
      images: 9,
      incomplete: 6,
      invalid: 1,
      tooSmall: 1,
      unsupported: 1,
      limits: ['limit.cpu_time', 'limit.frames', 'limit.memory', 'limit.pixels', 'limit.time'],
    });
    const text = await s.registry.metrics();
    expect(text).toMatch(/scan_qr_images_total\{[^}]*status="limit"[^}]*\} 5/);
    expect(text).toMatch(/scan_qr_limit_total\{[^}]*limit="limit.pixels"[^}]*\} 1/);
  });

  it('an unavailable pool is a retryable attempt failure; the engine abort is rethrown', async () => {
    const s = setup();
    s.decoder.outcomes.set(sha(image(1)), { kind: 'failure', reason: 'unavailable' });
    await expect(s.scan([row(s.parts, image(1))])).rejects.toEqual(
      new QrScanFailure('qr_decoder_unavailable'),
    );
    const aborted = setup();
    aborted.decoder.delayMs = 5_000;
    const controller = new AbortController();
    const pending = aborted.scan([row(aborted.parts, image(2))], null, controller.signal);
    setTimeout(() => controller.abort(), 20);
    await expect(pending).rejects.toBeInstanceOf(QrScanAborted);
  });

  it('part read failures are attempt failures (missing, integrity, key outside the org)', async () => {
    const s = setup();
    const missing = row(s.parts, image(1));
    s.parts.objects.delete(missing.objectKey!);
    await expect(s.scan([missing])).rejects.toMatchObject({ code: 'part_unavailable' });
    const bad = row(s.parts, image(2));
    s.parts.objects.set(bad.objectKey!, { kind: 'integrity' });
    await expect(s.scan([bad])).rejects.toMatchObject({ code: 'part_integrity' });
    const foreign = row(s.parts, image(3), { objectKey: 'org/8/part/x.att' });
    await expect(s.scan([foreign])).rejects.toMatchObject({ code: 'part_key_mismatch' });
  });
});

describe('payloads (ATP-2 QR6, QR10)', () => {
  it('classifies symbols, never hashes Wi-Fi, never takes a truncated URL', async () => {
    const s = setup();
    const truncated: QrDecodeOutcome = {
      kind: 'result',
      result: {
        status: 'decoded',
        limit: null,
        imageType: 'png',
        width: 100,
        height: 100,
        frames: 1,
        symbols: [
          {
            symbology: 'micro_qr',
            text: 'https://cut.test/abc',
            length: 9_000,
            truncated: true,
            sha256: 'b'.repeat(64),
          },
        ],
        symbolsCapped: false,
      },
    };
    s.decoder.outcomes.set(
      sha(image(1)),
      decoded('WIFI:T:WPA;S:net;P:secret;;', 'Visit https://text.test/x now', 'tel:+15550100'),
    );
    s.decoder.outcomes.set(sha(image(2)), truncated);
    const result = await s.scan([row(s.parts, image(1)), row(s.parts, image(2))]);
    expect(
      result.findings.map((f) => [
        f.imageIndex,
        f.symbolIndex,
        f.payloadKind,
        f.payloadSha256 === null,
        f.urlCandidate,
        f.payloadTruncated,
        f.payloadLength,
        f.symbology,
      ]),
    ).toEqual([
      [0, 0, 'wifi', true, null, false, 27, 'qr'],
      [0, 1, 'text', false, 'https://text.test/x', false, 29, 'qr'],
      [0, 2, 'tel', false, null, false, 13, 'qr'],
      [1, 0, 'url', false, null, true, 9_000, 'micro_qr'],
    ]);
    expect(result.parts).toEqual([
      { kind: 'qr', origin: 'attachment', content: 'https://text.test/x' },
    ]);
    // The truncated payload makes the round incomplete (limit.payload, no row of its own).
    expect(result.evidence).toMatchObject({
      decoded: 2,
      symbols: 4,
      incomplete: 1,
      limits: ['limit.payload'],
    });
    expect(result.incomplete).toBe(true);
    // Metadata only: no payload text in the drafts.
    expect(JSON.stringify(result.findings)).not.toContain('secret');
  });
});

describe('incomplete images and bounded rows (ATP-2 QR4, QR10)', () => {
  it('limit.symbols: more symbols than the cap add a limit row and make the round incomplete', async () => {
    const s = setup({ maxSymbols: 2 });
    const capped = decoded('https://a.test/', 'https://b.test/');
    if (capped.kind === 'result') capped.result.symbolsCapped = true;
    s.decoder.outcomes.set(sha(image(1)), capped);
    const result = await s.scan([row(s.parts, image(1))]);
    expect(result.findings.map((f) => [f.symbolIndex, f.status, f.limitCode])).toEqual([
      [0, 'decoded', null],
      [1, 'decoded', null],
      [2, 'limit', 'limit.symbols'],
    ]);
    expect(result.parts).toHaveLength(2);
    expect(result.evidence).toMatchObject({
      decoded: 1,
      symbols: 2,
      incomplete: 1,
      limits: ['limit.symbols'],
    });
    expect(result.incomplete).toBe(true);
    expect(qrEvidenceSchema.parse(result.evidence)).toEqual(result.evidence);
    const text = await s.registry.metrics();
    expect(text).toMatch(/scan_qr_limit_total\{[^}]*limit="limit.symbols"[^}]*\} 1/);
  });

  it('bounds the limit rows recorded before any read (then skipped, limit.images)', async () => {
    const one = image(1);
    const s = setup({
      maxImages: 3,
      maxTotalBytes: one.length + 10,
      maxImageBytes: one.length + 10,
    });
    // One image fills the total; every further distinct image would be a limit.message_bytes row.
    const rows = [one, ...Array.from({ length: 50 }, (_, n) => image(n + 2))].map((b) =>
      row(s.parts, b),
    );
    const html = Array.from(
      { length: 40 },
      (_, n) => `<img src="data:image/png;base64,${Buffer.alloc(3_000, n).toString('base64')}">`,
    ).join('');
    const result = await s.scan(rows, html);
    expect(s.parts.reads).toEqual([rows[0]!.objectKey]);
    expect(result.findings.map((f) => f.limitCode)).toEqual([
      'limit.message_bytes',
      'limit.message_bytes',
      'limit.message_bytes',
    ]);
    expect(result.evidence).toMatchObject({
      images: 91,
      noCode: 1,
      incomplete: 3,
      skipped: 87,
      limits: ['limit.images', 'limit.message_bytes'],
    });
    expect(result.incomplete).toBe(true);
  });

  it('bounds the HTML data images collected per message (limit.images beyond)', async () => {
    const s = setup({ maxImages: 1 });
    const html = Array.from({ length: 300 }, (_, n) => `<img src="${dataUri(image(n))}">`).join('');
    const result = await s.scan([], html);
    // max(256, 1 × 16) data images are collected; the rest are not even candidates.
    expect(result.evidence.images).toBe(256);
    expect(result.evidence.limits).toContain('limit.images');
    expect(result.findings.length).toBeLessThanOrEqual(2);
    expect(result.incomplete).toBe(true);
  });
});
