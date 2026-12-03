import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  blankRaster,
  gifOf,
  pngClaiming,
  qrPng,
} from '../src/scanning/engines/url/qr/decoder/images.test-support';
import { ScanFixtures, type ScanMessage } from './support/scan';
import {
  requireUrlTest,
  testCaFile,
  UrlFixtures,
  UrlPipeline,
  type UrlState,
} from './support/urls';

/**
 * QR-code phishing protection against the real stack (step ATP-2 §7 WP1): messages parsed by the
 * real MIME stage (image parts in MinIO), the url engine with a real QR decoder pool (zxing-wasm
 * children, rlimits best_effort on a development host), url-test and dns-sink for the fetches,
 * the ATP-1 feed support for the platform indicator. QR images are generated at test time;
 * fetched URLs carry `?run=<suffix>` so the shared chain cache of earlier runs never answers.
 */

const fx = new ScanFixtures();
const ufx = new UrlFixtures(fx);
let ca: ReturnType<typeof testCaFile>;
let pipeline: UrlPipeline;
const run = (): string => `run=${fx.suffix}`;

beforeAll(async () => {
  ca = testCaFile();
  await requireUrlTest();
  pipeline = UrlPipeline.start(fx, ca.path, {
    overrides: {
      QR_DECODE_ENABLED: 'true',
      QR_DECODER_POOL_SIZE: '1',
      QR_DECODER_RLIMITS: 'best_effort',
    },
  });
  await pipeline.engine.start();
});

afterAll(async () => {
  await pipeline?.engine.stop();
  await pipeline?.close();
  await ufx.cleanup();
  await fx.cleanup();
  ca?.cleanup();
});

const base64Lines = (bytes: Buffer): string =>
  (bytes.toString('base64').match(/.{1,76}/g) ?? []).join('\r\n');

interface ImagePart {
  bytes: Buffer;
  type: string;
  disposition: 'inline' | 'attachment';
  cid?: string;
}

/** An EML with an HTML body and image parts (inline parts under multipart/related). */
function emlWithImages(html: string, images: ImagePart[]): string {
  const part = (image: ImagePart, index: number): string[] => [
    `Content-Type: ${image.type}; name="image${String(index)}"`,
    'Content-Transfer-Encoding: base64',
    ...(image.cid ? [`Content-ID: <${image.cid}>`] : []),
    `Content-Disposition: ${image.disposition}; filename="image${String(index)}"`,
    '',
    base64Lines(image.bytes),
  ];
  const inline = images.filter((i) => i.disposition === 'inline');
  const attached = images.filter((i) => i.disposition === 'attachment');
  const related = [
    'Content-Type: multipart/related; boundary="rel"',
    '',
    '--rel',
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    html,
    ...inline.flatMap((image, i) => ['--rel', ...part(image, i)]),
    '--rel--',
  ];
  return [
    'From: Alice <alice@clean.scan.test>',
    'To: bob@customer.scan.test',
    'Subject: qr integration',
    `Message-ID: <it-qr-${randomUUID()}@clean.scan.test>`,
    'Date: Thu, 03 Dec 2026 10:00:00 +0000',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="mix"',
    '',
    '--mix',
    ...related,
    ...attached.flatMap((image, i) => ['--mix', ...part(image, inline.length + i)]),
    '--mix--',
    '',
  ].join('\r\n');
}

async function scan(
  label: string,
  html: string,
  images: ImagePart[],
  fetched: string[] = [],
): Promise<{ message: ScanMessage; state: UrlState; event: ReturnType<typeof fx.parsed> }> {
  ufx.track(...fetched);
  const org = await fx.organization(label);
  const message = await ufx.message(org, emlWithImages(html, images));
  const event = fx.parsed(message);
  expect(await pipeline.deliver(event)).toBe('handled');
  return { message, state: await ufx.state(message), event };
}

const evidenceOf = (state: UrlState): Record<string, unknown> =>
  ((state.finals[0]?.evidence ?? {}) as { qr?: Record<string, unknown> }).qr ?? {};
const codesOf = (state: UrlState): string[] => (state.finals[0]?.reasonCodes ?? []) as string[];
const urlRow = (state: UrlState, url: string) => {
  const row = state.messageUrls.find((u) => u.url === url);
  if (!row) throw new Error(`URL not stored: ${url}`);
  const result = state.results.find((r) => r.urlSeq === row.urlSeq);
  if (!result) throw new Error(`no result for seq ${String(row.urlSeq)}`);
  return { row, result, reasonCodes: result.reasonCodes as string[] };
};

describe('QR codes in image parts (ATP-2 QR1, QR5, QR7)', () => {
  it('an inline cid QR to a credential-form page: source qr, fetched, finding row, qr.url_threat', async () => {
    const target = `http://phish-login.test/verify?${run()}`;
    const { state } = await scan(
      'qr-inline',
      '<html><body><p>Scan to keep your account</p><img src="cid:qr1@it"></body></html>',
      [{ bytes: await qrPng(target, 4), type: 'image/png', disposition: 'inline', cid: 'qr1@it' }],
      [target],
    );
    const { row, result, reasonCodes } = urlRow(state, target);
    expect(row.sources).toEqual({ qr: 1 });
    expect(row.flags).toEqual(['url.from_qr']);
    expect(row.extractorVersion).toBe('url-extract/2');
    expect(result).toMatchObject({ verdict: 'suspicious', fetchStatus: 'completed' });
    expect(reasonCodes).toEqual(expect.arrayContaining(['url.credential_form', 'url.from_qr']));
    expect(state.qr).toHaveLength(1);
    expect(state.qr[0]).toMatchObject({
      imageIndex: 0,
      symbolIndex: 0,
      imageOrigin: 'inline_image',
      imageType: 'png',
      status: 'decoded',
      symbology: 'qr',
      payloadKind: 'url',
      payloadLength: target.length,
      payloadTruncated: false,
      urlSeq: row.urlSeq,
      decoderVersion: 'qr-decode/1;zxing-wasm=3.1.7',
    });
    expect(state.qr[0]!.imageSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(state.qr[0]!.payloadSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(evidenceOf(state)).toEqual({
      v: 1,
      enabled: true,
      images: 1,
      decoded: 1,
      noCode: 0,
      tooSmall: 0,
      unsupported: 0,
      invalid: 0,
      incomplete: 0,
      duplicates: 0,
      skipped: 0,
      symbols: 1,
      limits: [],
    });
    expect(state.finals[0]).toMatchObject({ outcome: 'suspicious' });
    expect(codesOf(state)).toEqual(expect.arrayContaining(['qr.url_threat']));
    // QR URLs are never rewritten (not in the body text).
    expect(result.rewritten).toBe(false);
    expect(await pipeline.text()).toMatch(
      /scan_qr_images_total\{[^}]*status="decoded"[^}]*\} [1-9]/,
    );
  });

  it('an attachment-disposition QR to a redirect chain: fetched chain recorded, url.in_attachment', async () => {
    const target = `http://redirect-chain.test/hop/1/clean?${run()}`;
    const { state } = await scan(
      'qr-attachment',
      '<html><body><p>See the attached code</p></body></html>',
      [{ bytes: await qrPng(target, 4), type: 'image/png', disposition: 'attachment' }],
      [target],
    );
    const { row, result } = urlRow(state, target);
    expect(row.sources).toEqual({ qr: 1 });
    expect(row.flags).toEqual(['url.from_qr', 'url.in_attachment']);
    expect(result).toMatchObject({
      fetchStatus: 'completed',
      hopCount: 2,
      finalUrl: 'http://clean-site.test/landing',
    });
    expect(state.qr[0]).toMatchObject({ imageOrigin: 'attachment_image', urlSeq: row.urlSeq });
    expect(state.qr[0]!.partIndex).not.toBeNull();
    expect(codesOf(state)).not.toContain('qr.url_threat');
  });

  it('a data: QR in the HTML body to a feed-listed host: url.feed_malicious and qr.url_threat', async () => {
    const host = `qr-${fx.suffix}.evil-site.test`;
    const target = `http://${host}/pay?${run()}`;
    const id = await ufx.indicator('domain', host, 'high', 'phishing');
    try {
      const png = await qrPng(target, 4);
      const { state } = await scan(
        'qr-data',
        `<html><body><img alt="pay" src="data:image/png;base64,${png.toString('base64')}"></body></html>`,
        [],
        [target],
      );
      const { reasonCodes, result } = urlRow(state, target);
      expect(result.verdict).toBe('malicious');
      expect(reasonCodes).toEqual(expect.arrayContaining(['url.feed_malicious', 'url.from_qr']));
      expect(state.qr[0]).toMatchObject({
        imageOrigin: 'html_data_image',
        partIndex: null,
        status: 'decoded',
      });
      expect(state.finals[0]).toMatchObject({ outcome: 'malicious' });
      expect(codesOf(state)).toEqual(
        expect.arrayContaining(['url.feed_malicious', 'qr.url_threat']),
      );
    } finally {
      await ufx.removeIndicator(id);
    }
  });
});

describe('limits and idempotency (ATP-2 QR4, QR8, QR10)', () => {
  let limited: Awaited<ReturnType<typeof scan>>;

  it('a huge-dimension PNG and a 150-frame GIF: limit rows, qr.decode_incomplete, outcome unknown', async () => {
    limited = await scan('qr-limits', '<html><body><p>no links here</p></body></html>', [
      { bytes: pngClaiming(50_000, 50_000), type: 'image/png', disposition: 'inline', cid: 'a@it' },
      { bytes: gifOf(blankRaster(64, 64), 149), type: 'image/gif', disposition: 'attachment' },
    ]);
    const { state } = limited;
    expect(state.messageUrls).toEqual([]);
    expect(state.qr.map((r) => [r.imageIndex, r.symbolIndex, r.status, r.limitCode])).toEqual([
      [0, 0, 'limit', 'limit.pixels'],
      [1, 0, 'limit', 'limit.frames'],
    ]);
    expect(state.qr[0]).toMatchObject({ width: 50_000, height: 50_000, symbology: null });
    expect(state.qr[1]).toMatchObject({ imageType: 'gif', frameCount: 101 });
    expect(state.finals[0]).toMatchObject({ outcome: 'unknown' });
    expect(codesOf(state)).toEqual(['qr.decode_incomplete']);
    expect(evidenceOf(state)).toMatchObject({
      images: 2,
      incomplete: 2,
      limits: ['limit.frames', 'limit.pixels'],
    });
  });

  it('a redelivery of the same parsed event writes no duplicate qr_code_findings rows', async () => {
    const { message, event } = limited;
    const before = await ufx.prisma.qrCodeFinding.count({
      where: { messageId: message.messageId, receivedAt: message.receivedAt },
    });
    expect(before).toBe(2);
    // The same envelope again (a broker redelivery), then a second trigger of the same round.
    expect(await pipeline.deliver(event)).not.toBe('handled');
    await pipeline.deliver(fx.parsed(message));
    const after = await ufx.state(message);
    expect(after.qr).toHaveLength(2);
    expect(after.finals).toHaveLength(1);
  });

  it('a message with only a tiny tracking pixel: no rows, url.none skipped', async () => {
    const { state } = await scan('qr-pixel', '<html><body><p>hello</p></body></html>', [
      { bytes: gifOf(blankRaster(1, 1)), type: 'image/gif', disposition: 'inline', cid: 'p@it' },
    ]);
    expect(state.qr).toEqual([]);
    expect(state.finals[0]).toMatchObject({ outcome: 'skipped' });
    expect(codesOf(state)).toEqual(['url.none']);
    expect(evidenceOf(state)).toMatchObject({ images: 1, tooSmall: 1, incomplete: 0 });
  });
});
