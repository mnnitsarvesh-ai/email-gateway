import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  acTL,
  blankRaster,
  bmpOf,
  gifOf,
  jpegOf,
  jpegWithComments,
  jpegWithJunkByte,
  pngClaiming,
  qrPng,
  qrRaster,
  sideBySide,
  webpHeader,
} from './images.test-support';
import { decodeJob } from './job';
import { parseQrDecodeReply, isQrDecodeJobLimits, type QrDecodeJobLimits } from './result';

const LIMITS: QrDecodeJobLimits = {
  maxPixels: 36_000_000,
  maxFrames: 100,
  minDimension: 21,
  maxSymbols: 8,
  maxPayloadChars: 4_096,
};
const URL = 'http://phish-login.test/login?run=unit';

/**
 * The decode job in process (the decoder child runs exactly this): zxing-wasm from the local
 * package file only — `fetch` is stubbed to throw, so a network load of the WASM would fail.
 */
describe('decodeJob (ATP-2 QR2, QR4)', () => {
  const fetchSpy = vi.fn(() => {
    throw new Error('network access in the QR decoder');
  });
  beforeAll(() => {
    vi.stubGlobal('fetch', fetchSpy);
  });
  afterAll(() => {
    vi.unstubAllGlobals();
  });

  it('decodes PNG, JPEG, GIF (first frame) and BMP QR images without any fetch', async () => {
    const raster = qrRaster(URL, 4);
    for (const [name, bytes] of [
      ['png', await qrPng(URL, 4)],
      ['jpeg', jpegOf(raster)],
      ['gif', gifOf(raster, 3)],
      ['bmp', bmpOf(raster)],
    ] as const) {
      const reply = await decodeJob(bytes, LIMITS);
      expect(reply.status, name).toBe('decoded');
      expect(reply.imageType).toBe(name);
      expect(reply.symbols).toHaveLength(1);
      expect(reply.symbols[0]).toMatchObject({
        symbology: 'qr',
        text: URL,
        length: URL.length,
        truncated: false,
      });
      expect(parseQrDecodeReply(reply, LIMITS), name).toEqual(reply);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('bounds the payload text (truncated flag, whole length and hash)', async () => {
    const reply = await decodeJob(await qrPng(URL, 4), { ...LIMITS, maxPayloadChars: 10 });
    expect(reply.symbols[0]).toMatchObject({
      text: URL.slice(0, 10),
      length: URL.length,
      truncated: true,
    });
    expect(reply.symbols[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('decodes JPEGs whose header the probe walk would once refuse (QR4: never stricter than the loader)', async () => {
    const jpeg = jpegOf(qrRaster(URL, 4));
    for (const bytes of [jpegWithComments(jpeg, 4_097), jpegWithJunkByte(jpeg, 0x42)]) {
      const reply = await decodeJob(bytes, LIMITS);
      expect(reply).toMatchObject({ status: 'decoded', imageType: 'jpeg', symbolsCapped: false });
      expect(reply.symbols[0]?.text).toBe(URL);
    }
    // A decodable type whose header has no dimensions goes to the loader, which decides.
    const headerless = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]), Buffer.alloc(64, 0x11)]);
    expect(await decodeJob(headerless, LIMITS)).toMatchObject({
      status: 'invalid',
      imageType: 'jpeg',
      width: null,
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('flags more symbols than maxSymbols (symbolsCapped, the first maxSymbols kept)', async () => {
    const texts = ['http://one.test/a', 'http://two.test/b', 'http://three.test/c'];
    const bytes = bmpOf(sideBySide(texts.map((t) => qrRaster(t, 4))));
    const all = await decodeJob(bytes, LIMITS);
    expect(all.symbols.map((s) => s.text).sort()).toEqual([...texts].sort());
    expect(all.symbolsCapped).toBe(false);
    const capped = await decodeJob(bytes, { ...LIMITS, maxSymbols: 2 });
    expect(capped).toMatchObject({ status: 'decoded', symbolsCapped: true });
    expect(capped.symbols).toHaveLength(2);
    expect(parseQrDecodeReply(capped, { ...LIMITS, maxSymbols: 2 })).toEqual(capped);
    const exact = await decodeJob(bytes, { ...LIMITS, maxSymbols: 3 });
    expect(exact).toMatchObject({ status: 'decoded', symbolsCapped: false });
  });

  it('reports header limits, tiny, unsupported, invalid and no-code images without decoding', async () => {
    expect(await decodeJob(pngClaiming(50_000, 50_000), LIMITS)).toMatchObject({
      status: 'limit',
      limit: 'limit.pixels',
      width: 50_000,
      height: 50_000,
      symbols: [],
    });
    expect(await decodeJob(gifOf(blankRaster(64, 64), 149), LIMITS)).toMatchObject({
      status: 'limit',
      limit: 'limit.frames',
      frames: 101,
    });
    expect(await decodeJob(pngClaiming(64, 64, [acTL(500)]), LIMITS)).toMatchObject({
      status: 'limit',
      limit: 'limit.frames',
    });
    expect(await decodeJob(gifOf(blankRaster(1, 1)), LIMITS)).toMatchObject({
      status: 'too_small',
    });
    expect(await decodeJob(bmpOf(blankRaster(30, 10)), LIMITS)).toMatchObject({
      status: 'no_code',
    });
    expect(await decodeJob(webpHeader(), LIMITS)).toMatchObject({
      status: 'unsupported',
      imageType: 'webp',
    });
    expect(await decodeJob(Buffer.from('not an image'), LIMITS)).toMatchObject({
      status: 'unsupported',
      imageType: 'unknown',
    });
    // A PNG header with garbage behind it: the in-WASM loader refuses it.
    const corrupt = Buffer.concat([(await qrPng(URL)).subarray(0, 33), Buffer.alloc(64, 7)]);
    expect(await decodeJob(corrupt, LIMITS)).toMatchObject({ status: 'invalid', imageType: 'png' });
    expect(await decodeJob(pngClaiming(0, 10), LIMITS)).toMatchObject({ status: 'invalid' });
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe('job limits and reply validation (ATP-2 QR3)', () => {
  const reply = {
    status: 'decoded',
    limit: null,
    imageType: 'png',
    width: 100,
    height: 100,
    frames: 1,
    symbols: [{ symbology: 'qr', text: 'x', length: 1, truncated: false, sha256: 'a'.repeat(64) }],
    symbolsCapped: false,
  };

  it('validates the job limits', () => {
    expect(isQrDecodeJobLimits(LIMITS)).toBe(true);
    expect(isQrDecodeJobLimits({ ...LIMITS, maxSymbols: 0 })).toBe(false);
    expect(isQrDecodeJobLimits({ ...LIMITS, maxPixels: 1.5 })).toBe(false);
    expect(isQrDecodeJobLimits(null)).toBe(false);
  });

  it('accepts only bounded, consistent replies', () => {
    expect(parseQrDecodeReply(reply, LIMITS)).toEqual(reply);
    const bad: Array<Record<string, unknown>> = [
      { ...reply, extra: 1 },
      { ...reply, status: 'weird' },
      { ...reply, status: 'no_code' },
      { ...reply, status: 'limit', limit: null, symbols: [] },
      { ...reply, status: 'no_code', limit: 'limit.pixels', symbols: [] },
      { ...reply, status: 'limit', limit: 'limit.bytes', symbols: [] },
      { ...reply, width: -1 },
      { ...reply, imageType: 'avif' },
      { ...reply, symbols: [{ ...reply.symbols[0], symbology: 'aztec' }] },
      { ...reply, symbols: [{ ...reply.symbols[0], sha256: 'xyz' }] },
      { ...reply, symbols: [{ ...reply.symbols[0], text: 'y'.repeat(11) }] },
      { ...reply, symbols: [{ ...reply.symbols[0], length: 5 }] },
      { ...reply, symbols: [{ ...reply.symbols[0], payload: 'x' }] },
      { ...reply, symbols: Array(9).fill(reply.symbols[0]) },
      { ...reply, symbolsCapped: true },
      { ...reply, symbolsCapped: undefined },
      { ...reply, status: 'no_code', symbols: [], symbolsCapped: true },
    ];
    for (const value of bad) {
      expect(
        parseQrDecodeReply(value, { maxSymbols: 8, maxPayloadChars: 10 }),
        JSON.stringify(value),
      ).toBeUndefined();
    }
    expect(parseQrDecodeReply(null, LIMITS)).toBeUndefined();
  });
});
