import { describe, expect, it } from 'vitest';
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
  webpHeader,
} from './images.test-support';
import { probeImage } from './probe';

const probe = (bytes: Uint8Array, maxFrames = 100) => probeImage(bytes, { maxFrames });

describe('probeImage (ATP-2 QR4)', () => {
  it('reads PNG IHDR dimensions and the APNG frame count', async () => {
    const png = await qrPng('http://a.test/', 4);
    const p = probe(png);
    expect(p.type).toBe('png');
    expect(p.width).toBe(p.height);
    expect(p.width).toBeGreaterThan(21);
    expect(p.frames).toBe(1);
    expect(probe(pngClaiming(50_000, 50_000))).toEqual({
      type: 'png',
      width: 50_000,
      height: 50_000,
      frames: 1,
    });
    expect(probe(pngClaiming(4_294_967_295, 3)).width).toBe(4_294_967_295);
    expect(probe(pngClaiming(64, 64, [acTL(500)])).frames).toBe(500);
  });

  it('reads JPEG SOF dimensions (skipping APPn and DHT segments)', () => {
    const jpeg = jpegOf(blankRaster(120, 80));
    expect(probe(jpeg)).toEqual({ type: 'jpeg', width: 120, height: 80, frames: 1 });
  });

  it('walks JPEG segments like the loader: no segment cap, junk bytes skipped', () => {
    const jpeg = jpegOf(blankRaster(120, 80));
    const dims = { type: 'jpeg', width: 120, height: 80, frames: 1 };
    // 4 097 empty COM segments (~16 KB) before SOF0.
    expect(probe(jpegWithComments(jpeg, 4_097))).toEqual(dims);
    // One extraneous byte after APP0 (also a 0x00 that would look like a stuffed byte).
    expect(probe(jpegWithJunkByte(jpeg, 0x42))).toEqual(dims);
    expect(probe(jpegWithJunkByte(jpeg, 0x00))).toEqual(dims);
    // Junk only (no marker at all) ends at the input length without dimensions.
    const junk = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]), Buffer.alloc(10_000, 0x11)]);
    expect(probe(junk)).toEqual({ type: 'jpeg', width: null, height: null, frames: null });
  });

  it('reads the GIF logical screen and counts frames up to max + 1', () => {
    expect(probe(gifOf(qrRaster('x', 2)))).toMatchObject({ type: 'gif', frames: 1 });
    const many = gifOf(blankRaster(64, 64), 149);
    expect(probe(many, 1_000)).toEqual({ type: 'gif', width: 64, height: 64, frames: 150 });
    expect(probe(many, 100).frames).toBe(101);
  });

  it('reads BMP BITMAPINFOHEADER dimensions (absolute height for top-down rows)', () => {
    expect(probe(bmpOf(blankRaster(33, 22)))).toEqual({
      type: 'bmp',
      width: 33,
      height: 22,
      frames: 1,
    });
    const topDown = bmpOf(blankRaster(10, 30));
    topDown.writeInt32LE(-30, 22);
    expect(probe(topDown).height).toBe(30);
  });

  it('detects WebP, TIFF, SVG and HEIC as types without dimensions', () => {
    expect(probe(webpHeader()).type).toBe('webp');
    expect(probe(Buffer.from([0x49, 0x49, 0x2a, 0x00, 8, 0, 0, 0])).type).toBe('tiff');
    expect(probe(Buffer.from([0x4d, 0x4d, 0x00, 0x2a, 0, 0, 0, 8])).type).toBe('tiff');
    expect(probe(Buffer.from('<?xml version="1.0"?><svg xmlns="x"></svg>')).type).toBe('svg');
    expect(probe(Buffer.from('  <svg width="10"></svg>')).type).toBe('svg');
    const heic = Buffer.concat([
      Buffer.from([0, 0, 0, 24]),
      Buffer.from('ftypheic'),
      Buffer.alloc(12),
    ]);
    expect(probe(heic)).toEqual({ type: 'heic', width: null, height: null, frames: null });
    expect(probe(Buffer.from('plain text')).type).toBe('unknown');
    expect(probe(Buffer.alloc(0)).type).toBe('unknown');
  });

  it('never throws on truncated input', async () => {
    const inputs = [
      await qrPng('http://a.test/'),
      jpegOf(blankRaster(40, 40)),
      gifOf(blankRaster(30, 30), 3),
      bmpOf(blankRaster(30, 30)),
      pngClaiming(100, 100, [acTL(5)]),
    ];
    for (const input of inputs) {
      for (let n = 0; n <= Math.min(input.length, 200); n += 1) {
        expect(() => probe(input.subarray(0, n))).not.toThrow();
      }
    }
    // A truncated PNG before IHDR has no dimensions; a JPEG cut before SOF neither.
    expect(probe((await qrPng('x')).subarray(0, 12))).toMatchObject({ type: 'png', width: null });
    expect(probe(jpegOf(blankRaster(40, 40)).subarray(0, 20))).toMatchObject({ width: null });
  });
});
