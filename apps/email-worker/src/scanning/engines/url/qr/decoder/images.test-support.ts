import { crc32, deflateSync } from 'node:zlib';
import { encode as encodeJpeg } from 'jpeg-js';
import QRCode from 'qrcode';

/**
 * Synthetic QR images for tests (step ATP-2 §7), generated at test time: PNG through `qrcode`,
 * JPEG through `jpeg-js`, and small BMP / GIF / PNG encoders written here (no fixture files).
 * A raster is a greyscale matrix (0 black, 255 white).
 */

export interface Raster {
  width: number;
  height: number;
  /** Row-major greyscale, one byte per pixel. */
  pixels: Uint8Array;
}

/** The QR module matrix of `text`, `scale` pixels per module, with a 4-module quiet zone. */
export function qrRaster(text: string, scale = 4, margin = 4): Raster {
  const { modules } = QRCode.create(text, { errorCorrectionLevel: 'M' });
  const size = modules.size;
  const width = (size + 2 * margin) * scale;
  const pixels = new Uint8Array(width * width).fill(255);
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      if (!modules.get(y, x)) continue;
      for (let dy = 0; dy < scale; dy += 1) {
        const row = (y + margin) * scale + dy;
        pixels.fill(0, row * width + (x + margin) * scale, row * width + (x + margin + 1) * scale);
      }
    }
  }
  return { width, height: width, pixels };
}

/** A blank (white) raster. */
export const blankRaster = (width: number, height: number): Raster => ({
  width,
  height,
  pixels: new Uint8Array(width * height).fill(255),
});

/** A PNG of a QR code (the `qrcode` writer). */
export const qrPng = (text: string, scale = 4): Promise<Buffer> =>
  QRCode.toBuffer(text, { type: 'png', scale, margin: 4, errorCorrectionLevel: 'M' });

/** A baseline JPEG of the raster (`jpeg-js`, quality 95). */
export function jpegOf(raster: Raster): Buffer {
  const rgba = Buffer.alloc(raster.width * raster.height * 4);
  for (let i = 0; i < raster.pixels.length; i += 1) {
    const v = raster.pixels[i]!;
    rgba[i * 4] = v;
    rgba[i * 4 + 1] = v;
    rgba[i * 4 + 2] = v;
    rgba[i * 4 + 3] = 255;
  }
  return encodeJpeg({ data: rgba, width: raster.width, height: raster.height }, 95).data;
}

/** A 24-bit BI_RGB BMP (BITMAPINFOHEADER, bottom-up rows padded to 4 bytes). */
export function bmpOf(raster: Raster): Buffer {
  const rowBytes = Math.ceil((raster.width * 3) / 4) * 4;
  const dataSize = rowBytes * raster.height;
  const out = Buffer.alloc(54 + dataSize);
  out.write('BM', 0, 'latin1');
  out.writeUInt32LE(54 + dataSize, 2);
  out.writeUInt32LE(54, 10);
  out.writeUInt32LE(40, 14);
  out.writeInt32LE(raster.width, 18);
  out.writeInt32LE(raster.height, 22);
  out.writeUInt16LE(1, 26);
  out.writeUInt16LE(24, 28);
  out.writeUInt32LE(0, 30);
  out.writeUInt32LE(dataSize, 34);
  out.writeInt32LE(2835, 38);
  out.writeInt32LE(2835, 42);
  for (let y = 0; y < raster.height; y += 1) {
    const row = 54 + (raster.height - 1 - y) * rowBytes;
    for (let x = 0; x < raster.width; x += 1) {
      const v = raster.pixels[y * raster.width + x]!;
      out[row + x * 3] = v;
      out[row + x * 3 + 1] = v;
      out[row + x * 3 + 2] = v;
    }
  }
  return out;
}

/** GIF LZW (variable code size, clear at 4096), as GIF readers expect it. */
function lzw(minCodeSize: number, indices: Uint8Array): Buffer {
  const clear = 1 << minCodeSize;
  const eoi = clear + 1;
  let codeSize = minCodeSize + 1;
  let next = eoi + 1;
  let table = new Map<number, number>();
  const bytes: number[] = [];
  let acc = 0;
  let bits = 0;
  const emit = (code: number): void => {
    acc |= code << bits;
    bits += codeSize;
    while (bits >= 8) {
      bytes.push(acc & 0xff);
      acc >>>= 8;
      bits -= 8;
    }
  };
  emit(clear);
  let current = indices[0] ?? 0;
  for (let i = 1; i < indices.length; i += 1) {
    const k = indices[i]!;
    const key = (current << 8) | k;
    const found = table.get(key);
    if (found !== undefined) {
      current = found;
      continue;
    }
    emit(current);
    if (next === 4096) {
      emit(clear);
      next = eoi + 1;
      codeSize = minCodeSize + 1;
      table = new Map();
    } else {
      if (next >= 1 << codeSize) codeSize += 1;
      table.set(key, next);
      next += 1;
    }
    current = k;
  }
  emit(current);
  emit(eoi);
  if (bits > 0) bytes.push(acc & 0xff);
  return Buffer.from(bytes);
}

const subBlocks = (data: Buffer): Buffer => {
  const parts: Buffer[] = [];
  for (let i = 0; i < data.length; i += 255) {
    const chunk = data.subarray(i, i + 255);
    parts.push(Buffer.from([chunk.length]), chunk);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
};

function imageBlock(raster: Raster): Buffer {
  const descriptor = Buffer.alloc(10);
  descriptor[0] = 0x2c;
  descriptor.writeUInt16LE(0, 1);
  descriptor.writeUInt16LE(0, 3);
  descriptor.writeUInt16LE(raster.width, 5);
  descriptor.writeUInt16LE(raster.height, 7);
  descriptor[9] = 0;
  const indices = new Uint8Array(raster.pixels.length);
  for (let i = 0; i < indices.length; i += 1) indices[i] = raster.pixels[i]! < 128 ? 0 : 1;
  return Buffer.concat([descriptor, Buffer.from([2]), subBlocks(lzw(2, indices))]);
}

/**
 * A GIF89a with a two-colour global table (black, white): the first frame is `first`, then
 * `extraFrames` 1×1 white frames (an animation with many frames).
 */
export function gifOf(first: Raster, extraFrames = 0): Buffer {
  const header = Buffer.alloc(13);
  header.write('GIF89a', 0, 'latin1');
  header.writeUInt16LE(first.width, 6);
  header.writeUInt16LE(first.height, 8);
  header[10] = 0x80; // global colour table, 2 entries
  header[11] = 1;
  header[12] = 0;
  const palette = Buffer.from([0, 0, 0, 255, 255, 255]);
  const frames = [imageBlock(first)];
  for (let i = 0; i < extraFrames; i += 1) frames.push(imageBlock(blankRaster(1, 1)));
  return Buffer.concat([header, palette, ...frames, Buffer.from([0x3b])]);
}

const chunk = (type: string, data: Buffer): Buffer => {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, crc]);
};

/**
 * A greyscale PNG whose IHDR claims `width` × `height` (valid CRCs) with a tiny IDAT: the probe
 * reads the claim; a decoder would try to allocate it.
 */
export function pngClaiming(width: number, height: number, extra: Buffer[] = []): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 0; // greyscale
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    ...extra,
    chunk('IDAT', deflateSync(Buffer.alloc(2))),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

/** An APNG animation-control chunk (`acTL`) declaring `frames` frames. */
export function acTL(frames: number): Buffer {
  const data = Buffer.alloc(8);
  data.writeUInt32BE(frames, 0);
  return chunk('acTL', data);
}

/** A WebP-looking RIFF header (unsupported). */
export const webpHeader = (): Buffer =>
  Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WEBPVP8 '), Buffer.alloc(16)]);

/**
 * A JPEG with `count` empty COM segments (FF FE 00 02) after SOI, before every other segment:
 * renderable by every decoder, beyond any segment-count cap of a header walk.
 */
export function jpegWithComments(jpeg: Buffer, count: number): Buffer {
  const comments = Buffer.alloc(4 * count);
  for (let i = 0; i < count; i += 1) comments.set([0xff, 0xfe, 0x00, 0x02], i * 4);
  return Buffer.concat([jpeg.subarray(0, 2), comments, jpeg.subarray(2)]);
}

/** A JPEG with one extraneous non-0xFF byte after its first (APPn) segment. */
export function jpegWithJunkByte(jpeg: Buffer, junk = 0x00): Buffer {
  const end = 4 + jpeg.readUInt16BE(4);
  return Buffer.concat([jpeg.subarray(0, end), Buffer.from([junk]), jpeg.subarray(end)]);
}

/** The rasters side by side (equal heights assumed; the shorter ones padded white). */
export function sideBySide(rasters: readonly Raster[]): Raster {
  const width = rasters.reduce((sum, r) => sum + r.width, 0);
  const height = Math.max(...rasters.map((r) => r.height));
  const pixels = new Uint8Array(width * height).fill(255);
  let left = 0;
  for (const r of rasters) {
    for (let y = 0; y < r.height; y += 1) {
      pixels.set(r.pixels.subarray(y * r.width, (y + 1) * r.width), y * width + left);
    }
    left += r.width;
  }
  return { width, height, pixels };
}
