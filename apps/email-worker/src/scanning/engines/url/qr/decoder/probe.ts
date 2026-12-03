/**
 * Image header probe of the QR decoder (step ATP-2 QR4): the type, the dimensions and the frame
 * count read from the header before any pixel is decoded, so that a hostile header (huge
 * dimensions, thousands of frames) is refused as a limit without decoding. Pure, bounded by the
 * input length and the frame bound; never throws on truncated or garbage input.
 */

export const PROBED_IMAGE_TYPES = [
  'png',
  'jpeg',
  'gif',
  'bmp',
  'webp',
  'tiff',
  'svg',
  'heic',
  'unknown',
] as const;
export type ProbedImageType = (typeof PROBED_IMAGE_TYPES)[number];

/** Types the decoder reads (zxing-wasm's in-WASM loader: PNG, JPEG, GIF first frame, BMP). */
export const DECODABLE_IMAGE_TYPES: ReadonlySet<ProbedImageType> = new Set([
  'png',
  'jpeg',
  'gif',
  'bmp',
]);

export interface ImageProbe {
  type: ProbedImageType;
  width: number | null;
  height: number | null;
  /** Frames (APNG `acTL`, GIF image descriptors up to `maxFrames + 1`); 1 for still images. */
  frames: number | null;
}

export interface ProbeOptions {
  /** GIF image descriptors are counted up to `maxFrames + 1` (then the walk stops). */
  maxFrames: number;
}

/** Most PNG chunks walked looking for `acTL` before `IDAT`. */
const MAX_PNG_CHUNKS = 4_096;

const u16be = (b: Uint8Array, o: number): number => ((b[o] ?? 0) << 8) | (b[o + 1] ?? 0);
const u16le = (b: Uint8Array, o: number): number => (b[o] ?? 0) | ((b[o + 1] ?? 0) << 8);
const u32be = (b: Uint8Array, o: number): number =>
  (((b[o] ?? 0) << 24) >>> 0) +
  (((b[o + 1] ?? 0) << 16) | ((b[o + 2] ?? 0) << 8) | (b[o + 3] ?? 0));
const u32le = (b: Uint8Array, o: number): number =>
  (((b[o + 3] ?? 0) << 24) >>> 0) +
  (((b[o + 2] ?? 0) << 16) | ((b[o + 1] ?? 0) << 8) | (b[o] ?? 0));
const i32le = (b: Uint8Array, o: number): number => u32le(b, o) | 0;
const ascii = (b: Uint8Array, o: number, n: number): string =>
  o + n <= b.length ? String.fromCharCode(...b.subarray(o, o + n)) : '';
const startsWith = (b: Uint8Array, bytes: readonly number[]): boolean =>
  b.length >= bytes.length && bytes.every((v, i) => b[i] === v);

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const HEIF_BRANDS = new Set([
  'heic',
  'heix',
  'hevc',
  'hevx',
  'heim',
  'heis',
  'hevm',
  'hevs',
  'mif1',
  'msf1',
]);

const none = (type: ProbedImageType): ImageProbe => ({
  type,
  width: null,
  height: null,
  frames: null,
});

function probePng(b: Uint8Array): ImageProbe {
  // IHDR must be the first chunk: length 13 at 8, type at 12, width/height at 16/20.
  if (b.length < 24 || ascii(b, 12, 4) !== 'IHDR') return none('png');
  const width = u32be(b, 16);
  const height = u32be(b, 20);
  let frames = 1;
  let offset = 8;
  for (let i = 0; i < MAX_PNG_CHUNKS && offset + 8 <= b.length; i += 1) {
    const length = u32be(b, offset);
    const type = ascii(b, offset + 4, 4);
    if (type === 'IDAT' || type === 'IEND') break;
    if (type === 'acTL' && length >= 8 && offset + 16 <= b.length) {
      frames = u32be(b, offset + 8);
      break;
    }
    offset += 12 + length;
  }
  return { type: 'png', width, height, frames };
}

/** SOF0–SOF15 except DHT (C4), JPG (C8) and DAC (CC). */
const isSof = (marker: number): boolean =>
  marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;

/**
 * The SOF dimensions of a JPEG. The walk is as lenient as the decoder's loader (stb_image) and
 * libjpeg: no segment cap (it is bounded by the input length, every step advances) and bytes
 * other than 0xFF between segments are skipped up to the next marker instead of ending the walk.
 * No dimensions found is not a verdict: the decode job then lets the loader decide (QR4).
 */
function probeJpeg(b: Uint8Array): ImageProbe {
  let offset = 2;
  while (offset + 4 <= b.length) {
    // Extraneous bytes before a marker (libjpeg `next_marker`, stb_image `get_marker`).
    if (b[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    let marker = b[offset + 1] ?? 0;
    // Fill bytes (0xFF padding) before a marker.
    while (marker === 0xff && offset + 2 < b.length) {
      offset += 1;
      marker = b[offset + 1] ?? 0;
    }
    if (
      marker === 0x00 ||
      marker === 0xd8 ||
      marker === 0x01 ||
      (marker >= 0xd0 && marker <= 0xd7)
    ) {
      // A stuffed 0xFF00 is no marker; SOI, TEM and RSTn have no length.
      offset += 2;
      continue;
    }
    if (marker === 0xd9 || marker === 0xda) return none('jpeg');
    const length = u16be(b, offset + 2);
    if (length < 2) return none('jpeg');
    if (isSof(marker)) {
      if (offset + 9 > b.length) return none('jpeg');
      return { type: 'jpeg', width: u16be(b, offset + 7), height: u16be(b, offset + 5), frames: 1 };
    }
    offset += 2 + length;
  }
  return none('jpeg');
}

/** Skips GIF data sub-blocks from `offset`; returns the offset after the terminator or -1. */
function skipSubBlocks(b: Uint8Array, offset: number): number {
  let o = offset;
  while (o < b.length) {
    const size = b[o] ?? 0;
    if (size === 0) return o + 1;
    o += 1 + size;
  }
  return -1;
}

function probeGif(b: Uint8Array, maxFrames: number): ImageProbe {
  if (b.length < 13) return none('gif');
  const width = u16le(b, 6);
  const height = u16le(b, 8);
  const packed = b[10] ?? 0;
  let offset = 13 + (packed & 0x80 ? 3 * 2 ** ((packed & 0x07) + 1) : 0);
  let frames = 0;
  while (offset < b.length && frames <= maxFrames) {
    const introducer = b[offset];
    if (introducer === 0x3b) break;
    if (introducer === 0x21) {
      const next = skipSubBlocks(b, offset + 2);
      if (next < 0) break;
      offset = next;
      continue;
    }
    if (introducer !== 0x2c) break;
    frames += 1;
    if (offset + 10 > b.length) break;
    const local = b[offset + 9] ?? 0;
    offset += 10 + (local & 0x80 ? 3 * 2 ** ((local & 0x07) + 1) : 0);
    // LZW minimum code size, then the image data sub-blocks.
    const next = skipSubBlocks(b, offset + 1);
    if (next < 0) break;
    offset = next;
  }
  return { type: 'gif', width, height, frames };
}

function probeBmp(b: Uint8Array): ImageProbe {
  if (b.length < 26) return none('bmp');
  const header = u32le(b, 14);
  if (header === 12) {
    return { type: 'bmp', width: u16le(b, 18), height: u16le(b, 20), frames: 1 };
  }
  if (header < 40) return none('bmp');
  return { type: 'bmp', width: Math.abs(i32le(b, 18)), height: Math.abs(i32le(b, 22)), frames: 1 };
}

function isSvg(b: Uint8Array): boolean {
  let text = '';
  try {
    text = new TextDecoder('utf-8', { fatal: false }).decode(b.subarray(0, 1_024));
  } catch {
    return false;
  }
  const head = text
    .replace(/^\uFEFF/, '')
    .trimStart()
    .toLowerCase();
  return (
    (head.startsWith('<?xml') || head.startsWith('<svg') || head.startsWith('<!--')) &&
    head.includes('<svg')
  );
}

/** Type, dimensions and frame count from the header (QR4); never throws. */
export function probeImage(bytes: Uint8Array, options: ProbeOptions): ImageProbe {
  const b = bytes;
  try {
    if (startsWith(b, PNG_SIGNATURE)) return probePng(b);
    if (startsWith(b, [0xff, 0xd8, 0xff])) return probeJpeg(b);
    const magic6 = ascii(b, 0, 6);
    if (magic6 === 'GIF87a' || magic6 === 'GIF89a')
      return probeGif(b, Math.max(0, options.maxFrames));
    if (ascii(b, 0, 2) === 'BM') return probeBmp(b);
    if (ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WEBP') return none('webp');
    if (startsWith(b, [0x49, 0x49, 0x2a, 0x00]) || startsWith(b, [0x4d, 0x4d, 0x00, 0x2a])) {
      return none('tiff');
    }
    if (ascii(b, 4, 4) === 'ftyp' && HEIF_BRANDS.has(ascii(b, 8, 4))) return none('heic');
    if (isSvg(b)) return none('svg');
  } catch {
    // A probe never fails: anything unreadable is an unknown image.
  }
  return none('unknown');
}
