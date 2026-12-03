import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { QrSymbology } from '@email-gateway/security-contracts';
import { prepareZXingModule, readBarcodes, type ReadResult } from 'zxing-wasm/reader';

/**
 * The zxing-wasm reader of the QR decoder child (step ATP-2 QR2): QR Code, Micro QR and rMQR
 * from PNG, JPEG, GIF (first frame) and BMP bytes, decoded by the image loader inside the same
 * WASM sandbox. The WASM binary is read from the installed package file and handed to the module
 * as `wasmBinary`: the library's default loader (a CDN fetch) is never used.
 */

/** The zxing-wasm version pinned in package.json (part of QR_DECODER_VERSION). */
export const ZXING_WASM_PINNED = '3.1.7';

const FORMATS = ['QRCode', 'MicroQRCode', 'RMQRCode'] as const;

/** One decoded symbol: payload text bounded to `maxPayloadChars` characters. */
export interface DecodedSymbol {
  symbology: QrSymbology;
  /** The first `maxPayloadChars` characters of the payload. */
  text: string;
  /** Characters of the whole payload. */
  length: number;
  truncated: boolean;
  /** SHA-256 (hex) of the whole payload text (UTF-8). */
  sha256: string;
}

export interface DecodeLimits {
  maxSymbols: number;
  maxPayloadChars: number;
}

export type DecodeStatus = 'decoded' | 'no_code' | 'invalid';

let loaded: Promise<void> | null = null;

/**
 * Loads the WASM module from the local package file (once). Rejects when the file or the
 * module cannot be loaded: the child then reports `fatal` and never starts.
 */
export function loadZxing(): Promise<void> {
  if (!loaded) {
    loaded = (async () => {
      const file = readFileSync(require.resolve('zxing-wasm/reader/zxing_reader.wasm'));
      const wasmBinary = file.buffer.slice(file.byteOffset, file.byteOffset + file.byteLength);
      await prepareZXingModule({
        overrides: {
          wasmBinary,
          // Never a URL: the binary is given, so the module has nothing to locate.
          locateFile: (path: string) => path,
        },
        fireImmediately: true,
      });
    })();
    loaded.catch(() => {
      loaded = null;
    });
  }
  return loaded;
}

const SYMBOLOGY: Readonly<Record<string, QrSymbology>> = {
  QRCode: 'qr',
  QRCodeModel1: 'qr',
  QRCodeModel2: 'qr',
  MicroQRCode: 'micro_qr',
  RMQRCode: 'rmqr',
};

/** The loader's error for bytes it cannot read as an image (stb_image). */
const LOAD_ERROR = /failed to load image/i;

function symbolOf(result: ReadResult, maxPayloadChars: number): DecodedSymbol | null {
  const symbology = SYMBOLOGY[result.format];
  if (!symbology || !result.isValid || typeof result.text !== 'string') return null;
  const text = result.text;
  return {
    symbology,
    text: text.length > maxPayloadChars ? text.slice(0, maxPayloadChars) : text,
    length: text.length,
    truncated: text.length > maxPayloadChars,
    sha256: createHash('sha256').update(text, 'utf8').digest('hex'),
  };
}

/**
 * Decodes the QR symbols of one image (QR2): `invalid` when the loader rejects the bytes. One
 * symbol more than `maxSymbols` is requested: when it is found, the first `maxSymbols` are kept
 * and `symbolsCapped` is set (QR4 `limit.symbols`: the image is incomplete, never silently cut).
 */
export async function decodeImage(
  bytes: Uint8Array,
  limits: DecodeLimits,
): Promise<{ status: DecodeStatus; symbols: DecodedSymbol[]; symbolsCapped: boolean }> {
  await loadZxing();
  let results: ReadResult[];
  try {
    results = await readBarcodes(bytes, {
      formats: [...FORMATS],
      tryHarder: true,
      tryRotate: true,
      tryInvert: true,
      tryDownscale: true,
      maxNumberOfSymbols: limits.maxSymbols + 1,
    });
  } catch {
    return { status: 'invalid', symbols: [], symbolsCapped: false };
  }
  const symbols: DecodedSymbol[] = [];
  let symbolsCapped = false;
  for (const result of results) {
    const symbol = symbolOf(result, limits.maxPayloadChars);
    if (!symbol) continue;
    if (symbols.length >= limits.maxSymbols) {
      symbolsCapped = true;
      break;
    }
    symbols.push(symbol);
  }
  if (symbols.length > 0) return { status: 'decoded', symbols, symbolsCapped };
  const unreadable = results.some((r) => !r.isValid && LOAD_ERROR.test(r.error ?? ''));
  return { status: unreadable ? 'invalid' : 'no_code', symbols: [], symbolsCapped: false };
}
