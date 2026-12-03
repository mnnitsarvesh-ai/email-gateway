import { QR_SYMBOLOGIES } from '@email-gateway/security-contracts';
import { z } from 'zod';
import { PROBED_IMAGE_TYPES, type ProbedImageType } from './probe';

/**
 * The QR decoder's job limits and reply (step ATP-2 QR3, QR4), shared by the child and the
 * parent. The parent validates every reply strictly (bounded fields, no extra keys): anything
 * else is treated as a crash of the child.
 */

/** Per-image limits the child enforces from the header (QR4) and on the decode result. */
export interface QrDecodeJobLimits {
  /** width × height above it: `limit.pixels` (QR_MAX_IMAGE_PIXELS). */
  maxPixels: number;
  /** More frames: `limit.frames` (QR_MAX_FRAMES). */
  maxFrames: number;
  /** Both sides below it: `too_small` (QR_MIN_IMAGE_DIMENSION). */
  minDimension: number;
  /** QR_MAX_SYMBOLS_PER_IMAGE. */
  maxSymbols: number;
  /** QR_MAX_PAYLOAD_CHARS. */
  maxPayloadChars: number;
}

const isBoundedInt = (value: unknown, min: number, max: number): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;

export function isQrDecodeJobLimits(value: unknown): value is QrDecodeJobLimits {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    isBoundedInt(v.maxPixels, 1, Number.MAX_SAFE_INTEGER) &&
    isBoundedInt(v.maxFrames, 1, 65_534) &&
    isBoundedInt(v.minDimension, 0, 65_535) &&
    isBoundedInt(v.maxSymbols, 1, 255) &&
    isBoundedInt(v.maxPayloadChars, 1, 65_535)
  );
}

/** Statuses the child reports (the parent adds `limit.*` of its own, `error`, duplicates…). */
export const QR_CHILD_STATUSES = [
  'decoded',
  'no_code',
  'too_small',
  'unsupported',
  'invalid',
  'limit',
] as const;
export type QrChildStatus = (typeof QR_CHILD_STATUSES)[number];

/** Header limits the child reports. */
export const QR_CHILD_LIMITS = ['limit.pixels', 'limit.frames'] as const;

export interface QrDecodedSymbolReply {
  symbology: (typeof QR_SYMBOLOGIES)[number];
  text: string;
  length: number;
  truncated: boolean;
  sha256: string;
}

export interface QrDecodeReply {
  status: QrChildStatus;
  limit: (typeof QR_CHILD_LIMITS)[number] | null;
  imageType: ProbedImageType;
  width: number | null;
  height: number | null;
  frames: number | null;
  symbols: QrDecodedSymbolReply[];
  /** More than `maxSymbols` symbols were found; the first `maxSymbols` are kept (`limit.symbols`). */
  symbolsCapped: boolean;
}

const UINT32 = 4_294_967_295;

/** The strict reply schema for the given limits (every field bounded). */
export function qrDecodeReplySchema(
  limits: Pick<QrDecodeJobLimits, 'maxSymbols' | 'maxPayloadChars'>,
) {
  const dimension = z.number().int().min(0).max(UINT32).nullable();
  return z
    .strictObject({
      status: z.enum(QR_CHILD_STATUSES),
      limit: z.enum(QR_CHILD_LIMITS).nullable(),
      imageType: z.enum(PROBED_IMAGE_TYPES),
      width: dimension,
      height: dimension,
      frames: dimension,
      symbols: z
        .array(
          z.strictObject({
            symbology: z.enum(QR_SYMBOLOGIES),
            text: z.string().max(limits.maxPayloadChars),
            length: z.number().int().min(0).max(UINT32),
            truncated: z.boolean(),
            sha256: z.string().regex(/^[0-9a-f]{64}$/),
          }),
        )
        .max(limits.maxSymbols),
      symbolsCapped: z.boolean(),
    })
    .refine((r) => (r.status === 'limit') === (r.limit !== null), 'limit iff status limit')
    .refine((r) => (r.status === 'decoded') === r.symbols.length > 0, 'symbols iff decoded')
    .refine(
      (r) => !r.symbolsCapped || r.symbols.length === limits.maxSymbols,
      'capped only with maxSymbols symbols',
    )
    .refine(
      (r) =>
        r.symbols.every(
          (s) => s.length >= s.text.length && s.truncated === s.length > s.text.length,
        ),
      'symbol length and truncation agree',
    );
}

/** The validated reply, or undefined (malformed: the pool reports a crash). */
export function parseQrDecodeReply(
  value: unknown,
  limits: Pick<QrDecodeJobLimits, 'maxSymbols' | 'maxPayloadChars'>,
): QrDecodeReply | undefined {
  const parsed = qrDecodeReplySchema(limits).safeParse(value);
  return parsed.success ? parsed.data : undefined;
}
