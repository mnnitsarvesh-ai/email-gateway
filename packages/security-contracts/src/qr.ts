import { z } from 'zod';

/**
 * Contracts of QR-code phishing protection (docs/plan/steps/42-atp-qr-code-phishing.md QR3–QR14,
 * §3.1–§3.2; ADR-0113; contracts §43): the vocabularies of `qr_code_findings`, the per-round
 * summary stored in `scan_engine_results.evidence.qr` (QR11) and the finding view of the scans
 * read API (QR14). Counts, statuses, kinds and codes only: never image bytes or payload text.
 */

/** Where an image comes from (QR5; Prisma `QrImageOrigin`). */
export const QR_IMAGE_ORIGINS = ['inline_image', 'attachment_image', 'html_data_image'] as const;
export type QrImageOrigin = (typeof QR_IMAGE_ORIGINS)[number];

/** Status of a stored `qr_code_findings` row (QR10; Prisma `QrDecodeStatus`). */
export const QR_DECODE_STATUSES = ['decoded', 'limit', 'error'] as const;
export type QrDecodeStatus = (typeof QR_DECODE_STATUSES)[number];

/**
 * Every per-image status counted in the round summary and the `scan_qr_images_total{status}`
 * metric (QR11, QR12). Only `decoded`, `limit` and `error` produce rows.
 */
export const QR_IMAGE_STATUSES = [
  'decoded',
  'no_code',
  'too_small',
  'unsupported',
  'invalid',
  'limit',
  'error',
  'duplicate',
  'skipped',
] as const;
export type QrImageStatus = (typeof QR_IMAGE_STATUSES)[number];

/** Payload classification (QR6; Prisma `QrPayloadKind`). */
export const QR_PAYLOAD_KINDS = [
  'url',
  'text',
  'wifi',
  'tel',
  'sms',
  'email',
  'contact',
  'geo',
  'other',
] as const;
export type QrPayloadKind = (typeof QR_PAYLOAD_KINDS)[number];

/** Decoded symbologies (QR2). */
export const QR_SYMBOLOGIES = ['qr', 'micro_qr', 'rmqr'] as const;
export type QrSymbology = (typeof QR_SYMBOLOGIES)[number];

/**
 * Limit codes (QR4): per image (`bytes`, `pixels`, `frames`, `cpu_time`, `memory`, `time`,
 * `symbols`), per symbol (`payload`) and per message (`images`, `message_bytes`,
 * `message_time`). `limit.images` never has a row (the images beyond the count, and the limit
 * rows beyond QR_MAX_IMAGES_PER_MESSAGE, are not recorded); `limit.symbols` is a `limit` row
 * after the image's kept symbols (more symbols than QR_MAX_SYMBOLS_PER_IMAGE); `limit.payload`
 * has no row of its own (the symbol's `decoded` row has `payload_truncated`: its URL is not
 * taken). Every code makes the round incomplete (QR8 `qr.decode_incomplete`).
 */
export const QR_LIMIT_CODES = [
  'limit.bytes',
  'limit.pixels',
  'limit.frames',
  'limit.cpu_time',
  'limit.memory',
  'limit.time',
  'limit.symbols',
  'limit.payload',
  'limit.images',
  'limit.message_bytes',
  'limit.message_time',
] as const;
export type QrLimitCode = (typeof QR_LIMIT_CODES)[number];

/** Per-message limit codes (QR4): any of them makes the round incomplete (QR8). */
export const QR_MESSAGE_LIMIT_CODES = Object.freeze([
  'limit.images',
  'limit.message_bytes',
  'limit.message_time',
] as const satisfies readonly QrLimitCode[]);

/** Error codes of an image with status `error` (QR4). */
export const QR_ERROR_CODES = ['decoder_crash'] as const;
export type QrErrorCode = (typeof QR_ERROR_CODES)[number];

/** Version of the decoder child and library (QR3; `qr_code_findings.decoder_version`). */
export const QR_DECODER_VERSION = 'qr-decode/1;zxing-wasm=3.1.7';

/** Upper bound of every count of the round summary (QR11). */
export const QR_MAX_EVIDENCE_COUNT = 100_000;

const count = z.number().int().min(0).max(QR_MAX_EVIDENCE_COUNT);

/**
 * The per-round summary stored in `scan_engine_results.evidence.qr` (QR11). `enabled: false`
 * when the platform switch `QR_DECODE_ENABLED` is off (all counts 0).
 */
export const qrEvidenceSchema = z.strictObject({
  v: z.literal(1),
  enabled: z.boolean(),
  images: count,
  decoded: count,
  noCode: count,
  tooSmall: count,
  unsupported: count,
  invalid: count,
  incomplete: count,
  duplicates: count,
  skipped: count,
  symbols: count,
  limits: z
    .array(z.enum(QR_LIMIT_CODES))
    .max(QR_LIMIT_CODES.length)
    .refine((values) => new Set(values).size === values.length, { message: 'Duplicate limit' }),
});
export type QrEvidence = z.infer<typeof qrEvidenceSchema>;

/** A summary of a round with decoding switched off (QR13). */
export const disabledQrEvidence = (): QrEvidence => ({
  v: 1,
  enabled: false,
  images: 0,
  decoded: 0,
  noCode: 0,
  tooSmall: 0,
  unsupported: 0,
  invalid: 0,
  incomplete: 0,
  duplicates: 0,
  skipped: 0,
  symbols: 0,
  limits: [],
});

/** Stored image types (`qr_code_findings.image_type`, QR10). */
export const QR_IMAGE_TYPES = ['png', 'jpeg', 'gif', 'bmp', 'unknown'] as const;
export type QrImageType = (typeof QR_IMAGE_TYPES)[number];

const nullableInt = (max: number) => z.number().int().min(0).max(max).nullable();

/**
 * One `qr_code_findings` row as the scans read API returns it (QR14): whitelisted columns only,
 * never `image_sha256`, `payload_sha256`, `decoder_version` or `duration_ms`.
 */
export const qrFindingViewSchema = z.strictObject({
  imageIndex: z.number().int().min(0).max(65_535),
  symbolIndex: z.number().int().min(0).max(255),
  origin: z.enum(QR_IMAGE_ORIGINS),
  partIndex: nullableInt(65_535),
  imageType: z.enum(QR_IMAGE_TYPES),
  width: nullableInt(4_294_967_295),
  height: nullableInt(4_294_967_295),
  frames: nullableInt(65_535),
  status: z.enum(QR_DECODE_STATUSES),
  limit: z.enum(QR_LIMIT_CODES).nullable(),
  error: z.enum(QR_ERROR_CODES).nullable(),
  symbology: z.enum(QR_SYMBOLOGIES).nullable(),
  payloadKind: z.enum(QR_PAYLOAD_KINDS).nullable(),
  payloadLength: nullableInt(65_535),
  payloadTruncated: z.boolean(),
  urlSeq: nullableInt(65_535),
});
export type QrFindingView = z.infer<typeof qrFindingViewSchema>;
