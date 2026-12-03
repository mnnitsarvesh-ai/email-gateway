import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { Logger } from '@email-gateway/logger';
import {
  type QrDecodeStatus,
  type QrEvidence,
  type QrImageOrigin,
  type QrImageStatus,
  type QrImageType,
  type QrLimitCode,
  type QrPayloadKind,
  type QrSymbology,
} from '@email-gateway/security-contracts';
import {
  classifyQrPayload,
  collectDataImages,
  type ExtractionPart,
} from '@email-gateway/url-security';
import type { PartSource } from '../../../parts/part-reader';
import type { UrlAttachmentRow } from '../url-store';
import type { QrDecoder, QrDecodeOutcome } from './decoder/pool';
import { DECODABLE_IMAGE_TYPES, probeImage, type ProbedImageType } from './decoder/probe';
import type { QrDecodeJobLimits, QrDecodeReply } from './decoder/result';
import type { QrMetrics } from './qr-metrics';

/**
 * QR-code decoding inside the url engine round (step ATP-2 QR1, QR4, QR5, QR6, QR7, QR10, QR11;
 * ADR-0113). Selects the image candidates of a message (image attachment rows, inline first,
 * then the HTML body's `data:` images), dedupes them by SHA-256, applies the parent-side limits
 * before any S3 read (bytes, image count, total bytes, message time), reads the stored bytes
 * through the engine's `PartSource` (org prefix and SHA-256 verified), decodes up to the pool
 * size in parallel in the QR decoder children and classifies the payloads. The result is the
 * `qr` extraction parts (URL candidates only), the `qr_code_findings` drafts (metadata only: no
 * image bytes, no non-URL payload text) and the round summary (`evidence.qr`).
 *
 * Failure classes: a part that cannot be read is an attempt failure like the engine's extra
 * parts (`part_unavailable`, `part_integrity`, `part_key_mismatch`); an unavailable pool is a
 * retryable attempt failure (`qr_decoder_unavailable`); the engine's own timeout is rethrown.
 * Everything else about an image (limits, a crash) is a definite per-image result.
 */

/** Limits of one message (validated configuration, §3.4). */
export interface QrScanLimits {
  maxImageBytes: number;
  maxImagePixels: number;
  minDimension: number;
  maxFrames: number;
  maxImages: number;
  maxTotalBytes: number;
  messageBudgetMs: number;
  maxSymbols: number;
  maxPayloadChars: number;
  /** Decodes in flight per message (QR_DECODER_POOL_SIZE). */
  concurrency: number;
}

/** One `qr_code_findings` row before the engine assigns `url_seq` (QR10). */
export interface QrFindingDraft {
  imageIndex: number;
  symbolIndex: number;
  imageOrigin: QrImageOrigin;
  partIndex: number | null;
  imageSha256: string | null;
  imageType: QrImageType;
  sizeBytes: number;
  width: number | null;
  height: number | null;
  frameCount: number | null;
  status: QrDecodeStatus;
  limitCode: QrLimitCode | null;
  errorCode: 'decoder_crash' | null;
  symbology: QrSymbology | null;
  payloadKind: QrPayloadKind | null;
  payloadLength: number | null;
  payloadTruncated: boolean;
  payloadSha256: string | null;
  /** The first URL candidate of the payload (memory only: mapped to `url_seq`, never stored). */
  urlCandidate: string | null;
  durationMs: number;
}

export interface QrScanResult {
  /** One `qr` part per symbol with URL candidates, in image then symbol order. */
  parts: ExtractionPart[];
  findings: QrFindingDraft[];
  evidence: QrEvidence;
  /**
   * Any image `limit`/`error`, any image whose symbols were capped or whose payload was
   * truncated, or any message-level limit (QR8 `qr.decode_incomplete`).
   */
  incomplete: boolean;
}

export interface QrScanInput {
  organizationId: bigint;
  messageId: bigint;
  round: number;
  attachments: readonly UrlAttachmentRow[];
  /** The stored HTML body (already read and verified by the engine), or null. */
  html: string | null;
  signal: AbortSignal;
}

/** A part could not be read, or the pool is unavailable: an attempt failure of the engine. */
export class QrScanFailure extends Error {
  override readonly name = 'QrScanFailure';
  constructor(
    readonly code:
      'part_unavailable' | 'part_integrity' | 'part_key_mismatch' | 'qr_decoder_unavailable',
  ) {
    super(code);
  }
}

/** The engine's own call was aborted while decoding (rethrown as the engine timeout). */
export class QrScanAborted extends Error {
  override readonly name = 'QrScanAborted';
}

/** Image media types of QR5 (declared or detected; parameters ignored). */
const IMAGE_TYPES = new Set([
  'image/png',
  'image/x-png',
  'image/jpeg',
  'image/jpg',
  'image/pjpeg',
  'image/gif',
  'image/bmp',
  'image/x-ms-bmp',
  'image/x-bmp',
  'image/webp',
  'image/tiff',
  'image/svg+xml',
  'image/heic',
]);
/** What the sniffer reports for bytes it does not recognize (then the declared type counts). */
const UNKNOWN_DETECTED = new Set(['application/octet-stream', '']);

const mediaType = (value: string | null): string =>
  (value ?? '').toLowerCase().split(';')[0]?.trim() ?? '';

/** QR5 (a): an image by its detected type, else (unknown detected type) by its declared type. */
export function isImageAttachment(
  row: Pick<UrlAttachmentRow, 'declaredContentType' | 'detectedContentType'>,
): boolean {
  const detected = mediaType(row.detectedContentType);
  if (IMAGE_TYPES.has(detected)) return true;
  if (!UNKNOWN_DETECTED.has(detected)) return false;
  return IMAGE_TYPES.has(mediaType(row.declaredContentType));
}

const STORED_TYPES: ReadonlySet<string> = new Set(['png', 'jpeg', 'gif', 'bmp']);
const storedType = (type: ProbedImageType | null): QrImageType =>
  type !== null && STORED_TYPES.has(type) ? (type as QrImageType) : 'unknown';

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

/**
 * Most HTML `data:` images collected per message: QR_MAX_IMAGES_PER_MESSAGE × this factor, at
 * least the floor (duplicates, spacers and tracking pixels are common and never counted). More
 * of them is `limit.images` (the round is incomplete).
 */
const DATA_IMAGES_PER_COUNTED_IMAGE = 16;
const MIN_DATA_IMAGES = 256;

/** One image candidate in QR5 order. */
interface Candidate {
  imageIndex: number;
  origin: QrImageOrigin;
  partIndex: number | null;
  sha256: string | null;
  sizeBytes: number;
  /** Attachment rows: read through the PartSource; data images: decoded already. */
  row: UrlAttachmentRow | null;
  bytes: Buffer | null;
  /** A `data:` URI above QR_MAX_IMAGE_BYTES (not decoded). */
  oversize: boolean;
}

/** The outcome of one candidate. */
interface ImageOutcome {
  candidate: Candidate;
  status: QrImageStatus;
  limit: QrLimitCode | null;
  error: 'decoder_crash' | null;
  probe: {
    type: ProbedImageType | null;
    width: number | null;
    height: number | null;
    frames: number | null;
  };
  reply: QrDecodeReply | null;
  durationMs: number;
}

export interface QrScannerOptions {
  decoder: QrDecoder;
  parts: PartSource;
  limits: QrScanLimits;
  metrics: QrMetrics;
  logger: Logger;
  /** Monotonic milliseconds (tests). */
  clock?: () => number;
}

export class QrScanner {
  private readonly logger: Logger;
  private readonly clock: () => number;

  constructor(private readonly options: QrScannerOptions) {
    this.logger = options.logger.child({ component: 'qr-scanner' });
    this.clock = options.clock ?? (() => performance.now());
  }

  get decoder(): QrDecoder {
    return this.options.decoder;
  }

  start(): Promise<void> {
    return this.options.decoder.start();
  }

  stop(): Promise<void> {
    return this.options.decoder.stop();
  }

  async scan(input: QrScanInput): Promise<QrScanResult> {
    const { limits, metrics } = this.options;
    const started = this.clock();
    const budgetLeft = (): number => limits.messageBudgetMs - (this.clock() - started);
    const outcomes: ImageOutcome[] = [];
    const messageLimits = new Set<QrLimitCode>();
    const record = (
      candidate: Candidate,
      status: QrImageStatus,
      limit: QrLimitCode | null = null,
    ): void => {
      outcomes.push({
        candidate,
        status,
        limit,
        error: null,
        probe: { type: null, width: null, height: null, frames: null },
        reply: null,
        durationMs: 0,
      });
    };

    // 1. Candidates in QR5 order: image rows (inline first, then attachments, by part index),
    // then the HTML body's data images in document order.
    const candidates: Candidate[] = [];
    const rows = input.attachments.filter(isImageAttachment);
    const inline = rows.filter((r) => r.disposition === 'inline');
    const attached = rows.filter((r) => r.disposition !== 'inline');
    for (const row of [...inline, ...attached]) {
      candidates.push({
        imageIndex: candidates.length,
        origin: row.disposition === 'inline' ? 'inline_image' : 'attachment_image',
        partIndex: row.partIndex,
        sha256: row.sha256.toLowerCase(),
        sizeBytes: row.sizeBytes,
        row,
        bytes: null,
        oversize: false,
      });
    }
    let dataTruncated = false;
    if (input.html !== null) {
      const data = collectDataImages(input.html, {
        maxImages: Math.max(
          0,
          Math.min(
            65_535 - candidates.length,
            Math.max(MIN_DATA_IMAGES, limits.maxImages * DATA_IMAGES_PER_COUNTED_IMAGE),
          ),
        ),
        maxBytes: limits.maxImageBytes,
      });
      dataTruncated = data.truncated;
      for (const image of data.images) {
        candidates.push({
          imageIndex: candidates.length,
          origin: 'html_data_image',
          partIndex: null,
          sha256: image.bytes ? sha256(image.bytes) : null,
          sizeBytes: image.bytes ? image.bytes.length : Math.floor((image.encodedLength * 3) / 4),
          row: null,
          bytes: image.bytes,
          oversize: image.oversize,
        });
      }
    }
    if (dataTruncated) messageLimits.add('limit.images');

    // 2. Parent-side limits before any read (QR4), dedupe, reads and the tiny-image skip.
    const seen = new Set<string>();
    const jobs: Array<{ candidate: Candidate; bytes: Buffer; outcome: ImageOutcome }> = [];
    let totalBytes = 0;
    let counted = 0;
    // Limit rows recorded before any read are bounded like the counted images: past
    // QR_MAX_IMAGES_PER_MESSAGE of them an image is `skipped` (`limit.images`, no row), so a
    // crafted message cannot make one finalize write an unbounded number of rows.
    let limitRows = 0;
    const recordLimit = (candidate: Candidate, code: QrLimitCode): void => {
      if (limitRows >= limits.maxImages) {
        record(candidate, 'skipped');
        messageLimits.add('limit.images');
        return;
      }
      limitRows += 1;
      record(candidate, 'limit', code);
      if (code === 'limit.message_bytes' || code === 'limit.message_time') messageLimits.add(code);
    };
    for (const candidate of candidates) {
      if (candidate.sha256 !== null && seen.has(candidate.sha256)) {
        record(candidate, 'duplicate');
        continue;
      }
      if (candidate.sha256 !== null) seen.add(candidate.sha256);
      if (
        candidate.oversize ||
        candidate.sizeBytes > limits.maxImageBytes ||
        (candidate.row !== null && candidate.row.objectKey === null)
      ) {
        recordLimit(candidate, 'limit.bytes');
        continue;
      }
      if (counted >= limits.maxImages) {
        record(candidate, 'skipped');
        messageLimits.add('limit.images');
        continue;
      }
      if (budgetLeft() <= 0) {
        recordLimit(candidate, 'limit.message_time');
        continue;
      }
      if (totalBytes + candidate.sizeBytes > limits.maxTotalBytes) {
        recordLimit(candidate, 'limit.message_bytes');
        continue;
      }
      const bytes = candidate.bytes ?? (await this.read(candidate.row!, input, candidate));
      totalBytes += bytes.length;
      if (input.signal.aborted) throw new QrScanAborted('aborted');
      // The header alone decides spacers and tracking pixels (never counted, never decoded) and
      // formats the decoder cannot read; the child checks the same header again.
      const probe = probeImage(bytes, { maxFrames: limits.maxFrames });
      const probed = {
        type: probe.type,
        width: probe.width,
        height: probe.height,
        frames: probe.frames,
      };
      if (!DECODABLE_IMAGE_TYPES.has(probe.type)) {
        record(candidate, 'unsupported');
        outcomes[outcomes.length - 1]!.probe = probed;
        continue;
      }
      if (
        probe.width !== null &&
        probe.height !== null &&
        probe.width > 0 &&
        probe.height > 0 &&
        probe.width < limits.minDimension &&
        probe.height < limits.minDimension
      ) {
        record(candidate, 'too_small');
        outcomes[outcomes.length - 1]!.probe = probed;
        continue;
      }
      counted += 1;
      const outcome: ImageOutcome = {
        candidate,
        status: 'error',
        limit: null,
        error: null,
        probe: probed,
        reply: null,
        durationMs: 0,
      };
      outcomes.push(outcome);
      jobs.push({ candidate, bytes, outcome });
    }

    // 3. Decodes, up to the pool size in flight; the message budget bounds the rest.
    const budget = new AbortController();
    const budgetTimer = setTimeout(() => budget.abort(), Math.max(0, budgetLeft()));
    budgetTimer.unref();
    const jobLimits: QrDecodeJobLimits = {
      maxPixels: limits.maxImagePixels,
      maxFrames: limits.maxFrames,
      minDimension: limits.minDimension,
      maxSymbols: limits.maxSymbols,
      maxPayloadChars: limits.maxPayloadChars,
    };
    let next = 0;
    let unavailable = false;
    const worker = async (): Promise<void> => {
      while (next < jobs.length && !unavailable) {
        const job = jobs[next++]!;
        if (input.signal.aborted) throw new QrScanAborted('aborted');
        if (budget.signal.aborted || budgetLeft() <= 0) {
          job.outcome.status = 'limit';
          job.outcome.limit = 'limit.message_time';
          messageLimits.add('limit.message_time');
          continue;
        }
        const signal = AbortSignal.any([input.signal, budget.signal]);
        const t0 = this.clock();
        const result = await this.options.decoder.decode(job.bytes, jobLimits, signal);
        job.outcome.durationMs = Math.max(0, Math.round(this.clock() - t0));
        metrics.decoded(job.outcome.durationMs / 1000);
        if (!this.apply(job.outcome, result, input.signal)) unavailable = true;
        if (job.outcome.limit === 'limit.message_time') messageLimits.add('limit.message_time');
      }
    };
    try {
      await Promise.all(
        Array.from({ length: Math.max(1, Math.min(limits.concurrency, jobs.length)) }, worker),
      );
    } finally {
      clearTimeout(budgetTimer);
    }
    if (unavailable) throw new QrScanFailure('qr_decoder_unavailable');

    return this.summarize(outcomes, messageLimits, input);
  }

  /** Reads one image row through the PartSource (org prefix, size and SHA-256 verified). */
  private async read(
    row: UrlAttachmentRow,
    input: QrScanInput,
    candidate: Candidate,
  ): Promise<Buffer> {
    const prefix = `org/${input.organizationId.toString()}/part/`;
    const key = row.objectKey as string;
    if (!key.startsWith(prefix) || key.includes('..')) {
      throw new QrScanFailure('part_key_mismatch');
    }
    const read = await this.options.parts.read(key, row.sizeBytes, row.sha256, input.signal);
    if (read.kind === 'missing') throw new QrScanFailure('part_unavailable');
    if (read.kind === 'integrity') throw new QrScanFailure('part_integrity');
    candidate.sha256 = row.sha256.toLowerCase();
    return read.bytes;
  }

  /** Maps a pool outcome onto the image (QR4); false = the pool is unavailable. */
  private apply(
    outcome: ImageOutcome,
    result: QrDecodeOutcome,
    engineSignal: AbortSignal,
  ): boolean {
    switch (result.kind) {
      case 'result': {
        const reply = result.result;
        outcome.reply = reply;
        outcome.probe = {
          type: reply.imageType,
          width: reply.width,
          height: reply.height,
          frames: reply.frames,
        };
        outcome.status = reply.status;
        outcome.limit = reply.limit;
        return true;
      }
      case 'limit':
        outcome.status = 'limit';
        outcome.limit = result.code;
        return true;
      case 'failure':
        switch (result.reason) {
          case 'wall':
            outcome.status = 'limit';
            outcome.limit = 'limit.time';
            return true;
          case 'crash':
            outcome.status = 'error';
            outcome.error = 'decoder_crash';
            return true;
          case 'aborted':
            if (engineSignal.aborted) throw new QrScanAborted('aborted');
            // The message budget expired while this image was decoding.
            outcome.status = 'limit';
            outcome.limit = 'limit.message_time';
            return true;
          case 'unavailable':
            return false;
        }
    }
    return true;
  }

  /** Rows, parts, the round summary and the metrics (QR10, QR11, QR12). */
  private summarize(
    outcomes: ImageOutcome[],
    messageLimits: Set<QrLimitCode>,
    input: QrScanInput,
  ): QrScanResult {
    const { metrics } = this.options;
    outcomes.sort((a, b) => a.candidate.imageIndex - b.candidate.imageIndex);
    const counts: Record<QrImageStatus, number> = {
      decoded: 0,
      no_code: 0,
      too_small: 0,
      unsupported: 0,
      invalid: 0,
      limit: 0,
      error: 0,
      duplicate: 0,
      skipped: 0,
    };
    const limitCodes = new Set<QrLimitCode>(messageLimits);
    const parts: ExtractionPart[] = [];
    const findings: QrFindingDraft[] = [];
    let symbols = 0;
    /** Decoded images with capped symbols or a truncated payload (incomplete, QR4). */
    let partial = 0;
    for (const o of outcomes) {
      counts[o.status] += 1;
      metrics.image(o.status);
      const c = o.candidate;
      const base = {
        imageIndex: c.imageIndex,
        imageOrigin: c.origin,
        partIndex: c.partIndex,
        imageSha256: c.sha256,
        imageType: storedType(o.probe.type),
        sizeBytes: Math.min(4_294_967_295, Math.max(0, c.sizeBytes)),
        width: o.probe.width,
        height: o.probe.height,
        frameCount: o.probe.frames === null ? null : Math.min(65_535, o.probe.frames),
        durationMs: o.durationMs,
      };
      if (o.status === 'limit' || o.status === 'error') {
        if (o.limit) {
          limitCodes.add(o.limit);
          metrics.limit(o.limit);
        }
        findings.push({
          ...base,
          symbolIndex: 0,
          status: o.status,
          limitCode: o.status === 'limit' ? o.limit : null,
          errorCode: o.status === 'error' ? (o.error ?? 'decoder_crash') : null,
          symbology: null,
          payloadKind: null,
          payloadLength: null,
          payloadTruncated: false,
          payloadSha256: null,
          urlCandidate: null,
        });
        continue;
      }
      if (o.status !== 'decoded' || !o.reply) continue;
      let imagePartial = false;
      o.reply.symbols.forEach((symbol, symbolIndex) => {
        symbols += 1;
        const classified = classifyQrPayload(symbol.text);
        // A truncated payload's URL is never taken (QR4), and the round is incomplete: a phone
        // opens the whole payload (`limit.payload`).
        const candidates = symbol.truncated ? [] : classified.urlCandidates;
        if (symbol.truncated) {
          imagePartial = true;
          limitCodes.add('limit.payload');
          metrics.limit('limit.payload');
        }
        metrics.symbol(classified.kind);
        if (candidates.length > 0) {
          parts.push({
            kind: 'qr',
            origin: c.origin === 'attachment_image' ? 'attachment' : 'body',
            content: candidates.join('\n'),
          });
        }
        findings.push({
          ...base,
          symbolIndex,
          status: 'decoded',
          limitCode: null,
          errorCode: null,
          symbology: symbol.symbology,
          payloadKind: classified.kind,
          payloadLength: Math.min(65_535, symbol.length),
          payloadTruncated: symbol.truncated,
          // Never for Wi-Fi payloads: they hold a credential (QR6).
          payloadSha256: classified.kind === 'wifi' ? null : symbol.sha256,
          urlCandidate: candidates[0] ?? null,
        });
      });
      if (o.reply.symbolsCapped) {
        // More symbols than QR_MAX_SYMBOLS_PER_IMAGE: a `limit` row after the kept symbols.
        imagePartial = true;
        limitCodes.add('limit.symbols');
        metrics.limit('limit.symbols');
        findings.push({
          ...base,
          symbolIndex: Math.min(255, o.reply.symbols.length),
          status: 'limit',
          limitCode: 'limit.symbols',
          errorCode: null,
          symbology: null,
          payloadKind: null,
          payloadLength: null,
          payloadTruncated: false,
          payloadSha256: null,
          urlCandidate: null,
        });
      }
      if (imagePartial) partial += 1;
    }
    // Per-image limits were counted per image above; `limit.images` has no image row.
    if (messageLimits.has('limit.images')) metrics.limit('limit.images');
    const cap = (n: number): number => Math.min(100_000, n);
    const evidence: QrEvidence = {
      v: 1,
      enabled: true,
      images: cap(outcomes.length),
      decoded: cap(counts.decoded),
      noCode: cap(counts.no_code),
      tooSmall: cap(counts.too_small),
      unsupported: cap(counts.unsupported),
      invalid: cap(counts.invalid),
      incomplete: cap(counts.limit + counts.error + partial),
      duplicates: cap(counts.duplicate),
      skipped: cap(counts.skipped),
      symbols: cap(symbols),
      limits: [...limitCodes].sort(),
    };
    const incomplete = counts.limit + counts.error + partial > 0 || messageLimits.size > 0;
    if (outcomes.length > 0) {
      this.logger.debug(
        {
          messageId: input.messageId.toString(),
          round: input.round,
          images: evidence.images,
          decoded: evidence.decoded,
          symbols: evidence.symbols,
          incomplete: evidence.incomplete,
          limits: evidence.limits,
        },
        'qr decoding finished',
      );
    }
    return { parts, findings, evidence, incomplete };
  }
}
