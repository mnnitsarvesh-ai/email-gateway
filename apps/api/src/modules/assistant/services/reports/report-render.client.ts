import { Inject, Injectable, Logger } from '@nestjs/common';
import { API_CONFIG } from '../../../../api-config.token';
import type { CodedHttpException } from '../../../../http/coded-exception';
import {
  type AssistantConfig,
  REPORT_PDF_BUSY_RETRY_SECONDS,
  REPORT_PDF_CONTENT_TYPE,
  REPORT_PDF_UNAVAILABLE_RETRY_SECONDS,
  REPORT_RENDER_CONTRACT,
} from '../../assistant.constants';
import {
  assistantReportPdfBusy,
  assistantReportPdfTooLarge,
  assistantReportPdfUnavailable,
} from '../../assistant.errors';

/** The renderer route of contract `report-render/1` (design §4.1). */
export const REPORT_RENDER_PATH = '/v1/render/pdf';
/** Bytes of a renderer error body the client reads (`{ code, message }`). */
const ERROR_BODY_MAX_BYTES = 4096;
const SHA256_HEX = /^[0-9a-f]{64}$/;
/** `x-request-id` the renderer accepts (≤ 128 of `[A-Za-z0-9._:-]`). */
const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** The header and footer texts of a report PDF (the renderer sanitizes and escapes them). */
export interface ReportPdfHeader {
  title: string;
  /** `YYYY-MM-DD HH:MM – YYYY-MM-DD HH:MM UTC`. */
  period: string;
  /** `YYYY-MM-DD HH:MM UTC`. */
  generated: string;
}

export interface ReportRenderRequest {
  requestId: string | undefined;
  /** The stored report HTML (already verified against `sourceSha256`). */
  html: Buffer;
  sourceSha256: string;
  header: ReportPdfHeader;
}

/** A PDF that passed the contract checks (D4). */
export interface RenderedReportPdf {
  bytes: Buffer;
  pages: number;
  renderer: typeof REPORT_RENDER_CONTRACT;
}

/** `YYYY-MM-DD HH:MM` of an instant in UTC. */
export function utcMinute(at: Date): string {
  return `${at.toISOString().slice(0, 10)} ${at.toISOString().slice(11, 16)}`;
}

/** The header texts of a report row (D4): title, the UTC period and the UTC generation time. */
export function reportPdfHeader(row: {
  title: string;
  periodFrom: Date;
  periodTo: Date;
  createdAt: Date;
}): ReportPdfHeader {
  return {
    title: row.title,
    period: `${utcMinute(row.periodFrom)} – ${utcMinute(row.periodTo)} UTC`,
    generated: `${utcMinute(row.createdAt)} UTC`,
  };
}

/** Why a render failed (log and metric codes only). */
type FailureReason =
  | 'network'
  | 'timeout'
  | 'busy'
  | 'not_ready'
  | 'too_large'
  | 'server_error'
  | 'contract'
  | 'status';

class TooLarge extends Error {}

/** Reads a fetch body up to `max + 1` bytes; throws `TooLarge` beyond `max`. */
async function readBounded(body: ReadableStream<Uint8Array> | null, max: number): Promise<Buffer> {
  if (body === null) return Buffer.alloc(0);
  const reader = body.getReader();
  const chunks: Buffer[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => undefined);
      throw new TooLarge();
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

/** `Retry-After` in whole seconds (1..3600) or the fallback. */
function retryAfterOf(value: string | null, fallback: number): number {
  if (value === null || !/^\d{1,5}$/.test(value.trim())) return fallback;
  const seconds = Number(value.trim());
  return seconds >= 1 && seconds <= 3600 ? seconds : fallback;
}

/** The `code` of a renderer error body (`{ code, message }`), or null. */
async function errorCodeOf(response: Response): Promise<string | null> {
  try {
    const body = await readBounded(response.body, ERROR_BODY_MAX_BYTES);
    const parsed = JSON.parse(body.toString('utf8')) as { code?: unknown };
    return typeof parsed.code === 'string' && /^[a-z0-9_]{1,64}$/.test(parsed.code)
      ? parsed.code
      : null;
  } catch {
    return null;
  }
}

/**
 * The api's client of the internal `report-renderer` (step AI-7b D4, contract `report-render/1`,
 * design §4.1; ADR-0112): `POST ${REPORT_RENDER_URL}/v1/render/pdf` with the bearer token, the
 * request id and `{ v: 1, htmlBase64, sourceSha256, header }`, bounded by
 * REPORT_RENDER_TIMEOUT_MS. The response body is read up to ASSISTANT_REPORT_PDF_MAX_BYTES + 1;
 * a PDF is accepted only with `200`, `content-type: application/pdf`, the echoed source SHA-256,
 * `x-report-render-version: report-render/1`, an integer page count ≥ 1 and a `%PDF-` body.
 * Failures map to `503 assistant_report_pdf_busy` (renderer `503 render_busy`, its Retry-After),
 * `413 assistant_report_pdf_too_large` (renderer 413 or a body over the bound) and otherwise
 * `503 assistant_report_pdf_unavailable` (Retry-After 10); `400`/`401`/`422` are logged as errors
 * (`report_render_contract`: a misconfiguration). Logs carry ids, codes, sizes and durations,
 * never the HTML, header texts, PDF bytes or the token.
 */
@Injectable()
export class ReportRenderClient {
  private readonly logger = new Logger(ReportRenderClient.name);

  constructor(@Inject(API_CONFIG) private readonly config: AssistantConfig) {}

  async render(request: ReportRenderRequest): Promise<RenderedReportPdf> {
    const started = Date.now();
    const requestId =
      request.requestId !== undefined && REQUEST_ID.test(request.requestId)
        ? request.requestId
        : undefined;
    const log = (reason: FailureReason, extra: Record<string, unknown> = {}) => ({
      message: 'Assistant report PDF render failed',
      requestId,
      code: reason,
      htmlBytes: request.html.length,
      durationMs: Date.now() - started,
      ...extra,
    });
    const unavailable = (
      reason: FailureReason,
      extra: Record<string, unknown> = {},
    ): CodedHttpException => {
      this.logger.warn(log(reason, extra));
      return assistantReportPdfUnavailable(REPORT_PDF_UNAVAILABLE_RETRY_SECONDS);
    };

    let response: Response;
    try {
      response = await fetch(`${this.config.REPORT_RENDER_URL}${REPORT_RENDER_PATH}`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.config.REPORT_RENDER_TOKEN ?? ''}`,
          'content-type': 'application/json',
          ...(requestId !== undefined && { 'x-request-id': requestId }),
        },
        body: JSON.stringify({
          v: 1,
          htmlBase64: request.html.toString('base64'),
          sourceSha256: request.sourceSha256,
          header: request.header,
        }),
        redirect: 'error',
        signal: AbortSignal.timeout(this.config.REPORT_RENDER_TIMEOUT_MS),
      });
    } catch (error) {
      throw unavailable(isTimeout(error) ? 'timeout' : 'network');
    }

    if (response.status !== 200) {
      const code = await errorCodeOf(response);
      const extra = { status: response.status, rendererCode: code };
      if (response.status === 503 && code === 'render_busy') {
        this.logger.warn(log('busy', extra));
        throw assistantReportPdfBusy(
          retryAfterOf(response.headers.get('retry-after'), REPORT_PDF_BUSY_RETRY_SECONDS),
        );
      }
      if (response.status === 413) {
        this.logger.warn(log('too_large', extra));
        throw assistantReportPdfTooLarge();
      }
      if (response.status === 400 || response.status === 401 || response.status === 422) {
        this.logger.error({ ...log('contract', extra), code: 'report_render_contract' });
        throw assistantReportPdfUnavailable(REPORT_PDF_UNAVAILABLE_RETRY_SECONDS);
      }
      throw unavailable(
        response.status === 503 ? 'not_ready' : response.status >= 500 ? 'server_error' : 'status',
        extra,
      );
    }

    const contentType = (response.headers.get('content-type') ?? '').split(';')[0]!.trim();
    const echo = response.headers.get('x-report-render-source-sha256');
    const version = response.headers.get('x-report-render-version');
    const pagesHeader = response.headers.get('x-report-render-pages') ?? '';
    const pages = /^[1-9]\d{0,5}$/.test(pagesHeader) ? Number(pagesHeader) : 0;
    const violation =
      contentType.toLowerCase() !== REPORT_PDF_CONTENT_TYPE
        ? 'content_type'
        : echo === null || !SHA256_HEX.test(echo) || echo !== request.sourceSha256
          ? 'source_sha256'
          : version !== REPORT_RENDER_CONTRACT
            ? 'version'
            : pages < 1
              ? 'pages'
              : null;
    if (violation !== null) {
      await response.body?.cancel().catch(() => undefined);
      throw unavailable('contract', { violation });
    }
    const declared = Number(response.headers.get('content-length') ?? '');
    if (Number.isFinite(declared) && declared > this.config.ASSISTANT_REPORT_PDF_MAX_BYTES) {
      await response.body?.cancel().catch(() => undefined);
      this.logger.warn(log('too_large', { pdfBytes: declared }));
      throw assistantReportPdfTooLarge();
    }
    let bytes: Buffer;
    try {
      bytes = await readBounded(response.body, this.config.ASSISTANT_REPORT_PDF_MAX_BYTES);
    } catch (error) {
      if (error instanceof TooLarge) {
        this.logger.warn(log('too_large'));
        throw assistantReportPdfTooLarge();
      }
      throw unavailable(isTimeout(error) ? 'timeout' : 'network');
    }
    if (bytes.subarray(0, 5).toString('latin1') !== '%PDF-') {
      throw unavailable('contract', { violation: 'not_pdf', pdfBytes: bytes.length });
    }
    this.logger.log({
      message: 'Assistant report PDF rendered',
      requestId,
      htmlBytes: request.html.length,
      pdfBytes: bytes.length,
      pages,
      durationMs: Date.now() - started,
    });
    return { bytes, pages, renderer: REPORT_RENDER_CONTRACT };
  }
}

function isTimeout(error: unknown): boolean {
  const name = (error as { name?: unknown } | null)?.name;
  return name === 'TimeoutError' || name === 'AbortError';
}
