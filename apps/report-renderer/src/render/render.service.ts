import { createHash, timingSafeEqual } from 'node:crypto';
import type { Logger } from '@email-gateway/logger';
import type { Browser } from 'playwright-core';
import type { RendererConfig } from '../config';
import { Admission, AdmissionAbortedError } from './admission';
import { BrowserUnavailableError, type BrowserPool } from './browser-pool';
import {
  RenderError,
  type RenderErrorCode,
  type RenderHeader,
  renderRequestSchema,
  REQUEST_ID,
} from './contract';
import { countPdfPages, isPdf } from './page-count';
import {
  RenderAbortedError,
  renderJob,
  RenderTimeoutError,
  type RenderJobInput,
  type RenderJobOutput,
} from './render-job';
import type { RenderMetricsSink } from './render-metrics';

/** The request body as read by the body reader (bounded): the bytes, or "over the limit". */
export type RawBody = { kind: 'bytes'; bytes: Buffer } | { kind: 'too_large' } | { kind: 'none' };

export interface RenderCall {
  authorization: string | undefined;
  contentType: string | undefined;
  requestId: string | undefined;
  body: RawBody;
  /** Aborted when the client went away. */
  signal?: AbortSignal | undefined;
}

export type RenderOutcome =
  | {
      ok: true;
      pdf: Buffer;
      pages: number;
      blocked: number;
      sourceSha256: string;
      chromium: string;
    }
  | { ok: false; code: RenderErrorCode | 'aborted' };

export type RenderConfig = Pick<
  RendererConfig,
  | 'REPORT_RENDER_TOKEN'
  | 'REPORT_RENDER_CONCURRENCY'
  | 'REPORT_RENDER_QUEUE_MAX'
  | 'REPORT_RENDER_JOB_TIMEOUT_MS'
  | 'REPORT_RENDER_MAX_HTML_BYTES'
  | 'REPORT_RENDER_MAX_PDF_BYTES'
  | 'REPORT_RENDER_MAX_PAGES'
>;

export interface RenderServiceOptions {
  config: RenderConfig;
  pool: Pick<BrowserPool, 'ready' | 'run' | 'requestRestart' | 'browserVersion' | 'restarts'>;
  logger: Logger;
  metrics: RenderMetricsSink;
  /** Tests: replaces the Chromium job. */
  job?: (browser: Browser, input: RenderJobInput) => Promise<RenderJobOutput>;
  now?: () => number;
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** What one request logs: sizes, counts, codes. NEVER html, header values or bytes (I33). */
interface RenderLog {
  requestId: string | null;
  outcome: string;
  htmlBytes: number | null;
  pdfBytes: number | null;
  pages: number | null;
  blocked: number | null;
  durationMs: number;
  browserRestarts: number;
}

/**
 * `POST /v1/render/pdf` (contract `report-render/1`, design §4.1, I32, I33): authentication,
 * strict validation, SHA-256 re-verification, admission, the inert Chromium render and the output
 * checks. Framework-free; the controller only translates the outcome into HTTP.
 */
export class RenderService {
  private readonly admission: Admission;
  private readonly token: Buffer;
  private readonly job: (browser: Browser, input: RenderJobInput) => Promise<RenderJobOutput>;
  private readonly now: () => number;

  constructor(private readonly options: RenderServiceOptions) {
    const c = options.config;
    this.token = Buffer.from(c.REPORT_RENDER_TOKEN, 'utf8');
    this.admission = new Admission(
      c.REPORT_RENDER_CONCURRENCY,
      c.REPORT_RENDER_QUEUE_MAX,
      (inflight, queued) => options.metrics.admission(inflight, queued),
    );
    this.job = options.job ?? renderJob;
    this.now = options.now ?? Date.now;
  }

  /** Constant-time comparison of `Bearer <token>` (equal-length buffers only). */
  authorized(authorization: string | undefined): boolean {
    if (!authorization?.startsWith('Bearer ')) return false;
    const given = Buffer.from(authorization.slice('Bearer '.length), 'utf8');
    if (given.length !== this.token.length) {
      // Same work for a wrong length, so the length is not observable by timing either.
      timingSafeEqual(this.token, this.token);
      return false;
    }
    return timingSafeEqual(given, this.token);
  }

  async render(call: RenderCall): Promise<RenderOutcome> {
    const started = this.now();
    const log: RenderLog = {
      requestId:
        call.requestId !== undefined && REQUEST_ID.test(call.requestId) ? call.requestId : null,
      outcome: 'ok',
      htmlBytes: null,
      pdfBytes: null,
      pages: null,
      blocked: null,
      durationMs: 0,
      browserRestarts: 0,
    };
    let outcome: RenderOutcome;
    try {
      outcome = await this.execute(call, log);
    } catch (error) {
      outcome = { ok: false, code: this.codeOf(error) };
      if (outcome.code === 'render_failed')
        log.outcome = `render_failed:${error instanceof Error ? error.name : typeof error}`;
    }
    if (!outcome.ok && !log.outcome.startsWith('render_failed:')) log.outcome = outcome.code;
    const metricOutcome = outcome.ok ? 'ok' : outcome.code;
    log.durationMs = this.now() - started;
    log.browserRestarts = this.options.pool.restarts;
    this.options.metrics.request(metricOutcome, log.durationMs / 1000);
    if (log.blocked) this.options.metrics.blocked(log.blocked);
    const message = 'report render finished';
    if (outcome.ok || metricOutcome === 'aborted') this.options.logger.info(log, message);
    else if (metricOutcome === 'render_failed' || metricOutcome === 'render_timeout')
      this.options.logger.error(log, message);
    else this.options.logger.warn(log, message);
    return outcome;
  }

  private codeOf(error: unknown): RenderErrorCode | 'aborted' {
    if (error instanceof RenderError) return error.code;
    if (error instanceof AdmissionAbortedError || error instanceof RenderAbortedError)
      return 'aborted';
    if (error instanceof BrowserUnavailableError) return 'render_not_ready';
    return 'render_failed';
  }

  private async execute(call: RenderCall, log: RenderLog): Promise<RenderOutcome> {
    const c = this.options.config;
    if (!this.authorized(call.authorization)) throw new RenderError('render_unauthorized');
    if (call.body.kind === 'too_large') throw new RenderError('render_html_too_large');
    const mediaType = call.contentType?.split(';')[0]?.trim().toLowerCase();
    if (call.body.kind !== 'bytes' || mediaType !== 'application/json')
      throw new RenderError('render_invalid_request');

    const { html, sourceSha256, header } = this.decode(call.body.bytes, log);

    if (!this.options.pool.ready) throw new RenderError('render_not_ready');
    const release = await this.admission.acquire(call.signal);
    try {
      const output = await this.options.pool.run(async (browser) => {
        try {
          return await this.job(browser, {
            html,
            header,
            deadlineMs: c.REPORT_RENDER_JOB_TIMEOUT_MS,
            signal: call.signal,
          });
        } catch (error) {
          if (error instanceof RenderTimeoutError) {
            log.blocked = error.blocked;
            this.options.pool.requestRestart('timeout');
          }
          throw error;
        }
      });
      log.blocked = output.blocked;
      log.pdfBytes = output.pdf.length;
      if (!isPdf(output.pdf)) throw new RenderError('render_failed');
      if (output.pdf.length > c.REPORT_RENDER_MAX_PDF_BYTES)
        throw new RenderError('render_pdf_too_large');
      const pages = countPdfPages(output.pdf);
      log.pages = pages;
      if (pages < 1) throw new RenderError('render_failed');
      if (pages > c.REPORT_RENDER_MAX_PAGES) throw new RenderError('render_too_many_pages');
      return {
        ok: true,
        pdf: output.pdf,
        pages,
        blocked: output.blocked,
        sourceSha256,
        chromium: this.options.pool.browserVersion ?? 'unknown',
      };
    } finally {
      release();
    }
  }

  /** JSON → strict schema → base64 → size cap → UTF-8 → SHA-256 (§4.1). */
  private decode(
    body: Buffer,
    log: RenderLog,
  ): { html: Buffer; sourceSha256: string; header: RenderHeader } {
    let json: unknown;
    try {
      json = JSON.parse(body.toString('utf8'));
    } catch {
      throw new RenderError('render_invalid_request');
    }
    const parsed = renderRequestSchema.safeParse(json);
    if (!parsed.success) throw new RenderError('render_invalid_request');
    const { htmlBase64, sourceSha256, header } = parsed.data;
    if (htmlBase64.length % 4 !== 0 || !BASE64.test(htmlBase64))
      throw new RenderError('render_invalid_request');
    const padding = htmlBase64.endsWith('==') ? 2 : htmlBase64.endsWith('=') ? 1 : 0;
    const decodedLength = (htmlBase64.length / 4) * 3 - padding;
    log.htmlBytes = decodedLength;
    if (decodedLength > this.options.config.REPORT_RENDER_MAX_HTML_BYTES)
      throw new RenderError('render_html_too_large');
    const html = Buffer.from(htmlBase64, 'base64');
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(html);
    } catch {
      throw new RenderError('render_invalid_request');
    }
    if (createHash('sha256').update(html).digest('hex') !== sourceSha256)
      throw new RenderError('render_source_mismatch');
    return { html, sourceSha256, header };
  }
}
