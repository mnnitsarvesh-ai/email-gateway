import { z } from 'zod';

/** Renderer HTTP contract (design §4.1); echoed in `x-report-render-version`. */
export const RENDER_CONTRACT = 'report-render/1';

/** The only URL the page may load: fulfilled from memory with the verified bytes (D1). */
export const DOCUMENT_URL = 'https://report-render.invalid/report.html';

/** Header value caps (D1), in characters after sanitizing. */
export const HEADER_CAPS = { title: 200, period: 200, generated: 64 } as const;

/** Error codes of `report-render/1` with their status and fixed message (never request data). */
export const RENDER_ERRORS = {
  render_invalid_request: { status: 400, message: 'The render request is invalid.' },
  render_unauthorized: { status: 401, message: 'Authentication is required.' },
  render_html_too_large: { status: 413, message: 'The document is too large.' },
  render_pdf_too_large: { status: 413, message: 'The rendered PDF is too large.' },
  render_too_many_pages: { status: 413, message: 'The rendered PDF has too many pages.' },
  render_source_mismatch: {
    status: 422,
    message: 'The document does not match its SHA-256.',
  },
  render_busy: { status: 503, message: 'The renderer is busy. Retry later.' },
  render_not_ready: { status: 503, message: 'The renderer is not ready.' },
  render_timeout: { status: 504, message: 'The render did not finish in time.' },
  render_failed: { status: 500, message: 'The render failed.' },
} as const;

export type RenderErrorCode = keyof typeof RENDER_ERRORS;

/** `Retry-After` (seconds) of `render_busy`. */
export const BUSY_RETRY_AFTER_SECONDS = 5;

/** A contract error: the code selects the status and the fixed message. */
export class RenderError extends Error {
  constructor(readonly code: RenderErrorCode) {
    super(code);
    this.name = 'RenderError';
  }

  get status(): number {
    return RENDER_ERRORS[this.code].status;
  }
}

/** Strict request body (unknown keys refused). Header values are sanitized later, not here. */
export const renderRequestSchema = z.strictObject({
  v: z.literal(1),
  htmlBase64: z.string().min(1),
  sourceSha256: z.string().regex(/^[0-9a-f]{64}$/),
  header: z.strictObject({
    title: z.string().max(HEADER_CAPS.title),
    period: z.string().max(HEADER_CAPS.period),
    generated: z.string().max(HEADER_CAPS.generated),
  }),
});

export type RenderRequest = z.infer<typeof renderRequestSchema>;
export type RenderHeader = RenderRequest['header'];

/** Optional `x-request-id` (≤ 128 of `[A-Za-z0-9._:-]`); anything else is ignored (not echoed). */
export const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** Body limit of the route: base64 of the HTML cap plus 16 KiB of JSON and header text (D1). */
export function bodyLimitBytes(maxHtmlBytes: number): number {
  return Math.ceil((maxHtmlBytes * 4) / 3) + 16 * 1024;
}
