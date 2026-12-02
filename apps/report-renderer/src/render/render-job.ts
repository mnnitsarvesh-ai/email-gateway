import type { Browser, BrowserContext, Route } from 'playwright-core';
import { CONTEXT_OPTIONS, pdfOptions } from './chromium';
import { DOCUMENT_URL, RenderError, type RenderHeader } from './contract';

/** Request router state of one render: one fulfilment, a count of everything aborted. */
export interface DocumentRouter {
  readonly handler: (route: Route) => Promise<void>;
  /** Requests aborted (everything except the single document request). */
  readonly blocked: () => number;
}

/**
 * The context router (D1): fulfils ONLY the first navigation request whose URL is exactly
 * DOCUMENT_URL with the verified bytes and aborts every other request, counting it. Sub-resource
 * requests are aborted with `blockedbyclient`. Other NAVIGATION requests (a second load of the
 * document URL, a meta refresh, an iframe) are aborted with `aborted`: Chromium replaces the
 * frame's document with its error page on `blockedbyclient`, which would print the error page
 * instead of the report (found by the WP1 integration test; nothing is loaded either way).
 * `data:` URIs never reach the router.
 */
export function documentRouter(html: Buffer): DocumentRouter {
  let served = false;
  let blocked = 0;
  return {
    blocked: () => blocked,
    handler: async (route: Route): Promise<void> => {
      const request = route.request();
      const navigation = request.isNavigationRequest();
      if (!served && navigation && request.url() === DOCUMENT_URL) {
        served = true;
        await route.fulfill({
          status: 200,
          contentType: 'text/html; charset=utf-8',
          body: html,
        });
        return;
      }
      blocked += 1;
      await route.abort(navigation ? 'aborted' : 'blockedbyclient').catch(() => undefined);
    },
  };
}

export interface RenderJobInput {
  html: Buffer;
  header: RenderHeader;
  deadlineMs: number;
  /** Aborted when the caller went away (the context is closed, the job ends). */
  signal?: AbortSignal | undefined;
}

export interface RenderJobOutput {
  pdf: Buffer;
  blocked: number;
}

/** After the deadline, how long the job may take to unwind once its context is closed. */
export const UNWIND_GRACE_MS = 2000;

/** The job hit its deadline: the caller restarts the browser and answers `render_timeout`. */
export class RenderTimeoutError extends RenderError {
  constructor(readonly blocked: number) {
    super('render_timeout');
  }
}

/** The caller went away before the render finished. */
export class RenderAbortedError extends Error {
  constructor() {
    super('render aborted');
    this.name = 'RenderAbortedError';
  }
}

/**
 * One render in a fresh incognito context (D1): route, navigate to the document URL (`load`),
 * print media, `page.pdf`. The context is always closed. Navigation + PDF share one deadline;
 * past it the context is closed and the job fails with RenderTimeoutError.
 */
export async function renderJob(browser: Browser, input: RenderJobInput): Promise<RenderJobOutput> {
  const router = documentRouter(input.html);
  let context: BrowserContext | null = null;
  let closed = false;
  const closeContext = async (): Promise<void> => {
    closed = true;
    if (context) await context.close().catch(() => undefined);
  };

  const work = (async (): Promise<Buffer> => {
    const created = await browser.newContext({ ...CONTEXT_OPTIONS });
    context = created;
    if (closed) {
      await created.close().catch(() => undefined);
      throw new RenderAbortedError();
    }
    await created.route('**/*', router.handler);
    const page = await created.newPage();
    await page.goto(DOCUMENT_URL, { waitUntil: 'load', timeout: input.deadlineMs });
    await page.emulateMedia({ media: 'print' });
    return page.pdf(pdfOptions(input.header));
  })();

  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  const stop = new Promise<'timeout' | 'aborted'>((resolve) => {
    timer = setTimeout(() => resolve('timeout'), input.deadlineMs);
    if (input.signal) {
      onAbort = () => resolve('aborted');
      if (input.signal.aborted) onAbort();
      else input.signal.addEventListener('abort', onAbort, { once: true });
    }
  });

  try {
    const outcome = await Promise.race([work.then((pdf) => ({ pdf })), stop]);
    if (typeof outcome === 'object') return { pdf: outcome.pdf, blocked: router.blocked() };
    // Deadline or caller gone: close the context so navigation/printing fail fast, then let
    // the job unwind (bounded) before the browser is released.
    void closeContext();
    await Promise.race([work.catch(() => undefined), sleep(UNWIND_GRACE_MS)]);
    if (outcome === 'timeout') throw new RenderTimeoutError(router.blocked());
    throw new RenderAbortedError();
  } finally {
    clearTimeout(timer);
    if (onAbort) input.signal?.removeEventListener('abort', onAbort);
    work.catch(() => undefined);
    await closeContext();
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms).unref();
  });
}
