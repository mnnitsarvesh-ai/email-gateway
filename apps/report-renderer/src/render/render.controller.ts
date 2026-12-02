import { Controller, Inject, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { BUSY_RETRY_AFTER_SECONDS, RENDER_CONTRACT, RENDER_ERRORS } from './contract';
import { RAW_BODY, type RequestWithRawBody } from './body-reader';
import { RenderService } from './render.service';

/**
 * `POST /v1/render/pdf` (contract `report-render/1`, design §4.1). Translation only: the
 * RenderService does the work; error bodies are `{ code, message }` with fixed messages.
 */
@Controller('render')
export class RenderController {
  constructor(@Inject(RenderService) private readonly service: RenderService) {}

  @Post('pdf')
  async pdf(@Req() req: Request, @Res() res: Response): Promise<void> {
    const abort = new AbortController();
    res.on('close', () => {
      if (!res.writableFinished) abort.abort();
    });
    const outcome = await this.service.render({
      authorization: req.header('authorization'),
      contentType: req.header('content-type'),
      requestId: req.header('x-request-id'),
      body: (req as unknown as RequestWithRawBody)[RAW_BODY] ?? { kind: 'none' },
      signal: abort.signal,
    });
    if (res.headersSent || res.destroyed) return;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (outcome.ok) {
      res.status(200);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Length', String(outcome.pdf.length));
      res.setHeader('x-report-render-version', RENDER_CONTRACT);
      res.setHeader('x-report-render-pages', String(outcome.pages));
      res.setHeader('x-report-render-source-sha256', outcome.sourceSha256);
      res.setHeader('x-report-render-blocked-requests', String(outcome.blocked));
      res.setHeader('x-report-render-chromium', outcome.chromium);
      res.end(outcome.pdf);
      return;
    }
    // The caller went away: nobody reads an answer.
    if (outcome.code === 'aborted') {
      res.destroy();
      return;
    }
    const error = RENDER_ERRORS[outcome.code];
    if (outcome.code === 'render_busy')
      res.setHeader('Retry-After', String(BUSY_RETRY_AFTER_SECONDS));
    if (outcome.code === 'render_unauthorized') res.setHeader('WWW-Authenticate', 'Bearer');
    if (outcome.code === 'render_html_too_large') res.setHeader('Connection', 'close');
    res.status(error.status).json({ code: outcome.code, message: error.message });
  }
}
