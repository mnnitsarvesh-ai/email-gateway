import type { IncomingMessage, ServerResponse } from 'node:http';
import type { RawBody } from './render.service';

/** Where the body reader leaves the bounded body for the controller. */
export const RAW_BODY = Symbol('reportRenderRawBody');

export type RequestWithRawBody = IncomingMessage & { [RAW_BODY]?: RawBody };

/**
 * After the limit, at most this much more is read and discarded so that the 413 reaches a client
 * that is still sending; beyond it the connection is destroyed.
 */
export const DRAIN_MAX_BYTES = 64 * 1024 * 1024;

/**
 * Bounded body reader of `POST /v1/render/pdf` (D1): reads up to `limit` bytes (the route's
 * limit, ceil(MAX_HTML × 4/3) + 16 KiB) into memory and marks larger bodies `too_large`
 * (413 render_html_too_large) after draining them. Registered on the Express instance before
 * Nest's global JSON parser, which then skips the consumed request; every other route keeps the
 * framework's default limit. A `Content-Length` above the limit is refused without buffering.
 */
export function renderBodyReader(limit: number) {
  return (req: RequestWithRawBody, _res: ServerResponse, next: (error?: unknown) => void): void => {
    if (req.method !== 'POST') {
      next();
      return;
    }
    const declared = Number(req.headers['content-length']);
    let tooLarge = Number.isFinite(declared) && declared > limit;
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    const finish = (body: RawBody): void => {
      if (done) return;
      done = true;
      req[RAW_BODY] = body;
      next();
    };
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (!tooLarge && size > limit) {
        tooLarge = true;
        chunks.length = 0;
      }
      if (tooLarge) {
        if (size > limit + DRAIN_MAX_BYTES) req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () =>
      finish(
        tooLarge
          ? { kind: 'too_large' }
          : size === 0
            ? { kind: 'none' }
            : { kind: 'bytes', bytes: Buffer.concat(chunks, size) },
      ),
    );
    req.on('error', () => {
      done = true;
    });
  };
}
