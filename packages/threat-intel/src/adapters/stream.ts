import type {
  GuardedGetRequest,
  GuardedGetResponse,
  GuardedGetResult,
} from '@email-gateway/url-security';
import { StringDecoder } from 'node:string_decoder';
import {
  FeedSyncError,
  type FeedHttpClient,
  type FeedSyncContext,
  type TiSyncCursor,
} from '../types';

/**
 * Shared plumbing of the adapters: the bridge from the client's callback API to an async
 * iterator (with back-pressure: one item in flight), the bounded line reader, the bounded
 * whole-body reader, conditional-request headers and the mapping of a failed GET onto a
 * `FeedSyncError`.
 */

/** Raised inside `produce` when the iterator was abandoned (never reaches the caller). */
class AbandonedError extends Error {
  constructor() {
    super('abandoned');
  }
}

/**
 * Runs one GET whose `produce` callback emits items while it reads the body; yields them as they
 * come (the producer waits until each item is taken) and returns the GET result when done. When
 * the consumer stops early the request is aborted.
 */
export async function* streamGet<B>(
  http: FeedHttpClient,
  request: GuardedGetRequest,
  produce: (response: GuardedGetResponse, emit: (item: B) => Promise<void>) => Promise<void>,
): AsyncGenerator<B, GuardedGetResult<void>> {
  const controller = new AbortController();
  const signal = request.signal
    ? AbortSignal.any([request.signal, controller.signal])
    : controller.signal;
  const queue: B[] = [];
  const wake: { reader: (() => void) | null; writer: (() => void) | null } = {
    reader: null,
    writer: null,
  };
  let finished = false;
  const wakeReader = (): void => {
    const resolve = wake.reader;
    wake.reader = null;
    resolve?.();
  };
  const wakeWriter = (): void => {
    const resolve = wake.writer;
    wake.writer = null;
    resolve?.();
  };
  const emit = async (item: B): Promise<void> => {
    if (controller.signal.aborted) throw new AbandonedError();
    queue.push(item);
    wakeReader();
    while (queue.length > 0 && !controller.signal.aborted) {
      await new Promise<void>((resolve) => {
        wake.writer = resolve;
      });
    }
    if (controller.signal.aborted) throw new AbandonedError();
  };
  const result = http
    .fetch({ ...request, signal }, (response) => produce(response, emit))
    .finally(() => {
      finished = true;
      wakeReader();
    });
  // Marked handled at once; awaited below.
  result.catch(() => undefined);
  try {
    for (;;) {
      if (queue.length > 0) {
        const item = queue.shift() as B;
        wakeWriter();
        yield item;
        continue;
      }
      if (finished) break;
      await new Promise<void>((resolve) => {
        wake.reader = resolve;
      });
    }
    return await result;
  } finally {
    controller.abort();
    wakeWriter();
  }
}

/** Reads the whole decoded body up to `maxBytes`; more is `too_large`. */
export async function readBody(response: GuardedGetResponse, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > maxBytes) throw new FeedSyncError('too_large', 'document_limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

/** Parses a JSON document (any failure, including too deep nesting, is `parse_error`). */
export function parseJson(bytes: Buffer): unknown {
  try {
    return JSON.parse(stripBom(bytes.toString('utf8'))) as unknown;
  } catch {
    throw new FeedSyncError('parse_error', 'invalid_json');
  }
}

const stripBom = (text: string): string => (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);

export interface Line {
  text: string;
  /** Longer than the limit: `text` is empty and the line was skipped. */
  tooLong: boolean;
}

/**
 * Splits a byte stream into UTF-8 lines (LF or CRLF), each ≤ `maxBytes`; a longer line is
 * reported once as `tooLong` and its bytes are discarded up to the next LF (memory stays bounded).
 */
export async function* lines(body: AsyncIterable<Buffer>, maxBytes: number): AsyncGenerator<Line> {
  let parts: Buffer[] = [];
  let size = 0;
  let skipping = false;
  let first = true;
  const finish = (buffer: Buffer): Line => {
    let text = buffer.toString('utf8');
    if (text.endsWith('\r')) text = text.slice(0, -1);
    if (first) {
      text = stripBom(text);
      first = false;
    }
    return { text, tooLong: false };
  };
  for await (const chunk of body) {
    let start = 0;
    for (;;) {
      const lf = chunk.indexOf(0x0a, start);
      const end = lf < 0 ? chunk.length : lf;
      if (!skipping) {
        const piece = chunk.subarray(start, end);
        if (size + piece.length > maxBytes) {
          skipping = true;
          parts = [];
          size = 0;
          first = false;
          yield { text: '', tooLong: true };
        } else {
          parts.push(piece);
          size += piece.length;
        }
      }
      if (lf < 0) break;
      if (!skipping) {
        yield finish(Buffer.concat(parts, size));
      }
      parts = [];
      size = 0;
      skipping = false;
      start = lf + 1;
    }
  }
  if (!skipping && size > 0) yield finish(Buffer.concat(parts, size));
}

/** Incremental UTF-8 decoding of a byte stream into text chunks. */
export async function* textChunks(body: AsyncIterable<Buffer>): AsyncGenerator<string> {
  const decoder = new StringDecoder('utf8');
  let first = true;
  for await (const chunk of body) {
    let text = decoder.write(chunk);
    if (first && text.length > 0) {
      text = stripBom(text);
      first = false;
    }
    if (text) yield text;
  }
  const rest = decoder.end();
  if (rest) yield rest;
}

/** `If-None-Match` / `If-Modified-Since` from a stored cursor. */
export function conditionalHeaders(cursor: TiSyncCursor | null): Record<string, string> {
  const headers: Record<string, string> = {};
  if (cursor?.etag) headers['If-None-Match'] = cursor.etag;
  if (cursor?.lastModified) headers['If-Modified-Since'] = cursor.lastModified;
  return headers;
}

/** The validators of a response as a cursor (bounded; absent when the server sent none). */
export function validatorCursor(headers: Readonly<Record<string, string>>): TiSyncCursor {
  const cursor: TiSyncCursor = {};
  const etag = headers.etag;
  if (etag && etag.length <= 256 && !/[\r\n]/.test(etag)) cursor.etag = etag;
  const lastModified = headers['last-modified'];
  if (lastModified && lastModified.length <= 64 && !/[\r\n]/.test(lastModified)) {
    cursor.lastModified = lastModified;
  }
  return cursor;
}

/** A failed GET as the run's error (the outcomes are `TI_SYNC_ERROR_CODES`). */
export function failure(result: GuardedGetResult<unknown>): FeedSyncError {
  if (result.outcome === 'succeeded' || result.outcome === 'not_modified') {
    return new FeedSyncError('internal', 'not_a_failure');
  }
  return new FeedSyncError(result.outcome, result.errorCode, result.httpStatus);
}

/** The context's abort signal (the worker's deadline / cancellation). */
export const signalOf = (ctx: FeedSyncContext): AbortSignal => ctx.signal;

/** Throws when the run was cancelled or reached its deadline. */
export function checkAborted(ctx: FeedSyncContext): void {
  if (ctx.signal.aborted) throw new FeedSyncError('timeout', 'deadline');
}
