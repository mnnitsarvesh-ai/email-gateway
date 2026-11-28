import type { GuardedGetResult } from '@email-gateway/url-security';
import { parseSourceConfig, type PlainListConfig } from '../config';
import type { FeedBatch, FeedProvider, FeedSyncContext } from '../types';
import { BatchBuilder } from './fields';
import { conditionalHeaders, failure, lines, streamGet, validatorCursor } from './stream';

/**
 * `plain_list` (TI10): one value per line, streamed. Empty lines and lines starting with a
 * comment prefix (default `#`, `;`) are skipped; the value is the line up to its first whitespace
 * (trailing comments are ignored); a line longer than `maxLineBytes` (4 096) is rejected
 * `too_long`. The type is the configured `indicatorType` or `auto`. Snapshot semantics: the last
 * batch is `complete` unless a limit was hit. Conditional requests use the stored ETag /
 * Last-Modified; a 304 is `notModified` (nothing written, nothing removed).
 */

export const PLAIN_LIST_ADAPTER_VERSION = 'ti-adapter-plain_list/1';
const DEFAULT_COMMENT_PREFIXES = ['#', ';'];

export class PlainListAdapter implements FeedProvider {
  readonly format = 'plain_list' as const;
  readonly version = PLAIN_LIST_ADAPTER_VERSION;

  validateConfig(config: unknown): PlainListConfig {
    return parseSourceConfig('plain_list', config);
  }

  async *sync(ctx: FeedSyncContext): AsyncGenerator<FeedBatch> {
    const config = this.validateConfig(ctx.source.config);
    const prefixes = config.commentPrefixes ?? DEFAULT_COMMENT_PREFIXES;
    const builder = new BatchBuilder(ctx.limits);
    const stream = streamGet<FeedBatch>(
      ctx.http,
      {
        url: ctx.source.url,
        accept: 'text/plain, */*;q=0.5',
        headers: conditionalHeaders(ctx.source.cursor),
        maxBodyBytes: ctx.limits.maxBytes,
        signal: ctx.signal,
      },
      async (response, emit) => {
        for await (const line of lines(response.body, ctx.limits.maxLineBytes)) {
          if (line.tooLong) {
            builder.reject('too_long');
            continue;
          }
          const text = line.text.trim();
          if (!text || prefixes.some((p) => text.startsWith(p))) continue;
          const value = text.split(/\s/, 1)[0] as string;
          if (!builder.add({ value, typeHint: config.indicatorType })) break;
          if (builder.full) await emit(builder.take({ complete: false }));
        }
      },
    );
    let step = await stream.next();
    while (!step.done) {
      yield step.value;
      step = await stream.next();
    }
    const result: GuardedGetResult<void> = step.value;
    if (result.outcome === 'not_modified') {
      yield { entries: [], complete: false, notModified: true, pages: 1, httpStatus: 304 };
      return;
    }
    if (result.outcome === 'too_large') {
      // Streamed entries before the cap are kept; the run is partial (no removals).
      builder.warn('byte_limit');
      yield builder.take({ complete: false, pages: 1, bytes: result.bytes });
      return;
    }
    if (result.outcome !== 'succeeded') throw failure(result);
    yield builder.take({
      complete: !builder.limitReached,
      cursor: validatorCursor(result.headers),
      pages: 1,
      bytes: result.bytes,
      httpStatus: result.httpStatus,
    });
  }
}
