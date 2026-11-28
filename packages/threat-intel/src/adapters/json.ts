import { parseSourceConfig, type JsonConfig } from '../config';
import type { FeedBatch, FeedProvider, FeedSyncContext, RawFeedEntry } from '../types';
import { FeedSyncError } from '../types';
import {
  BatchBuilder,
  categoryFromText,
  confidenceFrom,
  dateFrom,
  externalIdFrom,
  hintOf,
  severityFromText,
  tagsFrom,
  typeFromText,
} from './fields';
import {
  conditionalHeaders,
  failure,
  lines,
  parseJson,
  readBody,
  streamGet,
  validatorCursor,
} from './stream';

/**
 * `json` (TI10): a JSON document per page (≤ `maxJsonBytes`) with the items array at
 * `itemsPointer`, or NDJSON (one item per line, streamed, each line ≤ `maxLineBytes` … bounded by
 * `maxJsonBytes`). Fields are RFC 6901 pointers relative to each item. Pagination follows the URL
 * at `nextPointer` of each page document — same origin only (another origin fails the run
 * `blocked`), never twice the same URL, at most `maxPages` (then `page_limit`, partial). The first
 * request is conditional (stored ETag / Last-Modified).
 */

export const JSON_ADAPTER_VERSION = 'ti-adapter-json/1';
const MAX_NDJSON_LINE = 65_536;

/** Resolves an RFC 6901 pointer (`''` = the document); undefined when absent. */
export function resolvePointer(document: unknown, pointer: string): unknown {
  if (pointer === '') return document;
  if (!pointer.startsWith('/')) return undefined;
  let current: unknown = document;
  for (const raw of pointer.slice(1).split('/')) {
    const token = raw.replace(/~1/g, '/').replace(/~0/g, '~');
    if (Array.isArray(current)) {
      if (!/^(0|[1-9][0-9]*)$/.test(token)) return undefined;
      current = current[Number(token)];
    } else if (current !== null && typeof current === 'object') {
      if (!Object.prototype.hasOwnProperty.call(current, token)) return undefined;
      current = (current as Record<string, unknown>)[token];
    } else {
      return undefined;
    }
  }
  return current;
}

export class JsonAdapter implements FeedProvider {
  readonly format = 'json' as const;
  readonly version = JSON_ADAPTER_VERSION;

  validateConfig(config: unknown): JsonConfig {
    return parseSourceConfig('json', config);
  }

  sync(ctx: FeedSyncContext): AsyncGenerator<FeedBatch> {
    const config = this.validateConfig(ctx.source.config);
    return config.ndjson ? this.ndjson(ctx, config) : this.pages(ctx, config);
  }

  private async *ndjson(ctx: FeedSyncContext, config: JsonConfig): AsyncGenerator<FeedBatch> {
    const builder = new BatchBuilder(ctx.limits);
    const lineCap = Math.min(MAX_NDJSON_LINE, ctx.limits.maxJsonBytes);
    const stream = streamGet<FeedBatch>(
      ctx.http,
      {
        url: ctx.source.url,
        accept: 'application/x-ndjson, application/json;q=0.9, */*;q=0.5',
        headers: conditionalHeaders(ctx.source.cursor),
        maxBodyBytes: ctx.limits.maxBytes,
        signal: ctx.signal,
      },
      async (response, emit) => {
        for await (const line of lines(response.body, lineCap)) {
          if (line.tooLong) {
            builder.reject('too_long');
            continue;
          }
          const text = line.text.trim();
          if (!text) continue;
          let item: unknown;
          try {
            item = JSON.parse(text) as unknown;
          } catch {
            builder.reject('invalid_value');
            continue;
          }
          const entry = toEntry(config, item);
          if (entry === null) {
            builder.reject('invalid_value');
            continue;
          }
          if (!builder.add(entry)) return;
          if (builder.full) await emit(builder.take({ complete: false }));
        }
      },
    );
    let step = await stream.next();
    while (!step.done) {
      yield step.value;
      step = await stream.next();
    }
    const result = step.value;
    if (result.outcome === 'not_modified') {
      yield { entries: [], complete: false, notModified: true, pages: 1, httpStatus: 304 };
      return;
    }
    if (result.outcome === 'too_large') {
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

  private async *pages(ctx: FeedSyncContext, config: JsonConfig): AsyncGenerator<FeedBatch> {
    const builder = new BatchBuilder(ctx.limits);
    const origin = new URL(ctx.source.url).origin;
    const seen = new Set<string>();
    let url: string | null = ctx.source.url;
    let pages = 0;
    let firstCursor: ReturnType<typeof validatorCursor> | undefined;
    while (url !== null) {
      if (pages >= ctx.limits.maxPages) {
        builder.warn('page_limit');
        yield builder.take({ complete: false });
        return;
      }
      seen.add(url);
      const result = await ctx.http.fetch(
        {
          url,
          accept: 'application/json, */*;q=0.5',
          headers: pages === 0 ? conditionalHeaders(ctx.source.cursor) : {},
          maxBodyBytes: Math.min(ctx.limits.maxBytes, ctx.limits.maxJsonBytes),
          signal: ctx.signal,
        },
        async (response) => parseJson(await readBody(response, ctx.limits.maxJsonBytes)),
      );
      pages += 1;
      if (result.outcome === 'not_modified' && pages === 1) {
        yield { entries: [], complete: false, notModified: true, pages: 1, httpStatus: 304 };
        return;
      }
      if (result.outcome === 'not_modified')
        throw new FeedSyncError('http_status', 'http_304', 304);
      if (result.outcome !== 'succeeded') throw failure(result);
      if (pages === 1) firstCursor = validatorCursor(result.headers);
      const document = result.value;
      const items = resolvePointer(document, config.itemsPointer);
      if (!Array.isArray(items)) throw new FeedSyncError('parse_error', 'items_not_array');
      let stopped = false;
      for (const item of items) {
        const entry = toEntry(config, item);
        if (entry === null) {
          builder.reject('invalid_value');
          continue;
        }
        if (!builder.add(entry)) {
          stopped = true;
          break;
        }
        if (builder.full) yield builder.take({ complete: false });
      }
      // Per-page accounting goes with the next emitted batch.
      if (stopped) {
        yield builder.take({ complete: false, pages, bytes: result.bytes });
        return;
      }
      url = nextUrl(config, document, result.url, origin, seen);
      if (url === null) {
        // Validators only describe a single-page document.
        yield builder.take({
          complete: true,
          ...(pages === 1 && firstCursor ? { cursor: firstCursor } : {}),
          pages,
          bytes: result.bytes,
          httpStatus: result.httpStatus,
        });
        return;
      }
    }
  }
}

/** The next page URL (absolute or relative to the page), same origin only, never seen before. */
function nextUrl(
  config: JsonConfig,
  document: unknown,
  pageUrl: string,
  origin: string,
  seen: ReadonlySet<string>,
): string | null {
  if (config.nextPointer === undefined) return null;
  const next = resolvePointer(document, config.nextPointer);
  if (next === null || next === undefined || next === '') return null;
  if (typeof next !== 'string' || next.length > 2048) {
    throw new FeedSyncError('parse_error', 'next_invalid');
  }
  let url: URL;
  try {
    url = new URL(next, pageUrl);
  } catch {
    throw new FeedSyncError('parse_error', 'next_invalid');
  }
  url.hash = '';
  if (url.origin !== origin) throw new FeedSyncError('blocked', 'next_cross_origin');
  if (seen.has(url.href)) throw new FeedSyncError('parse_error', 'pagination_loop');
  return url.href;
}

function toEntry(config: JsonConfig, item: unknown): RawFeedEntry | null {
  const field = (name: keyof JsonConfig['fields']): unknown => {
    const pointer = config.fields[name];
    return pointer === undefined ? undefined : resolvePointer(item, pointer);
  };
  const raw = field('value');
  if (typeof raw !== 'string' || raw.trim() === '') return null;
  const typeRaw = field('type');
  const mappedType = typeof typeRaw === 'string' ? typeFromText(typeRaw, config.typeMap) : null;
  if (typeof typeRaw === 'string' && typeRaw.trim() !== '' && mappedType === null) return null;
  const entry: RawFeedEntry = { value: raw.trim(), typeHint: hintOf(mappedType, config.fixedType) };
  const severity = severityFromText(field('severity'), config.severityMap);
  if (severity) entry.severity = severity;
  const confidence = confidenceFrom(field('confidence'));
  if (confidence !== null) entry.confidence = confidence;
  const category = categoryFromText(field('category'), config.categoryMap);
  if (category) entry.category = category;
  const firstSeen = dateFrom(field('firstSeen'));
  if (firstSeen) entry.firstSeen = firstSeen;
  const expires = dateFrom(field('expires'));
  if (expires) entry.expires = expires;
  const externalId = externalIdFrom(field('externalId'));
  if (externalId) entry.externalId = externalId;
  const tags = tagsFrom(field('tags'));
  if (tags.length > 0) entry.tags = tags;
  return entry;
}
