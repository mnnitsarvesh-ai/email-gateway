import type { ThreatCategory } from '@email-gateway/security-contracts';
import { parseSourceConfig, type StixTaxiiConfig } from '../config';
import type {
  FeedBatch,
  FeedProvider,
  FeedSyncContext,
  RawFeedEntry,
  TiSyncCursor,
} from '../types';
import { FeedSyncError } from '../types';
import { BatchBuilder, dateFrom, externalIdFrom } from './fields';
import { conditionalHeaders, failure, parseJson, readBody, validatorCursor } from './stream';
import { parseStixPattern } from './stix-pattern';

/**
 * `stix_taxii` (TI10): STIX 2.1 indicators from a TAXII 2.1 collection (mode `taxii`) or one
 * bundle over HTTPS (mode `bundle`).
 *
 * - taxii: `GET {collectionObjectsUrl}?added_after=<cursor>&match[type]=indicator&limit=<n>`
 *   (`Accept: application/taxii+json;version=2.1`), envelope `objects` / `more` / `next` (the next
 *   page repeats the filters with `next=`), at most `maxPages` (then `page_limit`). The cursor is
 *   the latest `X-TAXII-Date-Added-Last` (or an object's `date_added`); a stored cursor more than a
 *   day in the future is dropped (`cursor_reset`). Delta semantics: removals happen through
 *   `revoked` and expiry, not by absence.
 * - bundle: one `{ type: 'bundle', objects }` document (≤ `maxJsonBytes`), conditional request.
 *
 * Indicator objects only: `pattern_type` `stix` (absent = stix) with the supported pattern subset
 * (`parseStixPattern`); `confidence` → confidence, `valid_from` → first seen, `valid_until` →
 * expiry, `revoked` → removal, `indicator_types` / `labels` → category (phishing → phishing,
 * malware → malware, c2 / command-and-control → c2, malicious-activity / anomalous-activity /
 * compromised → other, attribution ignored), `labels` → tags, `id` → external id.
 */

export const STIX_TAXII_ADAPTER_VERSION = 'ti-adapter-stix_taxii/1';
export const TAXII_ACCEPT = 'application/taxii+json;version=2.1';
const DEFAULT_PAGE_LIMIT = 500;
const DAY_MS = 86_400_000;

const CATEGORY_BY_LABEL: Readonly<Record<string, ThreatCategory>> = Object.freeze({
  phishing: 'phishing',
  malware: 'malware',
  c2: 'c2',
  'command-and-control': 'c2',
  'malicious-activity': 'other',
  'anomalous-activity': 'other',
  compromised: 'other',
});
const CATEGORY_PRIORITY: readonly ThreatCategory[] = ['phishing', 'malware', 'c2', 'other'];

/** Category of an indicator from its `indicator_types` and `labels` (most specific wins). */
export function stixCategory(object: Record<string, unknown>): ThreatCategory | null {
  const labels = [object.indicator_types, object.labels]
    .flatMap((v): unknown[] => (Array.isArray(v) ? (v as unknown[]) : []))
    .filter((v): v is string => typeof v === 'string')
    .map((v) => v.toLowerCase());
  const found = new Set(labels.map((l) => CATEGORY_BY_LABEL[l]).filter(Boolean));
  return CATEGORY_PRIORITY.find((c) => found.has(c)) ?? null;
}

/** Adds the entries of one STIX object to the builder; false when the entry limit stopped it. */
export function addStixObject(builder: BatchBuilder, object: unknown): boolean {
  if (object === null || typeof object !== 'object' || Array.isArray(object)) return true;
  const o = object as Record<string, unknown>;
  if (o.type !== 'indicator') return true;
  if (o.pattern_type !== undefined && o.pattern_type !== 'stix') {
    builder.reject('unsupported_pattern');
    return true;
  }
  if (typeof o.pattern !== 'string') {
    builder.reject('unsupported_pattern');
    return true;
  }
  const parsed = parseStixPattern(o.pattern);
  if (!parsed.ok) {
    builder.reject(parsed.reason);
    return true;
  }
  for (const reason of parsed.rejected) builder.reject(reason);
  const confidence =
    typeof o.confidence === 'number' &&
    Number.isInteger(o.confidence) &&
    o.confidence >= 0 &&
    o.confidence <= 100
      ? o.confidence
      : null;
  const category = stixCategory(o);
  const firstSeen = dateFrom(o.valid_from);
  const expires = dateFrom(o.valid_until);
  const externalId = externalIdFrom(o.id);
  const tags = (Array.isArray(o.labels) ? o.labels : [])
    .filter((l): l is string => typeof l === 'string')
    .slice(0, 20)
    .map((l) => l.toLowerCase());
  for (const value of parsed.values) {
    const entry: RawFeedEntry = { value: value.value, typeHint: value.type };
    if (confidence !== null) entry.confidence = confidence;
    if (category) entry.category = category;
    if (firstSeen) entry.firstSeen = firstSeen;
    if (expires) entry.expires = expires;
    if (externalId) entry.externalId = externalId;
    if (tags.length > 0) entry.tags = tags;
    if (o.revoked === true) entry.revoked = true;
    if (!builder.add(entry)) return false;
  }
  return true;
}

const isoDate = (value: unknown): string | null => {
  if (typeof value !== 'string' || value.length > 40) return null;
  const date = dateFrom(value);
  return date ? date.toISOString() : null;
};

export class StixTaxiiAdapter implements FeedProvider {
  readonly format = 'stix_taxii' as const;
  readonly version = STIX_TAXII_ADAPTER_VERSION;

  validateConfig(config: unknown): StixTaxiiConfig {
    return parseSourceConfig('stix_taxii', config);
  }

  sync(ctx: FeedSyncContext): AsyncGenerator<FeedBatch> {
    const config = this.validateConfig(ctx.source.config);
    return config.mode === 'bundle' ? this.bundle(ctx) : this.taxii(ctx, config);
  }

  private async *bundle(ctx: FeedSyncContext): AsyncGenerator<FeedBatch> {
    const builder = new BatchBuilder(ctx.limits);
    const result = await ctx.http.fetch(
      {
        url: ctx.source.url,
        accept: 'application/stix+json;version=2.1, application/json;q=0.9',
        headers: conditionalHeaders(ctx.source.cursor),
        maxBodyBytes: Math.min(ctx.limits.maxBytes, ctx.limits.maxJsonBytes),
        signal: ctx.signal,
      },
      async (response) => parseJson(await readBody(response, ctx.limits.maxJsonBytes)),
    );
    if (result.outcome === 'not_modified') {
      yield { entries: [], complete: false, notModified: true, pages: 1, httpStatus: 304 };
      return;
    }
    if (result.outcome !== 'succeeded') throw failure(result);
    const document = result.value as Record<string, unknown> | null;
    if (!document || typeof document !== 'object' || document.type !== 'bundle') {
      throw new FeedSyncError('parse_error', 'not_a_bundle');
    }
    const objects = Array.isArray(document.objects) ? document.objects : [];
    for (const object of objects) {
      if (!addStixObject(builder, object)) break;
      if (builder.full) yield builder.take({ complete: false });
    }
    yield builder.take({
      complete: !builder.limitReached,
      cursor: validatorCursor(result.headers),
      pages: 1,
      bytes: result.bytes,
      httpStatus: result.httpStatus,
    });
  }

  private async *taxii(ctx: FeedSyncContext, config: StixTaxiiConfig): AsyncGenerator<FeedBatch> {
    const builder = new BatchBuilder(ctx.limits);
    const now = (ctx.now ?? (() => new Date()))();
    let addedAfter = ctx.source.cursor?.addedAfter ?? null;
    if (addedAfter !== null) {
      const at = Date.parse(addedAfter);
      if (!Number.isFinite(at) || at > now.getTime() + DAY_MS) {
        addedAfter = null;
        builder.warn('cursor_reset');
      }
    }
    let latest = addedAfter;
    let next: string | null = null;
    let pages = 0;
    let bytes = 0;
    for (;;) {
      if (pages >= ctx.limits.maxPages) {
        builder.warn('page_limit');
        yield builder.take({ complete: false, cursor: cursorOf(latest), pages, bytes });
        return;
      }
      const url = new URL(ctx.source.url);
      url.hash = '';
      if (addedAfter !== null) url.searchParams.set('added_after', addedAfter);
      url.searchParams.set('match[type]', 'indicator');
      url.searchParams.set('limit', String(config.pageLimit ?? DEFAULT_PAGE_LIMIT));
      if (next !== null) url.searchParams.set('next', next);
      const result = await ctx.http.fetch(
        {
          url: url.href,
          accept: TAXII_ACCEPT,
          maxBodyBytes: Math.min(ctx.limits.maxBytes, ctx.limits.maxJsonBytes),
          signal: ctx.signal,
        },
        async (response) => parseJson(await readBody(response, ctx.limits.maxJsonBytes)),
      );
      pages += 1;
      if (result.outcome !== 'succeeded') throw failure(result);
      bytes += result.bytes;
      const envelope = result.value as Record<string, unknown> | null;
      if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
        throw new FeedSyncError('parse_error', 'not_an_envelope');
      }
      const objects = Array.isArray(envelope.objects) ? envelope.objects : [];
      let stopped = false;
      for (const object of objects) {
        const added = isoDate((object as Record<string, unknown> | null)?.date_added);
        if (added !== null && (latest === null || added > latest)) latest = added;
        if (!addStixObject(builder, object)) {
          stopped = true;
          break;
        }
        if (builder.full) yield builder.take({ complete: false });
      }
      const header = isoDate(result.headers['x-taxii-date-added-last']);
      if (header !== null && (latest === null || header > latest)) latest = header;
      if (stopped) {
        yield builder.take({ complete: false, cursor: cursorOf(latest), pages, bytes });
        return;
      }
      const more = envelope.more === true;
      const nextToken =
        typeof envelope.next === 'string' && envelope.next.length <= 1024 ? envelope.next : null;
      if (!more || nextToken === null) {
        yield builder.take({
          complete: !builder.limitReached,
          cursor: cursorOf(latest),
          pages,
          bytes,
          httpStatus: result.httpStatus,
        });
        return;
      }
      if (nextToken === next) throw new FeedSyncError('parse_error', 'pagination_loop');
      next = nextToken;
    }
  }
}

const cursorOf = (addedAfter: string | null): TiSyncCursor =>
  addedAfter === null ? {} : { addedAfter };
