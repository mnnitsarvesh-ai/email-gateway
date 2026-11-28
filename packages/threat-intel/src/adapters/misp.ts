import type { TiIndicatorType, TiSeverity } from '@email-gateway/security-contracts';
import { parseSourceConfig, type MispFeedConfig } from '../config';
import type { FeedBatch, FeedProvider, FeedSyncContext, RawFeedEntry } from '../types';
import { FeedSyncError } from '../types';
import { BatchBuilder, dateFrom } from './fields';
import { failure, parseJson, readBody } from './stream';

/**
 * `misp_feed` (TI10): the MISP feed layout — `manifest.json` (event uuid → `{ timestamp, … }`)
 * and one `<uuid>.json` per event. Events with `timestamp` > the cursor are read oldest first, at
 * most `min(maxEvents, TI_MISP_MAX_EVENTS)` per run (more remaining → `entry_limit`, partial; the
 * cursor is the last event read, so the next run continues) and at most `maxPages` event files.
 * Attributes of the event and of its objects:
 *
 * - types `url`, `domain`, `hostname`, `ip-dst`, `ip-src` (a CIDR value → `cidr`),
 *   `ip-dst|port` / `ip-src|port` (the IP part), `sha256`, `filename|sha256` (the hash part),
 *   `email-src`; `md5` / `sha1` (and their `filename|` forms) → `unsupported_hash`; others →
 *   `unsupported_type`;
 * - `to_ids = false` → `not_ids` unless `includeNonIds` (then confidence ≤ 30);
 * - `deleted` → removal (revoked);
 * - event `threat_level_id` 1 → high, 2 → medium, 3 → low, 4 → the source default;
 * - event and attribute `Tag` names → tags (bounded; normalization filters them);
 * - attribute `uuid` → external id.
 *
 * Event uuids must be UUIDs (no path injection); event files are fetched relative to the manifest.
 */

export const MISP_FEED_ADAPTER_VERSION = 'ti-adapter-misp_feed/1';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NON_IDS_CONFIDENCE_CAP = 30;

const THREAT_LEVELS: Readonly<Record<string, TiSeverity>> = Object.freeze({
  '1': 'high',
  '2': 'medium',
  '3': 'low',
});

const ATTRIBUTE_TYPES: Readonly<Record<string, TiIndicatorType>> = Object.freeze({
  url: 'url',
  domain: 'domain',
  hostname: 'domain',
  'ip-dst': 'ip',
  'ip-src': 'ip',
  'ip-dst|port': 'ip',
  'ip-src|port': 'ip',
  sha256: 'file_sha256',
  'filename|sha256': 'file_sha256',
  'email-src': 'email',
});
const HASH_TYPES = new Set(['md5', 'sha1', 'filename|md5', 'filename|sha1']);

/** The manifest URL and the base the event files are relative to. */
export function mispUrls(sourceUrl: string): { manifest: string; base: URL } {
  const url = new URL(sourceUrl);
  url.hash = '';
  url.search = '';
  if (url.pathname.endsWith('/manifest.json')) {
    return { manifest: url.href, base: new URL('./', url) };
  }
  const base = new URL(url.pathname.endsWith('/') ? url.href : `${url.href}/`);
  return { manifest: new URL('manifest.json', base).href, base };
}

const tagNames = (value: unknown): string[] =>
  (Array.isArray(value) ? value : [])
    .map((t) => (t && typeof t === 'object' ? (t as Record<string, unknown>).name : null))
    .filter((n): n is string => typeof n === 'string' && n.length <= 128)
    .slice(0, 20)
    .map((n) => n.toLowerCase());

/** The indicator value and type of one attribute (or a rejection). */
function attributeValue(
  type: string,
  value: string,
): { type: TiIndicatorType; value: string } | 'unsupported_hash' | 'unsupported_type' {
  if (HASH_TYPES.has(type)) return 'unsupported_hash';
  const mapped = ATTRIBUTE_TYPES[type];
  if (!mapped) return 'unsupported_type';
  let text = value.trim();
  if (type.includes('|')) {
    const parts = text.split('|');
    text = (type.startsWith('filename|') ? parts[1] : parts[0])?.trim() ?? '';
  }
  if (mapped === 'ip' && text.includes('/')) return { type: 'cidr', value: text };
  return { type: mapped, value: text };
}

export class MispFeedAdapter implements FeedProvider {
  readonly format = 'misp_feed' as const;
  readonly version = MISP_FEED_ADAPTER_VERSION;

  validateConfig(config: unknown): MispFeedConfig {
    return parseSourceConfig('misp_feed', config);
  }

  async *sync(ctx: FeedSyncContext): AsyncGenerator<FeedBatch> {
    const config = this.validateConfig(ctx.source.config);
    const builder = new BatchBuilder(ctx.limits);
    const { manifest: manifestUrl, base } = mispUrls(ctx.source.url);
    const cursor = ctx.source.cursor?.mispTimestamp ?? 0;
    const maxEvents = Math.min(
      config.maxEvents ?? ctx.limits.maxMispEvents,
      ctx.limits.maxMispEvents,
    );

    const manifestResult = await ctx.http.fetch(
      {
        url: manifestUrl,
        accept: 'application/json',
        maxBodyBytes: Math.min(ctx.limits.maxBytes, ctx.limits.maxJsonBytes),
        signal: ctx.signal,
      },
      async (response) => parseJson(await readBody(response, ctx.limits.maxJsonBytes)),
    );
    if (manifestResult.outcome !== 'succeeded') throw failure(manifestResult);
    const manifest = manifestResult.value;
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
      throw new FeedSyncError('parse_error', 'manifest_not_object');
    }
    const events = Object.entries(manifest as Record<string, unknown>)
      .map(([uuid, meta]) => ({
        uuid,
        timestamp: Number((meta as Record<string, unknown> | null)?.timestamp),
      }))
      .filter((e) => UUID.test(e.uuid) && Number.isInteger(e.timestamp) && e.timestamp > cursor)
      .sort((a, b) => a.timestamp - b.timestamp || (a.uuid < b.uuid ? -1 : 1));

    let pages = 1;
    let bytes = manifestResult.bytes;
    let lastTimestamp = cursor;
    let read = 0;
    let truncated = false;
    for (const event of events) {
      if (read >= maxEvents || pages >= ctx.limits.maxPages) {
        truncated = true;
        builder.warn(read >= maxEvents ? 'entry_limit' : 'page_limit');
        break;
      }
      const result = await ctx.http.fetch(
        {
          url: new URL(`${event.uuid.toLowerCase()}.json`, base).href,
          accept: 'application/json',
          maxBodyBytes: Math.min(ctx.limits.maxBytes, ctx.limits.maxJsonBytes),
          signal: ctx.signal,
        },
        async (response) => parseJson(await readBody(response, ctx.limits.maxJsonBytes)),
      );
      pages += 1;
      if (result.outcome !== 'succeeded') throw failure(result);
      bytes += result.bytes;
      if (!this.addEvent(builder, config, result.value)) {
        truncated = true;
        break;
      }
      read += 1;
      // Equal timestamps: the cursor moves only past fully read timestamps (strictly greater next run).
      lastTimestamp = event.timestamp;
      while (builder.full) yield builder.take({ complete: false });
    }
    if (truncated) {
      // Events of the cursor's timestamp not yet read would be skipped by `> cursor`: step back.
      const next = events[read];
      if (next && next.timestamp === lastTimestamp)
        lastTimestamp = Math.max(cursor, lastTimestamp - 1);
    }
    yield builder.take({
      complete: !truncated && !builder.limitReached,
      cursor: { mispTimestamp: lastTimestamp },
      pages,
      bytes,
      httpStatus: manifestResult.httpStatus,
    });
  }

  /** Adds an event's attributes; false when the entry limit stopped it. */
  private addEvent(builder: BatchBuilder, config: MispFeedConfig, document: unknown): boolean {
    const event =
      document && typeof document === 'object'
        ? ((document as Record<string, unknown>).Event as Record<string, unknown> | undefined)
        : undefined;
    if (!event || typeof event !== 'object')
      throw new FeedSyncError('parse_error', 'event_invalid');
    const level = event.threat_level_id;
    const severity =
      typeof level === 'string' || typeof level === 'number'
        ? THREAT_LEVELS[String(level)]
        : undefined;
    const eventTags = tagNames(event.Tag);
    const attributes: unknown[] = [
      ...(Array.isArray(event.Attribute) ? (event.Attribute as unknown[]) : []),
      ...(Array.isArray(event.Object) ? event.Object : []).flatMap((o: unknown) =>
        o && typeof o === 'object' && Array.isArray((o as Record<string, unknown>).Attribute)
          ? ((o as Record<string, unknown>).Attribute as unknown[])
          : [],
      ),
    ];
    for (const raw of attributes) {
      if (!raw || typeof raw !== 'object') continue;
      const a = raw as Record<string, unknown>;
      if (typeof a.type !== 'string' || typeof a.value !== 'string') {
        builder.reject('invalid_value');
        continue;
      }
      const mapped = attributeValue(a.type, a.value);
      if (typeof mapped === 'string') {
        builder.reject(mapped);
        continue;
      }
      const toIds = a.to_ids === true || a.to_ids === 1 || a.to_ids === '1';
      if (!toIds && !config.includeNonIds) {
        builder.reject('not_ids');
        continue;
      }
      const entry: RawFeedEntry = { value: mapped.value, typeHint: mapped.type };
      if (severity) entry.severity = severity;
      if (!toIds) entry.maxConfidence = NON_IDS_CONFIDENCE_CAP;
      if (typeof a.uuid === 'string' && UUID.test(a.uuid)) entry.externalId = a.uuid.toLowerCase();
      const firstSeen = dateFrom(a.first_seen);
      if (firstSeen) entry.firstSeen = firstSeen;
      const tags = [...eventTags, ...tagNames(a.Tag)].slice(0, 40);
      if (tags.length > 0) entry.tags = tags;
      if (a.deleted === true || a.deleted === 1 || a.deleted === '1') entry.revoked = true;
      if (!builder.add(entry)) return false;
    }
    return true;
  }
}
