import { parseSourceConfig, type CsvConfig } from '../config';
import type { FeedBatch, FeedProvider, FeedSyncContext, RawFeedEntry } from '../types';
import { FeedSyncError } from '../types';
import { CsvParser, type CsvRecord } from './csv-parser';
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
import { conditionalHeaders, failure, streamGet, textChunks, validatorCursor } from './stream';

/**
 * `csv` (TI10): streamed through the own bounded RFC 4180 parser. Columns are header names (with
 * `header: true`) or 0-based indexes; value, type, severity, confidence, category, first seen,
 * expiry, external id and tags can be mapped; `severityMap` / `categoryMap` / `typeMap` translate
 * the source's vocabulary. A missing header column is `config_invalid`; a record without the
 * value column, a malformed record or an over-long one is rejected (`invalid_value` /
 * `too_long`). Snapshot semantics and conditional requests as `plain_list`.
 */

export const CSV_ADAPTER_VERSION = 'ti-adapter-csv/1';

type ColumnName = keyof CsvConfig['columns'];

export class CsvAdapter implements FeedProvider {
  readonly format = 'csv' as const;
  readonly version = CSV_ADAPTER_VERSION;

  validateConfig(config: unknown): CsvConfig {
    return parseSourceConfig('csv', config);
  }

  async *sync(ctx: FeedSyncContext): AsyncGenerator<FeedBatch> {
    const config = this.validateConfig(ctx.source.config);
    const builder = new BatchBuilder(ctx.limits);
    const parser = new CsvParser({
      delimiter: config.delimiter,
      quote: config.quote,
      maxRecordChars: ctx.limits.maxLineBytes,
    });
    let indexes: Partial<Record<ColumnName, number>> | null = config.header
      ? null
      : (config.columns as Partial<Record<ColumnName, number>>);

    const onRecord = (record: CsvRecord): 'continue' | 'stop' => {
      if ('error' in record) {
        builder.reject(record.error === 'too_long' ? 'too_long' : 'invalid_value');
        return 'continue';
      }
      if (indexes === null) {
        indexes = resolveHeader(config, record.fields);
        return 'continue';
      }
      const entry = toEntry(config, indexes, record.fields);
      if (entry === null) {
        builder.reject('invalid_value');
        return 'continue';
      }
      return builder.add(entry) ? 'continue' : 'stop';
    };

    const stream = streamGet<FeedBatch>(
      ctx.http,
      {
        url: ctx.source.url,
        accept: 'text/csv, text/plain;q=0.9, */*;q=0.5',
        headers: conditionalHeaders(ctx.source.cursor),
        maxBodyBytes: ctx.limits.maxBytes,
        signal: ctx.signal,
      },
      async (response, emit) => {
        for await (const text of textChunks(response.body)) {
          for (const record of parser.push(text)) {
            if (onRecord(record) === 'stop') return;
            if (builder.full) await emit(builder.take({ complete: false }));
          }
        }
        for (const record of parser.end()) {
          if (onRecord(record) === 'stop') return;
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
}

/** Column indexes from the header row (names compared case-insensitively, trimmed). */
function resolveHeader(
  config: CsvConfig,
  header: readonly string[],
): Partial<Record<ColumnName, number>> {
  const names = header.map((h) => h.trim().toLowerCase());
  const indexes: Partial<Record<ColumnName, number>> = {};
  for (const [key, column] of Object.entries(config.columns) as [ColumnName, string | number][]) {
    if (typeof column === 'number') {
      indexes[key] = column;
      continue;
    }
    const index = names.indexOf(column.trim().toLowerCase());
    if (index < 0) throw new FeedSyncError('config_invalid', `csv_column_missing:${key}`);
    indexes[key] = index;
  }
  return indexes;
}

function toEntry(
  config: CsvConfig,
  indexes: Partial<Record<ColumnName, number>>,
  fields: readonly string[],
): RawFeedEntry | null {
  const cell = (name: ColumnName): string | undefined => {
    const index = indexes[name];
    return index === undefined ? undefined : fields[index];
  };
  const value = cell('value')?.trim();
  if (!value) return null;
  const typeCell = cell('type');
  const mappedType = typeFromText(typeCell, config.typeMap);
  if (typeCell !== undefined && typeCell.trim() !== '' && mappedType === null) return null;
  const entry: RawFeedEntry = { value, typeHint: hintOf(mappedType, config.fixedType) };
  const severity = severityFromText(cell('severity'), config.severityMap);
  if (severity) entry.severity = severity;
  const confidence = confidenceFrom(cell('confidence'));
  if (confidence !== null) entry.confidence = confidence;
  const category = categoryFromText(cell('category'), config.categoryMap);
  if (category) entry.category = category;
  const firstSeen = dateFrom(cell('firstSeen'));
  if (firstSeen) entry.firstSeen = firstSeen;
  const expires = dateFrom(cell('expires'));
  if (expires) entry.expires = expires;
  const externalId = externalIdFrom(cell('externalId'));
  if (externalId) entry.externalId = externalId;
  const tags = tagsFrom(cell('tags'));
  if (tags.length > 0) entry.tags = tags;
  return entry;
}
