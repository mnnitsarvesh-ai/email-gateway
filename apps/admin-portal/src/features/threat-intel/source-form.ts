import { z } from 'zod';
import type { RequestBody, SuccessBody } from '@/lib/api/types';
import { CATEGORIES, SEVERITIES } from './schemas';

/**
 * Form model of a threat-intelligence source (step ATP-1 §3.1, §6.1 `ti-source-config/1`,
 * §6.2): one flat form whose format-specific fields become the strict config document of the
 * chosen format. The api validates the document again (`422 ti_source_config_invalid` names the
 * paths). The credential is write-only: the form sends it on create only; later changes go
 * through the credential dialog (set/replace/clear) and the api never returns it.
 */

export type SourceView = SuccessBody<'ThreatIntelSourcesController_get_v1'>;
type CreateBody = RequestBody<'ThreatIntelSourcesController_create_v1'>;
type UpdateBody = RequestBody<'ThreatIntelSourcesController_update_v1'>;

export const SOURCE_FORMATS = ['plain_list', 'csv', 'json', 'stix_taxii', 'misp_feed'] as const;
export const FEED_TRUST = ['low', 'medium', 'high'] as const;
export const AUTH_KINDS = ['none', 'header', 'bearer', 'basic'] as const;
export const TYPE_HINTS = ['auto', 'url', 'domain', 'ip', 'cidr', 'email', 'file_sha256'] as const;
export const REMOVAL_MODES = ['expire_missing', 'keep_until_expiry'] as const;
export const SOURCE_KEY_PATTERN = /^[a-z0-9][a-z0-9-]{1,39}$/;
const HEADER_NAME = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const REFUSED_HEADERS = new Set([
  'host',
  'content-length',
  'cookie',
  'connection',
  'keep-alive',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);
const POINTER = /^(?:\/(?:[^~/]|~[01])*)*$/;

const CSV_COLUMNS = [
  'value',
  'type',
  'severity',
  'confidence',
  'category',
  'firstSeen',
  'expires',
  'externalId',
  'tags',
] as const;
type CsvColumn = (typeof CSV_COLUMNS)[number];
export const MAPPED_FIELDS = CSV_COLUMNS;

const optionalInt = (min: number, max: number, label: string) =>
  z
    .string()
    .trim()
    .refine((v) => v === '' || (/^\d+$/.test(v) && Number(v) >= min && Number(v) <= max), {
      message: `${label}: a whole number ${min}–${max}, or empty`,
    });
const requiredInt = (min: number, max: number, label: string) =>
  z
    .string()
    .trim()
    .refine((v) => /^\d+$/.test(v) && Number(v) >= min && Number(v) <= max, {
      message: `${label}: a whole number ${min}–${max}`,
    });

const mapping = z.object(
  Object.fromEntries(CSV_COLUMNS.map((c) => [c, z.string().trim().max(256)])) as Record<
    CsvColumn,
    z.ZodString
  >,
);

export const sourceFormSchema = z
  .object({
    mode: z.enum(['create', 'edit']),
    sourceKey: z.string().trim(),
    displayName: z.string().trim().min(1, 'Enter a name').max(128),
    description: z.string().trim().max(1000),
    format: z.enum(SOURCE_FORMATS),
    url: z.string().trim().min(1, 'Enter the feed URL').max(2048),
    trust: z.enum(FEED_TRUST),
    highTrustAck: z.boolean(),
    trustWasHigh: z.boolean(),
    defaultConfidence: requiredInt(0, 100, 'Default confidence'),
    defaultSeverity: z.enum(SEVERITIES),
    defaultCategory: z.enum(['none', ...CATEGORIES]),
    defaultTtlDays: optionalInt(1, 3650, 'Expiry in days'),
    removalMode: z.enum(REMOVAL_MODES),
    scheduleMinutes: requiredInt(15, 10_080, 'Schedule'),
    rspamdExport: z.boolean(),
    authKind: z.enum(AUTH_KINDS),
    authHeaderName: z.string().trim().max(64),
    credentialValue: z.string().max(2048),
    credentialUsername: z.string().max(256),
    credentialPassword: z.string().max(1024),
    licenceName: z.string().trim().max(128),
    licenceUrl: z.string().trim().max(2048),
    termsNote: z.string().trim().max(2000),
    // plain_list
    plainType: z.enum(TYPE_HINTS),
    plainComments: z.string().trim().max(20),
    // csv
    csvDelimiter: z.enum([',', ';', 'tab', '|']),
    csvQuote: z.enum(['"', "'"]),
    csvHeader: z.boolean(),
    csvColumns: mapping,
    csvFixedType: z.enum(TYPE_HINTS),
    // json
    jsonItemsPointer: z.string().trim().max(256),
    jsonNdjson: z.boolean(),
    jsonFields: mapping,
    jsonNextPointer: z.string().trim().max(256),
    jsonFixedType: z.enum(TYPE_HINTS),
    // csv + json value maps (advanced)
    valueMaps: z.string().max(8000),
    // stix_taxii
    stixMode: z.enum(['taxii', 'bundle']),
    stixPageLimit: optionalInt(1, 1000, 'Page size'),
    // misp_feed
    mispIncludeNonIds: z.boolean(),
    mispMaxEvents: optionalInt(1, 10_000, 'Events per run'),
  })
  .strict()
  .superRefine((v, ctx) => {
    const issue = (path: string, message: string) =>
      ctx.addIssue({ code: 'custom', path: path.split('.'), message });
    if (v.mode === 'create' && !SOURCE_KEY_PATTERN.test(v.sourceKey))
      issue('sourceKey', '2–40 characters: a-z, 0-9 and "-", starting with a letter or digit');
    try {
      const url = new URL(v.url);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') issue('url', 'Use an https URL');
    } catch {
      issue('url', 'Enter an absolute URL such as https://feeds.example.test/list.txt');
    }
    if (v.trust === 'high' && !v.trustWasHigh && !v.highTrustAck)
      issue('highTrustAck', 'Confirm that a high-trust source may block mail on its own');
    if (v.authKind === 'header') {
      if (
        !HEADER_NAME.test(v.authHeaderName) ||
        REFUSED_HEADERS.has(v.authHeaderName.toLowerCase()) ||
        v.authHeaderName.toLowerCase().startsWith('proxy-')
      )
        issue(
          'authHeaderName',
          'A header name such as X-Api-Key (Host, Cookie, Proxy-* and hop-by-hop headers are refused)',
        );
    }
    if (v.licenceUrl) {
      try {
        new URL(v.licenceUrl);
      } catch {
        issue('licenceUrl', 'Enter an absolute URL or leave it empty');
      }
    }
    if (v.format === 'csv') {
      if (!v.csvColumns.value) issue('csvColumns.value', 'Name the value column');
      for (const c of CSV_COLUMNS) {
        const col = v.csvColumns[c];
        if (col && !v.csvHeader && !/^\d{1,2}$/.test(col))
          issue(`csvColumns.${c}`, 'Without a header row use a 0-based column number');
      }
    }
    if (v.format === 'json') {
      if (!POINTER.test(v.jsonItemsPointer))
        issue('jsonItemsPointer', 'A JSON pointer such as /items');
      if (!v.jsonFields.value) issue('jsonFields.value', 'A JSON pointer such as /value');
      for (const c of CSV_COLUMNS) {
        const p = v.jsonFields[c];
        if (p && !POINTER.test(p)) issue(`jsonFields.${c}`, 'A JSON pointer such as /value');
      }
      if (v.jsonNextPointer && !POINTER.test(v.jsonNextPointer))
        issue('jsonNextPointer', 'A JSON pointer such as /next');
      if (v.jsonNdjson && v.jsonNextPointer)
        issue('jsonNextPointer', 'NDJSON sources have no pagination');
    }
    if ((v.format === 'csv' || v.format === 'json') && v.valueMaps.trim()) {
      const maps = parseValueMaps(v.valueMaps);
      if (typeof maps === 'string') issue('valueMaps', maps);
    }
  });

export type SourceFormValues = z.input<typeof sourceFormSchema>;
type SourceFormOutput = z.output<typeof sourceFormSchema>;

const EMPTY_MAPPING = Object.fromEntries(CSV_COLUMNS.map((c) => [c, ''])) as Record<
  CsvColumn,
  string
>;

export const NEW_SOURCE: SourceFormValues = {
  mode: 'create',
  sourceKey: '',
  displayName: '',
  description: '',
  format: 'plain_list',
  url: '',
  trust: 'low',
  highTrustAck: false,
  trustWasHigh: false,
  defaultConfidence: '50',
  defaultSeverity: 'medium',
  defaultCategory: 'none',
  defaultTtlDays: '',
  removalMode: 'expire_missing',
  scheduleMinutes: '360',
  rspamdExport: false,
  authKind: 'none',
  authHeaderName: '',
  credentialValue: '',
  credentialUsername: '',
  credentialPassword: '',
  licenceName: '',
  licenceUrl: '',
  termsNote: '',
  plainType: 'auto',
  plainComments: '',
  csvDelimiter: ',',
  csvQuote: '"',
  csvHeader: true,
  csvColumns: { ...EMPTY_MAPPING, value: 'value' },
  csvFixedType: 'auto',
  jsonItemsPointer: '/items',
  jsonNdjson: false,
  jsonFields: { ...EMPTY_MAPPING, value: '/value' },
  jsonNextPointer: '',
  jsonFixedType: 'auto',
  valueMaps: '',
  stixMode: 'taxii',
  stixPageLimit: '',
  mispIncludeNonIds: false,
  mispMaxEvents: '',
};

/** `{ severityMap?, categoryMap?, typeMap? }` from the advanced JSON field, or an error text. */
export function parseValueMaps(text: string): Record<string, Record<string, string>> | string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return 'Value maps must be a JSON object';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    return 'Value maps must be a JSON object';
  const out: Record<string, Record<string, string>> = {};
  for (const [key, map] of Object.entries(parsed)) {
    if (!['severityMap', 'categoryMap', 'typeMap'].includes(key))
      return `Unknown map "${key.slice(0, 20)}" (severityMap, categoryMap, typeMap)`;
    if (!map || typeof map !== 'object' || Array.isArray(map)) return `${key} must be an object`;
    const entries = Object.entries(map as Record<string, unknown>);
    if (entries.length > 32) return `${key}: at most 32 entries`;
    for (const [k, value] of entries)
      if (typeof value !== 'string' || k.length === 0 || k.length > 64)
        return `${key}: keys of 1–64 characters with text values`;
    out[key] = Object.fromEntries(entries) as Record<string, string>;
  }
  return out;
}

function columnValue(raw: string, header: boolean): string | number {
  return header ? raw : Number(raw);
}

/** The `ti-source-config/1` document of the chosen format. */
export function buildConfig(v: SourceFormOutput): Record<string, unknown> {
  const maps =
    v.valueMaps.trim() && (v.format === 'csv' || v.format === 'json')
      ? (parseValueMaps(v.valueMaps) as Record<string, Record<string, string>>)
      : {};
  switch (v.format) {
    case 'plain_list': {
      const prefixes = v.plainComments.split(/\s+/).filter(Boolean);
      return {
        indicatorType: v.plainType,
        ...(prefixes.length > 0 ? { commentPrefixes: prefixes } : {}),
      };
    }
    case 'csv': {
      const columns: Record<string, string | number> = {};
      for (const c of CSV_COLUMNS) {
        const raw = v.csvColumns[c];
        if (raw) columns[c] = columnValue(raw, v.csvHeader);
      }
      return {
        delimiter: v.csvDelimiter === 'tab' ? '\t' : v.csvDelimiter,
        quote: v.csvQuote,
        header: v.csvHeader,
        columns,
        ...(v.csvFixedType !== 'auto' ? { fixedType: v.csvFixedType } : {}),
        ...maps,
      };
    }
    case 'json': {
      const fields: Record<string, string> = {};
      for (const c of CSV_COLUMNS) {
        const raw = v.jsonFields[c];
        if (raw) fields[c] = raw;
      }
      return {
        itemsPointer: v.jsonItemsPointer,
        ndjson: v.jsonNdjson,
        fields,
        ...(v.jsonNextPointer ? { nextPointer: v.jsonNextPointer } : {}),
        ...(v.jsonFixedType !== 'auto' ? { fixedType: v.jsonFixedType } : {}),
        ...maps,
      };
    }
    case 'stix_taxii':
      return {
        mode: v.stixMode,
        ...(v.stixPageLimit ? { pageLimit: Number(v.stixPageLimit) } : {}),
      };
    case 'misp_feed':
      return {
        includeNonIds: v.mispIncludeNonIds,
        ...(v.mispMaxEvents ? { maxEvents: Number(v.mispMaxEvents) } : {}),
      };
  }
}

function credentialOf(v: SourceFormOutput): CreateBody['credential'] | undefined {
  if (v.authKind === 'basic' && v.credentialUsername && v.credentialPassword)
    return { kind: 'basic', username: v.credentialUsername, password: v.credentialPassword };
  if ((v.authKind === 'header' || v.authKind === 'bearer') && v.credentialValue)
    return { kind: v.authKind, value: v.credentialValue };
  return undefined;
}

export function createBody(v: SourceFormOutput): CreateBody {
  const credential = credentialOf(v);
  return {
    sourceKey: v.sourceKey,
    displayName: v.displayName,
    ...(v.description ? { description: v.description } : {}),
    format: v.format,
    url: v.url,
    config: buildConfig(v),
    authKind: v.authKind,
    ...(v.authKind === 'header' ? { authHeaderName: v.authHeaderName } : {}),
    ...(credential ? { credential } : {}),
    trust: v.trust,
    defaultConfidence: Number(v.defaultConfidence),
    defaultSeverity: v.defaultSeverity,
    ...(v.defaultCategory !== 'none' ? { defaultCategory: v.defaultCategory } : {}),
    ...(v.defaultTtlDays ? { defaultTtlDays: Number(v.defaultTtlDays) } : {}),
    removalMode: v.removalMode,
    scheduleMinutes: Number(v.scheduleMinutes),
    rspamdExport: v.rspamdExport,
    ...(v.licenceName ? { licenceName: v.licenceName } : {}),
    ...(v.licenceUrl ? { licenceUrl: v.licenceUrl } : {}),
    ...(v.termsNote ? { termsNote: v.termsNote } : {}),
  };
}

/** PATCH body with only the changed fields (licence fields: a change revokes the confirmation). */
export function updateBody(source: SourceView, v: SourceFormOutput): UpdateBody {
  const body: UpdateBody = { version: source.version };
  const nul = (s: string) => (s === '' ? null : s);
  if (v.displayName !== source.displayName) body.displayName = v.displayName;
  if (nul(v.description) !== source.description) body.description = nul(v.description);
  if (v.url !== source.url) body.url = v.url;
  const config = buildConfig(v);
  if (JSON.stringify(config) !== JSON.stringify(source.config)) body.config = config;
  if (v.authKind !== source.authKind) body.authKind = v.authKind;
  const headerName = v.authKind === 'header' ? v.authHeaderName : null;
  if (headerName !== source.authHeaderName) body.authHeaderName = headerName;
  if (v.trust !== source.trust) body.trust = v.trust;
  if (Number(v.defaultConfidence) !== source.defaultConfidence)
    body.defaultConfidence = Number(v.defaultConfidence);
  if (v.defaultSeverity !== source.defaultSeverity) body.defaultSeverity = v.defaultSeverity;
  const category = v.defaultCategory === 'none' ? null : v.defaultCategory;
  if (category !== source.defaultCategory) body.defaultCategory = category;
  const ttl = v.defaultTtlDays ? Number(v.defaultTtlDays) : null;
  if (ttl !== source.defaultTtlDays) body.defaultTtlDays = ttl;
  if (v.removalMode !== source.removalMode) body.removalMode = v.removalMode;
  if (Number(v.scheduleMinutes) !== source.scheduleMinutes)
    body.scheduleMinutes = Number(v.scheduleMinutes);
  if (v.rspamdExport !== source.rspamdExport) body.rspamdExport = v.rspamdExport;
  if (nul(v.licenceName) !== source.licenceName) body.licenceName = nul(v.licenceName);
  if (nul(v.licenceUrl) !== source.licenceUrl) body.licenceUrl = nul(v.licenceUrl);
  if (nul(v.termsNote) !== source.termsNote) body.termsNote = nul(v.termsNote);
  return body;
}

/**
 * Whether a PATCH body changes a licence field or the feed URL (the licence check covers the
 * endpoint): the api then revokes the confirmation and disables the source.
 */
export function changesLicence(body: UpdateBody): boolean {
  return 'licenceName' in body || 'licenceUrl' in body || 'termsNote' in body || 'url' in body;
}

const str = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');
const bool = (v: unknown, d: boolean) => (typeof v === 'boolean' ? v : d);
const hint = (v: unknown) =>
  (TYPE_HINTS as readonly string[]).includes(String(v))
    ? (v as (typeof TYPE_HINTS)[number])
    : 'auto';

/** Form values of an existing source (edit mode). */
export function formOf(source: SourceView): SourceFormValues {
  const c = (source.config ?? {}) as Record<string, unknown>;
  const cols = (c.columns ?? {}) as Record<string, unknown>;
  const fields = (c.fields ?? {}) as Record<string, unknown>;
  const maps = Object.fromEntries(
    ['severityMap', 'categoryMap', 'typeMap'].filter((k) => c[k]).map((k) => [k, c[k]]),
  );
  return {
    ...NEW_SOURCE,
    mode: 'edit',
    sourceKey: source.sourceKey,
    displayName: source.displayName,
    description: source.description ?? '',
    format: source.format,
    url: source.url,
    trust: source.trust === 'authoritative' ? 'high' : source.trust,
    trustWasHigh: source.trust === 'high',
    defaultConfidence: String(source.defaultConfidence),
    defaultSeverity: source.defaultSeverity,
    defaultCategory: source.defaultCategory ?? 'none',
    defaultTtlDays: source.defaultTtlDays === null ? '' : String(source.defaultTtlDays),
    removalMode: source.removalMode,
    scheduleMinutes: String(source.scheduleMinutes),
    rspamdExport: source.rspamdExport,
    authKind: source.authKind,
    authHeaderName: source.authHeaderName ?? '',
    licenceName: source.licenceName ?? '',
    licenceUrl: source.licenceUrl ?? '',
    termsNote: source.termsNote ?? '',
    plainType: source.format === 'plain_list' ? hint(c.indicatorType) : 'auto',
    plainComments: Array.isArray(c.commentPrefixes) ? c.commentPrefixes.join(' ') : '',
    csvDelimiter:
      c.delimiter === '\t'
        ? 'tab'
        : [',', ';', '|'].includes(str(c.delimiter))
          ? (str(c.delimiter) as ',' | ';' | '|')
          : ',',
    csvQuote: c.quote === "'" ? "'" : '"',
    csvHeader: bool(c.header, true),
    csvColumns: Object.fromEntries(CSV_COLUMNS.map((k) => [k, str(cols[k])])) as Record<
      CsvColumn,
      string
    >,
    csvFixedType: source.format === 'csv' ? hint(c.fixedType) : 'auto',
    jsonItemsPointer: source.format === 'json' ? str(c.itemsPointer) : '/items',
    jsonNdjson: bool(c.ndjson, false),
    jsonFields: Object.fromEntries(CSV_COLUMNS.map((k) => [k, str(fields[k])])) as Record<
      CsvColumn,
      string
    >,
    jsonNextPointer: str(c.nextPointer),
    jsonFixedType: source.format === 'json' ? hint(c.fixedType) : 'auto',
    valueMaps: Object.keys(maps).length > 0 ? JSON.stringify(maps, null, 2) : '',
    stixMode: c.mode === 'bundle' ? 'bundle' : 'taxii',
    stixPageLimit: str(c.pageLimit),
    mispIncludeNonIds: bool(c.includeNonIds, false),
    mispMaxEvents: str(c.maxEvents),
  };
}

/** Default removal mode of a format (TI3; delta feeds keep entries until expiry). */
export function defaultRemovalMode(
  format: (typeof SOURCE_FORMATS)[number],
  stixMode: 'taxii' | 'bundle',
): (typeof REMOVAL_MODES)[number] {
  if (format === 'misp_feed') return 'keep_until_expiry';
  if (format === 'stix_taxii' && stixMode === 'taxii') return 'keep_until_expiry';
  return 'expire_missing';
}
