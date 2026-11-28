import {
  THREAT_CATEGORIES,
  TI_INDICATOR_TYPES,
  TI_SEVERITIES,
  type TiSourceFormat,
} from '@email-gateway/security-contracts';
import { z } from 'zod';
import { FeedConfigError } from './types';

/**
 * `ti-source-config/1` (docs/plan/steps/39-atp-threat-intelligence.md §6.1): the strict format
 * document of `threat_intel_sources.config`, one schema per format. Every map, list and string is
 * bounded; unknown keys are refused.
 */

export const TI_SOURCE_CONFIG_VERSION = 'ti-source-config/1';

/** An indicator type of a source, or `auto` (detect URL / IP / CIDR / domain / SHA-256 / e-mail). */
export const TI_SOURCE_TYPE_HINTS = ['auto', ...TI_INDICATOR_TYPES] as const;
const typeHintSchema = z.enum(TI_SOURCE_TYPE_HINTS);

/** RFC 6901 JSON pointer (`''` = the whole document), ≤ 256 characters. */
export const JSON_POINTER_PATTERN = /^(?:\/(?:[^~/]|~[01])*)*$/;
const pointerSchema = z.string().max(256).regex(JSON_POINTER_PATTERN, 'Expected a JSON pointer');

const mapKey = z.string().min(1).max(64);
const severityMapSchema = z
  .record(mapKey, z.enum(TI_SEVERITIES))
  .refine((m) => Object.keys(m).length <= 32, 'At most 32 entries');
const categoryMapSchema = z
  .record(mapKey, z.enum(THREAT_CATEGORIES))
  .refine((m) => Object.keys(m).length <= 32, 'At most 32 entries');
const typeMapSchema = z
  .record(mapKey, z.enum(TI_INDICATOR_TYPES))
  .refine((m) => Object.keys(m).length <= 32, 'At most 32 entries');

export const plainListConfigSchema = z.strictObject({
  indicatorType: typeHintSchema,
  /** Line comment prefixes (default `#`, `;`). */
  commentPrefixes: z.array(z.string().min(1).max(2)).max(5).optional(),
});

/** A CSV column: a header name (with `header: true`) or a 0-based index. */
const csvColumnSchema = z.union([z.string().min(1).max(64), z.number().int().min(0).max(63)]);

export const csvConfigSchema = z
  .strictObject({
    delimiter: z.enum([',', ';', '\t', '|']).default(','),
    quote: z.enum(['"', "'"]).default('"'),
    header: z.boolean(),
    columns: z.strictObject({
      value: csvColumnSchema,
      type: csvColumnSchema.optional(),
      severity: csvColumnSchema.optional(),
      confidence: csvColumnSchema.optional(),
      category: csvColumnSchema.optional(),
      firstSeen: csvColumnSchema.optional(),
      expires: csvColumnSchema.optional(),
      externalId: csvColumnSchema.optional(),
      tags: csvColumnSchema.optional(),
    }),
    severityMap: severityMapSchema.optional(),
    categoryMap: categoryMapSchema.optional(),
    typeMap: typeMapSchema.optional(),
    /** Type of every row when no type column is mapped (default `auto`). */
    fixedType: typeHintSchema.optional(),
  })
  .superRefine((config, ctx) => {
    if (config.header) return;
    for (const [name, column] of Object.entries(config.columns)) {
      if (typeof column === 'string') {
        ctx.addIssue({
          code: 'custom',
          path: ['columns', name],
          message: 'Without a header row columns are 0-based indexes',
        });
      }
    }
  });

const jsonFieldsSchema = z.strictObject({
  value: pointerSchema,
  type: pointerSchema.optional(),
  severity: pointerSchema.optional(),
  confidence: pointerSchema.optional(),
  category: pointerSchema.optional(),
  firstSeen: pointerSchema.optional(),
  expires: pointerSchema.optional(),
  externalId: pointerSchema.optional(),
  tags: pointerSchema.optional(),
});

export const jsonConfigSchema = z
  .strictObject({
    /** Pointer to the items array of each page (ignored for NDJSON). */
    itemsPointer: pointerSchema,
    /** One JSON item per line (streamed). */
    ndjson: z.boolean(),
    /** Pointers relative to each item. */
    fields: jsonFieldsSchema,
    typeMap: typeMapSchema.optional(),
    severityMap: severityMapSchema.optional(),
    categoryMap: categoryMapSchema.optional(),
    /** Pointer (on the page document) to the next page URL; same origin only. */
    nextPointer: pointerSchema.optional(),
    fixedType: typeHintSchema.optional(),
  })
  .superRefine((config, ctx) => {
    if (config.ndjson && config.nextPointer !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['nextPointer'],
        message: 'NDJSON sources have no pagination',
      });
    }
  });

export const stixTaxiiConfigSchema = z.strictObject({
  mode: z.enum(['taxii', 'bundle']),
  /** TAXII `limit` per page (default 500). */
  pageLimit: z.number().int().min(1).max(1000).optional(),
});

export const mispFeedConfigSchema = z.strictObject({
  /** Also store attributes with `to_ids = false` (their confidence is capped at 30). */
  includeNonIds: z.boolean(),
  /** Events per run (≤ TI_MISP_MAX_EVENTS). */
  maxEvents: z.number().int().min(1).max(10_000).optional(),
});

export type PlainListConfig = z.infer<typeof plainListConfigSchema>;
export type CsvConfig = z.infer<typeof csvConfigSchema>;
export type JsonConfig = z.infer<typeof jsonConfigSchema>;
export type StixTaxiiConfig = z.infer<typeof stixTaxiiConfigSchema>;
export type MispFeedConfig = z.infer<typeof mispFeedConfigSchema>;
export type TiSourceConfig =
  PlainListConfig | CsvConfig | JsonConfig | StixTaxiiConfig | MispFeedConfig;

export const TI_SOURCE_CONFIG_SCHEMAS = {
  plain_list: plainListConfigSchema,
  csv: csvConfigSchema,
  json: jsonConfigSchema,
  stix_taxii: stixTaxiiConfigSchema,
  misp_feed: mispFeedConfigSchema,
} as const satisfies Record<TiSourceFormat, z.ZodType>;

/** Parses a config document of `format`; throws `FeedConfigError` naming paths, never values. */
export function parseSourceConfig<F extends TiSourceFormat>(
  format: F,
  config: unknown,
): z.infer<(typeof TI_SOURCE_CONFIG_SCHEMAS)[F]> {
  const schema = TI_SOURCE_CONFIG_SCHEMAS[format] as z.ZodType | undefined;
  if (!schema) throw new FeedConfigError([`format: unknown format`]);
  if (JSON.stringify(config ?? null).length > 16_384) {
    throw new FeedConfigError(['(root): the document is larger than 16 KiB']);
  }
  const result = schema.safeParse(config);
  if (!result.success) {
    throw new FeedConfigError(
      result.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`),
    );
  }
  return result.data as z.infer<(typeof TI_SOURCE_CONFIG_SCHEMAS)[F]>;
}

/** The default removal mode of a format (TI3 / §3.1): delta feeds keep entries until expiry. */
export function defaultRemovalMode(
  format: TiSourceFormat,
  config?: TiSourceConfig,
): 'expire_missing' | 'keep_until_expiry' {
  if (format === 'misp_feed') return 'keep_until_expiry';
  if (format === 'stix_taxii' && (config as StixTaxiiConfig | undefined)?.mode !== 'bundle') {
    return 'keep_until_expiry';
  }
  return 'expire_missing';
}
