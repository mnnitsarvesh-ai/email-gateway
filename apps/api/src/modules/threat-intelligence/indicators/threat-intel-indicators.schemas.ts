import {
  KNOWN_HASH_SEVERITIES,
  THREAT_CATEGORIES,
  TI_INDICATOR_STATUSES,
  TI_INDICATOR_TYPES,
  TI_TENANT_INDICATOR_TYPES,
  URL_MAX_LENGTH,
} from '@email-gateway/security-contracts';
import { z } from 'zod';
import { defineListQuery } from '../../../http/listing/list-query';
import { IndicatorTagsSchema } from '../../scans/dto/threat-indicators.schemas';

/**
 * Shapes of the tenant threat indicators (step ATP-1 TI4, docs/plan/steps/
 * 39-atp-threat-intelligence.md §6.2): the organization's own URLs, domains, IPs and networks,
 * normalized exactly like platform rows, effective only for the organization's own mail
 * (high/critical → `url.tenant_indicator_malicious`, low/medium → `…_suspicious`). The
 * organization always comes from the authenticated scope.
 */

const noControl = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
};

/** Longest optional expiry of a tenant indicator (TI4). */
export const TENANT_INDICATOR_MAX_EXPIRY_DAYS = 730;

const Reason = z
  .string()
  .trim()
  .min(1)
  .max(512)
  .refine(noControl, 'Must not contain control characters');

const RawValue = z
  .string()
  .trim()
  .min(1)
  .max(URL_MAX_LENGTH * 2)
  .refine(noControl, 'Must not contain control characters');

const SeveritySchema = z.enum(KNOWN_HASH_SEVERITIES);
const CategorySchema = z.enum(THREAT_CATEGORIES);
export const TenantIndicatorTypeSchema = z.enum(TI_TENANT_INDICATOR_TYPES);

export const CreateTenantIndicatorBodySchema = z.strictObject({
  type: z
    .enum(TI_INDICATOR_TYPES)
    .describe(
      '`url`, `domain` (matches the host and every subdomain), `ip` or `cidr` (IPv4 /16–/31, ' +
        'IPv6 /32–/120 in steps of 8). Other types: `422 ti_type_not_allowed`',
    ),
  value: RawValue.describe(
    'Normalized like platform indicators (URL identity form, IDNA ASCII domain, canonical IP, ' +
      'network address); public suffixes and the platform’s protected domains are refused',
  ),
  severity: SeveritySchema.describe(
    '`high`/`critical` → your mail is `malicious` (`url.tenant_indicator_malicious`); ' +
      '`low`/`medium` → `suspicious` (`url.tenant_indicator_suspicious`)',
  ),
  confidence: z.number().int().min(0).max(100).optional().describe('0–100 (default 100)'),
  category: CategorySchema.optional(),
  reason: Reason.optional().describe('Why the indicator is added (audited)'),
  tags: IndicatorTagsSchema.optional(),
  expiresAt: z.iso
    .datetime()
    .optional()
    .describe('Ignored after this instant (in the future, at most 730 days ahead)'),
});
export type CreateTenantIndicatorBody = z.output<typeof CreateTenantIndicatorBodySchema>;

export const BulkTenantIndicatorsBodySchema = z.strictObject({
  entries: z
    .array(CreateTenantIndicatorBodySchema)
    .min(1)
    .max(5000)
    .describe('At most TI_TENANT_BULK_MAX (default 500) entries; each gets its own result'),
});
export type BulkTenantIndicatorsBody = z.output<typeof BulkTenantIndicatorsBodySchema>;

export const UpdateTenantIndicatorBodySchema = z.strictObject({
  version: z.number().int().min(0).describe('The `version` read (compare-and-set)'),
  severity: SeveritySchema.optional(),
  confidence: z.number().int().min(0).max(100).optional(),
  category: CategorySchema.nullable().optional(),
  expiresAt: z.iso
    .datetime()
    .nullable()
    .optional()
    .describe('null = no expiry; else in the future, at most 730 days ahead'),
  reason: Reason.nullable().optional(),
  tags: IndicatorTagsSchema.optional(),
});
export type UpdateTenantIndicatorBody = z.output<typeof UpdateTenantIndicatorBodySchema>;

export const TenantIndicatorListQuerySchema = defineListQuery({
  filters: {
    type: { type: 'enum', values: TI_TENANT_INDICATOR_TYPES, maxValues: 4 },
    status: { type: 'enum', values: TI_INDICATOR_STATUSES, maxValues: 2 },
    expired: { type: 'bool' },
    value: { type: 'string', maxLength: URL_MAX_LENGTH * 2 },
  },
  sorts: ['-id'],
  defaultSort: '-id',
});
export type TenantIndicatorListQuery = z.output<typeof TenantIndicatorListQuerySchema>;

/** `{id}` of a tenant indicator (decimal). */
export const TenantIndicatorIdSchema = z
  .string()
  .refine(
    (value) => /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 9_223_372_036_854_775_807n,
    'Expected a decimal indicator id',
  );

const IsoDate = z.iso.datetime();

export const TenantIndicatorViewSchema = z.object({
  id: z.string().describe('Indicator id (decimal)'),
  type: TenantIndicatorTypeSchema,
  value: z.string().describe('Normalized value'),
  valueSha256: z.string(),
  severity: SeveritySchema,
  confidence: z.number().int().min(0).max(100),
  category: CategorySchema.nullable(),
  reason: z.string().nullable(),
  tags: z.array(z.string()),
  status: z.enum(TI_INDICATOR_STATUSES),
  expiresAt: IsoDate.nullable(),
  expired: z.boolean(),
  hitCount: z.number().int().describe('Sightings in your own mail (hourly aggregated)'),
  lastHitAt: IsoDate.nullable(),
  addedByUserId: z.uuid().nullable(),
  createdAt: IsoDate,
  updatedAt: IsoDate,
  version: z.number().int().describe('Compare-and-set token of PATCH'),
});
export type TenantIndicatorView = z.output<typeof TenantIndicatorViewSchema>;

export const TenantIndicatorPageSchema = z.object({
  data: z.array(TenantIndicatorViewSchema).describe('Newest first'),
  nextCursor: z.string().nullable(),
});
export type TenantIndicatorPage = z.output<typeof TenantIndicatorPageSchema>;

export const BulkResultSchema = z.object({
  created: z.number().int(),
  exists: z.number().int(),
  invalid: z.number().int(),
  results: z.array(
    z.object({
      index: z.number().int().describe('Position in `entries`'),
      result: z
        .string()
        .describe(
          '`created`, `exists` or `invalid:<reason>` (`invalid_value`, `unsupported_type`, ' +
            '`public_suffix`, `protected_value`, `too_long`, `duplicate`, `expired`, ' +
            '`limit_reached`)',
        ),
      id: z.string().nullable().describe('The indicator id (created or existing)'),
    }),
  ),
});
export type BulkResult = z.output<typeof BulkResultSchema>;

export const TenantSummarySchema = z.object({
  total: z.number().int(),
  limit: z.number().int().describe('TI_TENANT_MAX_INDICATORS'),
  byType: z.object({
    url: z.number().int(),
    domain: z.number().int(),
    ip: z.number().int(),
    cidr: z.number().int(),
  }),
  byStatus: z.object({ active: z.number().int(), suppressed: z.number().int() }),
  expired: z.number().int(),
  platform: z
    .object({
      enabledSources: z.number().int().describe('Enabled platform feed sources (no names)'),
      latestSuccessAt: IsoDate.nullable().describe('Latest successful platform feed sync'),
    })
    .describe('Freshness of the platform intelligence (never source names)'),
});
export type TenantSummary = z.output<typeof TenantSummarySchema>;
