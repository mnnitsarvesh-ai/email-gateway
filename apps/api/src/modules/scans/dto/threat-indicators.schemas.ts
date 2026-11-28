import {
  THREAT_CATEGORIES,
  KNOWN_HASH_SEVERITIES,
  TI_GATES,
  TI_INDICATOR_STATUSES,
  TI_MAX_TAGS,
  TI_RESERVED_TAG_PREFIX,
  TI_SOURCE_KINDS,
  TI_TAG_PATTERN,
  TI_TRUST_TIERS,
  URL_MAX_LENGTH,
} from '@email-gateway/security-contracts';
import { z } from 'zod';
import { PageQuerySchema } from '../../../http/pagination';

/**
 * Shapes of the platform threat-indicator routes (step 4.3 U16):
 * `GET|POST /platform/threat-indicators`, `DELETE /platform/threat-indicators/{id}?reason=`. The
 * catalog is the platform rows of `threat_indicators` (`organization_id` NULL): URLs, domains and
 * IP addresses the URL engine (`local_feed` provider) and the click-service consult on every scan
 * and click (never cached). Values are normalized by `@email-gateway/url-security`: a URL in its
 * identity form (no userinfo, no fragment), a domain as lower-case ASCII (A-labels; never a
 * public suffix), an IP address canonical. Never message content.
 */

const noControl = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
};

/**
 * The indicator types this API manages (the `email` and `file_sha256` types are not URL data);
 * step ATP-1 TI2 adds `cidr` (bounded network prefixes).
 */
export const THREAT_INDICATOR_TYPES = ['url', 'domain', 'ip', 'cidr'] as const;
export type ThreatIndicatorType = (typeof THREAT_INDICATOR_TYPES)[number];
export const ThreatIndicatorTypeSchema = z.enum(THREAT_INDICATOR_TYPES);

/** `analyst` (this API) or `feed:<source key>` (step ATP-1 feed sources). */
export const ThreatIndicatorSourceSchema = z
  .string()
  .regex(/^(analyst|feed:[a-z0-9][a-z0-9_.-]{0,58})$/, 'Unknown source');

/**
 * Indicator tags (step ATP-1 §3.2): at most 20 lower-case tags `^[a-z0-9][a-z0-9:._-]{0,63}$`
 * (e.g. `tlp:green`, `family:<name>`), unique; the `campaign:` prefix is reserved (ATP-5).
 */
export const IndicatorTagsSchema = z
  .array(
    z
      .string()
      .regex(TI_TAG_PATTERN, 'Expected a lower-case tag (a-z, 0-9, ":", ".", "_", "-")')
      .refine((t) => !t.startsWith(TI_RESERVED_TAG_PREFIX), 'The campaign: prefix is reserved'),
  )
  .max(TI_MAX_TAGS)
  .refine((tags) => new Set(tags).size === tags.length, 'Duplicate tag');

const Reason = z
  .string()
  .trim()
  .min(1)
  .max(512)
  .refine(noControl, 'Must not contain control characters');

/** Raw input value (normalized by the service); bounded before normalization. */
const RawValue = z
  .string()
  .trim()
  .min(1)
  .max(URL_MAX_LENGTH * 2)
  .refine(noControl, 'Must not contain control characters');

export const ThreatIndicatorSeveritySchema = z.enum(KNOWN_HASH_SEVERITIES);
export const ThreatIndicatorCategorySchema = z.enum(THREAT_CATEGORIES);

export const ThreatIndicatorCreateSchema = z.strictObject({
  type: ThreatIndicatorTypeSchema.describe(
    '`url` (matched by its identity form), `domain` (matches the host and every subdomain), ' +
      '`ip` (a literal IP host), `cidr` (an IPv4 /16–/31 or IPv6 /32–/120 network in steps of 8; ' +
      'matches every address in it; a /32 or /128 is stored as `ip`)',
  ),
  value: RawValue.describe(
    'The URL, domain, IP address or network; normalized before storage (the response shows the ' +
      'stored value). A public suffix (`co.uk`, `github.io`) is refused',
  ),
  severity: ThreatIndicatorSeveritySchema.describe(
    'Analyst rows are `authoritative` (confidence 100): `high`/`critical` → the URL is ' +
      '`malicious` (rule M1′, gate `malicious`); `low`/`medium` → `suspicious` (S6′)',
  ),
  category: ThreatIndicatorCategorySchema.describe('Threat category'),
  reason: Reason.describe('Why the indicator is added (audited)'),
  expiresAt: z.iso
    .datetime()
    .optional()
    .describe('The lookup ignores the indicator after this instant (must be in the future)'),
  tags: IndicatorTagsSchema.optional().describe('Tags (e.g. `tlp:green`), at most 20'),
});
export type ThreatIndicatorCreate = z.output<typeof ThreatIndicatorCreateSchema>;

export const ThreatIndicatorListQuerySchema = PageQuerySchema.extend({
  type: ThreatIndicatorTypeSchema.optional().describe('Only indicators of this type'),
  source: ThreatIndicatorSourceSchema.optional().describe('Only indicators of this source'),
  value: RawValue.optional().describe(
    'Only this value (normalized like a new indicator; requires `type`)',
  ),
  sourceId: z.uuid().optional().describe('Only rows of this feed source (public id)'),
  status: z.enum(TI_INDICATOR_STATUSES).optional().describe('Only `active` or `suppressed` rows'),
  minConfidence: z.coerce
    .number()
    .int()
    .min(0)
    .max(100)
    .optional()
    .describe('Only rows whose stored confidence is at least this value'),
}).strict();
export type ThreatIndicatorListQuery = z.output<typeof ThreatIndicatorListQuerySchema>;

export const ThreatIndicatorDeleteQuerySchema = z.strictObject({
  reason: Reason.describe('Why the indicator is removed (audited)'),
});
export type ThreatIndicatorDeleteQuery = z.output<typeof ThreatIndicatorDeleteQuerySchema>;

/** `POST …/suppress` and `…/unsuppress` (step ATP-1 TI13). */
export const SuppressionBodySchema = z.strictObject({
  reason: Reason.describe('Why the row is suppressed or unsuppressed (audited)'),
});
export type SuppressionBody = z.output<typeof SuppressionBodySchema>;

/** `{id}`: the decimal id of the indicator (from the list or the create response). */
export const ThreatIndicatorIdSchema = z
  .string()
  .refine(
    (value) => /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 18_446_744_073_709_551_615n,
    'Expected a decimal indicator id',
  );

const IsoDate = z.iso.datetime();

/**
 * Step ATP-1 adds the source, trust, gate, status, tags, listing and sightings fields below. They
 * are always present in responses; the schema marks them optional so clients generated before
 * ATP-1 keep compiling (an additive change of an existing response).
 */
export const ThreatIndicatorViewSchema = z.object({
  id: z.string().describe('Indicator id (decimal)'),
  type: ThreatIndicatorTypeSchema,
  value: z.string().describe('Normalized value'),
  valueSha256: z.string().describe('SHA-256 (hex) of the normalized value'),
  severity: ThreatIndicatorSeveritySchema,
  category: ThreatIndicatorCategorySchema.nullable(),
  source: z.string().describe('`analyst` or `feed:<source key>`'),
  reason: z.string().nullable(),
  expiresAt: IsoDate.nullable(),
  addedByUserId: z.uuid().nullable().describe('Public id of the analyst; null for feeds'),
  firstSeenAt: IsoDate,
  lastSeenAt: IsoDate.describe(
    'Analyst rows: creation time; feed rows: start of the last sync run that listed the row',
  ),
  createdAt: IsoDate,
  updatedAt: IsoDate,
  confidence: z.number().int().min(0).max(100).describe('Stored confidence (0–100)').optional(),
  sourceKind: z.enum(TI_SOURCE_KINDS).describe('`analyst` or `feed` (platform rows)').optional(),
  sourcePublicId: z
    .uuid()
    .nullable()
    .describe('Public id of the feed source; null for analysts')
    .optional(),
  trust: z
    .enum(TI_TRUST_TIERS)
    .describe('Trust of the row: analyst `authoritative`, feeds their source’s')
    .optional(),
  effectiveConfidence: z
    .number()
    .int()
    .min(0)
    .max(100)
    .describe('min(confidence, trust ceiling 100/90/70/50)')
    .optional(),
  gate: z
    .enum(TI_GATES)
    .describe(
      'The gate result (TI5): `malicious` only for high/critical rows of authoritative or high ' +
        'trust at or above TI_MALICIOUS_MIN_CONFIDENCE; `suspicious` at or above ' +
        'TI_SUSPICIOUS_MIN_CONFIDENCE; else `informational`',
    )
    .optional(),
  status: z.enum(TI_INDICATOR_STATUSES).describe('`suppressed` rows never match (TI13)').optional(),
  suppressedAt: IsoDate.nullable().optional(),
  suppressionReason: z.string().nullable().optional(),
  tags: z.array(z.string()).optional(),
  listedAt: IsoDate.describe(
    'When the row became active (insert, re-listing, unsuppress)',
  ).optional(),
  hitCount: z
    .number()
    .int()
    .min(0)
    .describe('Sightings (hourly aggregated; approximate)')
    .optional(),
  lastHitAt: IsoDate.nullable().optional(),
});
export type ThreatIndicatorView = z.output<typeof ThreatIndicatorViewSchema>;

export const ThreatIndicatorPageSchema = z.object({
  data: z.array(ThreatIndicatorViewSchema).describe('Newest first'),
  nextCursor: z.string().nullable(),
});
export type ThreatIndicatorPage = z.output<typeof ThreatIndicatorPageSchema>;
