import {
  KNOWN_HASH_SEVERITIES,
  TI_GATES,
  TI_INDICATOR_STATUSES,
  TI_SOURCE_KINDS,
  TI_TRUST_TIERS,
} from '@email-gateway/security-contracts';
import { z } from 'zod';
import { PageQuerySchema } from '../../../http/pagination';
import { IndicatorTagsSchema } from './threat-indicators.schemas';

/**
 * Shapes of the platform known-threat hash routes (step 4.2 A16, A17):
 * `GET|POST /platform/threat-hashes`, `DELETE /platform/threat-hashes/{sha256}?reason=`. The
 * catalog is `malware_signatures` (platform-wide): hashes, severities, family names and the
 * analyst's reason only, never file content.
 */

const noControl = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
};

export const Sha256Schema = z
  .string()
  .regex(/^[0-9a-f]{64}$/, 'Expected a lower-case hex SHA-256 (64 characters)');
const Md5Schema = z
  .string()
  .regex(/^[0-9a-f]{32}$/, 'Expected a lower-case hex MD5 (32 characters)');

/** `analyst` (this API), `sandbox` (step 4.6) or `feed:<source key>` (step ATP-1 sources). */
export const ThreatHashSourceSchema = z
  .string()
  .regex(/^(analyst|sandbox|feed:[a-z0-9][a-z0-9_.-]{0,58})$/, 'Unknown source');

const Reason = z
  .string()
  .trim()
  .min(1)
  .max(512)
  .refine(noControl, 'Must not contain control characters');

export const ThreatHashSeveritySchema = z.enum(KNOWN_HASH_SEVERITIES);

export const ThreatHashCreateSchema = z.strictObject({
  sha256: Sha256Schema.describe('SHA-256 of the file (lower-case hex)'),
  md5: Md5Schema.optional().describe('MD5 of the same file (lower-case hex), informational'),
  severity: ThreatHashSeveritySchema.describe(
    'With the analyst trust (`authoritative`) and a confidence at or above ' +
      'TI_MALICIOUS_MIN_CONFIDENCE, `high`/`critical` → the attachment is `malicious` ' +
      '(`malware.known_hash`); otherwise the gate decides `suspicious` (`hash.known_suspicious`) ' +
      'or `informational` (`hash.intel_low_confidence`)',
  ),
  confidence: z
    .number()
    .int()
    .min(0)
    .max(100)
    .optional()
    .describe('Confidence 0–100 (default 100)'),
  family: z
    .string()
    .trim()
    .min(1)
    .max(128)
    .refine(noControl, 'Must not contain control characters')
    .optional()
    .describe('Malware family name'),
  reason: Reason.describe('Why the hash is added (audited)'),
  expiresAt: z.iso
    .datetime()
    .optional()
    .describe('The lookup ignores the hash after this instant (must be in the future)'),
  tags: IndicatorTagsSchema.optional().describe('Tags (e.g. `tlp:green`), at most 20'),
});
export type ThreatHashCreate = z.output<typeof ThreatHashCreateSchema>;

export const ThreatHashListQuerySchema = PageQuerySchema.extend({
  source: ThreatHashSourceSchema.optional().describe('Only hashes of this source'),
  sha256: Sha256Schema.optional().describe('Only this hash (every source listing it)'),
  sourceId: z.uuid().optional().describe('Only rows of this feed source (public id)'),
  status: z.enum(TI_INDICATOR_STATUSES).optional().describe('Only `active` or `suppressed` rows'),
}).strict();
export type ThreatHashListQuery = z.output<typeof ThreatHashListQuerySchema>;

export const ThreatHashDeleteQuerySchema = z.strictObject({
  reason: Reason.describe('Why the hash is removed (audited)'),
});
export type ThreatHashDeleteQuery = z.output<typeof ThreatHashDeleteQuerySchema>;

export const ThreatHashParamSchema = Sha256Schema;

/** `{source}` of the suppression routes (URL-encoded, e.g. `feed%3Aabc`). */
export const ThreatHashSourceParamSchema = ThreatHashSourceSchema;

const IsoDate = z.iso.datetime();

/**
 * Step ATP-1 adds the source, trust, gate, status, tags, listing and sightings fields below. They
 * are always present in responses; the schema marks them optional so clients generated before
 * ATP-1 keep compiling (an additive change of an existing response).
 */
export const ThreatHashViewSchema = z.object({
  sha256: z.string(),
  md5: z.string().nullable(),
  severity: ThreatHashSeveritySchema,
  family: z.string().nullable(),
  source: z.string().describe('`analyst`, `sandbox` or `feed:<name>`'),
  reason: z.string().nullable(),
  expiresAt: IsoDate.nullable(),
  addedByUserId: z.uuid().nullable().describe('Public id of the analyst; null for feeds'),
  firstSeenAt: IsoDate,
  lastSeenAt: IsoDate,
  createdAt: IsoDate,
  updatedAt: IsoDate,
  confidence: z.number().int().min(0).max(100).describe('Stored confidence (0–100)').optional(),
  sourceKind: z.enum(TI_SOURCE_KINDS).describe('`analyst`, `sandbox` or `feed`').optional(),
  sourcePublicId: z
    .uuid()
    .nullable()
    .describe('Public id of the feed source; null otherwise')
    .optional(),
  trust: z
    .enum(TI_TRUST_TIERS)
    .describe('analyst `authoritative`, sandbox `high`, feeds their source’s trust')
    .optional(),
  effectiveConfidence: z.number().int().min(0).max(100).optional(),
  gate: z
    .enum(TI_GATES)
    .describe('The gate result (TI5, TI7): what this row alone makes of a matching attachment')
    .optional(),
  status: z.enum(TI_INDICATOR_STATUSES).describe('`suppressed` rows never match (TI13)').optional(),
  suppressedAt: IsoDate.nullable().optional(),
  suppressionReason: z.string().nullable().optional(),
  tags: z.array(z.string()).optional(),
  listedAt: IsoDate.optional(),
  hitCount: z.number().int().min(0).optional(),
  lastHitAt: IsoDate.nullable().optional(),
});
export type ThreatHashView = z.output<typeof ThreatHashViewSchema>;

export const ThreatHashPageSchema = z.object({
  data: z.array(ThreatHashViewSchema).describe('Newest first; one row per (hash, source)'),
  nextCursor: z.string().nullable(),
});
export type ThreatHashPage = z.output<typeof ThreatHashPageSchema>;
