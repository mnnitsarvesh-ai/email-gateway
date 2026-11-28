import {
  KNOWN_HASH_SEVERITIES,
  THREAT_CATEGORIES,
  TI_AUTH_KINDS,
  TI_FEED_TRUST_TIERS,
  TI_GATES,
  TI_INDICATOR_STATUSES,
  TI_REMOVAL_MODES,
  TI_SOURCE_FORMATS,
  TI_SOURCE_KEY_PATTERN,
  TI_SOURCE_KINDS,
  TI_SYNC_STATUSES,
  TI_SYNC_TRIGGERS,
  TI_TRUST_TIERS,
} from '@email-gateway/security-contracts';
import { TI_AUTH_HEADER_NAME_PATTERN, tiCredentialSchema } from '@email-gateway/threat-intel';
import { z } from 'zod';
import { defineListQuery } from '../../../http/listing/list-query';

/**
 * Shapes of the platform threat-intelligence source routes (step ATP-1,
 * docs/plan/steps/39-atp-threat-intelligence.md §3.1, §6.2, TI5, TI11): sources (disabled by
 * default, enabled only after a recorded licence confirmation of the current licence fields),
 * write-only credentials, sync requests and sync-run history, and the cross-source search of
 * platform rows. Credentials are never part of a response; licence text never reaches an audit
 * row or a log line.
 */

const noControl = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
};

const text = (max: number) =>
  z.string().trim().min(1).max(max).refine(noControl, 'Must not contain control characters');

/** Multi-line operator notes (licence terms): line breaks allowed, no other control characters. */
const notes = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine(
      (v) => [...v].every((c) => c === '\n' || c === '\r' || c === '\t' || noControl(c)),
      'Must not contain control characters other than line breaks and tabs',
    );

const httpUrl = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((v) => {
      try {
        const url = new URL(v);
        return (url.protocol === 'https:' || url.protocol === 'http:') && url.hostname !== '';
      } catch {
        return false;
      }
    }, 'Expected an absolute http(s) URL');

/** `ti-source-config/1` document; validated per format by `@email-gateway/threat-intel`. */
const ConfigSchema = z
  .record(z.string().max(64), z.unknown())
  .refine((v) => JSON.stringify(v).length <= 16_384, 'At most 16 KiB')
  .describe(
    '`ti-source-config/1` for the format (strict; validated by the server, `422 ' +
      'ti_source_config_invalid` names the paths): `plain_list { indicatorType, ' +
      'commentPrefixes? }`; `csv { delimiter, quote, header, columns { value, type?, ' +
      'severity?, confidence?, category?, firstSeen?, expires?, externalId?, tags? }, ' +
      'severityMap?, categoryMap?, typeMap?, fixedType? }`; `json { itemsPointer, ndjson, ' +
      'fields { … }, typeMap?, severityMap?, categoryMap?, nextPointer?, fixedType? }`; ' +
      "`stix_taxii { mode: 'taxii' | 'bundle', pageLimit? }`; `misp_feed { includeNonIds, " +
      'maxEvents? }`',
  );

export const SourceFormatSchema = z.enum(TI_SOURCE_FORMATS);
export const FeedTrustSchema = z
  .enum(TI_FEED_TRUST_TIERS)
  .describe(
    'Trust of the source (TI5): `low` (default; at most `suspicious`), `medium` (at most ' +
      '`suspicious`), `high` (can make mail `malicious` at or above TI_MALICIOUS_MIN_CONFIDENCE: ' +
      'it can block mail). `authoritative` is reserved for the built-in analyst source',
  );
const SeveritySchema = z.enum(KNOWN_HASH_SEVERITIES);
const CategorySchema = z.enum(THREAT_CATEGORIES);
const AuthHeaderNameSchema = z
  .string()
  .regex(TI_AUTH_HEADER_NAME_PATTERN, 'Expected an HTTP header name')
  .describe(
    'Header carrying a `header` credential (e.g. `X-Api-Key`); `Host`, `Content-Length`, ' +
      '`Cookie`, `Proxy-*` and hop-by-hop names are refused',
  );

export const CredentialSchema = tiCredentialSchema.describe(
  'Write-only credential (never returned, logged or audited; encrypted with AES-256-GCM under ' +
    'THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY bound to this source and credential version): ' +
    "`{ kind: 'header', value }` (sent in `authHeaderName`), `{ kind: 'bearer', value }` or " +
    "`{ kind: 'basic', username, password }`",
);

export const CreateSourceBodySchema = z.strictObject({
  sourceKey: z
    .string()
    .regex(TI_SOURCE_KEY_PATTERN, 'Expected 2–40 of a-z, 0-9 and "-", starting alphanumeric')
    .describe('Immutable key; indicator rows of the source carry `source = feed:<sourceKey>`'),
  displayName: text(128),
  description: text(1000).optional(),
  format: SourceFormatSchema,
  url: httpUrl(2048).describe(
    'Feed URL (`https://`; `http://` only with the TEST-ONLY TI_ALLOW_HTTP_SOURCES in APP_ENV ' +
      'local/ci). No userinfo: credentials go in `credential`',
  ),
  config: ConfigSchema,
  authKind: z.enum(TI_AUTH_KINDS).optional().describe('Default `none` (or the credential’s kind)'),
  authHeaderName: AuthHeaderNameSchema.optional(),
  credential: CredentialSchema.optional(),
  trust: FeedTrustSchema.optional(),
  defaultConfidence: z.number().int().min(0).max(100).optional().describe('Default 50'),
  defaultSeverity: SeveritySchema.optional().describe('Default `medium`'),
  defaultCategory: CategorySchema.optional(),
  defaultTtlDays: z
    .number()
    .int()
    .min(1)
    .max(3650)
    .optional()
    .describe('Expiry of entries without their own (days); absent = until removed'),
  removalMode: z
    .enum(TI_REMOVAL_MODES)
    .optional()
    .describe(
      'Default `expire_missing` for snapshot formats, `keep_until_expiry` for TAXII and MISP',
    ),
  scheduleMinutes: z.number().int().min(15).max(10_080).optional().describe('Default 360'),
  rspamdExport: z
    .boolean()
    .optional()
    .describe('Export gated domains to the optional Rspamd host map (default false)'),
  licenceName: text(128).optional(),
  licenceUrl: httpUrl(2048).optional(),
  termsNote: notes(2000).optional().describe('The operator’s licence/terms notes'),
});
export type CreateSourceBody = z.output<typeof CreateSourceBodySchema>;

export const UpdateSourceBodySchema = z.strictObject({
  version: z.number().int().min(1).describe('The `version` read (compare-and-set)'),
  displayName: text(128).optional(),
  description: text(1000).nullable().optional(),
  url: httpUrl(2048).optional(),
  config: ConfigSchema.optional(),
  authKind: z
    .enum(TI_AUTH_KINDS)
    .optional()
    .describe('Changing the kind clears a stored credential of another kind'),
  authHeaderName: AuthHeaderNameSchema.nullable().optional(),
  trust: FeedTrustSchema.optional(),
  defaultConfidence: z.number().int().min(0).max(100).optional(),
  defaultSeverity: SeveritySchema.optional(),
  defaultCategory: CategorySchema.nullable().optional(),
  defaultTtlDays: z.number().int().min(1).max(3650).nullable().optional(),
  removalMode: z.enum(TI_REMOVAL_MODES).optional(),
  scheduleMinutes: z.number().int().min(15).max(10_080).optional(),
  rspamdExport: z.boolean().optional(),
  licenceName: text(128).nullable().optional(),
  licenceUrl: httpUrl(2048).nullable().optional(),
  termsNote: notes(2000).nullable().optional(),
});
export type UpdateSourceBody = z.output<typeof UpdateSourceBodySchema>;

export const SetCredentialBodySchema = z.strictObject({
  credential: CredentialSchema,
  authHeaderName: AuthHeaderNameSchema.optional().describe(
    'Required for a `header` credential unless the source has one already',
  ),
});
export type SetCredentialBody = z.output<typeof SetCredentialBodySchema>;

export const LicenceConfirmationBodySchema = z.strictObject({
  confirm: z.literal(true).describe('The caller confirms the licence check'),
  termsSha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/, 'Expected a lower-case hex SHA-256')
    .describe('`licence.termsSha256` of the source as read (must still be current)'),
});
export type LicenceConfirmationBody = z.output<typeof LicenceConfirmationBodySchema>;

export const SourceListQuerySchema = defineListQuery({
  filters: {
    enabled: { type: 'bool' },
    format: { type: 'enum', values: TI_SOURCE_FORMATS, maxValues: 5 },
  },
  sorts: ['-id'],
  defaultSort: '-id',
});
export type SourceListQuery = z.output<typeof SourceListQuerySchema>;

export const SyncRunListQuerySchema = defineListQuery({
  filters: { status: { type: 'enum', values: TI_SYNC_STATUSES, maxValues: 5 } },
  sorts: ['-id'],
  defaultSort: '-id',
});
export type SyncRunListQuery = z.output<typeof SyncRunListQuerySchema>;

const IsoDate = z.iso.datetime();

export const SyncRunSummarySchema = z.object({
  id: z.string().describe('Sync run id (decimal)'),
  trigger: z.enum(TI_SYNC_TRIGGERS),
  status: z.enum(TI_SYNC_STATUSES),
  startedAt: IsoDate,
  finishedAt: IsoDate.nullable(),
  errorCode: z.string().nullable(),
});

export const SourceViewSchema = z.object({
  id: z.uuid().describe('Source public id'),
  sourceKey: z.string(),
  displayName: z.string(),
  description: z.string().nullable(),
  format: SourceFormatSchema,
  url: z.string(),
  config: z.record(z.string(), z.unknown()),
  authKind: z.enum(TI_AUTH_KINDS),
  authHeaderName: z.string().nullable(),
  hasCredential: z.boolean().describe('A credential is stored (it is never returned)'),
  credentialSetAt: IsoDate.nullable(),
  trust: z.enum(TI_TRUST_TIERS),
  defaultConfidence: z.number().int(),
  defaultSeverity: SeveritySchema,
  defaultCategory: CategorySchema.nullable(),
  defaultTtlDays: z.number().int().nullable(),
  removalMode: z.enum(TI_REMOVAL_MODES),
  scheduleMinutes: z.number().int(),
  enabled: z.boolean(),
  status: z.enum(['active', 'deleting']),
  rspamdExport: z.boolean(),
  licenceName: z.string().nullable(),
  licenceUrl: z.string().nullable(),
  termsNote: z.string().nullable(),
  licence: z.object({
    termsSha256: z
      .string()
      .describe(
        'SHA-256 of `licenceName \\n licenceUrl \\n termsNote \\n url` (send it to confirm)',
      ),
    confirmed: z
      .boolean()
      .describe('A confirmation of exactly the current licence fields and feed URL is recorded'),
    confirmedAt: IsoDate.nullable(),
    confirmedByUserId: z.uuid().nullable(),
  }),
  nextRunAt: IsoDate.nullable(),
  syncRequestedAt: IsoDate.nullable(),
  lastSuccessAt: IsoDate.nullable(),
  lastFailureAt: IsoDate.nullable(),
  consecutiveFailures: z.number().int(),
  lastErrorCode: z.string().nullable(),
  activeIndicatorCount: z.number().int(),
  stale: z
    .boolean()
    .describe('Enabled and no successful sync within 3 × the schedule (TI17 `ti_source_stale`)'),
  lastRun: SyncRunSummarySchema.nullable(),
  version: z.number().int().describe('Compare-and-set counter of PATCH'),
  createdAt: IsoDate,
  updatedAt: IsoDate,
});
export type SourceView = z.output<typeof SourceViewSchema>;

export const SourcePageSchema = z.object({
  data: z.array(SourceViewSchema).describe('Newest first'),
  nextCursor: z.string().nullable(),
});
export type SourcePage = z.output<typeof SourcePageSchema>;

export const SyncRunViewSchema = z.object({
  id: z.string().describe('Sync run id (decimal)'),
  sourceId: z.uuid().describe('Source public id'),
  trigger: z.enum(TI_SYNC_TRIGGERS),
  requestedByUserId: z.uuid().nullable(),
  status: z.enum(TI_SYNC_STATUSES),
  startedAt: IsoDate,
  finishedAt: IsoDate.nullable(),
  durationMs: z.number().int().nullable(),
  httpStatus: z.number().int().nullable(),
  bytesDownloaded: z.number().int(),
  pages: z.number().int(),
  entriesTotal: z.number().int(),
  entriesAccepted: z.number().int(),
  entriesRejected: z.number().int(),
  inserted: z.number().int(),
  updated: z.number().int(),
  unchanged: z.number().int(),
  reactivated: z.number().int(),
  removed: z.number().int(),
  rejectedByReason: z.record(z.string(), z.number().int()).describe('`TI_REJECT_REASONS` → count'),
  errorCode: z.string().nullable().describe('`TI_SYNC_ERROR_CODES`'),
  warnings: z.array(z.string()).describe('`TI_SYNC_WARNING_CODES`'),
  createdAt: IsoDate,
});
export type SyncRunView = z.output<typeof SyncRunViewSchema>;

export const SyncRunPageSchema = z.object({
  data: z.array(SyncRunViewSchema).describe('Newest first'),
  nextCursor: z.string().nullable(),
});
export type SyncRunPage = z.output<typeof SyncRunPageSchema>;

/** `{publicId}` of a source. */
export const SourceIdSchema = z.uuid();
/** `{id}` of a sync run (decimal). */
export const SyncRunIdSchema = z
  .string()
  .refine(
    (value) => /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 9_223_372_036_854_775_807n,
    'Expected a decimal sync run id',
  );

// ---------------------------------------------------------------------------------------------
// Cross-source search (`GET /platform/threat-intel/search`)
// ---------------------------------------------------------------------------------------------

export const SEARCH_TYPES = ['url', 'domain', 'ip', 'cidr', 'email', 'sha256'] as const;
export type SearchType = (typeof SEARCH_TYPES)[number];

export const SearchQuerySchema = z.strictObject({
  type: z.enum(SEARCH_TYPES).describe('What `value` is'),
  value: z
    .string()
    .min(1)
    .max(2048)
    .describe(
      'Normalized like the engines: a domain also finds rows of its parent domains, an IP the ' +
        'networks covering it',
    ),
});
export type SearchQuery = z.output<typeof SearchQuerySchema>;

export const SearchRowSchema = z.object({
  table: z.enum(['indicator', 'hash']),
  id: z.string().nullable().describe('Indicator id (decimal); null for hash rows'),
  type: z.string().describe('Indicator type, or `sha256` for hash rows'),
  value: z.string().describe('Normalized value of the row'),
  sourceKind: z.enum(TI_SOURCE_KINDS),
  source: z.string().describe('`analyst`, `sandbox` or `feed:<key>`'),
  sourceId: z.uuid().nullable(),
  sourceName: z.string().nullable().describe('Display name of the feed source (platform only)'),
  sourceEnabled: z.boolean().nullable(),
  trust: z.enum(TI_TRUST_TIERS),
  severity: SeveritySchema,
  category: CategorySchema.nullable(),
  confidence: z.number().int(),
  effectiveConfidence: z.number().int(),
  gate: z.enum(TI_GATES),
  status: z.enum(TI_INDICATOR_STATUSES),
  matching: z
    .boolean()
    .describe('Active, unexpired and (feed rows) of an enabled source: the engines use it'),
  expiresAt: IsoDate.nullable(),
  firstSeenAt: IsoDate,
  lastSeenAt: IsoDate,
  listedAt: IsoDate,
  hitCount: z.number().int(),
  lastHitAt: IsoDate.nullable(),
  tags: z.array(z.string()),
});
export type SearchRow = z.output<typeof SearchRowSchema>;

export const SearchResponseSchema = z.object({
  type: z.enum(SEARCH_TYPES),
  valueSha256: z.string().describe('SHA-256 of the normalized value'),
  gate: z.enum(TI_GATES).nullable().describe('The deciding gate over the matching rows'),
  reputationScore: z.number().int().min(0).max(100).describe('Display only (TI5)'),
  sources: z.number().int().describe('Distinct sources with a matching row'),
  rows: z.array(SearchRowSchema).describe('Every platform row (matching first), at most 200'),
});
export type SearchResponse = z.output<typeof SearchResponseSchema>;
