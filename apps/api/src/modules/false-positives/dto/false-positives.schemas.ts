import type { FalsePositiveSource, FalsePositiveVerdict } from '@email-gateway/database';
import { z } from 'zod';
import { QUARANTINE_PRIMARY_ENGINES } from '../../reports/reports.repository';

/**
 * Request and response schemas of the false-positive signals and reviews (step ATP-9 M3–M5,
 * docs/plan/steps/48-atp-monitoring-acceptance.md). Public ids, enums, codes and times only:
 * never an address, subject, URL or file name. The optional analyst note is the only free text
 * (≤ 500 characters, returned to holders of `false_positives:read` only).
 */

/** Permissions (migration 55, M6). */
export const FALSE_POSITIVES_READ = 'false_positives:read';
export const FALSE_POSITIVES_REVIEW = 'false_positives:review';

/** Version of the candidate view (M5). */
export const FALSE_POSITIVE_CANDIDATE_VERSION = 'false-positive-candidate/1';

/** The three signal sources of `fp-report/1` (M3), in keyset order (code-point order). */
export const FALSE_POSITIVE_SOURCES = [
  'bec_feedback',
  'quarantine_release',
  'url_warn_continue',
] as const satisfies readonly FalsePositiveSource[];
export type FalsePositiveSourceKey = (typeof FALSE_POSITIVE_SOURCES)[number];

export const FALSE_POSITIVE_VERDICTS = [
  'confirmed_false_positive',
  'not_false_positive',
  'inconclusive',
] as const satisfies readonly FalsePositiveVerdict[];
export type FalsePositiveVerdictKey = (typeof FALSE_POSITIVE_VERDICTS)[number];

/**
 * Detectors (M3): `bec` (BEC feedback), `url` (URL warn-continue clicks) and the released policy
 * entry's `primary_engine` (a `QuarantinePrimaryEngine` value, which includes `bec` and `url`).
 */
export const FALSE_POSITIVE_DETECTORS = QUARANTINE_PRIMARY_ENGINES;
export type FalsePositiveDetector = (typeof FALSE_POSITIVE_DETECTORS)[number];

/** `review` filter of the candidate list. */
export const FALSE_POSITIVE_REVIEW_FILTERS = ['pending', 'reviewed', 'all'] as const;
export type FalsePositiveReviewFilter = (typeof FALSE_POSITIVE_REVIEW_FILTERS)[number];

export const FP_WINDOW_DEFAULT_DAYS = 7;
export const FP_WINDOW_MAX_DAYS = 90;
export const FP_LIST_DEFAULT_LIMIT = 50;
export const FP_LIST_MAX_LIMIT = 100;
/** Reason codes kept per candidate and per stored review snapshot (M4, §3). */
export const FP_REASON_CODES_MAX = 16;
export const FP_NOTE_MAX = 500;

const isoInstant = z.iso.datetime({ offset: true });

export const FalsePositiveSourceSchema = z.enum(FALSE_POSITIVE_SOURCES);
export const FalsePositiveSourceIdSchema = z.uuid();
export const FalsePositiveVerdictSchema = z.enum(FALSE_POSITIVE_VERDICTS);

export const FalsePositiveListQuerySchema = z.strictObject({
  from: isoInstant
    .optional()
    .describe('Inclusive start (ISO 8601); default `to` minus 7 days; the window is ≤ 90 days'),
  to: isoInstant.optional().describe('Exclusive end (ISO 8601); default now'),
  source: FalsePositiveSourceSchema.optional().describe('Only signals of this source'),
  review: z
    .enum(FALSE_POSITIVE_REVIEW_FILTERS)
    .default('pending')
    .describe('`pending` (no review yet, default), `reviewed` or `all`'),
  detector: z
    .enum(FALSE_POSITIVE_DETECTORS)
    .optional()
    .describe(
      'Only signals of this detector: `bec`, `url`, or the released entry’s primary engine',
    ),
  cursor: z.string().min(1).max(512).optional().describe('`nextCursor` of the previous page'),
  limit: z.coerce
    .number()
    .int()
    .min(1)
    .max(FP_LIST_MAX_LIMIT)
    .default(FP_LIST_DEFAULT_LIMIT)
    .describe('Candidates per page (≤ 100)'),
});
export type FalsePositiveListQuery = z.output<typeof FalsePositiveListQuerySchema>;

export const FalsePositiveReviewBodySchema = z.strictObject({
  verdict: FalsePositiveVerdictSchema.describe(
    '`confirmed_false_positive`, `not_false_positive` or `inconclusive`',
  ),
  note: z
    .string()
    .max(FP_NOTE_MAX)
    .nullable()
    .optional()
    .describe('Optional analyst note (≤ 500 characters; never put addresses or content here)'),
});
export type FalsePositiveReviewBody = z.output<typeof FalsePositiveReviewBodySchema>;

export const FalsePositiveReviewSchema = z.object({
  verdict: FalsePositiveVerdictSchema,
  note: z.string().nullable(),
  reviewedBy: z
    .object({ id: z.uuid(), name: z.string() })
    .nullable()
    .describe('The reviewing user; null for an API key or a deleted user'),
  reviewedAt: isoInstant,
});
export type FalsePositiveReviewView = z.infer<typeof FalsePositiveReviewSchema>;

export const FalsePositiveCandidateSchema = z
  .object({
    id: z.string().describe('`<source>:<sourceId>`'),
    source: FalsePositiveSourceSchema,
    sourceId: z
      .uuid()
      .describe(
        'BEC feedback id, the released quarantine entry id, or the click id (`clickId`), by source',
      ),
    occurredAt: isoInstant.describe(
      'When the signal happened: feedback recorded, release requested, or warning continued',
    ),
    detector: z.enum(FALSE_POSITIVE_DETECTORS),
    message: z
      .object({
        id: z.uuid().describe('Message public id (as the Email Explorer and campaigns use it)'),
        receivedAt: isoInstant,
      })
      .nullable()
      .describe('The message of the signal; null when it is no longer registered'),
    reasonCodes: z
      .array(z.string())
      .max(FP_REASON_CODES_MAX)
      .describe(
        'Detection reason codes (≤ 16): the disputed BEC codes (else the result’s), the entry’s ' +
          'codes, or the click’s URL codes',
      ),
    detail: z
      .object({
        releaseMode: z.enum(['operator', 'self', 'approved']).optional(),
        releaseStatus: z.enum(['dispatched', 'delivered']).optional(),
        clickVerdict: z.string().nullable().optional(),
        becReasonCodes: z.array(z.string()).max(FP_REASON_CODES_MAX).optional(),
      })
      .describe('Source details (codes and enums only)'),
    review: FalsePositiveReviewSchema.nullable().describe(
      'The stored decision; null while pending',
    ),
  })
  .describe(FALSE_POSITIVE_CANDIDATE_VERSION);
export type FalsePositiveCandidateView = z.infer<typeof FalsePositiveCandidateSchema>;

export const FalsePositivePageSchema = z.object({
  data: z.array(FalsePositiveCandidateSchema),
  nextCursor: z.string().nullable(),
});
export type FalsePositivePage = z.infer<typeof FalsePositivePageSchema>;

export const FALSE_POSITIVE_CANDIDATE_EXAMPLE: FalsePositiveCandidateView = {
  id: 'quarantine_release:01937a6e-4c2a-7b1e-9f00-5d1c2b3a4e5f',
  source: 'quarantine_release',
  sourceId: '01937a6e-4c2a-7b1e-9f00-5d1c2b3a4e5f',
  occurredAt: '2026-12-03T14:05:12.000Z',
  detector: 'url',
  message: { id: '01937a6d-0f11-7c3d-8a2b-112233445566', receivedAt: '2026-12-03T13:58:40.120Z' },
  reasonCodes: ['url.dnsbl_phishing', 'url.credential_form'],
  detail: { releaseMode: 'operator', releaseStatus: 'delivered' },
  review: {
    verdict: 'confirmed_false_positive',
    note: 'Vendor portal; allow-listed after review',
    reviewedBy: { id: '01937a00-aaaa-7bbb-8ccc-0123456789ab', name: 'Dana Analyst' },
    reviewedAt: '2026-12-03T15:20:00.000Z',
  },
};
