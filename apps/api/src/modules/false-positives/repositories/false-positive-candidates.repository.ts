import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import { Prisma } from '@email-gateway/database';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { InconsistentReadError } from '../../../http/listing/echo-check';
import {
  FALSE_POSITIVE_DETECTORS,
  FALSE_POSITIVE_SOURCES,
  FALSE_POSITIVE_VERDICTS,
  type FalsePositiveDetector,
  type FalsePositiveReviewFilter,
  type FalsePositiveSourceKey,
  type FalsePositiveVerdictKey,
} from '../dto/false-positives.schemas';

/** A Prisma client able to run raw SQL: the replica client or a writer transaction. */
export type RawDb = Pick<Prisma.TransactionClient, '$queryRaw'>;

/** The keyset position of a candidate: `(occurredAt desc, source desc, sourceId desc)`. */
export interface CandidateKey {
  at: Date;
  source: FalsePositiveSourceKey;
  sourceId: string;
}

export interface CandidateFilter {
  from: Date;
  to: Date;
  source?: FalsePositiveSourceKey | undefined;
  detector?: FalsePositiveDetector | undefined;
  review: FalsePositiveReviewFilter;
  after?: CandidateKey | undefined;
  take: number;
}

/** One candidate row as the SQL returns it, validated (`candidateRowOf`). */
export interface CandidateRow {
  source: FalsePositiveSourceKey;
  sourceId: string;
  occurredAt: Date;
  detector: FalsePositiveDetector;
  messageId: bigint | null;
  messageReceivedAt: Date | null;
  reasonCodes: string[];
  releaseMode: 'operator' | 'self' | 'approved' | null;
  releaseStatus: 'dispatched' | 'delivered' | null;
  clickVerdict: string | null;
  /** `bec_feedback.bec_result_id` (BEC source only), for the result's rule codes. */
  becResultId: bigint | null;
  review: {
    verdict: FalsePositiveVerdictKey;
    note: string | null;
    reviewedByUserId: bigint | null;
    reviewedAt: Date;
  } | null;
}

/** Statuses of a release that counts as a false-positive signal (M3). */
export const RELEASE_SIGNAL_STATUSES = ['dispatched', 'delivered'] as const;
const RELEASE_MODES = ['operator', 'self', 'approved'] as const;

/**
 * Text constants of the UNION columns in the tables' collation (`utf8mb4_unicode_ci`): a bare
 * literal has the connection collation and MySQL refuses to mix it with the ENUM and CHAR columns
 * of the other branches (error 1271). Code constants only, never input.
 */
const text = (value: string) => Prisma.raw(`_utf8mb4'${value}' COLLATE utf8mb4_unicode_ci`);
const NULL_TEXT = Prisma.raw('CAST(NULL AS CHAR CHARACTER SET utf8mb4) COLLATE utf8mb4_unicode_ci');
const TEXT_BEC_FEEDBACK = text('bec_feedback');
const TEXT_QUARANTINE_RELEASE = text('quarantine_release');
const TEXT_URL_WARN_CONTINUE = text('url_warn_continue');
const TEXT_BEC = text('bec');
const TEXT_URL = text('url');

/** Indexes of the three organization-first source reads (§1; no new index). */
const BEC_FEEDBACK_BY_ORG = Prisma.raw('FORCE INDEX (bec_feedback_organization_id_created_at_idx)');
const RELEASES_BY_ORG = Prisma.raw(
  'FORCE INDEX (quarantine_release_logs_organization_id_created_at_idx)',
);
const CLICKS_BY_ORG = Prisma.raw('FORCE INDEX (url_click_events_organization_id_clicked_at_idx)');

/**
 * Keyset predicate of one branch (its `source` is a constant): rows strictly after the cursor in
 * `(occurredAt desc, source desc, sourceId desc)` order.
 */
function keyset(
  source: FalsePositiveSourceKey,
  after: CandidateKey | undefined,
  time: Prisma.Sql,
  id: Prisma.Sql,
): Prisma.Sql {
  if (!after) return Prisma.empty;
  if (source < after.source) return Prisma.sql`AND ${time} <= ${after.at}`;
  if (source > after.source) return Prisma.sql`AND ${time} < ${after.at}`;
  return Prisma.sql`AND (${time} < ${after.at} OR (${time} = ${after.at} AND ${id} < ${after.sourceId}))`;
}

function reviewPredicate(review: FalsePositiveReviewFilter): Prisma.Sql {
  if (review === 'pending') return Prisma.sql`AND r.id IS NULL`;
  if (review === 'reviewed') return Prisma.sql`AND r.id IS NOT NULL`;
  return Prisma.empty;
}

/** Review columns of every branch (LEFT JOIN on the review's unique key). */
const REVIEW_COLUMNS = Prisma.sql`r.verdict AS reviewVerdict, r.note AS reviewNote,
  r.reviewed_by_user_id AS reviewedByUserId, r.reviewed_at AS reviewedAt`;

function reviewJoin(scope: TenantScope, source: FalsePositiveSourceKey, publicId: Prisma.Sql) {
  return Prisma.sql`LEFT JOIN false_positive_reviews r
    ON r.organization_id = ${scope.organizationId} AND r.source = ${source}
      AND r.source_public_id = ${publicId}`;
}

/**
 * Keeps only the first `false_positive` feedback of a BEC scan (one signal per flagged result,
 * however many analysts marked it; `sourceId` = that feedback's public id), on the unique key
 * `(scan_id, created_by_user_id, kind)`. Mirrors the first-release rule of quarantine entries.
 */
export function firstBecFeedback(f: Prisma.Sql): Prisma.Sql {
  return Prisma.sql`NOT EXISTS (SELECT 1 FROM bec_feedback ef
    WHERE ef.scan_id = ${f}.scan_id AND ef.kind = 'false_positive'
      AND ef.organization_id = ${f}.organization_id
      AND (ef.created_at < ${f}.created_at
        OR (ef.created_at = ${f}.created_at AND ef.id < ${f}.id)))`;
}

/** The first `false_positive` feedback of each BEC scan (detector `bec`). */
function becBranch(scope: TenantScope, filter: CandidateFilter): Prisma.Sql {
  return Prisma.sql`SELECT f.organization_id AS organizationId, ${TEXT_BEC_FEEDBACK} AS source,
      f.public_id AS sourceId, f.created_at AS occurredAt, ${TEXT_BEC} AS detector,
      f.message_id AS messageId, f.message_received_at AS messageReceivedAt,
      f.reason_codes AS reasonCodes, ${NULL_TEXT} AS releaseMode,
      ${NULL_TEXT} AS releaseStatus, ${NULL_TEXT} AS clickVerdict,
      f.bec_result_id AS becResultId, ${REVIEW_COLUMNS}
    FROM bec_feedback f ${BEC_FEEDBACK_BY_ORG}
    ${reviewJoin(scope, 'bec_feedback', Prisma.sql`f.public_id`)}
    WHERE f.organization_id = ${scope.organizationId}
      AND f.created_at >= ${filter.from} AND f.created_at < ${filter.to}
      AND f.kind = 'false_positive'
      AND ${firstBecFeedback(Prisma.raw('f'))}
      ${keyset('bec_feedback', filter.after, Prisma.sql`f.created_at`, Prisma.sql`f.public_id`)}
      ${reviewPredicate(filter.review)}
    ORDER BY f.created_at DESC, f.public_id DESC
    LIMIT ${filter.take}`;
}

/**
 * The first dispatched or delivered release of a policy entry (one signal per released entry;
 * `sourceId` = the entry's public id). The NOT EXISTS keeps only the entry's earliest qualifying
 * release (unique key `(quarantine_message_id, release_public_id)`).
 */
function releaseBranch(scope: TenantScope, filter: CandidateFilter): Prisma.Sql {
  const engine =
    filter.detector === undefined
      ? Prisma.empty
      : Prisma.sql`AND q.primary_engine = ${filter.detector}`;
  return Prisma.sql`SELECT l.organization_id AS organizationId, ${TEXT_QUARANTINE_RELEASE} AS source,
      q.public_id AS sourceId, l.created_at AS occurredAt, q.primary_engine AS detector,
      q.message_id AS messageId, q.message_received_at AS messageReceivedAt,
      q.reason_codes AS reasonCodes, l.mode AS releaseMode, l.status AS releaseStatus,
      ${NULL_TEXT} AS clickVerdict, CAST(NULL AS UNSIGNED) AS becResultId, ${REVIEW_COLUMNS}
    FROM quarantine_release_logs l ${RELEASES_BY_ORG}
    STRAIGHT_JOIN quarantine_messages q ON q.id = l.quarantine_message_id
    ${reviewJoin(scope, 'quarantine_release', Prisma.sql`q.public_id`)}
    WHERE l.organization_id = ${scope.organizationId}
      AND l.created_at >= ${filter.from} AND l.created_at < ${filter.to}
      AND l.status IN ('dispatched', 'delivered')
      AND q.organization_id = ${scope.organizationId} AND q.origin = 'policy'
      ${engine}
      AND NOT EXISTS (SELECT 1 FROM quarantine_release_logs e
        WHERE e.quarantine_message_id = l.quarantine_message_id
          AND e.status IN ('dispatched', 'delivered')
          AND (e.created_at < l.created_at OR (e.created_at = l.created_at AND e.id < l.id)))
      ${keyset('quarantine_release', filter.after, Prisma.sql`l.created_at`, Prisma.sql`q.public_id`)}
      ${reviewPredicate(filter.review)}
    ORDER BY l.created_at DESC, q.public_id DESC
    LIMIT ${filter.take}`;
}

/** Clicks that continued past a warning page (detector `url`); partition-pruned by the window. */
function clickBranch(scope: TenantScope, filter: CandidateFilter): Prisma.Sql {
  return Prisma.sql`SELECT c.organization_id AS organizationId, ${TEXT_URL_WARN_CONTINUE} AS source,
      c.public_id AS sourceId, c.clicked_at AS occurredAt, ${TEXT_URL} AS detector,
      c.message_id AS messageId, c.message_received_at AS messageReceivedAt,
      c.reason_codes AS reasonCodes, ${NULL_TEXT} AS releaseMode,
      ${NULL_TEXT} AS releaseStatus, c.verdict AS clickVerdict,
      CAST(NULL AS UNSIGNED) AS becResultId, ${REVIEW_COLUMNS}
    FROM url_click_events c ${CLICKS_BY_ORG}
    ${reviewJoin(scope, 'url_warn_continue', Prisma.sql`c.public_id`)}
    WHERE c.organization_id = ${scope.organizationId}
      AND c.clicked_at >= ${filter.from} AND c.clicked_at < ${filter.to}
      AND c.decision = 'continued'
      ${keyset('url_warn_continue', filter.after, Prisma.sql`c.clicked_at`, Prisma.sql`c.public_id`)}
      ${reviewPredicate(filter.review)}
    ORDER BY c.clicked_at DESC, c.public_id DESC
    LIMIT ${filter.take}`;
}

/** The sources a filter reads (source and detector narrow the union). */
export function branchesOf(
  filter: Pick<CandidateFilter, 'source' | 'detector'>,
): FalsePositiveSourceKey[] {
  return FALSE_POSITIVE_SOURCES.filter((source) => {
    if (filter.source !== undefined && filter.source !== source) return false;
    if (filter.detector === undefined) return true;
    if (source === 'bec_feedback') return filter.detector === 'bec';
    if (source === 'url_warn_continue') return filter.detector === 'url';
    return true;
  });
}

/**
 * The candidate SQL (step ATP-9 M4/M5), exported so the unit and integration suites check and
 * EXPLAIN exactly what runs: a UNION ALL of bounded, organization-first selects over the three
 * source tables' `(organization_id, <time>)` indexes, each with the keyset predicate, the review
 * filter and its own `LIMIT take`, then the global order and `LIMIT take`. Every value is bound.
 */
export const candidateSql = {
  list(scope: TenantScope, filter: CandidateFilter): Prisma.Sql | null {
    if (!Number.isSafeInteger(filter.take) || filter.take < 1) {
      throw new Error('candidateSql.list: take must be a positive integer');
    }
    const branches = branchesOf(filter).map((source) =>
      source === 'bec_feedback'
        ? becBranch(scope, filter)
        : source === 'quarantine_release'
          ? releaseBranch(scope, filter)
          : clickBranch(scope, filter),
    );
    if (branches.length === 0) return null;
    const union = Prisma.join(
      branches.map((b) => Prisma.sql`(${b})`),
      ' UNION ALL ',
    );
    return Prisma.sql`SELECT * FROM (${union}) candidates
      ORDER BY occurredAt DESC, source DESC, sourceId DESC
      LIMIT ${filter.take}`;
  },

  /** One candidate by its source and public id (null rows when it is not a signal). */
  one(scope: TenantScope, source: FalsePositiveSourceKey, sourceId: string): Prisma.Sql {
    switch (source) {
      case 'bec_feedback':
        return Prisma.sql`SELECT f.organization_id AS organizationId, ${TEXT_BEC_FEEDBACK} AS source,
            f.public_id AS sourceId, f.created_at AS occurredAt, ${TEXT_BEC} AS detector,
            f.message_id AS messageId, f.message_received_at AS messageReceivedAt,
            f.reason_codes AS reasonCodes, ${NULL_TEXT} AS releaseMode,
            ${NULL_TEXT} AS releaseStatus, ${NULL_TEXT} AS clickVerdict,
            f.bec_result_id AS becResultId, ${REVIEW_COLUMNS}
          FROM bec_feedback f
          ${reviewJoin(scope, source, Prisma.sql`f.public_id`)}
          WHERE f.public_id = ${sourceId} AND f.organization_id = ${scope.organizationId}
            AND f.kind = 'false_positive'
            AND ${firstBecFeedback(Prisma.raw('f'))}
          LIMIT 1`;
      case 'quarantine_release':
        return Prisma.sql`SELECT l.organization_id AS organizationId,
            ${TEXT_QUARANTINE_RELEASE} AS source, q.public_id AS sourceId, l.created_at AS occurredAt,
            q.primary_engine AS detector, q.message_id AS messageId,
            q.message_received_at AS messageReceivedAt, q.reason_codes AS reasonCodes,
            l.mode AS releaseMode, l.status AS releaseStatus, ${NULL_TEXT} AS clickVerdict,
            CAST(NULL AS UNSIGNED) AS becResultId, ${REVIEW_COLUMNS}
          FROM quarantine_messages q
          JOIN quarantine_release_logs l ON l.quarantine_message_id = q.id
          ${reviewJoin(scope, source, Prisma.sql`q.public_id`)}
          WHERE q.public_id = ${sourceId} AND q.organization_id = ${scope.organizationId}
            AND q.origin = 'policy'
            AND l.organization_id = ${scope.organizationId}
            AND l.status IN ('dispatched', 'delivered')
          ORDER BY l.created_at ASC, l.id ASC
          LIMIT 1`;
      case 'url_warn_continue':
        return Prisma.sql`SELECT c.organization_id AS organizationId,
            ${TEXT_URL_WARN_CONTINUE} AS source, c.public_id AS sourceId, c.clicked_at AS occurredAt,
            ${TEXT_URL} AS detector, c.message_id AS messageId,
            c.message_received_at AS messageReceivedAt, c.reason_codes AS reasonCodes,
            ${NULL_TEXT} AS releaseMode, ${NULL_TEXT} AS releaseStatus,
            c.verdict AS clickVerdict, CAST(NULL AS UNSIGNED) AS becResultId, ${REVIEW_COLUMNS}
          FROM url_click_events c
          ${reviewJoin(scope, source, Prisma.sql`c.public_id`)}
          WHERE c.public_id = ${sourceId} AND c.organization_id = ${scope.organizationId}
            AND c.decision = 'continued'
          LIMIT 1`;
    }
  },

  /** Rule codes of BEC results (primary key `(id, received_at)`), organization first. */
  becRules(scope: TenantScope, keys: readonly { id: bigint; receivedAt: Date }[]): Prisma.Sql {
    if (keys.length === 0) throw new Error('candidateSql.becRules: at least one key is required');
    // `(id = ? AND received_at = ?)` pairs, not a row-constructor IN: MySQL compares a row IN
    // list with a bound DATETIME string as text, so a whole-second time would never match.
    const pairs = Prisma.join(
      keys.map((k) => Prisma.sql`(id = ${k.id} AND received_at = ${k.receivedAt})`),
      ' OR ',
    );
    return Prisma.sql`SELECT organization_id AS organizationId, id, received_at AS receivedAt, rules
      FROM bec_scan_results
      WHERE organization_id = ${scope.organizationId} AND (${pairs})`;
  },
};

interface RawCandidate {
  organizationId: unknown;
  source: unknown;
  sourceId: unknown;
  occurredAt: unknown;
  detector: unknown;
  messageId: unknown;
  messageReceivedAt: unknown;
  reasonCodes: unknown;
  releaseMode: unknown;
  releaseStatus: unknown;
  clickVerdict: unknown;
  becResultId: unknown;
  reviewVerdict: unknown;
  reviewNote: unknown;
  reviewedByUserId: unknown;
  reviewedAt: unknown;
}

const READ = 'false_positive_candidates';

/** A JSON array of strings (raw JSON columns may arrive as text), else `[]`. */
export function codesOf(value: unknown, max: number): string[] {
  let parsed = value;
  if (typeof value === 'string') {
    try {
      parsed = JSON.parse(value) as unknown;
    } catch {
      return [];
    }
  }
  if (!Array.isArray(parsed)) return [];
  const out: string[] = [];
  for (const item of parsed) {
    if (typeof item === 'string' && item.length > 0 && item.length <= 64 && !out.includes(item)) {
      out.push(item);
      if (out.length >= max) break;
    }
  }
  return out;
}

/** A raw JSON column value (the driver may return the text). */
function jsonOf(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return null;
  }
}

function idOrNull(value: unknown): bigint | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return BigInt(value);
  if (typeof value === 'string' && /^\d+$/.test(value)) return BigInt(value);
  throw new InconsistentReadError(READ);
}

function dateOrNull(value: unknown): Date | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date && !Number.isNaN(value.getTime())) return value;
  throw new InconsistentReadError(READ);
}

function member<T extends string>(allowed: readonly T[], value: unknown): T {
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
    throw new InconsistentReadError(READ);
  }
  return value as T;
}

/**
 * Validates one raw row: the organization echoes the scope (D15), enums are known, the review
 * columns are complete or absent.
 */
export function candidateRowOf(scope: TenantScope, raw: RawCandidate): CandidateRow {
  if (idOrNull(raw.organizationId) !== scope.organizationId) throw new InconsistentReadError(READ);
  const source = member(FALSE_POSITIVE_SOURCES, raw.source);
  const occurredAt = dateOrNull(raw.occurredAt);
  if (occurredAt === null || typeof raw.sourceId !== 'string') {
    throw new InconsistentReadError(READ);
  }
  const reviewedAt = dateOrNull(raw.reviewedAt);
  const review =
    raw.reviewVerdict === null || raw.reviewVerdict === undefined
      ? null
      : {
          verdict: member(FALSE_POSITIVE_VERDICTS, raw.reviewVerdict),
          note: typeof raw.reviewNote === 'string' ? raw.reviewNote : null,
          reviewedByUserId: idOrNull(raw.reviewedByUserId),
          reviewedAt: reviewedAt ?? occurredAt,
        };
  return {
    source,
    sourceId: raw.sourceId.toLowerCase(),
    occurredAt,
    detector: member(FALSE_POSITIVE_DETECTORS, raw.detector),
    messageId: idOrNull(raw.messageId),
    messageReceivedAt: dateOrNull(raw.messageReceivedAt),
    reasonCodes: codesOf(raw.reasonCodes, 16),
    releaseMode: raw.releaseMode === null ? null : member(RELEASE_MODES, raw.releaseMode),
    releaseStatus:
      raw.releaseStatus === null ? null : member(RELEASE_SIGNAL_STATUSES, raw.releaseStatus),
    clickVerdict: typeof raw.clickVerdict === 'string' ? raw.clickVerdict : null,
    becResultId: idOrNull(raw.becResultId),
    review,
  };
}

/**
 * Computed-on-read false-positive candidates (step ATP-9 M4): replica reads of the organization's
 * BEC false-positive feedback, first releases of policy quarantine entries and URL warn-continue
 * clicks, each joined to its stored review. Single-candidate reads take a client so the review
 * write path re-reads on the writer inside its transaction.
 */
@Injectable()
export class FalsePositiveCandidatesRepository {
  constructor(private readonly reader: PrismaReadService) {}

  async list(scope: TenantScope, filter: CandidateFilter): Promise<CandidateRow[]> {
    const sql = candidateSql.list(scope, filter);
    if (sql === null) return [];
    const rows = await this.reader.client.$queryRaw<RawCandidate[]>(sql);
    return rows.map((row) => candidateRowOf(scope, row));
  }

  async one(
    scope: TenantScope,
    source: FalsePositiveSourceKey,
    sourceId: string,
    db: RawDb = this.reader.client,
  ): Promise<CandidateRow | null> {
    const rows = await db.$queryRaw<RawCandidate[]>(candidateSql.one(scope, source, sourceId));
    const row = rows[0];
    return row ? candidateRowOf(scope, row) : null;
  }

  /** `rules` JSON of the organization's BEC results by `(id, received_at)` (replica). */
  async becRules(
    scope: TenantScope,
    keys: readonly { id: bigint; receivedAt: Date }[],
    db: RawDb = this.reader.client,
  ): Promise<Map<string, unknown>> {
    if (keys.length === 0) return new Map();
    const rows = await db.$queryRaw<
      Array<{ organizationId: unknown; id: unknown; receivedAt: unknown; rules: unknown }>
    >(candidateSql.becRules(scope, keys));
    const out = new Map<string, unknown>();
    for (const row of rows) {
      if (idOrNull(row.organizationId) !== scope.organizationId) {
        throw new InconsistentReadError(READ);
      }
      const id = idOrNull(row.id);
      const at = dateOrNull(row.receivedAt);
      if (id === null || at === null) throw new InconsistentReadError(READ);
      out.set(`${id}@${at.getTime()}`, jsonOf(row.rules));
    }
    return out;
  }
}
