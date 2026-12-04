import { BadRequestException, Injectable, Logger } from '@nestjs/common';
import { uuidv7 } from '@email-gateway/common';
import type { Prisma } from '@email-gateway/database';
import { AuditService } from '../../../audit/audit.service';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { CursorCodec, cursorInvalid } from '../../../http/cursor/cursor-codec';
import { TransactionRunner } from '../../../database/transaction-runner';
import { ruleCodesOf } from '../../bec/domain/bec-result';
import {
  decodeListCursor,
  encodeListCursor,
  instantKey,
  listBinding,
} from '../../messages/domain/v1-list';
import { MessagesRepository } from '../../tenant-data/messages.repository';
import {
  type FalsePositiveCandidateView,
  type FalsePositiveListQuery,
  type FalsePositivePage,
  type FalsePositiveReviewBody,
  FalsePositiveSourceIdSchema,
  FalsePositiveSourceSchema,
  type FalsePositiveSourceKey,
  FP_REASON_CODES_MAX,
  FP_WINDOW_DEFAULT_DAYS,
  FP_WINDOW_MAX_DAYS,
} from '../dto/false-positives.schemas';
import { falsePositiveNotFound } from '../false-positives.errors';
import {
  type CandidateKey,
  type CandidateRow,
  FalsePositiveCandidatesRepository,
  type RawDb,
} from '../repositories/false-positive-candidates.repository';
import {
  FalsePositiveReviewsRepository,
  isReviewRace,
  type ReviewWrite,
} from '../repositories/false-positive-reviews.repository';
import { FalsePositiveMetrics } from './false-positive-metrics';

const DAY_MS = 86_400_000;

/** Cursor resource of the candidate list (ADR-0051). */
export const FALSE_POSITIVE_CURSOR_RESOURCE = 'false_positive_candidates';
const SORT = '-occurredAt';

/** `audit_logs` of a review decision (D14 `<resource>.<verb>`). */
export const FALSE_POSITIVE_AUDIT = {
  action: 'false_positive.reviewed',
  resourceType: 'false_positive_review',
} as const;

/** Writer budget of one review (a few indexed statements). */
const REVIEW_TX = { timeoutMs: 15_000, maxWaitMs: 5_000 } as const;

/** Attempts of one review when it loses a first-review race (unique key or deadlock). */
const REVIEW_ATTEMPTS = 3;

export interface ResolvedWindow {
  from: Date;
  to: Date;
}

/**
 * The candidate window (M5): `to` defaults to now, `from` to `to − 7 days`; `from < to` and at
 * most 90 days, else `400`.
 */
export function resolveFalsePositiveWindow(
  query: { from?: string | undefined; to?: string | undefined },
  now: Date,
): ResolvedWindow {
  const to = query.to === undefined ? now : new Date(query.to);
  const from =
    query.from === undefined
      ? new Date(to.getTime() - FP_WINDOW_DEFAULT_DAYS * DAY_MS)
      : new Date(query.from);
  if (from.getTime() >= to.getTime()) throw new BadRequestException(['to: must be after from']);
  if (to.getTime() - from.getTime() > FP_WINDOW_MAX_DAYS * DAY_MS) {
    throw new BadRequestException([`from: the window is at most ${FP_WINDOW_MAX_DAYS} days`]);
  }
  return { from, to };
}

/** `<source>:<sourceId>` → the parsed parts, or `404` for anything else. */
export function parseCandidateRef(
  rawSource: unknown,
  rawSourceId: unknown,
): { source: FalsePositiveSourceKey; sourceId: string } {
  const source = FalsePositiveSourceSchema.safeParse(rawSource);
  const sourceId = FalsePositiveSourceIdSchema.safeParse(rawSourceId);
  if (!source.success || !sourceId.success) throw falsePositiveNotFound();
  return { source: source.data, sourceId: sourceId.data.toLowerCase() };
}

function candidateKeyOf(keys: readonly string[]): CandidateKey {
  const [at, source, sourceId] = keys;
  const parsedSource = FalsePositiveSourceSchema.safeParse(source);
  const parsedId = FalsePositiveSourceIdSchema.safeParse(sourceId);
  if (!parsedSource.success || !parsedId.success) throw cursorInvalid();
  return { at: instantKey(at), source: parsedSource.data, sourceId: parsedId.data.toLowerCase() };
}

/** The content-free view of one candidate (M5 `false-positive-candidate/1`). */
export function candidateView(
  row: CandidateRow,
  messagePublicId: string | null,
  reviewer: { id: string; name: string } | null,
  becRules: unknown,
): FalsePositiveCandidateView {
  const becCodes =
    row.source === 'bec_feedback' ? ruleCodesOf(becRules).slice(0, FP_REASON_CODES_MAX) : [];
  const reasonCodes =
    row.source === 'bec_feedback' && row.reasonCodes.length === 0 ? becCodes : row.reasonCodes;
  const detail: FalsePositiveCandidateView['detail'] = {};
  if (row.releaseMode !== null) detail.releaseMode = row.releaseMode;
  if (row.releaseStatus !== null) detail.releaseStatus = row.releaseStatus;
  if (row.source === 'url_warn_continue') detail.clickVerdict = row.clickVerdict;
  if (row.source === 'bec_feedback') detail.becReasonCodes = becCodes;
  return {
    id: `${row.source}:${row.sourceId}`,
    source: row.source,
    sourceId: row.sourceId,
    occurredAt: row.occurredAt.toISOString(),
    detector: row.detector,
    message:
      messagePublicId !== null && row.messageReceivedAt !== null
        ? { id: messagePublicId, receivedAt: row.messageReceivedAt.toISOString() }
        : null,
    reasonCodes: reasonCodes.slice(0, FP_REASON_CODES_MAX),
    detail,
    review:
      row.review === null
        ? null
        : {
            verdict: row.review.verdict,
            note: row.review.note,
            reviewedBy: reviewer,
            reviewedAt: row.review.reviewedAt.toISOString(),
          },
  };
}

/** Empty or absent note → null (a note is never whitespace only). */
const noteOf = (note: string | null | undefined): string | null =>
  note === undefined || note === null || note.trim() === '' ? null : note;

/**
 * False-positive signals and their review decisions (step ATP-9 M3–M5,
 * docs/plan/steps/48-atp-monitoring-acceptance.md):
 *
 * - `list`: candidates computed on read (replica) from the caller's organization's BEC
 *   false-positive feedback, first releases of policy quarantine entries and URL warn-continue
 *   clicks, newest first, keyset `(occurredAt desc, source, sourceId)` in a signed cursor bound to
 *   the organization, the filters and the resolved window.
 * - `get`: one candidate by `(source, sourceId)` of the caller's organization, or
 *   `404 false_positive_not_found` (also when the source event is not a signal).
 * - `review`: upsert of the decision keyed by `(organization, source, sourceId)` on the writer:
 *   an identical verdict and note is a no-op (no write, no audit, no metric); otherwise the row is
 *   inserted or updated with a content-free snapshot, audited `false_positive.reviewed` in the
 *   same transaction and counted in `fp_reviews_total{source,verdict}`. A review never changes the
 *   message, the quarantine entry, BEC suppressions or the policy.
 *
 * Tenant from the authenticated scope only; under a platform override reads and reviews behave
 * as for incidents (allowed by permission; the audit row carries the override).
 */
@Injectable()
export class FalsePositivesService {
  private readonly logger = new Logger(FalsePositivesService.name);

  constructor(
    private readonly candidates: FalsePositiveCandidatesRepository,
    private readonly reviews: FalsePositiveReviewsRepository,
    private readonly messages: MessagesRepository,
    private readonly transactions: TransactionRunner,
    private readonly audit: AuditService,
    private readonly codec: CursorCodec,
    private readonly metrics: FalsePositiveMetrics,
  ) {}

  /** `GET /false-positives`. */
  async list(
    principal: Principal,
    scope: TenantScope,
    query: FalsePositiveListQuery,
    now: Date = new Date(),
  ): Promise<FalsePositivePage> {
    const binding = listBinding({
      resource: FALSE_POSITIVE_CURSOR_RESOURCE,
      principal,
      filters: {
        from: query.from === undefined ? undefined : { values: [query.from] },
        to: query.to === undefined ? undefined : { values: [query.to] },
        source: query.source === undefined ? undefined : { values: [query.source] },
        review: { values: [query.review] },
        detector: query.detector === undefined ? undefined : { values: [query.detector] },
      },
      sort: SORT,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 3);
    let window: ResolvedWindow;
    let after: CandidateKey | undefined;
    if (decoded) {
      if (!decoded.window) throw cursorInvalid();
      window = { from: new Date(decoded.window[0]), to: new Date(decoded.window[1]) };
      after = candidateKeyOf(decoded.keys);
    } else {
      window = resolveFalsePositiveWindow(query, now);
    }
    const rows = await this.candidates.list(scope, {
      from: window.from,
      to: window.to,
      source: query.source,
      detector: query.detector,
      review: query.review,
      after,
      take: query.limit + 1,
    });
    const page = rows.slice(0, query.limit);
    const last = page.at(-1);
    const nextCursor =
      rows.length > query.limit && last
        ? encodeListCursor(
            this.codec,
            binding,
            [last.occurredAt.toISOString(), last.source, last.sourceId],
            [window.from.getTime(), window.to.getTime()],
          )
        : null;
    return { data: await this.views(scope, page), nextCursor };
  }

  /** `GET /false-positives/{source}/{sourceId}` (replica). */
  async get(
    scope: TenantScope,
    rawSource: unknown,
    rawSourceId: unknown,
  ): Promise<FalsePositiveCandidateView> {
    const { source, sourceId } = parseCandidateRef(rawSource, rawSourceId);
    const row = await this.candidates.one(scope, source, sourceId);
    if (!row) throw falsePositiveNotFound();
    const [view] = await this.views(scope, [row]);
    return view!;
  }

  /** `PUT /false-positives/{source}/{sourceId}/review` (writer). */
  async review(
    principal: Principal,
    scope: TenantScope,
    rawSource: unknown,
    rawSourceId: unknown,
    body: FalsePositiveReviewBody,
    sourceIp: string | null,
  ): Promise<FalsePositiveCandidateView> {
    const { source, sourceId } = parseCandidateRef(rawSource, rawSourceId);
    const note = noteOf(body.note);
    for (let attempt = 1; ; attempt += 1) {
      try {
        const outcome = await this.transactions.run(
          (tx) =>
            this.reviewTx(tx, principal, scope, source, sourceId, body.verdict, note, sourceIp),
          REVIEW_TX,
        );
        if (outcome.changed) {
          this.metrics.reviews.inc({ source, verdict: body.verdict });
          this.logger.log({
            message: 'false-positive review recorded',
            organizationId: scope.organizationId.toString(),
            source,
            verdict: body.verdict,
            before: outcome.before,
          });
        }
        const [view] = await this.views(scope, [outcome.row], outcome.reviewer);
        return view!;
      } catch (error) {
        // Two first reviews of the same event raced (unique key, or the InnoDB deadlock of
        // their gap locks under REPEATABLE READ — isReviewRace): the loser re-runs and finds the
        // winner's row (then an identical body is a no-op, a different one updates).
        if (attempt < REVIEW_ATTEMPTS && isReviewRace(error)) continue;
        throw error;
      }
    }
  }

  private async reviewTx(
    tx: Prisma.TransactionClient,
    principal: Principal,
    scope: TenantScope,
    source: FalsePositiveSourceKey,
    sourceId: string,
    verdict: ReviewWrite['verdict'],
    note: string | null,
    sourceIp: string | null,
  ): Promise<{
    changed: boolean;
    before: ReviewWrite['verdict'] | null;
    row: CandidateRow;
    reviewer: Map<bigint, { id: string; name: string }>;
  }> {
    const candidate = await this.candidates.one(scope, source, sourceId, tx);
    if (!candidate) throw falsePositiveNotFound();
    const existing = await this.reviews.findForUpdate(tx, scope, source, sourceId);
    const reviewedByUserId = principal.kind === 'user' ? principal.userId : null;
    if (existing && existing.verdict === verdict && existing.note === note) {
      return {
        changed: false,
        before: existing.verdict,
        row: candidate,
        reviewer: await this.reviews.reviewers(
          candidate.review?.reviewedByUserId ? [candidate.review.reviewedByUserId] : [],
          tx,
        ),
      };
    }
    const now = new Date();
    const becRules =
      candidate.source === 'bec_feedback' && candidate.reasonCodes.length === 0
        ? await this.becRulesOf(scope, [candidate], tx)
        : new Map<string, unknown>();
    const snapshotCodes =
      candidate.source === 'bec_feedback' && candidate.reasonCodes.length === 0
        ? ruleCodesOf(becRules.get(becKey(candidate) ?? '')).slice(0, FP_REASON_CODES_MAX)
        : candidate.reasonCodes.slice(0, FP_REASON_CODES_MAX);
    const write: ReviewWrite = {
      source,
      sourcePublicId: sourceId,
      messageId: candidate.messageId,
      messageReceivedAt: candidate.messageReceivedAt,
      detector: candidate.detector,
      reasonCodes: snapshotCodes,
      verdict,
      note,
      reviewedByUserId,
      reviewedAt: now,
    };
    let reviewPublicId: string;
    if (existing) {
      await this.reviews.update(tx, scope, existing.id, write);
      reviewPublicId = existing.publicId;
    } else {
      reviewPublicId = (await this.reviews.create(tx, scope, uuidv7(now.getTime()), write))
        .publicId;
    }
    const messageIds =
      candidate.messageId === null
        ? new Map<bigint, string>()
        : await this.messages.publicIdMap(scope, [candidate.messageId]);
    await this.audit.record(
      {
        organizationId: scope.organizationId,
        actor: this.audit.actorFrom(principal),
        action: FALSE_POSITIVE_AUDIT.action,
        resourceType: FALSE_POSITIVE_AUDIT.resourceType,
        resourceId: reviewPublicId,
        sourceIp,
        metadata: {
          source,
          sourceId,
          detector: candidate.detector,
          messageId:
            candidate.messageId === null ? null : (messageIds.get(candidate.messageId) ?? null),
          before: existing?.verdict ?? null,
          after: verdict,
          // The note text is never audited; its length only.
          noteLength: note?.length ?? 0,
        },
      },
      tx,
    );
    const row: CandidateRow = {
      ...candidate,
      review: { verdict, note, reviewedByUserId, reviewedAt: now },
    };
    return {
      changed: true,
      before: existing?.verdict ?? null,
      row,
      reviewer: await this.reviews.reviewers(
        reviewedByUserId === null ? [] : [reviewedByUserId],
        tx,
      ),
    };
  }

  private async becRulesOf(
    scope: TenantScope,
    rows: readonly CandidateRow[],
    db?: RawDb,
  ): Promise<Map<string, unknown>> {
    const keys = rows.flatMap((r) =>
      r.becResultId !== null && r.messageReceivedAt !== null
        ? [{ id: r.becResultId, receivedAt: r.messageReceivedAt }]
        : [],
    );
    return this.candidates.becRules(scope, keys, db);
  }

  /** Views of rows: message public ids, reviewer names and BEC result codes (replica). */
  private async views(
    scope: TenantScope,
    rows: readonly CandidateRow[],
    knownReviewers?: Map<bigint, { id: string; name: string }>,
  ): Promise<FalsePositiveCandidateView[]> {
    const messageIds = rows.flatMap((r) => (r.messageId === null ? [] : [r.messageId]));
    const reviewerIds = rows.flatMap((r) =>
      r.review?.reviewedByUserId != null ? [r.review.reviewedByUserId] : [],
    );
    const [publicIds, reviewers, becRules] = await Promise.all([
      this.messages.publicIdMap(scope, messageIds),
      knownReviewers ?? this.reviews.reviewers(reviewerIds),
      this.becRulesOf(
        scope,
        rows.filter((r) => r.source === 'bec_feedback'),
      ),
    ]);
    return rows.map((row) =>
      candidateView(
        row,
        row.messageId === null ? null : (publicIds.get(row.messageId) ?? null),
        row.review?.reviewedByUserId != null
          ? (reviewers.get(row.review.reviewedByUserId) ?? null)
          : null,
        becRules.get(becKey(row) ?? ''),
      ),
    );
  }
}

function becKey(row: CandidateRow): string | null {
  return row.becResultId !== null && row.messageReceivedAt !== null
    ? `${row.becResultId}@${row.messageReceivedAt.getTime()}`
    : null;
}
