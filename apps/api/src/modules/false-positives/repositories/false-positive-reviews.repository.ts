import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import { Prisma } from '@email-gateway/database';
import { type TenantScope, tenantWhere } from '../../../auth-contracts/tenant-scope';
import { isWriteConflict } from '../../../http/idempotency/idempotency.repository';
import { InconsistentReadError } from '../../../http/listing/echo-check';
import {
  FALSE_POSITIVE_VERDICTS,
  type FalsePositiveSourceKey,
  type FalsePositiveVerdictKey,
} from '../dto/false-positives.schemas';

type Tx = Prisma.TransactionClient;

/** The stored decision of one source event (writer read under `FOR UPDATE`). */
export interface StoredReview {
  id: bigint;
  publicId: string;
  verdict: FalsePositiveVerdictKey;
  note: string | null;
}

/** What a review write stores: the decision plus the content-free snapshot (M4, §3). */
export interface ReviewWrite {
  source: FalsePositiveSourceKey;
  sourcePublicId: string;
  messageId: bigint | null;
  messageReceivedAt: Date | null;
  detector: string;
  reasonCodes: readonly string[];
  verdict: FalsePositiveVerdictKey;
  note: string | null;
  reviewedByUserId: bigint | null;
  reviewedAt: Date;
}

const READ = 'false_positive_review';

/** `1062 Duplicate entry` on the `(organization_id, source, source_public_id)` key. */
export function isReviewKeyViolation(error: unknown): boolean {
  if (!(error instanceof Prisma.PrismaClientKnownRequestError) || error.code !== 'P2002') {
    return false;
  }
  const target = (error.meta as { target?: unknown } | undefined)?.target;
  const text = Array.isArray(target) ? target.join(',') : typeof target === 'string' ? target : '';
  return /source_public|sourcePublicId/.test(text);
}

/**
 * A lost race of two first reviews of one source event. Under the gateway's READ COMMITTED
 * (`infrastructure/mysql/conf.d/gateway.cnf`) the `SELECT … FOR UPDATE` of the absent row takes
 * no gap lock, so the second insert fails on the unique key (P2002). A server left at InnoDB's
 * REPEATABLE READ default (e.g. a managed MySQL without that file) gap-locks the absent key in
 * both transactions; the locks are compatible, each insert's insert-intention lock waits on the
 * other's and InnoDB rolls one back (P2034, or 1213 from a raw query — isWriteConflict). Either
 * way the loser's retry reads the winner's row under `FOR UPDATE`.
 */
export function isReviewRace(error: unknown): boolean {
  return isReviewKeyViolation(error) || isWriteConflict(error);
}

/**
 * Writer access to `false_positive_reviews` (step ATP-9 §3, M4): the row of one source event is
 * read `FOR UPDATE` on its unique key, then inserted or updated in the caller's transaction.
 * Every statement is filtered by the scope's organization and echo-checked. Reviewer names are
 * read from the replica.
 */
@Injectable()
export class FalsePositiveReviewsRepository {
  constructor(private readonly reader: PrismaReadService) {}

  async findForUpdate(
    tx: Tx,
    scope: TenantScope,
    source: FalsePositiveSourceKey,
    sourcePublicId: string,
  ): Promise<StoredReview | null> {
    const rows = await tx.$queryRaw<
      Array<{
        id: bigint;
        organizationId: bigint;
        publicId: string;
        verdict: string;
        note: string | null;
      }>
    >`SELECT id, organization_id AS organizationId, public_id AS publicId, verdict, note
      FROM false_positive_reviews
      WHERE organization_id = ${scope.organizationId} AND source = ${source}
        AND source_public_id = ${sourcePublicId}
      FOR UPDATE`;
    const row = rows[0];
    if (!row) return null;
    if (BigInt(row.organizationId) !== scope.organizationId) throw new InconsistentReadError(READ);
    if (!(FALSE_POSITIVE_VERDICTS as readonly string[]).includes(row.verdict)) {
      throw new InconsistentReadError(READ);
    }
    return {
      id: BigInt(row.id),
      publicId: row.publicId,
      verdict: row.verdict as FalsePositiveVerdictKey,
      note: row.note,
    };
  }

  async create(
    tx: Tx,
    scope: TenantScope,
    publicId: string,
    write: ReviewWrite,
  ): Promise<{ id: bigint; publicId: string }> {
    const row = await tx.falsePositiveReview.create({
      data: {
        publicId,
        organizationId: scope.organizationId,
        source: write.source,
        sourcePublicId: write.sourcePublicId,
        messageId: write.messageId,
        messageReceivedAt: write.messageReceivedAt,
        detector: write.detector,
        reasonCodes: write.reasonCodes.length === 0 ? Prisma.DbNull : [...write.reasonCodes],
        verdict: write.verdict,
        note: write.note,
        reviewedByUserId: write.reviewedByUserId,
        reviewedAt: write.reviewedAt,
      },
      select: { id: true, publicId: true, organizationId: true },
    });
    if (row.organizationId !== scope.organizationId) throw new InconsistentReadError(READ);
    return { id: row.id, publicId: row.publicId };
  }

  /** Updates the decision (and refreshes the snapshot) of the scope's row `id`. */
  async update(tx: Tx, scope: TenantScope, id: bigint, write: ReviewWrite): Promise<void> {
    const { count } = await tx.falsePositiveReview.updateMany({
      where: tenantWhere(scope, { id, source: write.source, sourcePublicId: write.sourcePublicId }),
      data: {
        messageId: write.messageId,
        messageReceivedAt: write.messageReceivedAt,
        detector: write.detector,
        reasonCodes: write.reasonCodes.length === 0 ? Prisma.DbNull : [...write.reasonCodes],
        verdict: write.verdict,
        note: write.note,
        reviewedByUserId: write.reviewedByUserId,
        reviewedAt: write.reviewedAt,
      },
    });
    if (count !== 1) throw new InconsistentReadError(READ);
  }

  /**
   * Public ids and display names of reviewers by internal id (users of the organization, or a
   * platform user who reviewed under an audited override).
   */
  async reviewers(
    ids: readonly bigint[],
    db: Pick<Tx, 'user'> = this.reader.client,
  ): Promise<Map<bigint, { id: string; name: string }>> {
    const unique = [...new Set(ids)];
    if (unique.length === 0) return new Map();
    const users = await db.user.findMany({
      where: { id: { in: unique } },
      select: { id: true, publicId: true, displayName: true },
    });
    return new Map(users.map((u) => [u.id, { id: u.publicId, name: u.displayName }]));
  }
}
