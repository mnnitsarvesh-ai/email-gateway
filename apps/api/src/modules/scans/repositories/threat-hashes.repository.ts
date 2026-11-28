import { Injectable } from '@nestjs/common';
import { PrismaReadService } from '@email-gateway/common';
import type { Prisma, Severity } from '@email-gateway/database';

type Client = Prisma.TransactionClient;

const threatHashSelect = {
  id: true,
  sha256: true,
  md5: true,
  severity: true,
  family: true,
  source: true,
  reason: true,
  expiresAt: true,
  firstSeenAt: true,
  lastSeenAt: true,
  createdAt: true,
  updatedAt: true,
  addedBy: { select: { publicId: true } },
  // Step ATP-1 (§3.3): confidence, source reference, status, tags, listing and sightings.
  confidence: true,
  sourceId: true,
  status: true,
  suppressedAt: true,
  suppressionReason: true,
  tags: true,
  listedAt: true,
  hitCount: true,
  lastHitAt: true,
  intelSource: { select: { publicId: true, trust: true } },
} satisfies Prisma.MalwareSignatureSelect;

export type ThreatHashRow = Prisma.MalwareSignatureGetPayload<{
  select: typeof threatHashSelect;
}>;

export interface NewThreatHash {
  sha256: string;
  md5: string | null;
  severity: Severity;
  family: string | null;
  reason: string;
  expiresAt: Date | null;
  addedByUserId: bigint;
  confidence: number;
  tags: string[];
  now: Date;
}

/**
 * The platform known-threat hash catalog `malware_signatures` (step 4.2 A17). Platform-wide, not
 * tenant-scoped: only platform users with `platform:threat_intel_manage` reach these queries.
 * Lists read the replica (`PrismaReadService`, writer fallback above the lag threshold); every
 * change and its read-before-write runs on the writer transaction the service passes.
 */
@Injectable()
export class ThreatHashesRepository {
  constructor(private readonly reader: PrismaReadService) {}

  /**
   * Newest first (id descending), below `beforeId`, optionally one source, hash, feed source
   * (`sourcePublicId`) or status. One row per (hash, source) since step ATP-1.
   */
  list(page: {
    take: number;
    beforeId?: bigint;
    source?: string;
    sha256?: string;
    sourcePublicId?: string;
    status?: 'active' | 'suppressed';
  }): Promise<ThreatHashRow[]> {
    return this.reader.client.malwareSignature.findMany({
      where: {
        ...(page.beforeId !== undefined && { id: { lt: page.beforeId } }),
        ...(page.source !== undefined && { source: page.source }),
        ...(page.sha256 !== undefined && { sha256: page.sha256 }),
        ...(page.sourcePublicId !== undefined && {
          intelSource: { publicId: page.sourcePublicId },
        }),
        ...(page.status !== undefined && { status: page.status }),
      },
      select: threatHashSelect,
      orderBy: { id: 'desc' },
      take: page.take,
    });
  }

  /**
   * The analyst row of a hash on the writer, locked for the rest of the transaction. Since step
   * ATP-1 the catalog holds one row per (hash, source); these routes manage the `analyst` row.
   */
  async findForUpdate(tx: Client, sha256: string): Promise<ThreatHashRow | null> {
    return this.findSourceForUpdate(tx, sha256, 'analyst');
  }

  /** The row of one (hash, source) on the writer, locked; echo-checked (step ATP-1 TI13). */
  async findSourceForUpdate(
    tx: Client,
    sha256: string,
    source: string,
  ): Promise<ThreatHashRow | null> {
    await tx.$queryRaw`SELECT id FROM malware_signatures WHERE sha256 = ${sha256} AND source = ${source} FOR UPDATE`;
    const row = await tx.malwareSignature.findUnique({
      where: { sha256_source: { sha256, source } },
      select: threatHashSelect,
    });
    if (row !== null && (row.sha256 !== sha256 || row.source !== source)) {
      throw new Error('inconsistent read of malware_signatures (sha256_source)');
    }
    return row;
  }

  /** Whether any row (any source) lists the hash, on the writer. */
  async anyForHash(tx: Client, sha256: string): Promise<boolean> {
    const row = await tx.malwareSignature.findFirst({
      where: { sha256 },
      select: { sha256: true },
    });
    return row !== null && row.sha256 === sha256;
  }

  /** Step ATP-1 TI13: suppress or unsuppress one (hash, source) row (unsuppress: `listed_at = now`). */
  setStatus(
    tx: Client,
    id: bigint,
    change:
      | { status: 'suppressed'; reason: string; userId: bigint; now: Date }
      | { status: 'active'; now: Date },
  ): Promise<ThreatHashRow> {
    return tx.malwareSignature.update({
      where: { id },
      data:
        change.status === 'suppressed'
          ? {
              status: 'suppressed',
              suppressedAt: change.now,
              suppressedByUserId: change.userId,
              suppressionReason: change.reason,
            }
          : {
              status: 'active',
              suppressedAt: null,
              suppressedByUserId: null,
              suppressionReason: null,
              listedAt: change.now,
            },
      select: threatHashSelect,
    });
  }

  /** An analyst hash: `source = analyst`, first and last seen now, confidence as given. */
  create(tx: Client, input: NewThreatHash): Promise<ThreatHashRow> {
    return tx.malwareSignature.create({
      data: {
        sha256: input.sha256,
        md5: input.md5,
        severity: input.severity,
        family: input.family,
        source: 'analyst',
        reason: input.reason,
        expiresAt: input.expiresAt,
        addedByUserId: input.addedByUserId,
        firstSeenAt: input.now,
        lastSeenAt: input.now,
        listedAt: input.now,
        confidence: input.confidence,
        ...(input.tags.length > 0 && { tags: input.tags }),
      },
      select: threatHashSelect,
    });
  }

  /** Hard delete (the audit row keeps the before-image, A17). */
  async remove(tx: Client, id: bigint): Promise<void> {
    await tx.malwareSignature.delete({ where: { id }, select: { id: true } });
  }
}
