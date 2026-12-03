import type { Prisma, PrismaClient } from '@email-gateway/database';
import { CAMPAIGN_MAX_ATTACHMENTS, CAMPAIGN_MAX_URLS, type MessageFacts } from './keys';

type Db = PrismaClient | Prisma.TransactionClient;

/** A writer read returned a row of another organization, message or time (retryable). */
export class InconsistentCampaignReadError extends Error {
  override readonly name = 'InconsistentCampaignReadError';
  constructor(readonly read: string) {
    super(`inconsistent campaign ${read} read`);
  }
}

const RISK_LEVELS = new Set(['none', 'low', 'medium', 'high', 'critical']);

/**
 * The correlator's facts of one message round (step ATP-5 C4 step 1): on the writer,
 * organization-first and `received_at`-pruned, every row echo-checked. Reads only ids, verdicts,
 * levels, counts, hashes, registrable domains and the stored URL (indicator display value) —
 * never subjects, bodies, addresses or attachment names. A message whose row is gone returns
 * `null` (purged: the event is acknowledged).
 */
export class CampaignFactsReader {
  /** The round `scanId` of the message (`mail.message.scanned.v1`). */
  async forRound(
    db: Db,
    organizationId: bigint,
    ref: { messageId: bigint; receivedAt: Date; scanId: bigint },
  ): Promise<MessageFacts | null> {
    const message = await db.emailMessage.findFirst({
      where: { id: ref.messageId, receivedAt: ref.receivedAt, organizationId },
      select: { id: true, receivedAt: true, organizationId: true, recipientCount: true },
    });
    if (!message) return null;
    if (message.organizationId !== organizationId || message.id !== ref.messageId) {
      throw new InconsistentCampaignReadError('message');
    }
    const scan = await db.emailScan.findFirst({
      where: { id: ref.scanId, receivedAt: ref.receivedAt, organizationId },
      select: {
        id: true,
        messageId: true,
        organizationId: true,
        lifecycleRound: true,
        scanVerdict: true,
      },
    });
    if (!scan) return null;
    if (scan.messageId !== ref.messageId || scan.organizationId !== organizationId) {
      throw new InconsistentCampaignReadError('scan');
    }
    return this.load(db, organizationId, message, scan);
  }

  /**
   * A window member (seed backfill, C4 step 4b): the message and its latest completed round.
   * Null when the message or a completed round is gone.
   */
  async forMember(
    db: Db,
    organizationId: bigint,
    ref: { messageId: bigint; receivedAt: Date },
  ): Promise<MessageFacts | null> {
    const message = await db.emailMessage.findFirst({
      where: { id: ref.messageId, receivedAt: ref.receivedAt, organizationId },
      select: { id: true, receivedAt: true, organizationId: true, recipientCount: true },
    });
    if (!message) return null;
    if (message.organizationId !== organizationId)
      throw new InconsistentCampaignReadError('message');
    const scan = await db.emailScan.findFirst({
      where: {
        messageId: ref.messageId,
        receivedAt: ref.receivedAt,
        organizationId,
        status: 'completed',
      },
      orderBy: { lifecycleRound: 'desc' },
      select: {
        id: true,
        messageId: true,
        organizationId: true,
        lifecycleRound: true,
        scanVerdict: true,
      },
    });
    if (!scan) return null;
    if (scan.messageId !== ref.messageId || scan.organizationId !== organizationId) {
      throw new InconsistentCampaignReadError('scan');
    }
    return this.load(db, organizationId, message, scan);
  }

  private async load(
    db: Db,
    organizationId: bigint,
    message: { id: bigint; receivedAt: Date; recipientCount: number },
    scan: { id: bigint; lifecycleRound: number; scanVerdict: string | null },
  ): Promise<MessageFacts> {
    const where = { organizationId, messageId: message.id, receivedAt: message.receivedAt };
    const risk = await db.messageRiskScore.findFirst({
      where: { ...where, scanId: scan.id, revision: 0 },
      select: { organizationId: true, status: true, level: true, score: true, hardBlocks: true },
    });
    if (risk && risk.organizationId !== organizationId) {
      throw new InconsistentCampaignReadError('risk');
    }
    const fingerprints = await db.messageFingerprint.findMany({
      where: { ...where, scanId: scan.id },
      select: {
        organizationId: true,
        kind: true,
        valueHash: true,
        simhash: true,
        displayValue: true,
      },
      orderBy: { id: 'asc' },
      take: 8,
    });
    const urls = await db.messageUrl.findMany({
      where,
      select: {
        organizationId: true,
        urlSeq: true,
        urlSha256: true,
        registrableDomain: true,
        url: true,
      },
      orderBy: { urlSeq: 'asc' },
      take: CAMPAIGN_MAX_URLS,
    });
    const urlResults =
      urls.length > 0
        ? await db.urlScanResult.findMany({
            where: { ...where, scanId: scan.id, urlSeq: { in: urls.map((u) => u.urlSeq) } },
            select: { organizationId: true, urlSeq: true, verdict: true },
          })
        : [];
    const attachments = await db.attachmentScanResult.findMany({
      where: { ...where, scanId: scan.id },
      select: { organizationId: true, sha256: true, typeFamily: true, verdict: true },
      orderBy: { partIndex: 'asc' },
      take: CAMPAIGN_MAX_ATTACHMENTS,
    });
    for (const row of [...fingerprints, ...urls, ...urlResults, ...attachments]) {
      if (row.organizationId !== organizationId) throw new InconsistentCampaignReadError('child');
    }
    const verdictBySeq = new Map(urlResults.map((r) => [r.urlSeq, r.verdict]));
    const hardBlocks = Array.isArray(risk?.hardBlocks) ? risk.hardBlocks.length : 0;
    return {
      organizationId,
      messageId: message.id,
      receivedAt: message.receivedAt,
      scanId: scan.id,
      lifecycleRound: scan.lifecycleRound,
      recipientCount: message.recipientCount,
      scanVerdict: scan.scanVerdict,
      risk:
        risk && risk.status === 'scored' && RISK_LEVELS.has(risk.level)
          ? {
              level: risk.level,
              score: risk.score,
              hardBlocks,
            }
          : null,
      fingerprints: fingerprints.map((f) => ({
        kind: f.kind,
        valueHash: f.valueHash,
        // Stored signed (two's complement); the SimHash is unsigned.
        simhash: f.simhash === null ? null : BigInt.asUintN(64, f.simhash),
        displayValue: f.displayValue,
      })),
      urls: urls.map((u) => ({
        urlSha256: u.urlSha256,
        registrableDomain: u.registrableDomain,
        url: u.url,
        verdict: verdictBySeq.get(u.urlSeq) ?? null,
      })),
      attachments: attachments.map((a) => ({
        sha256: a.sha256,
        typeFamily: a.typeFamily,
        verdict: a.verdict,
      })),
    };
  }

  /** The organization's own domain names (never `url_domain` keys). */
  async tenantDomains(db: Db, organizationId: bigint): Promise<string[]> {
    const rows = await db.domain.findMany({
      where: { organizationId, deletedAt: null },
      select: { name: true },
      take: 1000,
    });
    return rows.map((r) => r.name.toLowerCase());
  }
}
