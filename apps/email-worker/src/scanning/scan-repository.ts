import {
  type HandleOutcome,
  isUniqueViolation,
  NonRetryableError,
  uuidv7,
  withTransactionDefaults,
} from '@email-gateway/common';
import {
  type MessageVerdict,
  type Prisma,
  processOnce,
  type PrismaClient,
} from '@email-gateway/database';
import {
  attachmentSandboxRequestedV1,
  EventTypes,
  messageDlpIncidentV1,
  messageScanStageReadyV1,
  messageScannedV1,
  urlInspectionRequestedV1,
} from '@email-gateway/event-contracts';
import {
  type LifecycleMetrics,
  type LifecycleSnapshot,
  lockLifecycle,
  type MessageIngestSourceValue,
  type TransitionActor,
  transitionMessage,
} from '@email-gateway/message-lifecycle';
import { aggregateRound, type FinalEngineResult } from './aggregate';
import { isCopySource, writeCopyScannedOutbox } from './copy-scanned';
import type {
  AttachmentResultInput,
  BecChildRows,
  DlpChildRows,
  SandboxSubmissionInput,
  UrlChildRows,
} from './engine';
import type { EngineSettingsRow } from './registry';
import { RISK_FINAL_SELECT, toRiskFinal } from './risk/risk-reader';
import type { RiskScorer, RiskScoreRecord } from './risk/risk-scorer';
import {
  type AttemptInput,
  type CompletionContext,
  type CompletionResult,
  decideOpen,
  type FinalizeInput,
  type FinalizeResult,
  type FinalRowInput,
  type OpenRoundInput,
  type OpenRoundResult,
  type ScanKindValue,
  type ScanMessageRecord,
  type ScanRound,
  type ScanStore,
  stageTriggersFor,
  type SweepCandidate,
  type SweepResult,
} from './scan-store';

/** `email_events.source_service` and the actor service of the scan transitions. */
export const SCAN_SERVICE = 'email-worker';

/** The scanner actor of E3, E6 and E7 (step 3.3 L3). */
export const SCANNER_ACTOR: TransitionActor = {
  role: 'scanner',
  service: SCAN_SERVICE,
  type: 'system',
};

/** Most recipients loaded for the envelope (the Rspamd client sends at most 100). */
const MAX_ENVELOPE_RECIPIENTS = 1_000;

const json = (value: unknown): Prisma.InputJsonValue => value as Prisma.InputJsonValue;

/** Most `infra` fingerprints kept per sender history row (B12, LRU by `lastSeenAt`). */
export const BEC_HISTORY_MAX_INFRA = 8;
/** `bec_contact_history` counters saturate at 2^32 - 1 (INT UNSIGNED). */
const UINT32_MAX = 4_294_967_295;

/** Optional observers of child-row writes (metrics; never content). */
export interface ScanRepositoryHooks {
  /** One `bec_contact_history` upsert: `inserted` (new row) or `updated`. */
  becHistory?(result: 'inserted' | 'updated'): void;
  /**
   * A dlp final carried an evidence object whose row was not committed (a duplicate finalizer, a
   * ledger duplicate, or a transaction that threw): the object is undecryptable (its data key
   * existed only in the row) and the owner deletes it best effort (step 4.5 D3 step 9).
   */
  dlpEvidenceUncommitted?(objectKey: string, organizationId: bigint): Promise<void>;
  /** A dlp incident was not written because the message row is gone (step 4.4 WP5 fix 6). */
  dlpIncidentSkipped?(reason: 'message_gone'): void;
}

/** What the child rows of a final need beyond the round (sandbox events, step 4.2 A11). */
interface ChildRowContext {
  direction: 'inbound' | 'outbound' | 'internal' | null;
  /** The message row was locked (absent: deleted while its round was open). */
  messagePresent?: boolean;
  correlationId: string;
  now: Date;
}

interface ScanRow {
  id: bigint;
  received_at: Date;
  message_id: bigint;
  organization_id: bigint;
  status: string;
  lifecycle_round: number | bigint;
  scan_kind: string;
  required_engines: unknown;
  started_at: Date | null;
  deadline_at: Date | null;
  risk_profile_version_id: bigint | number | null;
}

function stringArray(value: unknown): string[] {
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
}

function toRound(row: ScanRow): ScanRound {
  const startedAt = row.started_at ?? row.received_at;
  return {
    scanId: BigInt(row.id),
    receivedAt: row.received_at,
    messageId: BigInt(row.message_id),
    organizationId: BigInt(row.organization_id),
    round: Number(row.lifecycle_round),
    scanKind: row.scan_kind === 'rescan' ? 'rescan' : 'initial',
    requiredEngines: stringArray(row.required_engines),
    startedAt,
    deadlineAt: row.deadline_at ?? startedAt,
    riskProfileVersionId:
      row.risk_profile_version_id === null ? null : BigInt(row.risk_profile_version_id),
  };
}

const decimal = (value: number | null): Prisma.Decimal | number | null =>
  value === null ? null : Math.round(value * 1000) / 1000;

/**
 * MySQL side of the scan stage (step 4.1 S5, S6, S10), on the **writer** only (§2.0 invariant
 * 6). Every statement is scoped by the writer row's `(message_id, received_at)` and its
 * organization. Lock order in every transaction: message row (`lockLifecycle`) → scan row
 * (`SELECT … FOR UPDATE`) → result rows. The lifecycle is changed only through
 * `@email-gateway/message-lifecycle` (one-door rule). Step 5.1 (R13, ADR-0042): the round
 * snapshots the organization's active risk profile version when it opens, and its completion
 * writes the revision-0 risk score (and revision 1 when a sandbox final is already present)
 * before the lifecycle transition, in the same transaction.
 */
export class ScanRepository implements ScanStore {
  private readonly txPrisma: PrismaClient;

  constructor(
    private readonly prisma: PrismaClient,
    /** SCAN_DB_TIMEOUT_MS: timeout and maxWait of every writer transaction. */
    txTimeoutMs: number,
    /** The worker's risk scorer (step 5.1 R13): completion scores every round. */
    private readonly risk: RiskScorer,
    private readonly lifecycleMetrics?: LifecycleMetrics,
    private readonly hooks: ScanRepositoryHooks = {},
  ) {
    this.txPrisma = withTransactionDefaults(prisma, { timeoutMs: txTimeoutMs });
  }

  async isProcessed(consumer: string, eventId: string): Promise<boolean> {
    const row = await this.prisma.messageIdempotency.findUnique({
      where: { consumer_eventId: { consumer, eventId } },
      select: { eventId: true },
    });
    return row !== null;
  }

  async recordNoop(consumer: string, eventId: string): Promise<HandleOutcome> {
    const result = await processOnce(this.txPrisma, consumer, eventId, () => Promise.resolve());
    return result.status === 'duplicate' ? 'duplicate' : 'handled';
  }

  async loadMessage(
    messageId: bigint,
    receivedAt: Date,
    organizationId: bigint,
  ): Promise<ScanMessageRecord | null> {
    const row = await this.prisma.emailMessage.findFirst({
      where: { id: messageId, receivedAt, organizationId },
      select: {
        id: true,
        receivedAt: true,
        organizationId: true,
        direction: true,
        emlObjectKey: true,
        sizeBytes: true,
        clientIp: true,
        clientHelo: true,
        clientName: true,
        envelopeFrom: true,
        mtaQueueId: true,
      },
    });
    if (!row) return null;
    const recipients = await this.prisma.emailRecipient.findMany({
      where: { messageId, receivedAt, organizationId },
      orderBy: { rcptSeq: 'asc' },
      select: { address: true },
      take: MAX_ENVELOPE_RECIPIENTS,
    });
    return { ...row, recipients: recipients.map((r) => r.address) };
  }

  async loadEngineSettings(
    organizationId: bigint,
    engine: string,
  ): Promise<EngineSettingsRow | null> {
    const row = await this.prisma.scanEngineSetting.findUnique({
      where: { organizationId_engine: { organizationId, engine } },
      select: { settings: true, version: true },
    });
    return row ? { settings: row.settings, version: row.version } : null;
  }

  openRound(input: OpenRoundInput): Promise<OpenRoundResult> {
    const { message } = input;
    const ref = {
      id: message.id,
      receivedAt: message.receivedAt,
      organizationId: message.organizationId,
    };
    return this.txPrisma.$transaction(async (tx): Promise<OpenRoundResult> => {
      const snapshot = await lockLifecycle(tx, ref);
      if (!snapshot) return { kind: 'skip', reason: 'message_not_found' };
      const decision = decideOpen(snapshot, input.round, input.trigger);
      if (decision.action === 'skip') return { kind: 'skip', reason: decision.reason };

      if (input.trigger === 'stage' && decision.action === 'open') {
        // B2: a stage trigger joins the round stage-1 engines opened, never creates one; the
        // round must exist with the scan id the trigger names.
        const scan = await this.findScan(tx, message, input.round);
        if (!scan || input.scanId === undefined || scan.scanId !== input.scanId) {
          return { kind: 'skip', reason: 'stage_round_missing' };
        }
        const rows = await this.engineRows(tx, scan, input.engine);
        return {
          kind: 'open',
          round: scan,
          finalExists: rows.finalExists,
          attempts: rows.attempts,
          opened: false,
        };
      }

      if (decision.action === 'check_final') {
        // A completed round of this engine: a duplicate (its final row exists); otherwise the
        // round ended without this engine, which completion never allows (defence in depth).
        const scan = await this.findScan(tx, message, input.round);
        if (scan && (await this.engineRows(tx, scan, input.engine)).finalExists) {
          return { kind: 'skip', reason: 'already_final' };
        }
        return { kind: 'skip', reason: `lifecycle_${snapshot.state}` };
      }

      let opened = false;
      if (decision.action === 'open_e3') {
        const outcome = await transitionMessage(
          tx,
          {
            message: ref,
            to: 'scanning',
            reason: 'scan_started',
            actor: SCANNER_ACTOR,
            // Shared by every engine: the first opener applies E3, the others get `duplicate`.
            transitionKey: `scan-open:${message.id.toString()}:0`,
            causationEventId: input.eventId,
            correlationId: input.correlationId,
            expectedRound: 0,
            expectedFrom: ['persisted'],
          },
          this.lifecycleMetrics ? { metrics: this.lifecycleMetrics } : {},
        );
        if (outcome.result === 'applied') opened = true;
        else if (outcome.result !== 'duplicate') {
          return { kind: 'skip', reason: `lifecycle_${snapshot.state}` };
        }
      }

      const deadlineAt = new Date(input.now.getTime() + input.deadlineSeconds * 1000);
      // Step 5.1 R13: the profile snapshot (the first opener's value is kept by INSERT IGNORE).
      const riskProfileVersionId = await this.risk.profileSnapshot(tx, message.organizationId);
      await tx.emailScan.createMany({
        data: [
          {
            receivedAt: message.receivedAt,
            messageId: message.id,
            organizationId: message.organizationId,
            scanKind: input.scanKind,
            lifecycleRound: input.round,
            status: 'running',
            startedAt: input.now,
            deadlineAt,
            requiredEngines: json(input.requiredEngines),
            triggerEventId: input.eventId,
            riskProfileVersionId,
          },
        ],
        // INSERT IGNORE: the round's row exists when another engine (or a redelivery) opened it.
        skipDuplicates: true,
      });
      const scan = await this.findScan(tx, message, input.round);
      if (!scan) throw new Error('email_scans row of the round not found after insert');
      const rows = await this.engineRows(tx, scan, input.engine);
      return {
        kind: 'open',
        round: scan,
        finalExists: rows.finalExists,
        attempts: rows.attempts,
        opened,
      };
    });
  }

  async recordAttempt(input: AttemptInput): Promise<void> {
    const { round } = input;
    try {
      await this.prisma.scanEngineResult.create({
        data: {
          receivedAt: round.receivedAt,
          scanId: round.scanId,
          messageId: round.messageId,
          organizationId: round.organizationId,
          engine: input.engine,
          engineVersion: input.engineVersion,
          outcome: input.outcome,
          durationMs: Math.max(0, Math.round(input.durationMs)),
          completedAt: input.completedAt,
          attempt: input.attempt,
          isFinal: false,
          reasonCodes: json([input.reasonCode]),
          errorCode: input.errorCode,
          settingsVersion: input.settingsVersion,
        },
        select: { id: true },
      });
    } catch (err) {
      // A concurrent delivery (another event id) recorded the same attempt number first.
      if (!isUniqueViolation(err)) throw err;
    }
  }

  async finalize(input: FinalizeInput): Promise<FinalizeResult> {
    const evidenceKey = input.final?.childRows?.dlp?.evidence?.objectKey ?? null;
    if (evidenceKey === null) return this.finalizeOnce(input);
    let result: FinalizeResult;
    try {
      result = await this.finalizeOnce(input);
    } catch (error) {
      await this.hooks.dlpEvidenceUncommitted?.(evidenceKey, input.round.organizationId);
      throw error;
    }
    if (result.kind === 'duplicate' || !result.inserted) {
      await this.hooks.dlpEvidenceUncommitted?.(evidenceKey, input.round.organizationId);
    }
    return result;
  }

  private async finalizeOnce(input: FinalizeInput): Promise<FinalizeResult> {
    const risk: RiskScoreRecord[] = [];
    const result = await processOnce(this.txPrisma, input.consumer, input.eventId, async (tx) => {
      risk.length = 0;
      const snapshot = await this.lockMessage(tx, input.round);
      const scan = await this.lockScan(tx, input.round);
      let inserted = false;
      if (input.final && scan) {
        const existing = await this.engineRows(tx, scan, input.final.engine);
        if (!existing.finalExists) {
          await this.insertFinal(tx, scan, input.final, {
            direction: snapshot?.direction ?? null,
            messagePresent: snapshot !== null,
            correlationId: input.completion.correlationId,
            now: input.completion.now,
          });
          inserted = true;
        }
      }
      const stageTriggers: string[] = [];
      const completion = scan
        ? await this.complete(
            tx,
            scan,
            snapshot,
            input.completion,
            inserted && input.final ? input.final.engine : null,
            stageTriggers,
            risk,
          )
        : ({ kind: 'already_completed' } as const);
      return { inserted, completion, stageTriggers };
    });
    if (result.status !== 'duplicate') this.risk.record(risk);
    return result.status === 'duplicate'
      ? { kind: 'duplicate' }
      : { kind: 'handled', ...result.result };
  }

  async sweepCandidates(
    now: Date,
    lookbackHours: number,
    limit: number,
    organizationIds?: readonly bigint[],
  ): Promise<SweepCandidate[]> {
    const rows = await this.prisma.emailScan.findMany({
      where: {
        status: 'running',
        // Bounded by the round's own deadline, never by the message's received_at: a rescan
        // round (E19) of a message received weeks earlier is swept like a fresh one (S10).
        deadlineAt: { lt: now, gte: new Date(now.getTime() - lookbackHours * 3_600_000) },
        ...(organizationIds ? { organizationId: { in: [...organizationIds] } } : {}),
      },
      orderBy: { deadlineAt: 'asc' },
      take: limit,
      select: { id: true, receivedAt: true, messageId: true, organizationId: true },
    });
    return rows.map((r) => ({
      scanId: r.id,
      receivedAt: r.receivedAt,
      messageId: r.messageId,
      organizationId: r.organizationId,
    }));
  }

  async sweepRound(candidate: SweepCandidate, now: Date): Promise<SweepResult> {
    const risk: RiskScoreRecord[] = [];
    const result = await this.txPrisma.$transaction(async (tx): Promise<SweepResult> => {
      risk.length = 0;
      const ref = { ...candidate, scanId: candidate.scanId };
      const snapshot = await lockLifecycle(tx, {
        id: ref.messageId,
        receivedAt: ref.receivedAt,
        organizationId: ref.organizationId,
      });
      const scan = await this.lockScanRow(tx, ref.scanId, ref.receivedAt);
      if (!scan || scan.status !== 'running') {
        return { finalized: [], completion: { kind: 'already_completed' } };
      }
      const round = toRound(scan);
      const rows = await tx.scanEngineResult.findMany({
        where: { scanId: round.scanId, receivedAt: round.receivedAt },
        select: { engine: true, isFinal: true },
      });
      const finalized: string[] = [];
      for (const engine of round.requiredEngines) {
        const own = rows.filter((r) => r.engine === engine);
        if (own.some((r) => r.isFinal)) continue;
        await this.insertFinal(tx, round, {
          engine,
          attempt: own.length + 1,
          outcome: 'timeout',
          errorCode: 'deadline_exceeded',
          engineVersion: null,
          score: null,
          requiredScore: null,
          action: null,
          reasonCodes: ['engine.deadline_exceeded'],
          evidence: null,
          durationMs: 0,
          settingsVersion: null,
          auth: null,
        });
        finalized.push(engine);
      }
      const completion = await this.complete(
        tx,
        round,
        snapshot,
        {
          causationEventId: null,
          correlationId: `message:${round.messageId.toString()}`,
          now,
        },
        null,
        [],
        risk,
      );
      return { finalized, completion };
    });
    this.risk.record(risk);
    return result;
  }

  // -------------------------------------------------------------------------------------------

  private lockMessage(
    tx: Prisma.TransactionClient,
    round: ScanRound,
  ): Promise<LifecycleSnapshot | null> {
    return lockLifecycle(tx, {
      id: round.messageId,
      receivedAt: round.receivedAt,
      organizationId: round.organizationId,
    });
  }

  /**
   * `email_messages.ingest_source` of the round's message (row already locked; step 8.6, step
   * API-1 D7.7). Anything but a known copy source of the round's organization is `gateway`.
   */
  private async ingestSourceOf(
    tx: Prisma.TransactionClient,
    round: ScanRound,
  ): Promise<MessageIngestSourceValue> {
    const rows = await tx.$queryRaw<Array<{ ingest_source: string; organization_id: bigint }>>`
      SELECT ingest_source, organization_id FROM email_messages
      WHERE id = ${round.messageId} AND received_at = ${round.receivedAt}`;
    const row = rows[0];
    if (row === undefined || BigInt(row.organization_id) !== round.organizationId) return 'gateway';
    const source = row.ingest_source as MessageIngestSourceValue;
    return isCopySource(source) ? source : 'gateway';
  }

  /**
   * The round's risk verdict and score (`email_scans.verdict`, `risk_score`, written by the
   * revision-0 scoring of this or an earlier attempt), falling back to null (step API-1 D8).
   */
  private async roundVerdict(
    tx: Prisma.TransactionClient,
    round: ScanRound,
  ): Promise<{ verdict: MessageVerdict | null; riskScore: number | null }> {
    const row = await tx.emailScan.findFirst({
      where: {
        id: round.scanId,
        receivedAt: round.receivedAt,
        organizationId: round.organizationId,
      },
      select: { verdict: true, riskScore: true },
    });
    return { verdict: row?.verdict ?? null, riskScore: row?.riskScore ?? null };
  }

  private async lockScanRow(
    tx: Prisma.TransactionClient,
    scanId: bigint,
    receivedAt: Date,
  ): Promise<ScanRow | null> {
    const rows = await tx.$queryRaw<ScanRow[]>`
      SELECT id, received_at, message_id, organization_id, status, lifecycle_round, scan_kind,
             required_engines, started_at, deadline_at, risk_profile_version_id
      FROM email_scans
      WHERE id = ${scanId} AND received_at = ${receivedAt}
      FOR UPDATE`;
    return rows[0] ?? null;
  }

  private async lockScan(
    tx: Prisma.TransactionClient,
    round: ScanRound,
  ): Promise<ScanRound | null> {
    const row = await this.lockScanRow(tx, round.scanId, round.receivedAt);
    if (!row || BigInt(row.organization_id) !== round.organizationId) return null;
    return toRound(row);
  }

  private async findScan(
    tx: Prisma.TransactionClient,
    message: Pick<ScanMessageRecord, 'id' | 'receivedAt' | 'organizationId'>,
    round: number,
  ): Promise<ScanRound | null> {
    const row = await tx.emailScan.findFirst({
      where: {
        messageId: message.id,
        receivedAt: message.receivedAt,
        organizationId: message.organizationId,
        lifecycleRound: round,
      },
      select: {
        id: true,
        receivedAt: true,
        messageId: true,
        organizationId: true,
        status: true,
        lifecycleRound: true,
        scanKind: true,
        requiredEngines: true,
        startedAt: true,
        deadlineAt: true,
        riskProfileVersionId: true,
      },
    });
    if (!row) return null;
    return toRound({
      id: row.id,
      received_at: row.receivedAt,
      message_id: row.messageId,
      organization_id: row.organizationId,
      status: row.status,
      lifecycle_round: row.lifecycleRound,
      scan_kind: row.scanKind,
      required_engines: row.requiredEngines,
      started_at: row.startedAt,
      deadline_at: row.deadlineAt,
      risk_profile_version_id: row.riskProfileVersionId,
    });
  }

  private async engineRows(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    engine: string,
  ): Promise<{ finalExists: boolean; attempts: number }> {
    const rows = await tx.scanEngineResult.findMany({
      where: { scanId: scan.scanId, receivedAt: scan.receivedAt, engine },
      select: { isFinal: true },
    });
    return {
      finalExists: rows.some((r) => r.isFinal),
      attempts: rows.filter((r) => !r.isFinal).length,
    };
  }

  private async insertFinal(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    final: FinalRowInput,
    context: ChildRowContext | null = null,
  ): Promise<void> {
    const completedAt = new Date();
    await tx.scanEngineResult.create({
      data: {
        receivedAt: scan.receivedAt,
        scanId: scan.scanId,
        messageId: scan.messageId,
        organizationId: scan.organizationId,
        engine: final.engine,
        engineVersion: final.engineVersion,
        outcome: final.outcome,
        score: decimal(final.score),
        requiredScore: decimal(final.requiredScore),
        action: final.action,
        durationMs: Math.max(0, Math.round(final.durationMs)),
        ...(final.evidence ? { evidence: json(final.evidence) } : {}),
        completedAt,
        attempt: final.attempt,
        isFinal: true,
        reasonCodes: json(final.reasonCodes),
        errorCode: final.errorCode,
        settingsVersion: final.settingsVersion,
      },
      select: { id: true },
    });
    if (final.auth) {
      const auth = final.auth;
      await tx.emailAuthResult.createMany({
        data: [
          {
            receivedAt: scan.receivedAt,
            messageId: scan.messageId,
            organizationId: scan.organizationId,
            scanId: scan.scanId,
            engine: final.engine,
            spf: auth.spf.result,
            spfDomain: auth.spf.domain,
            dkim: auth.dkim.result,
            dkimSignatures: json(auth.dkim.signatures),
            dmarc: auth.dmarc.result,
            dmarcPolicy: auth.dmarc.policy,
            dmarcDomain: auth.dmarc.domain,
            arc: auth.arc.result,
          },
        ],
        // Unique per (scan, engine): an earlier final of this engine wrote it already.
        skipDuplicates: true,
      });
    }
    const children = final.childRows;
    if (children?.attachments && children.attachments.length > 0) {
      await this.insertAttachmentResults(tx, scan, children.attachments);
    }
    if (children?.sandbox && children.sandbox.length > 0) {
      if (!context) throw new NonRetryableError('sandbox_context_missing');
      await this.insertSandboxSubmissions(tx, scan, children.sandbox, context);
    }
    if (children?.urls) {
      if (!context) throw new NonRetryableError('url_context_missing');
      await this.insertUrlRows(tx, scan, children.urls, context);
    }
    if (children?.bec) await this.insertBecRows(tx, scan, children.bec);
    if (children?.dlp) {
      if (!context) throw new NonRetryableError('dlp_context_missing');
      await this.insertDlpRows(tx, scan, children.dlp, context);
    }
  }

  /**
   * The dlp engine's child rows (step 4.5 D19), in the final row's transaction, only when the
   * final row was inserted: the `dlp_scan_results` row (unique per scan), the `dlp_evidence` row
   * (object key under `org/<org>/dlp-evidence/`, else `dlp_evidence_key_invalid`) and the
   * `mail.message.dlp_incident.v1` outbox row (payload validated by the event contract, else
   * `dlp_incident_payload_invalid`; a violation never commits half a finalization: the delivery is
   * dead-lettered). A message whose row is gone writes no incident (as step 4.4 WP5 fix 6).
   */
  private async insertDlpRows(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    rows: DlpChildRows,
    context: ChildRowContext,
  ): Promise<void> {
    const { result, evidence, incident } = rows;
    if (result.lifecycleRound !== scan.round) throw new NonRetryableError('dlp_round_mismatch');
    const scope = {
      receivedAt: scan.receivedAt,
      messageId: scan.messageId,
      organizationId: scan.organizationId,
      scanId: scan.scanId,
    };
    await tx.dlpScanResult.createMany({
      data: [
        {
          ...scope,
          lifecycleRound: scan.round,
          direction: result.direction,
          engineVersion: result.engineVersion,
          rulesVersion: result.rulesVersion,
          settingsVersion: result.settingsVersion,
          policyVersion: result.policyVersion,
          extractorVersion: result.extractorVersion,
          verdict: result.verdict,
          action: result.action,
          actionSource: result.actionSource,
          matchedPolicyId: result.matchedPolicyId,
          matchedRuleId: result.matchedRuleId,
          coverage: result.coverage,
          coverageDetail: json(result.coverageDetail),
          categories: json(result.categories),
          findings: json(result.findings),
          policy: json(result.policy),
          findingCount: Math.max(0, Math.round(result.findingCount)),
          evidenceStatus: result.evidenceStatus,
          durationMs: Math.max(0, Math.round(result.durationMs)),
        },
      ],
      skipDuplicates: true,
    });
    if (evidence) {
      const prefix = `org/${scan.organizationId.toString()}/dlp-evidence/`;
      if (!evidence.objectKey.startsWith(prefix) || evidence.objectKey.includes('..')) {
        throw new NonRetryableError('dlp_evidence_key_invalid');
      }
      await tx.dlpEvidence.createMany({
        data: [
          {
            ...scope,
            objectKey: evidence.objectKey,
            objectSha256: evidence.objectSha256,
            objectSizeBytes: evidence.objectSizeBytes,
            wrappedKey: evidence.wrappedKey,
            keyId: evidence.keyId,
            algorithm: evidence.algorithm,
            matchCount: Math.min(65_535, Math.max(0, evidence.matchCount)),
            expiresAt: evidence.expiresAt,
          },
        ],
        skipDuplicates: true,
      });
    }
    if (!incident) return;
    if (context.messagePresent === false) {
      this.hooks.dlpIncidentSkipped?.('message_gone');
      return;
    }
    const parsed = messageDlpIncidentV1.safeParse(incident.payload);
    if (
      !parsed.success ||
      parsed.data.messageId !== scan.messageId.toString() ||
      parsed.data.scanId !== scan.scanId.toString() ||
      parsed.data.lifecycleRound !== scan.round
    ) {
      throw new NonRetryableError('dlp_incident_payload_invalid');
    }
    await tx.messageOutbox.create({
      data: {
        eventId: uuidv7(context.now.getTime()),
        organizationId: scan.organizationId,
        eventType: EventTypes.MessageDlpIncident,
        aggregateType: 'message',
        aggregateId: scan.messageId.toString(),
        correlationId: context.correlationId,
        payload: parsed.data,
      },
      select: { id: true },
    });
  }

  /**
   * The bec engine's child rows (step 4.4 B14), in the final row's transaction, only when the
   * final row was inserted: the `bec_scan_results` row (unique per scan) and, for round 0 of an
   * initial scan only (B12), the history upserts — `INSERT … ON DUPLICATE KEY UPDATE` in sorted
   * key order (deadlock-free), at most 51 rows, counters saturating at 2^32 − 1, first/last seen
   * as LEAST/GREATEST of the message's `received_at`; the sender row's `infra` JSON is a
   * read-modify-write under `SELECT … FOR UPDATE` (bounded to 8 fingerprints, LRU). No plaintext
   * address reaches these rows: keys are the engine's HMACs.
   */
  private async insertBecRows(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    rows: BecChildRows,
  ): Promise<void> {
    const { result } = rows;
    if (result.lifecycleRound !== scan.round) throw new NonRetryableError('bec_round_mismatch');
    await tx.becScanResult.createMany({
      data: [
        {
          receivedAt: scan.receivedAt,
          messageId: scan.messageId,
          organizationId: scan.organizationId,
          scanId: scan.scanId,
          lifecycleRound: scan.round,
          engineVersion: result.engineVersion,
          rulesVersion: result.rulesVersion,
          settingsVersion: result.settingsVersion,
          lexiconVersion: result.lexiconVersion,
          textVersion: result.textVersion,
          deterministicScore: Math.min(100, Math.max(0, Math.round(result.deterministicScore))),
          score: Math.min(100, Math.max(0, Math.round(result.score))),
          deterministicVerdict: result.deterministicVerdict,
          verdict: result.verdict,
          inputs: json(result.inputs),
          rules: json(result.rules),
          ...(result.features ? { features: json(result.features) } : {}),
          ...(result.identity ? { identity: json(result.identity) } : {}),
          ...(result.ai ? { ai: json(result.ai) } : {}),
          ...(result.aiShadow ? { aiShadow: json(result.aiShadow) } : {}),
          ...(result.outboundObservations
            ? { outboundObservations: json(result.outboundObservations) }
            : {}),
          ...(result.accountRisk ? { accountRisk: json(result.accountRisk) } : {}),
          durationMs: Math.max(0, Math.round(result.durationMs)),
        },
      ],
      skipDuplicates: true,
    });
    // Step ATP-5 C2: the campaign fingerprints of the round (unique per scan, kind and value;
    // a rescan writes its own scan's rows). Hashes, SimHash, domains, CIDRs only.
    const fingerprints = rows.fingerprints ?? [];
    if (fingerprints.length > 0) {
      for (const row of fingerprints) {
        if (!/^[0-9a-f]{64}$/.test(row.valueHash)) {
          throw new NonRetryableError('bec_fingerprint_hash');
        }
      }
      await tx.messageFingerprint.createMany({
        data: fingerprints.slice(0, 8).map((row) => ({
          receivedAt: scan.receivedAt,
          messageId: scan.messageId,
          organizationId: scan.organizationId,
          scanId: scan.scanId,
          lifecycleRound: scan.round,
          kind: row.kind,
          valueHash: row.valueHash,
          // Signed two's complement (the column is a signed BIGINT: Prisma cannot bind unsigned
          // 64-bit values above 2^63 - 1); readers use BigInt.asUintN(64, v).
          simhash:
            row.kind === 'template' && row.simhash !== null ? BigInt.asIntN(64, row.simhash) : null,
          displayValue: row.kind === 'template' ? null : (row.displayValue?.slice(0, 253) ?? null),
          fingerprintVersion: 'fp/1',
        })),
        skipDuplicates: true,
      });
    }
    if (rows.history.length === 0 || scan.round !== 0 || scan.scanKind !== 'initial') return;
    const updates = [...rows.history]
      .sort((a, b) =>
        a.scope === b.scope
          ? a.keyHash < b.keyHash
            ? -1
            : a.keyHash > b.keyHash
              ? 1
              : 0
          : a.scope < b.scope
            ? -1
            : 1,
      )
      .slice(0, 52);
    for (const update of updates) {
      if (!/^[0-9a-f]{64}$/.test(update.keyHash)) throw new NonRetryableError('bec_history_key');
      const affected = await tx.$executeRaw`
        INSERT INTO bec_contact_history
          (organization_id, scope, key_hash, message_count, inbound_count, outbound_count,
           first_seen_at, last_seen_at, created_at, updated_at)
        VALUES
          (${scan.organizationId}, ${update.scope}, ${update.keyHash}, 1, ${update.inbound},
           ${update.outbound}, ${update.receivedAt}, ${update.receivedAt}, NOW(3), NOW(3))
          AS fresh
        ON DUPLICATE KEY UPDATE
          message_count = LEAST(bec_contact_history.message_count + 1, ${UINT32_MAX}),
          inbound_count = LEAST(bec_contact_history.inbound_count + fresh.inbound_count, ${UINT32_MAX}),
          outbound_count = LEAST(bec_contact_history.outbound_count + fresh.outbound_count, ${UINT32_MAX}),
          first_seen_at = LEAST(bec_contact_history.first_seen_at, fresh.first_seen_at),
          last_seen_at = GREATEST(bec_contact_history.last_seen_at, fresh.last_seen_at),
          updated_at = NOW(3)`;
      // MySQL: 1 = inserted, 2 = updated (0 = updated to identical values).
      this.hooks.becHistory?.(affected === 1 ? 'inserted' : 'updated');
      if (update.scope !== 'pair' && update.fingerprintHash !== null) {
        // Sender rows: infrastructure fingerprints (B12); name rows (step ATP-7 G4): From-domain
        // fingerprints. Same bound (≤ 8, oldest evicted) and row-lock discipline.
        await this.updateInfra(tx, scan.organizationId, update.scope, update.keyHash, {
          fp: update.fingerprintHash,
          seenAt: update.receivedAt,
        });
      }
    }
  }

  /** B12: the sender (or name) row's `infra` fingerprints, read and rewritten under its row lock. */
  private async updateInfra(
    tx: Prisma.TransactionClient,
    organizationId: bigint,
    scope: 'sender' | 'name',
    keyHash: string,
    entry: { fp: string; seenAt: Date },
  ): Promise<void> {
    const found = await tx.$queryRaw<
      Array<{ organization_id: bigint; scope: string; key_hash: string; infra: unknown }>
    >`
      SELECT organization_id, scope, key_hash, infra FROM bec_contact_history
      WHERE organization_id = ${organizationId} AND scope = ${scope} AND key_hash = ${keyHash}
      FOR UPDATE`;
    const row = found[0];
    if (
      !row ||
      found.length !== 1 ||
      BigInt(row.organization_id) !== organizationId ||
      row.scope !== scope ||
      row.key_hash !== keyHash
    ) {
      // The upsert above created or updated this row in the same transaction.
      throw new Error('inconsistent bec_contact_history read-back');
    }
    const infra = mergeInfra(row.infra, entry);
    await tx.$executeRaw`
      UPDATE bec_contact_history SET infra = ${JSON.stringify(infra)}, updated_at = NOW(3)
      WHERE organization_id = ${organizationId} AND scope = ${scope} AND key_hash = ${keyHash}`;
  }

  /**
   * The url engine's child rows (step 4.3 U16), in the final row's transaction, only when the
   * final row was inserted: new `message_urls` rows (`createMany … skipDuplicates`: rows of
   * earlier rounds keep their seq), then a read-back that every result's `url_seq` names the
   * same URL hash (a seq taken by another URL is a retryable error, never a mislinked result),
   * the `url_scan_results` rows, the round's `url_rewrites` row (object key under
   * `org/<org>/rewrite/`), and one `url_dynamic_inspections` row (`pending`) plus one
   * `mail.url.inspection_requested.v1` outbox row per inspection (payload validated by the event
   * contract; a violation never commits half a finalization: the delivery is dead-lettered).
   */
  private async insertUrlRows(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    rows: UrlChildRows,
    context: ChildRowContext,
  ): Promise<void> {
    const scope = {
      receivedAt: scan.receivedAt,
      messageId: scan.messageId,
      organizationId: scan.organizationId,
    };
    if (rows.messageUrls.length > 0) {
      await tx.messageUrl.createMany({
        data: rows.messageUrls.map((u) => ({
          ...scope,
          urlSeq: u.urlSeq,
          url: u.url,
          urlSha256: u.urlSha256,
          scheme: u.scheme,
          host: u.host,
          unicodeHost: u.unicodeHost,
          registrableDomain: u.registrableDomain,
          hostKind: u.hostKind,
          port: u.port,
          truncated: u.truncated,
          flags: json(u.flags),
          sources: json(u.sources),
          occurrences: Math.min(65_535, u.occurrences),
          firstLifecycleRound: u.firstLifecycleRound,
          extractorVersion: u.extractorVersion,
        })),
        skipDuplicates: true,
      });
    }
    // Step ATP-2 QR10: QR rows that name a URL are verified against the same read-back.
    const qrWithUrl = rows.qr.filter(
      (r): r is typeof r & { urlSeq: number; urlSha256: string } =>
        r.urlSeq !== null && r.urlSha256 !== null,
    );
    if (rows.qr.some((r) => (r.urlSeq === null) !== (r.urlSha256 === null))) {
      throw new Error('qr_code_findings row names a URL seq without its hash');
    }
    const seqs = [
      ...new Set([...rows.results, ...rows.inspections, ...qrWithUrl].map((r) => r.urlSeq)),
    ];
    if (seqs.length > 0) {
      const stored = await tx.messageUrl.findMany({
        where: { ...scope, urlSeq: { in: seqs } },
        select: { messageId: true, organizationId: true, urlSeq: true, urlSha256: true },
      });
      const bySeq = new Map<number, string>();
      for (const row of stored) {
        if (row.messageId !== scan.messageId || row.organizationId !== scan.organizationId) {
          throw new Error('message_urls read-back returned a row of another message');
        }
        bySeq.set(row.urlSeq, row.urlSha256);
      }
      for (const r of [...rows.results, ...rows.inspections, ...qrWithUrl]) {
        if (bySeq.get(r.urlSeq) !== r.urlSha256) {
          throw new Error('message_urls seq does not name the scanned URL');
        }
      }
    }
    if (rows.results.length > 0) {
      await tx.urlScanResult.createMany({
        data: rows.results.map((r) => ({
          ...scope,
          scanId: scan.scanId,
          urlSeq: r.urlSeq,
          urlSha256: r.urlSha256,
          verdict: r.verdict,
          reasonCodes: json(r.reasonCodes),
          reputation: json(r.reputation),
          ...(r.lookalike ? { lookalike: json(r.lookalike) } : {}),
          fetchStatus: r.fetchStatus,
          fetchError: r.fetchError,
          hopCount: Math.min(255, Math.max(0, r.hopCount)),
          ...(r.redirectChain ? { redirectChain: json(r.redirectChain) } : {}),
          finalUrl: r.finalUrl,
          finalUrlSha256: r.finalUrlSha256,
          finalHost: r.finalHost,
          finalStatus: r.finalStatus,
          ...(r.landing ? { landing: json(r.landing) } : {}),
          // Step ATP-3 SA10 (migration 50): the download summary, never the bytes.
          ...(r.download ? { download: json(r.download) } : {}),
          rewritten: r.rewritten,
          dynamicRequested: r.dynamicRequested,
          fetchCache: r.fetchCache,
          durationMs: Math.max(0, Math.round(r.durationMs)),
        })),
        skipDuplicates: true,
      });
    }
    if (rows.qr.length > 0) {
      // Unique per (scan, image, symbol, received_at): a redelivery writes nothing twice.
      await tx.qrCodeFinding.createMany({
        data: rows.qr.map((q) => ({
          ...scope,
          scanId: scan.scanId,
          imageIndex: q.imageIndex,
          symbolIndex: q.symbolIndex,
          imageOrigin: q.imageOrigin,
          partIndex: q.partIndex,
          imageSha256: q.imageSha256,
          imageType: q.imageType,
          sizeBytes: Math.min(4_294_967_295, Math.max(0, Math.round(q.sizeBytes))),
          width: q.width,
          height: q.height,
          frameCount: q.frameCount,
          status: q.status,
          limitCode: q.limitCode,
          errorCode: q.errorCode,
          symbology: q.symbology,
          payloadKind: q.payloadKind,
          payloadLength: q.payloadLength,
          payloadTruncated: q.payloadTruncated,
          payloadSha256: q.payloadSha256,
          urlSeq: q.urlSeq,
          decoderVersion: q.decoderVersion,
          durationMs: Math.min(4_294_967_295, Math.max(0, Math.round(q.durationMs))),
        })),
        skipDuplicates: true,
      });
    }
    const rewrite = rows.rewrite;
    if (rewrite.status === 'rewritten') {
      const prefix = `org/${scan.organizationId.toString()}/rewrite/`;
      if (!rewrite.objectKey?.startsWith(prefix) || rewrite.objectKey.includes('..')) {
        throw new NonRetryableError('url_rewrite_key_invalid');
      }
    }
    await tx.urlRewrite.createMany({
      data: [
        {
          ...scope,
          scanId: scan.scanId,
          lifecycleRound: scan.round,
          status: rewrite.status,
          skipReason: rewrite.skipReason,
          objectKey: rewrite.objectKey,
          objectSha256: rewrite.objectSha256,
          objectSizeBytes: rewrite.objectSizeBytes,
          linksRewritten: Math.min(65_535, rewrite.linksRewritten),
          linksUnmapped: Math.min(65_535, rewrite.linksUnmapped),
          partsRewritten: Math.min(255, rewrite.partsRewritten),
          partsSkipped: Math.min(255, rewrite.partsSkipped),
          dkimSigned: rewrite.dkimSigned,
          tokenKid: rewrite.tokenKid,
          expiresAt: rewrite.expiresAt,
          settingsVersion: rewrite.settingsVersion,
        },
      ],
      skipDuplicates: true,
    });
    for (const inspection of rows.inspections) {
      const eventId = uuidv7(context.now.getTime());
      const created = await tx.urlDynamicInspection.create({
        data: {
          ...scope,
          scanId: scan.scanId,
          urlSeq: inspection.urlSeq,
          urlSha256: inspection.urlSha256,
          status: 'pending',
          requestedEventId: eventId,
        },
        select: { id: true },
      });
      const parsed = urlInspectionRequestedV1.safeParse({
        inspectionId: created.id.toString(),
        messageId: scan.messageId.toString(),
        receivedAt: scan.receivedAt.toISOString(),
        scanId: scan.scanId.toString(),
        lifecycleRound: scan.round,
        urlSeq: inspection.urlSeq,
        url: inspection.url,
        urlSha256: inspection.urlSha256,
        requestedAt: inspection.requestedAt.toISOString(),
        deadlineAt: inspection.deadlineAt.toISOString(),
      });
      if (!parsed.success) throw new NonRetryableError('url_inspection_payload_invalid');
      await tx.messageOutbox.create({
        data: {
          eventId,
          organizationId: scan.organizationId,
          eventType: EventTypes.UrlInspectionRequested,
          aggregateType: 'message',
          aggregateId: scan.messageId.toString(),
          correlationId: context.correlationId,
          payload: parsed.data,
        },
        select: { id: true },
      });
    }
  }

  /**
   * `attachment_scan_results` of a definite attachment final (step 4.2 A18), in the final row's
   * transaction. Unique per `(scan_id, attachment_id, received_at)`; only reached when the final
   * row was inserted, so a redelivery writes nothing.
   */
  private async insertAttachmentResults(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    rows: readonly AttachmentResultInput[],
  ): Promise<void> {
    await tx.attachmentScanResult.createMany({
      data: rows.map(({ attachmentId, result, contentVersion }) => ({
        receivedAt: scan.receivedAt,
        messageId: scan.messageId,
        organizationId: scan.organizationId,
        scanId: scan.scanId,
        attachmentId,
        partIndex: result.partIndex,
        sha256: result.sha256,
        sizeBytes: result.sizeBytes,
        detectedType: result.detectedType,
        typeFamily: result.typeFamily,
        typeMismatch: result.typeMismatch,
        verdict: result.verdict,
        reasonCodes: json(result.reasonCodes),
        clamavSignature: result.clamav?.signature ?? null,
        clamavEngineVersion: result.clamav?.engineVersion ?? null,
        clamavDbVersion: result.clamav?.dbVersion ?? null,
        yaraBundleId: result.yara?.bundleId ?? null,
        ...(result.yara ? { yaraMatches: json(result.yara.matches) } : {}),
        ...(result.archive ? { archive: json(result.archive) } : {}),
        // Step ATP-3 SA3 (migration 50): codes, confidences, counts, index paths only.
        ...(result.staticAnalysis ? { staticAnalysis: json(result.staticAnalysis) } : {}),
        knownHashSeverity: result.knownHash?.severity ?? null,
        cacheResult: result.cache,
        contentVersion,
        durationMs: Math.max(0, Math.round(result.durationMs)),
      })),
      skipDuplicates: true,
    });
  }

  /**
   * Sandbox submissions (step 4.2 A11): one `sandbox_submissions` row (`pending`) and one
   * `mail.attachment.sandbox_requested.v1` outbox row per submission, through the same outbox
   * write as `scanned.v1`. The payload is validated by the event contract; a violation never
   * commits half a finalization (the delivery is dead-lettered).
   */
  private async insertSandboxSubmissions(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    rows: readonly SandboxSubmissionInput[],
    context: ChildRowContext,
  ): Promise<void> {
    const prefix = `org/${scan.organizationId.toString()}/part/`;
    for (const row of rows) {
      if (!row.objectKey.startsWith(prefix)) throw new NonRetryableError('sandbox_key_invalid');
      const eventId = uuidv7(context.now.getTime());
      const created = await tx.sandboxSubmission.create({
        data: {
          receivedAt: scan.receivedAt,
          messageId: scan.messageId,
          organizationId: scan.organizationId,
          scanId: scan.scanId,
          attachmentId: row.attachmentId,
          partIndex: row.partIndex,
          sha256: row.sha256,
          sizeBytes: row.sizeBytes,
          detectedType: row.detectedType,
          objectKey: row.objectKey,
          attachmentVerdict: row.attachmentVerdict,
          reasonCodes: json(row.reasonCodes),
          status: 'pending',
          requestedEventId: eventId,
        },
        select: { id: true },
      });
      const parsed = attachmentSandboxRequestedV1.safeParse({
        submissionId: created.id.toString(),
        messageId: scan.messageId.toString(),
        receivedAt: scan.receivedAt.toISOString(),
        direction: context.direction,
        scanId: scan.scanId.toString(),
        lifecycleRound: scan.round,
        attachment: {
          partIndex: row.partIndex,
          sha256: row.sha256,
          sizeBytes: row.sizeBytes,
          detectedType: row.detectedType,
          objectKey: row.objectKey,
        },
        attachmentVerdict: row.attachmentVerdict,
        reasonCodes: row.reasonCodes,
        requestedAt: context.now.toISOString(),
      });
      if (!parsed.success) throw new NonRetryableError('sandbox_payload_invalid');
      await tx.messageOutbox.create({
        data: {
          eventId,
          organizationId: scan.organizationId,
          eventType: EventTypes.AttachmentSandboxRequested,
          aggregateType: 'attachment',
          aggregateId: created.id.toString(),
          correlationId: context.correlationId,
          payload: parsed.data,
        },
        select: { id: true },
      });
    }
  }

  /**
   * S5 step 6 / S6 in the caller's transaction (message and scan rows locked): when every
   * required engine has its final row, aggregate, complete the `email_scans` row, write the
   * round's risk score (step 5.1 R13: revision 0, and revision 1 when a non-skipped sandbox
   * final is already present; written whether or not the transition applies, the score belongs
   * to the round), apply E6/E7 and write `mail.message.scanned.v1` (only when the transition
   * applied). `risk` receives what was scored, recorded by the caller after the commit.
   */
  private async complete(
    tx: Prisma.TransactionClient,
    scan: ScanRound,
    snapshot: LifecycleSnapshot | null,
    ctx: CompletionContext,
    insertedEngine: string | null = null,
    stageTriggers: string[] = [],
    risk: RiskScoreRecord[] = [],
  ): Promise<CompletionResult> {
    const row = await this.lockScanRow(tx, scan.scanId, scan.receivedAt);
    if (!row || row.status !== 'running') return { kind: 'already_completed' };
    const round = toRound(row);
    const finals = await tx.scanEngineResult.findMany({
      where: { scanId: round.scanId, receivedAt: round.receivedAt, isFinal: true },
      select: RISK_FINAL_SELECT,
    });
    const required = round.requiredEngines;
    // Step 4.4 B2: before the "not complete" return, trigger the stage-2 engines whose last
    // dependency final this transaction inserted (both locks held, finals read after them).
    // A message whose row is gone (deleted while its round was open: an organization purge, a
    // test's cleanup) has nothing left to scan: no trigger is written (its payload would lack
    // the direction and EML key and dead-letter a valid delivery), as the scanned transition
    // below is not applied either (step 4.4 §12 WP5).
    const triggers = snapshot ? stageTriggersFor(required, finals, insertedEngine) : [];
    for (const trigger of triggers) {
      await this.writeStageTrigger(tx, round, snapshot, ctx, trigger);
      stageTriggers.push(trigger.engine);
    }
    if (!required.every((engine) => finals.some((f) => f.engine === engine))) {
      return { kind: 'not_complete' };
    }
    const results: FinalEngineResult[] = finals.map((f) => ({
      engine: f.engine,
      outcome: f.outcome,
      errorCode: f.errorCode,
      reasonCodes: stringArray(f.reasonCodes),
      attempts: f.attempt,
    }));
    const aggregate = aggregateRound(required, results);
    await tx.emailScan.updateMany({
      where: { id: round.scanId, receivedAt: round.receivedAt, status: 'running' },
      data: {
        status: aggregate.scanStatus,
        scanVerdict: aggregate.verdict,
        reasonCodes: json(aggregate.reasonCodes),
        completedAt: ctx.now,
      },
    });

    // Step 5.1 R13: the round's risk score, before the transition and the scanned.v1 row (its
    // consumers can rely on the row). The sandbox never enters revision 0 (order independence);
    // a sandbox final written before completion gives revision 1 here, else the sandbox
    // finalizer writes it when its final arrives (whichever transaction comes second).
    const riskFinals = finals.map(toRiskFinal);
    const scored = { scanStatus: aggregate.scanStatus, finals: riskFinals };
    risk.push(await this.risk.scoreRound(tx, round, 0, scored));
    if (finals.some((f) => f.engine === 'sandbox' && f.outcome !== 'skipped')) {
      risk.push(await this.risk.scoreRound(tx, round, 1, scored));
    }

    const outcome = await transitionMessage(
      tx,
      {
        message: {
          id: round.messageId,
          receivedAt: round.receivedAt,
          organizationId: round.organizationId,
        },
        to: aggregate.outcome,
        reason: aggregate.lifecycleReason,
        actor: SCANNER_ACTOR,
        transitionKey: `scan-complete:${round.messageId.toString()}:${String(round.round)}`,
        causationEventId: ctx.causationEventId,
        correlationId: ctx.correlationId,
        expectedRound: round.round,
        expectedFrom: ['scanning'],
      },
      this.lifecycleMetrics ? { metrics: this.lifecycleMetrics } : {},
    );
    if (outcome.result !== 'applied') {
      return {
        kind: 'completed',
        aggregate,
        round,
        transition: outcome.result,
        scannedEventId: null,
      };
    }

    const ingestSource = await this.ingestSourceOf(tx, round);
    if (isCopySource(ingestSource)) {
      // Step 8.6 D4, step API-1 D8 (detect mode): a copy (`journal_intake` with its scan
      // requested, `mailbox_api` always) ends in `journaled` in the round's own transaction: E31
      // after `scanned`, E32 after `scan_failed` (a failed or timed-out round). E31/E32 replace
      // `mail.message.scanned.v1`: nothing reaches the policy engine, ATO, webhooks or the
      // `threat_detected` alert. The risk score above is recorded as for any round, and the
      // copy's verdict goes to the per-mailbox record as `mail.message.copy_scanned.v1`.
      const journaled = await transitionMessage(
        tx,
        {
          message: {
            id: round.messageId,
            receivedAt: round.receivedAt,
            organizationId: round.organizationId,
          },
          to: 'journaled',
          reason: aggregate.outcome === 'scanned' ? 'intake_scan_complete' : 'intake_scan_failed',
          actor: SCANNER_ACTOR,
          transitionKey: `intake-scan:${round.messageId.toString()}:${String(round.round)}`,
          causationEventId: ctx.causationEventId,
          correlationId: ctx.correlationId,
          expectedFrom: [aggregate.outcome],
        },
        this.lifecycleMetrics ? { metrics: this.lifecycleMetrics } : {},
      );
      let copyScannedEventId: string | null = null;
      if (journaled.result === 'applied') {
        const { verdict, riskScore } = await this.roundVerdict(tx, round);
        const copyOutcome = aggregate.outcome === 'scanned' ? 'scanned' : 'scan_failed';
        copyScannedEventId = await writeCopyScannedOutbox(tx, {
          message: {
            id: round.messageId,
            receivedAt: round.receivedAt,
            organizationId: round.organizationId,
          },
          ingestSource,
          lifecycleRound: round.round,
          scanId: round.scanId,
          outcome: copyOutcome,
          // `scanned` always carries a verdict (contract): `unknown` when none was scored.
          verdict: verdict ?? (copyOutcome === 'scanned' ? 'unknown' : null),
          riskScore,
          completedAt: ctx.now,
          correlationId: ctx.correlationId,
        });
      }
      return {
        kind: 'completed',
        aggregate,
        round,
        transition: outcome.result,
        scannedEventId: null,
        intake:
          journaled.result === 'applied' || journaled.result === 'duplicate'
            ? 'journaled'
            : 'transition_skipped',
        copyScannedEventId,
      };
    }

    const direction = outcome.snapshot.direction ?? snapshot?.direction;
    const parsed = messageScannedV1.safeParse({
      messageId: round.messageId.toString(),
      receivedAt: round.receivedAt.toISOString(),
      direction,
      emlS3Key: outcome.snapshot.emlObjectKey,
      lifecycleRound: round.round,
      scanId: round.scanId.toString(),
      scanKind: round.scanKind satisfies ScanKindValue,
      outcome: aggregate.outcome,
      verdict: aggregate.verdict,
      engines: results.map((r) => ({
        engine: r.engine,
        required: required.includes(r.engine),
        outcome: r.outcome,
        attempts: Math.max(1, r.attempts),
      })),
      reasonCodes: aggregate.reasonCodes,
      completedAt: ctx.now.toISOString(),
    });
    if (!parsed.success) {
      // A contract violation never commits half a completion; the delivery is dead-lettered.
      throw new NonRetryableError('scanned_payload_invalid');
    }
    const scannedEventId = uuidv7(ctx.now.getTime());
    await tx.messageOutbox.create({
      data: {
        eventId: scannedEventId,
        organizationId: round.organizationId,
        eventType: EventTypes.MessageScanned,
        aggregateType: 'message',
        aggregateId: round.messageId.toString(),
        correlationId: ctx.correlationId,
        payload: parsed.data,
      },
      select: { id: true },
    });
    return { kind: 'completed', aggregate, round, transition: 'applied', scannedEventId };
  }

  /**
   * One `mail.message.scan_stage_ready.v1` outbox row (B2): ids, codes and keys only, validated
   * by the event contract (a violation never commits half a finalization: the delivery is
   * dead-lettered, as `scanned_payload_invalid`).
   */
  private async writeStageTrigger(
    tx: Prisma.TransactionClient,
    round: ScanRound,
    snapshot: LifecycleSnapshot | null,
    ctx: CompletionContext,
    trigger: { engine: string; dependencies: Array<{ engine: string; outcome: string }> },
  ): Promise<void> {
    const parsed = messageScanStageReadyV1.safeParse({
      messageId: round.messageId.toString(),
      receivedAt: round.receivedAt.toISOString(),
      direction: snapshot?.direction,
      emlS3Key: snapshot?.emlObjectKey,
      lifecycleRound: round.round,
      scanId: round.scanId.toString(),
      scanKind: round.scanKind,
      engine: trigger.engine,
      dependencies: trigger.dependencies,
      readyAt: ctx.now.toISOString(),
    });
    if (!parsed.success) throw new NonRetryableError('stage_ready_payload_invalid');
    await tx.messageOutbox.create({
      data: {
        eventId: uuidv7(ctx.now.getTime()),
        organizationId: round.organizationId,
        eventType: EventTypes.MessageScanStageReady,
        aggregateType: 'message',
        aggregateId: round.messageId.toString(),
        correlationId: ctx.correlationId,
        payload: parsed.data,
      },
      select: { id: true },
    });
  }
}

/** One `infra` entry of a sender history row (B12). */
interface InfraEntry {
  fp: string;
  count: number;
  lastSeenAt: string;
}

/**
 * Adds or refreshes one fingerprint in a sender row's `infra` JSON (B12): count + 1 (saturating),
 * `lastSeenAt` = the later of the stored and this message's time; at most 8 entries, the least
 * recently seen dropped. Malformed stored entries are dropped. Pure.
 */
export function mergeInfra(stored: unknown, entry: { fp: string; seenAt: Date }): InfraEntry[] {
  let parsed: unknown = stored;
  if (typeof stored === 'string') {
    try {
      parsed = JSON.parse(stored);
    } catch {
      parsed = null;
    }
  }
  const list: InfraEntry[] = [];
  if (Array.isArray(parsed)) {
    for (const item of parsed.slice(0, 64)) {
      if (typeof item !== 'object' || item === null) continue;
      const { fp, count, lastSeenAt } = item as Record<string, unknown>;
      if (typeof fp !== 'string' || !/^[0-9a-f]{16}$/.test(fp)) continue;
      if (typeof count !== 'number' || !Number.isFinite(count) || count < 0) continue;
      if (typeof lastSeenAt !== 'string' || Number.isNaN(Date.parse(lastSeenAt))) continue;
      if (list.some((e) => e.fp === fp)) continue;
      list.push({ fp, count: Math.floor(count), lastSeenAt });
    }
  }
  const existing = list.find((e) => e.fp === entry.fp);
  if (existing) {
    existing.count = Math.min(UINT32_MAX, existing.count + 1);
    if (Date.parse(existing.lastSeenAt) < entry.seenAt.getTime()) {
      existing.lastSeenAt = entry.seenAt.toISOString();
    }
  } else {
    list.push({ fp: entry.fp, count: 1, lastSeenAt: entry.seenAt.toISOString() });
  }
  return list
    .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt) || (a.fp < b.fp ? -1 : 1))
    .slice(0, BEC_HISTORY_MAX_INFRA);
}
