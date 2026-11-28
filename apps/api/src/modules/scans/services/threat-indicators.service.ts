import { BadRequestException, Injectable, Logger } from '@nestjs/common';
import { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { TransactionRunner } from '../../../database/transaction-runner';
import { pageWindow, toPage } from '../../../http/pagination';
import type { ClientContext } from '../../auth/services/session.service';
import { isUniqueViolation } from '../../domains/repositories/domains.repository';
import {
  IntelGate,
  IntelGenerationWriter,
  platformRowKind,
} from '../../threat-intelligence/shared/intel-gate.service';
import {
  INTEL_VALUE_MESSAGES,
  normalizeIntelValue,
} from '../../threat-intelligence/shared/intel-values';
import type {
  ThreatIndicatorCreate,
  ThreatIndicatorListQuery,
  ThreatIndicatorPage,
  ThreatIndicatorType,
  ThreatIndicatorView,
} from '../dto/threat-indicators.schemas';
import {
  ANALYST_SOURCE,
  type ThreatIndicatorRow,
  ThreatIndicatorsRepository,
} from '../repositories/threat-indicators.repository';
import { indicatorExists, indicatorFeedManaged, threatIndicatorNotFound } from '../scans.errors';
import { assertPlatformUser } from './threat-hashes.service';

/** `audit_logs.action` of the catalog changes (D14 `<resource>.<verb>`). */
export const THREAT_INDICATOR_AUDIT = {
  added: 'threat_indicator.added',
  removed: 'threat_indicator.removed',
  // Step ATP-1 TI13.
  suppressed: 'threat_indicator.suppressed',
  unsuppressed: 'threat_indicator.unsuppressed',
} as const;
export const THREAT_INDICATOR_RESOURCE = 'threat_indicator';

/**
 * Budget of the indicator writes (step 4.3 §6, the 4.2 §6 mitigation): an interactive
 * transaction is never abandoned by a short timeout (an abandoned statement can leave an unread
 * reply on a pooled connection); 120 s budget, 10 s to obtain a connection.
 */
export const INDICATOR_TX = { timeoutMs: 120_000, maxWaitMs: 10_000 } as const;

const iso = (value: Date | null): string | null => (value === null ? null : value.toISOString());

/**
 * The value normalized by `@email-gateway/url-security` (U16, step ATP-1 TI2): URL identity form,
 * domain ASCII registrable-or-host (never a public suffix), IP canonical, CIDR canonical network
 * (bounded prefixes; a /32 or /128 becomes an `ip`); and its SHA-256. A value that does not
 * normalize is a `400` (`value: …`).
 */
export function normalizeIndicatorValue(
  type: ThreatIndicatorType,
  raw: string,
): { type: ThreatIndicatorType; value: string; valueSha256: string } {
  const result = normalizeIntelValue(type, raw);
  if (!result.ok) {
    throw new BadRequestException([`value: ${INTEL_VALUE_MESSAGES[result.code]}`]);
  }
  return { type: result.type, value: result.value, valueSha256: result.valueSha256 };
}

const tagsOf = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((t): t is string => typeof t === 'string') : [];

/**
 * The view of a platform row with its gate (step ATP-1 TI5): kind and trust of the row (analyst
 * authoritative, feed rows their source's trust), effective confidence and gate.
 */
export function threatIndicatorView(row: ThreatIndicatorRow, gate: IntelGate): ThreatIndicatorView {
  const kind = platformRowKind({
    source: row.source,
    sourceId: row.sourceId,
    sourceTrust: row.intelSource?.trust ?? null,
  });
  const evaluated = gate.evaluate({
    scope: 'platform',
    severity: row.severity,
    confidence: row.confidence,
    trust: kind.trust,
  });
  return {
    id: row.id.toString(),
    type: row.indicatorType as ThreatIndicatorType,
    value: row.value,
    valueSha256: row.valueSha256,
    severity: row.severity,
    category: row.category,
    source: row.source,
    reason: row.reason,
    expiresAt: iso(row.expiresAt),
    addedByUserId: row.addedBy?.publicId ?? null,
    firstSeenAt: row.firstSeenAt.toISOString(),
    lastSeenAt: row.lastSeenAt.toISOString(),
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
    confidence: row.confidence,
    sourceKind: kind.sourceKind,
    sourcePublicId: row.intelSource?.publicId ?? null,
    trust: kind.trust,
    effectiveConfidence: evaluated.effectiveConfidence,
    gate: evaluated.gate,
    status: row.status,
    suppressedAt: iso(row.suppressedAt),
    suppressionReason: row.suppressionReason,
    tags: tagsOf(row.tags),
    listedAt: row.listedAt.toISOString(),
    hitCount: row.hitCount,
    lastHitAt: iso(row.lastHitAt),
  };
}

/** What the audit row keeps of an indicator (the normalized value and metadata). */
const auditImage = (row: ThreatIndicatorRow) => ({
  id: row.id.toString(),
  type: row.indicatorType,
  value: row.value,
  valueSha256: row.valueSha256,
  severity: row.severity,
  category: row.category,
  source: row.source,
  reason: row.reason,
  expiresAt: iso(row.expiresAt),
  addedByUserId: row.addedBy?.publicId ?? null,
  createdAt: row.createdAt.toISOString(),
  confidence: row.confidence,
  status: row.status,
  tags: tagsOf(row.tags),
});

/**
 * The platform threat-indicator catalog (step 4.3 U16): platform rows of `threat_indicators`
 * (`organization_id` NULL, `source = analyst` for this API), consulted uncached by the URL
 * engine (`local_feed`) and the click-service, so a change applies to the next scan and the next
 * click of every organization. Platform users only (`platform:threat_intel_manage`, MFA; enforced
 * by the guard and re-checked here). Adds and removals run on the writer with their
 * `audit_logs` row (`threat_indicator.added` / `threat_indicator.removed` with the
 * before-image) in the same transaction (120 s budget, §6); lists read the replica.
 */
@Injectable()
export class ThreatIndicatorsService {
  private readonly logger = new Logger(ThreatIndicatorsService.name);

  constructor(
    private readonly repository: ThreatIndicatorsRepository,
    private readonly transactions: TransactionRunner,
    private readonly audit: AuditService,
    private readonly gate: IntelGate,
    private readonly generations: IntelGenerationWriter,
  ) {}

  private view = (row: ThreatIndicatorRow): ThreatIndicatorView =>
    threatIndicatorView(row, this.gate);

  /** `GET /platform/threat-indicators` (replica). */
  async list(
    principal: UserPrincipal,
    query: ThreatIndicatorListQuery,
  ): Promise<ThreatIndicatorPage> {
    assertPlatformUser(principal);
    if (query.value !== undefined && query.type === undefined) {
      throw new BadRequestException(['value: requires type']);
    }
    const window = pageWindow(query);
    // A /32 (or /128) `cidr` value normalizes to an `ip` row: list that type.
    const normalized =
      query.value !== undefined && query.type !== undefined
        ? normalizeIndicatorValue(query.type, query.value)
        : undefined;
    const rows = await this.repository.list({
      ...window,
      ...(query.type !== undefined && { type: normalized?.type ?? query.type }),
      ...(query.source !== undefined && { source: query.source }),
      ...(normalized !== undefined && { valueSha256: normalized.valueSha256 }),
      ...(query.sourceId !== undefined && { sourcePublicId: query.sourceId }),
      ...(query.status !== undefined && { status: query.status }),
      ...(query.minConfidence !== undefined && { minConfidence: query.minConfidence }),
    });
    return toPage(rows, query.limit, this.view);
  }

  /** `GET /platform/threat-indicators/{id}` (replica; expired indicators included), or `404`. */
  async get(principal: UserPrincipal, id: bigint): Promise<ThreatIndicatorView> {
    assertPlatformUser(principal);
    const row = await this.repository.findPlatform(id);
    if (!row) throw threatIndicatorNotFound();
    return this.view(row);
  }

  /** `POST /platform/threat-indicators`: `201`, or `409 indicator_exists`. */
  async add(
    principal: UserPrincipal,
    body: ThreatIndicatorCreate,
    client: ClientContext,
  ): Promise<ThreatIndicatorView> {
    assertPlatformUser(principal);
    const normalized = normalizeIndicatorValue(body.type, body.value);
    const now = new Date();
    const expiresAt = body.expiresAt === undefined ? null : new Date(body.expiresAt);
    if (expiresAt !== null && expiresAt.getTime() <= now.getTime()) {
      throw new BadRequestException(['expiresAt: must be in the future']);
    }
    try {
      const view = await this.transactions.run(async (tx) => {
        const existing = await this.repository.findAnalystForUpdate(
          tx,
          normalized.type,
          normalized.valueSha256,
        );
        if (existing) throw indicatorExists(existing.id.toString());
        const row = await this.repository.create(tx, {
          type: normalized.type,
          value: normalized.value,
          valueSha256: normalized.valueSha256,
          severity: body.severity,
          category: body.category,
          reason: body.reason,
          expiresAt,
          addedByUserId: principal.userId,
          tags: body.tags ?? [],
          now,
        });
        // TI9: the next lookup after the memo sees a new key space (same transaction).
        await this.generations.bumpPlatform(tx);
        await this.audit.record(
          {
            organizationId: null,
            actor: this.audit.actorFrom(principal),
            action: THREAT_INDICATOR_AUDIT.added,
            resourceType: THREAT_INDICATOR_RESOURCE,
            resourceId: row.id.toString(),
            sourceIp: client.ip,
            metadata: auditImage(row),
          },
          tx,
        );
        return this.view(row);
      }, INDICATOR_TX);
      // Values are never logged (a URL may carry tokens); the hash prefix identifies it.
      this.logger.log({
        message: 'threat indicator added',
        id: view.id,
        type: view.type,
        valueSha256Prefix: view.valueSha256.slice(0, 12),
        severity: view.severity,
        actor: principal.userPublicId,
      });
      return view;
    } catch (error) {
      // Two adds of the same value raced on the unique key: the loser is a conflict.
      if (isUniqueViolation(error)) throw indicatorExists(null);
      throw error;
    }
  }

  /** `DELETE /platform/threat-indicators/{id}?reason=`: `204`, or `404`. */
  async remove(
    principal: UserPrincipal,
    id: bigint,
    reason: string,
    client: ClientContext,
  ): Promise<void> {
    assertPlatformUser(principal);
    const removed = await this.transactions.run(async (tx) => {
      const row = await this.repository.findPlatformForUpdate(tx, id);
      if (!row) throw threatIndicatorNotFound();
      // Step ATP-1 TI13: feed rows come back with the next sync; they are suppressed instead.
      if (row.source !== ANALYST_SOURCE) throw indicatorFeedManaged(row.source);
      await this.repository.remove(tx, row.id);
      await this.generations.bumpPlatform(tx);
      await this.audit.record(
        {
          organizationId: null,
          actor: this.audit.actorFrom(principal),
          action: THREAT_INDICATOR_AUDIT.removed,
          resourceType: THREAT_INDICATOR_RESOURCE,
          resourceId: row.id.toString(),
          sourceIp: client.ip,
          metadata: { reason, before: auditImage(row) },
        },
        tx,
      );
      return row;
    }, INDICATOR_TX);
    this.logger.log({
      message: 'threat indicator removed',
      id: removed.id.toString(),
      type: removed.indicatorType,
      actor: principal.userPublicId,
    });
  }

  /**
   * `POST /platform/threat-indicators/{id}/suppress|unsuppress` (step ATP-1 TI13): a platform row
   * (analyst or feed) stops (or starts again) matching; the platform generation is bumped in the
   * same transaction, the change is audited (`threat_indicator.suppressed` / `.unsuppressed`).
   * Unsuppress sets `listed_at = now`. A row already in the requested state is returned as it is
   * (no write, no audit).
   */
  async setSuppressed(
    principal: UserPrincipal,
    id: bigint,
    suppressed: boolean,
    reason: string,
    client: ClientContext,
  ): Promise<ThreatIndicatorView> {
    assertPlatformUser(principal);
    const now = new Date();
    const view = await this.transactions.run(async (tx) => {
      const row = await this.repository.findPlatformForUpdate(tx, id);
      if (!row) throw threatIndicatorNotFound();
      const target = suppressed ? 'suppressed' : 'active';
      if (row.status === target) return this.view(row);
      const updated = await this.repository.setStatus(
        tx,
        row.id,
        suppressed
          ? { status: 'suppressed', reason, userId: principal.userId, now }
          : { status: 'active', now },
      );
      await this.generations.bumpPlatform(tx);
      await this.audit.record(
        {
          organizationId: null,
          actor: this.audit.actorFrom(principal),
          action: suppressed
            ? THREAT_INDICATOR_AUDIT.suppressed
            : THREAT_INDICATOR_AUDIT.unsuppressed,
          resourceType: THREAT_INDICATOR_RESOURCE,
          resourceId: row.id.toString(),
          sourceIp: client.ip,
          metadata: { reason, before: auditImage(row), status: target },
        },
        tx,
      );
      return this.view(updated);
    }, INDICATOR_TX);
    this.logger.log({
      message: suppressed ? 'threat indicator suppressed' : 'threat indicator unsuppressed',
      id: view.id,
      actor: principal.userPublicId,
    });
    return view;
  }
}
