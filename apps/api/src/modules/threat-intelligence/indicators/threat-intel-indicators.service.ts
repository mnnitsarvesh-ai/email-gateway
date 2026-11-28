import { createHash } from 'node:crypto';
import { BadRequestException, Inject, Injectable, Logger } from '@nestjs/common';
import type { IndicatorType, Prisma } from '@email-gateway/database';
import {
  intelSeverityRank,
  TI_TENANT_INDICATOR_TYPES,
  type TiRejectReason,
} from '@email-gateway/security-contracts';
import { API_CONFIG } from '../../../api-config.token';
import { AuditService } from '../../../audit/audit.service';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import type { ApiConfig } from '../../../config';
import { CursorCodec } from '../../../http/cursor/cursor-codec';
import {
  canonicalJson,
  parseIdempotencyKey,
  principalKey,
  requestFingerprint,
} from '../../../http/idempotency/idempotency-key';
import {
  type IdempotentResult,
  IdempotencyService,
} from '../../../http/idempotency/idempotency.service';
import { decideKeysetPage } from '../../../http/listing/scan-budget';
import { isUniqueViolation } from '../../domains/repositories/domains.repository';
import {
  decimalKey,
  decodeListCursor,
  encodeListCursor,
  listBinding,
} from '../../messages/domain/v1-list';
import { ThreatIntelSourcesRepository } from '../../threat-intel-sources/repositories/threat-intel-sources.repository';
import { IntelGenerationWriter } from '../shared/intel-gate.service';
import {
  INTEL_VALUE_MESSAGES,
  type IntelValueError,
  type IntelValueType,
  normalizeIntelValue,
} from '../shared/intel-values';
import {
  bulkTooLarge,
  tenantIndicatorConflict,
  tenantIndicatorExists,
  tenantIndicatorNotFound,
  tenantLimit,
  typeNotAllowed,
  valueInvalid,
  valueProtected,
} from './threat-intel-indicators.errors';
import {
  type TenantIndicatorRow,
  ThreatIntelIndicatorsRepository,
} from './threat-intel-indicators.repository';
import {
  type BulkResult,
  type BulkTenantIndicatorsBody,
  type CreateTenantIndicatorBody,
  TENANT_INDICATOR_MAX_EXPIRY_DAYS,
  type TenantIndicatorListQuery,
  type TenantIndicatorPage,
  type TenantIndicatorView,
  type TenantSummary,
  type UpdateTenantIndicatorBody,
} from './threat-intel-indicators.schemas';

/** `audit_logs.action` of the tenant indicator changes (§6.3). */
export const TENANT_INDICATOR_AUDIT = {
  added: 'threat_indicator.tenant_added',
  bulkAdded: 'threat_indicator.tenant_bulk_added',
  updated: 'threat_indicator.tenant_updated',
  removed: 'threat_indicator.tenant_removed',
} as const;
export const TENANT_INDICATOR_RESOURCE = 'threat_indicator';

export const TENANT_INDICATOR_OPERATIONS = {
  add: 'threat_indicator.tenant_add',
  bulkAdd: 'threat_indicator.tenant_bulk_add',
  update: 'threat_indicator.tenant_update',
  remove: 'threat_indicator.tenant_remove',
} as const;

export const TENANT_INDICATORS_CURSOR_RESOURCE = 'tenant_threat_indicators';

/**
 * Whether a tenant indicator update re-lists the row (`listed_at = now`, TI14): its severity or
 * confidence rises, or an expired row gets a current expiry again (no expiry or a future one).
 * The API-mode clawback sweep then checks the row again (eligibility: severity high/critical and
 * confidence ≥ the organization's `ti_min_confidence`); its signal key keeps a re-check of an
 * already swept row idempotent. `next` fields are `undefined` when not part of the update.
 */
export function tenantIndicatorRelists(
  row: Pick<TenantIndicatorRow, 'severity' | 'confidence' | 'expiresAt'>,
  next: { severity?: string; confidence?: number; expiresAt?: Date | null },
  now: Date,
): boolean {
  if (
    next.severity !== undefined &&
    intelSeverityRank(next.severity) > intelSeverityRank(row.severity)
  ) {
    return true;
  }
  if (next.confidence !== undefined && next.confidence > row.confidence) return true;
  const wasExpired = row.expiresAt !== null && row.expiresAt.getTime() <= now.getTime();
  return (
    wasExpired &&
    next.expiresAt !== undefined &&
    (next.expiresAt === null || next.expiresAt.getTime() > now.getTime())
  );
}

/** Writer budget of a bulk request (up to TI_TENANT_BULK_MAX inserts in one transaction). */
const BULK_TX = { timeoutMs: 60_000 } as const;
const DAY_MS = 86_400_000;

type IndicatorsConfig = Pick<
  ApiConfig,
  'TI_TENANT_MAX_INDICATORS' | 'TI_TENANT_BULK_MAX' | 'TI_PROTECTED_DOMAINS'
>;

const iso = (value: Date | null): string | null => (value === null ? null : value.toISOString());
const tagsOf = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((t): t is string => typeof t === 'string') : [];

/** The reject reason of a normalization refusal (`TI_REJECT_REASONS`). */
const REJECT_OF: Readonly<Record<IntelValueError, TiRejectReason>> = Object.freeze({
  invalid: 'invalid_value',
  public_suffix: 'public_suffix',
  too_long: 'too_long',
  ip_literal: 'invalid_value',
  single_label: 'invalid_value',
  unsupported_prefix: 'unsupported_type',
  protected: 'protected_value',
});

export function tenantIndicatorView(row: TenantIndicatorRow, now: Date): TenantIndicatorView {
  return {
    id: row.id.toString(),
    type: row.indicatorType as TenantIndicatorView['type'],
    value: row.value,
    valueSha256: row.valueSha256,
    severity: row.severity,
    confidence: row.confidence,
    category: row.category,
    reason: row.reason,
    tags: tagsOf(row.tags),
    status: row.status,
    expiresAt: iso(row.expiresAt),
    expired: row.expiresAt !== null && row.expiresAt.getTime() <= now.getTime(),
    hitCount: row.hitCount,
    lastHitAt: iso(row.lastHitAt),
    addedByUserId: row.addedBy?.publicId ?? null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
    version: row.updatedAt.getTime(),
  };
}

/** What the audit row keeps of the organization's own indicator (its own value, §6.3). */
const auditImage = (row: TenantIndicatorRow) => ({
  id: row.id.toString(),
  type: row.indicatorType,
  value: row.value,
  valueSha256: row.valueSha256,
  severity: row.severity,
  confidence: row.confidence,
  category: row.category,
  reason: row.reason,
  tags: tagsOf(row.tags),
  expiresAt: iso(row.expiresAt),
});

type Normalized =
  | { ok: true; type: IndicatorType; value: string; valueSha256: string; expiresAt: Date | null }
  | { ok: false; reason: TiRejectReason; code: 'type' | 'protected' | 'value'; message: string };

/**
 * The organization's own threat indicators (step ATP-1 TI4, D9, TI-I3): url, domain, ip and cidr
 * rows of `threat_indicators` with the scope's organization and `source = 'tenant'`, normalized
 * exactly like platform rows, never public suffixes or the platform's protected domains, at most
 * `TI_TENANT_MAX_INDICATORS` per organization, optional expiry ≤ 730 days. They affect only the
 * organization's own verdicts. Every write is keyed (transactional Idempotency-Key), audited and
 * bumps the organization's cache generation (`org:<id>`, created on the first write) in the same
 * transaction; the generation row lock also serializes the limit check. The organization always
 * comes from the authenticated scope.
 */
@Injectable()
export class ThreatIntelIndicatorsService {
  private readonly logger = new Logger(ThreatIntelIndicatorsService.name);

  constructor(
    private readonly indicators: ThreatIntelIndicatorsRepository,
    private readonly sources: ThreatIntelSourcesRepository,
    private readonly idempotency: IdempotencyService,
    private readonly audit: AuditService,
    private readonly generations: IntelGenerationWriter,
    private readonly codec: CursorCodec,
    @Inject(API_CONFIG) private readonly config: IndicatorsConfig,
  ) {}

  /** Overridable clock (tests). */
  now(): Date {
    return new Date();
  }

  private request(
    principal: Principal,
    scope: TenantScope,
    operation: string,
    key: unknown,
    resourceId: string,
    body: unknown,
  ) {
    return {
      organizationId: scope.organizationId,
      principal: principalKey(principal),
      operation,
      key: parseIdempotencyKey(key),
      resourceId,
      fingerprint: requestFingerprint({ operation, resourceId, body }),
    };
  }

  private auditEntry(
    principal: Principal,
    scope: TenantScope,
    action: string,
    resourceId: string | null,
    sourceIp: string | null,
    metadata: Record<string, unknown>,
  ) {
    return {
      organizationId: scope.organizationId,
      actor: this.audit.actorFrom(principal),
      action,
      resourceType: TENANT_INDICATOR_RESOURCE,
      resourceId,
      sourceIp,
      metadata,
    };
  }

  /** Expiry: in the future and at most 730 days ahead (TI4). */
  private expiry(raw: string | null | undefined, now: Date): Date | null {
    if (raw === undefined || raw === null) return null;
    const at = new Date(raw);
    if (at.getTime() <= now.getTime()) {
      throw new BadRequestException(['expiresAt: must be in the future']);
    }
    if (at.getTime() > now.getTime() + TENANT_INDICATOR_MAX_EXPIRY_DAYS * DAY_MS) {
      throw new BadRequestException([
        `expiresAt: must be at most ${TENANT_INDICATOR_MAX_EXPIRY_DAYS} days ahead`,
      ]);
    }
    return at;
  }

  private normalize(entry: CreateTenantIndicatorBody, now: Date): Normalized {
    if (!(TI_TENANT_INDICATOR_TYPES as readonly string[]).includes(entry.type)) {
      return { ok: false, reason: 'unsupported_type', code: 'type', message: '' };
    }
    const result = normalizeIntelValue(
      entry.type as IntelValueType,
      entry.value,
      this.config.TI_PROTECTED_DOMAINS,
    );
    if (!result.ok) {
      return {
        ok: false,
        reason: REJECT_OF[result.code],
        code: result.code === 'protected' ? 'protected' : 'value',
        message: INTEL_VALUE_MESSAGES[result.code],
      };
    }
    let expiresAt: Date | null = null;
    if (entry.expiresAt !== undefined) {
      try {
        expiresAt = this.expiry(entry.expiresAt, now);
      } catch (error) {
        if (error instanceof BadRequestException) {
          return { ok: false, reason: 'expired', code: 'value', message: 'invalid expiresAt' };
        }
        throw error;
      }
    }
    return {
      ok: true,
      type: result.type,
      value: result.value,
      valueSha256: result.valueSha256,
      expiresAt,
    };
  }

  /** `GET /threat-intelligence/indicators` (replica, v1, newest first). */
  async list(
    principal: Principal,
    scope: TenantScope,
    query: TenantIndicatorListQuery,
  ): Promise<TenantIndicatorPage> {
    const binding = listBinding({
      resource: TENANT_INDICATORS_CURSOR_RESOURCE,
      principal,
      filters: query.filters,
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 1);
    let valueSha256: string | undefined;
    let types = query.filters.type?.values as IndicatorType[] | undefined;
    const value = query.filters.value?.values?.[0];
    if (value !== undefined) {
      const type = types?.length === 1 ? types[0] : undefined;
      if (type === undefined) throw new BadRequestException(['value: requires exactly one type']);
      const normalized = normalizeIntelValue(type as IntelValueType, value);
      if (!normalized.ok) {
        throw new BadRequestException([`value: ${INTEL_VALUE_MESSAGES[normalized.code]}`]);
      }
      valueSha256 = normalized.valueSha256;
      types = [normalized.type];
    }
    const now = this.now();
    const fetched = await this.indicators.list(scope, {
      take: query.limit + 1,
      now,
      ...(decoded && { beforeId: decimalKey(decoded.keys[0]) }),
      ...(types && { types }),
      ...(query.filters.status?.values && { statuses: query.filters.status.values }),
      ...(query.filters.expired?.values && { expired: query.filters.expired.values[0] }),
      ...(valueSha256 !== undefined && { valueSha256 }),
    });
    const decision = decideKeysetPage({ fetched, limit: query.limit, keyOf: (r) => r.id });
    return {
      data: fetched.slice(0, decision.rows).map((r) => tenantIndicatorView(r, now)),
      nextCursor:
        decision.next === null
          ? null
          : encodeListCursor(this.codec, binding, [decision.next.toString()]),
    };
  }

  /** `GET /threat-intelligence/indicators/{id}`: another organization's or a platform id → 404. */
  async get(scope: TenantScope, id: bigint): Promise<TenantIndicatorView> {
    const row = await this.indicators.byId(scope, id);
    if (!row) throw tenantIndicatorNotFound();
    return tenantIndicatorView(row, this.now());
  }

  /** `GET /threat-intelligence/summary`: own counts; platform freshness without names. */
  async summary(scope: TenantScope): Promise<TenantSummary> {
    const now = this.now();
    const [own, freshness] = await Promise.all([
      this.indicators.summary(scope, now),
      this.sources.freshness(),
    ]);
    const byType = { url: 0, domain: 0, ip: 0, cidr: 0 };
    for (const { type, count } of own.byType) {
      if (type in byType) byType[type as keyof typeof byType] = count;
    }
    const byStatus = { active: 0, suppressed: 0 };
    for (const { status, count } of own.byStatus) byStatus[status] = count;
    return {
      total: byStatus.active + byStatus.suppressed,
      limit: this.config.TI_TENANT_MAX_INDICATORS,
      byType,
      byStatus,
      expired: own.expired,
      platform: {
        enabledSources: freshness.enabledSources,
        latestSuccessAt: iso(freshness.latestSuccessAt),
      },
    };
  }

  /**
   * `POST /threat-intelligence/indicators` (`201`): `409 indicator_exists`, `422
   * ti_value_invalid` / `ti_value_protected` / `ti_type_not_allowed`, `409 ti_tenant_limit`.
   */
  async add(
    principal: Principal,
    scope: TenantScope,
    body: CreateTenantIndicatorBody,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<TenantIndicatorView>> {
    const request = this.request(
      principal,
      scope,
      TENANT_INDICATOR_OPERATIONS.add,
      idempotencyKey,
      '-',
      body,
    );
    const now = this.now();
    const expiresAt = this.expiry(body.expiresAt, now);
    const normalized = this.normalize({ ...body, expiresAt: undefined }, now);
    if (!normalized.ok) {
      if (normalized.code === 'type') throw typeNotAllowed();
      if (normalized.code === 'protected') throw valueProtected();
      throw valueInvalid(normalized.reason, normalized.message);
    }
    const userId = principal.kind === 'user' ? principal.userId : null;
    if (userId === null) throw new Error('tenant indicator writes are user-only');
    try {
      return await this.idempotency.execute<TenantIndicatorView>(request, async (tx) => {
        // The generation row lock serializes this organization's writes (limit check below).
        await this.generations.bumpOrganization(tx, scope.organizationId);
        const existing = await this.indicators.findByValue(
          tx,
          scope,
          normalized.type,
          normalized.valueSha256,
        );
        if (existing) throw tenantIndicatorExists(existing.id.toString());
        const max = this.config.TI_TENANT_MAX_INDICATORS;
        if ((await this.indicators.count(tx, scope)) >= max) throw tenantLimit(max);
        const row = await this.indicators.create(tx, scope, {
          type: normalized.type,
          value: normalized.value,
          valueSha256: normalized.valueSha256,
          severity: body.severity,
          confidence: body.confidence ?? 100,
          category: body.category ?? null,
          reason: body.reason ?? null,
          tags: body.tags ?? [],
          expiresAt,
          addedByUserId: userId,
          now,
        });
        await this.audit.record(
          this.auditEntry(
            principal,
            scope,
            TENANT_INDICATOR_AUDIT.added,
            row.id.toString(),
            sourceIp,
            auditImage(row),
          ),
          tx,
        );
        return { statusCode: 201, body: tenantIndicatorView(row, now) };
      });
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw tenantIndicatorExists(null);
      }
      throw error;
    }
  }

  /**
   * `POST /threat-intelligence/indicators/bulk` (`200`): ≤ TI_TENANT_BULK_MAX entries; per entry
   * `created`, `exists` or `invalid:<reason>`; one audit row with counts and the request hash.
   */
  async bulkAdd(
    principal: Principal,
    scope: TenantScope,
    body: BulkTenantIndicatorsBody,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<BulkResult>> {
    const request = this.request(
      principal,
      scope,
      TENANT_INDICATOR_OPERATIONS.bulkAdd,
      idempotencyKey,
      '-',
      body,
    );
    if (body.entries.length > this.config.TI_TENANT_BULK_MAX) {
      throw bulkTooLarge(this.config.TI_TENANT_BULK_MAX);
    }
    const userId = principal.kind === 'user' ? principal.userId : null;
    if (userId === null) throw new Error('tenant indicator writes are user-only');
    const now = this.now();
    const prepared = body.entries.map((entry) => this.normalize(entry, now));
    const requestSha256 = createHash('sha256').update(canonicalJson(body), 'utf8').digest('hex');
    return this.idempotency.execute<BulkResult>(
      request,
      async (tx) => {
        await this.generations.bumpOrganization(tx, scope.organizationId);
        const max = this.config.TI_TENANT_MAX_INDICATORS;
        let total = await this.indicators.count(tx, scope);
        const seen = new Set<string>();
        const results: BulkResult['results'] = [];
        for (const [index, item] of prepared.entries()) {
          if (!item.ok) {
            results.push({ index, result: `invalid:${item.reason}`, id: null });
            continue;
          }
          const key = `${item.type}:${item.valueSha256}`;
          if (seen.has(key)) {
            results.push({ index, result: 'invalid:duplicate', id: null });
            continue;
          }
          seen.add(key);
          const existing = await this.indicators.findByValue(
            tx,
            scope,
            item.type,
            item.valueSha256,
          );
          if (existing) {
            results.push({ index, result: 'exists', id: existing.id.toString() });
            continue;
          }
          if (total >= max) {
            results.push({ index, result: 'invalid:limit_reached', id: null });
            continue;
          }
          const entry = body.entries[index]!;
          const row = await this.indicators.create(tx, scope, {
            type: item.type,
            value: item.value,
            valueSha256: item.valueSha256,
            severity: entry.severity,
            confidence: entry.confidence ?? 100,
            category: entry.category ?? null,
            reason: entry.reason ?? null,
            tags: entry.tags ?? [],
            expiresAt: item.expiresAt,
            addedByUserId: userId,
            now,
          });
          total += 1;
          results.push({ index, result: 'created', id: row.id.toString() });
        }
        const created = results.filter((r) => r.result === 'created').length;
        const exists = results.filter((r) => r.result === 'exists').length;
        const invalid = results.length - created - exists;
        await this.audit.record(
          this.auditEntry(principal, scope, TENANT_INDICATOR_AUDIT.bulkAdded, null, sourceIp, {
            entries: body.entries.length,
            created,
            exists,
            invalid,
            requestSha256,
          }),
          tx,
        );
        return { statusCode: 200, body: { created, exists, invalid, results } };
      },
      BULK_TX,
    );
  }

  /** `PATCH /threat-intelligence/indicators/{id}` (`version` CAS, `409 ti_indicator_conflict`). */
  async update(
    principal: Principal,
    scope: TenantScope,
    id: bigint,
    body: UpdateTenantIndicatorBody,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<TenantIndicatorView>> {
    const request = this.request(
      principal,
      scope,
      TENANT_INDICATOR_OPERATIONS.update,
      idempotencyKey,
      id.toString(),
      body,
    );
    const now = this.now();
    const expiresAt = body.expiresAt === undefined ? undefined : this.expiry(body.expiresAt, now);
    return this.idempotency.execute<TenantIndicatorView>(request, async (tx) => {
      const row = await this.indicators.lockById(tx, scope, id);
      if (!row) throw tenantIndicatorNotFound();
      if (row.updatedAt.getTime() !== body.version) {
        throw tenantIndicatorConflict(row.updatedAt.getTime());
      }
      const data: Prisma.ThreatIndicatorUncheckedUpdateInput = {};
      const changed: string[] = [];
      const before: Record<string, unknown> = {};
      const after: Record<string, unknown> = {};
      const set = (field: string, next: unknown, current: unknown): void => {
        if (next === undefined) return;
        if (JSON.stringify(next) === JSON.stringify(current)) return;
        (data as Record<string, unknown>)[field] = next;
        changed.push(field);
        before[field] = current;
        after[field] = next;
      };
      set('severity', body.severity, row.severity);
      set('confidence', body.confidence, row.confidence);
      set('category', body.category, row.category);
      set('expiresAt', expiresAt === undefined ? undefined : expiresAt, row.expiresAt);
      set('reason', body.reason, row.reason);
      set('tags', body.tags, tagsOf(row.tags));
      if (changed.length === 0) {
        return { statusCode: 200, body: tenantIndicatorView(row, now) };
      }
      // TI14: a rise of severity or confidence, or an expired row made current again, can make
      // the row clawback-eligible — re-list it so the API-mode sweep checks it again.
      if (
        tenantIndicatorRelists(
          row,
          { severity: body.severity, confidence: body.confidence, expiresAt },
          now,
        )
      ) {
        data.listedAt = now;
      }
      await this.generations.bumpOrganization(tx, scope.organizationId);
      const updated = await this.indicators.update(tx, row, data, now);
      await this.audit.record(
        this.auditEntry(
          principal,
          scope,
          TENANT_INDICATOR_AUDIT.updated,
          row.id.toString(),
          sourceIp,
          {
            type: row.indicatorType,
            value: row.value,
            valueSha256: row.valueSha256,
            changed,
            before: JSON.parse(JSON.stringify(before)) as Record<string, unknown>,
            after: JSON.parse(JSON.stringify(after)) as Record<string, unknown>,
          },
        ),
        tx,
      );
      return { statusCode: 200, body: tenantIndicatorView(updated, now) };
    });
  }

  /** `DELETE /threat-intelligence/indicators/{id}` (`204`). */
  async remove(
    principal: Principal,
    scope: TenantScope,
    id: bigint,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<null>> {
    const request = this.request(
      principal,
      scope,
      TENANT_INDICATOR_OPERATIONS.remove,
      idempotencyKey,
      id.toString(),
      null,
    );
    const result = await this.idempotency.execute<null>(request, async (tx) => {
      const row = await this.indicators.lockById(tx, scope, id);
      if (!row) throw tenantIndicatorNotFound();
      await this.indicators.remove(tx, row.id);
      await this.generations.bumpOrganization(tx, scope.organizationId);
      await this.audit.record(
        this.auditEntry(
          principal,
          scope,
          TENANT_INDICATOR_AUDIT.removed,
          row.id.toString(),
          sourceIp,
          { before: auditImage(row) },
        ),
        tx,
      );
      return { statusCode: 204, body: null };
    });
    if (!result.replayed) {
      this.logger.log({
        message: 'tenant threat indicator removed',
        organizationId: scope.organizationId.toString(),
        id: id.toString(),
      });
    }
    return result;
  }
}
