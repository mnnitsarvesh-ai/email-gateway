import { createHmac } from 'node:crypto';
import { Inject, Injectable, Logger } from '@nestjs/common';
import { uuidv7 } from '@email-gateway/common';
import type { Prisma } from '@email-gateway/database';
import { defaultRemovalMode, type TiSourceConfig } from '@email-gateway/threat-intel';
import {
  ThreatIntelCredentialCipher,
  ThreatIntelCredentialInvalidError,
  type ThreatIntelCredential,
} from '@email-gateway/threat-intel';
import { API_CONFIG } from '../../../api-config.token';
import { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import type { ApiConfig } from '../../../config';
import {
  parseIdempotencyKey,
  principalKey,
  requestFingerprint,
} from '../../../http/idempotency/idempotency-key';
import {
  type IdempotentResult,
  IdempotencyService,
} from '../../../http/idempotency/idempotency.service';
import { decideKeysetPage } from '../../../http/listing/scan-budget';
import { CursorCodec } from '../../../http/cursor/cursor-codec';
import { scopeFromPrincipal } from '../../../auth-contracts/tenant-scope';
import { isUniqueViolation } from '../../domains/repositories/domains.repository';
import {
  decimalKey,
  decodeListCursor,
  encodeListCursor,
  listBinding,
} from '../../messages/domain/v1-list';
import { assertPlatformUser } from '../../scans/services/threat-hashes.service';
import { IntelGenerationWriter } from '../../threat-intelligence/shared/intel-gate.service';
import {
  checkFeedUrl,
  configIssues,
  isStale,
  licenceTermsSha256,
  trustCanBeMalicious,
  validHeaderName,
} from '../domain/source-rules';
import type {
  CreateSourceBody,
  LicenceConfirmationBody,
  SetCredentialBody,
  SourceListQuery,
  SourcePage,
  SourceView,
  SyncRunListQuery,
  SyncRunPage,
  SyncRunView,
  UpdateSourceBody,
} from '../dto/threat-intel-sources.schemas';
import {
  type SourceRow,
  type SyncRunRow,
  ThreatIntelSourcesRepository,
} from '../repositories/threat-intel-sources.repository';
import {
  authInvalid,
  configInvalid,
  credentialMissing,
  licenceChanged,
  licenceMissing,
  licenceUnconfirmed,
  sourceConflict,
  sourceDeleting,
  sourceDisabled,
  sourceEnabled,
  sourceExists,
  sourceNotFound,
  syncRunNotFound,
  urlInvalid,
} from '../threat-intel-sources.errors';

/** `audit_logs.action` of the source changes (§6.3). */
export const TI_SOURCE_AUDIT = {
  created: 'threat_intel_source.created',
  updated: 'threat_intel_source.updated',
  credentialSet: 'threat_intel_source.credential_set',
  credentialCleared: 'threat_intel_source.credential_cleared',
  licenceConfirmed: 'threat_intel_source.licence_confirmed',
  enabled: 'threat_intel_source.enabled',
  disabled: 'threat_intel_source.disabled',
  syncRequested: 'threat_intel_source.sync_requested',
  deletionRequested: 'threat_intel_source.deletion_requested',
} as const;
export const TI_SOURCE_RESOURCE = 'threat_intel_source';

/** Idempotency operation names (one key space per organization; the platform's here). */
export const TI_SOURCE_OPERATIONS = {
  create: 'threat_intel_source.create',
  update: 'threat_intel_source.update',
  setCredential: 'threat_intel_source.credential_set',
  clearCredential: 'threat_intel_source.credential_clear',
  confirmLicence: 'threat_intel_source.licence_confirm',
  enable: 'threat_intel_source.enable',
  disable: 'threat_intel_source.disable',
  requestSync: 'threat_intel_source.sync_request',
  remove: 'threat_intel_source.delete',
} as const;

export const TI_SOURCES_CURSOR_RESOURCE = 'ti_sources';
export const TI_SYNC_RUNS_CURSOR_RESOURCE = 'ti_sync_runs';

type SourcesConfig = Pick<
  ApiConfig,
  | 'THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY'
  | 'THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS'
  | 'TI_ALLOW_HTTP_SOURCES'
  | 'TI_MALICIOUS_MIN_CONFIDENCE'
>;

const iso = (value: Date | null): string | null => (value === null ? null : value.toISOString());
const LICENCE_FIELDS = ['licenceName', 'licenceUrl', 'termsNote'] as const;
/**
 * Fields whose change revokes the licence confirmation and disables the source (TI5, D2): the
 * licence text and the feed endpoint (`url`) — the admin's licence check covers where the data
 * comes from, not only the terms (ATP-1 review round 1).
 */
const LICENCE_BOUND_FIELDS = [...LICENCE_FIELDS, 'url'] as const;
/**
 * Writer transaction timeout of a trust raise or an enable, which re-list the source's gated rows
 * in the same transaction (TI14; one UPDATE per table on the `(source_id, …)` indexes).
 */
const RELIST_TX_TIMEOUT_MS = 60_000;

/** Runs of the source list (summary of `last_run_id`). */
function runSummary(run: SyncRunRow | undefined): SourceView['lastRun'] {
  if (!run) return null;
  return {
    id: run.id.toString(),
    trigger: run.trigger,
    status: run.status,
    startedAt: run.startedAt.toISOString(),
    finishedAt: iso(run.finishedAt),
    errorCode: run.errorCode,
  };
}

/** The view of a source: never the credential, licence state against the current fields. */
export function sourceView(row: SourceRow, lastRun: SyncRunRow | undefined, now: Date): SourceView {
  const termsSha256 = licenceTermsSha256(row);
  return {
    id: row.publicId,
    sourceKey: row.sourceKey,
    displayName: row.displayName,
    description: row.description,
    format: row.format,
    url: row.url,
    config: (row.config ?? {}) as Record<string, unknown>,
    authKind: row.authKind,
    authHeaderName: row.authHeaderName,
    hasCredential: row.credentialSetAt !== null,
    credentialSetAt: iso(row.credentialSetAt),
    trust: row.trust,
    defaultConfidence: row.defaultConfidence,
    defaultSeverity: row.defaultSeverity,
    defaultCategory: row.defaultCategory,
    defaultTtlDays: row.defaultTtlDays,
    removalMode: row.removalMode,
    scheduleMinutes: row.scheduleMinutes,
    enabled: row.enabled,
    status: row.status,
    rspamdExport: row.rspamdExport,
    licenceName: row.licenceName,
    licenceUrl: row.licenceUrl,
    termsNote: row.termsNote,
    licence: {
      termsSha256,
      confirmed: row.licenceConfirmedAt !== null && row.licenceTermsSha256 === termsSha256,
      confirmedAt: iso(row.licenceConfirmedAt),
      confirmedByUserId: row.licenceConfirmedBy?.publicId ?? null,
    },
    nextRunAt: iso(row.nextRunAt),
    syncRequestedAt: iso(row.syncRequestedAt),
    lastSuccessAt: iso(row.lastSuccessAt),
    lastFailureAt: iso(row.lastFailureAt),
    consecutiveFailures: row.consecutiveFailures,
    lastErrorCode: row.lastErrorCode,
    activeIndicatorCount: row.activeIndicatorCount,
    stale: isStale(row, now),
    lastRun: runSummary(lastRun),
    version: row.version,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export function syncRunView(run: SyncRunRow): SyncRunView {
  const counts =
    run.rejectedByReason !== null && typeof run.rejectedByReason === 'object'
      ? Object.fromEntries(
          Object.entries(run.rejectedByReason as Record<string, unknown>).filter(
            (e): e is [string, number] => Number.isInteger(e[1]),
          ),
        )
      : {};
  return {
    id: run.id.toString(),
    sourceId: run.source.publicId,
    trigger: run.trigger,
    requestedByUserId: run.requestedBy?.publicId ?? null,
    status: run.status,
    startedAt: run.startedAt.toISOString(),
    finishedAt: iso(run.finishedAt),
    durationMs: run.durationMs,
    httpStatus: run.httpStatus,
    bytesDownloaded: Number(run.bytesDownloaded),
    pages: run.pages,
    entriesTotal: run.entriesTotal,
    entriesAccepted: run.entriesAccepted,
    entriesRejected: run.entriesRejected,
    inserted: run.inserted,
    updated: run.updated,
    unchanged: run.unchanged,
    reactivated: run.reactivated,
    removed: run.removed,
    rejectedByReason: counts,
    errorCode: run.errorCode,
    warnings: Array.isArray(run.warnings)
      ? run.warnings.filter((w): w is string => typeof w === 'string')
      : [],
    createdAt: run.createdAt.toISOString(),
  };
}

/**
 * Platform threat-intelligence sources (step ATP-1 §3.1, §6.2, TI5, TI11, D2): every source is
 * created disabled; enabling needs a recorded licence confirmation of exactly the current licence
 * fields and a valid format config; changing a licence field revokes the confirmation and
 * disables the source in the same update; feeds are `high` trust at most. Credentials are
 * validated and encrypted here (AES-256-GCM, AAD bound to the source's public id and the
 * incremented credential version) and never returned, logged or audited; the request fingerprint
 * of a credential write is an HMAC of it, the stored idempotent response never contains it
 * (ADR-0057 redacted replay). Every mutation is keyed (transactional Idempotency-Key: change,
 * audit row and stored response commit together); disabling, enabling and trust changes of an
 * enabled source bump the platform cache generation in the same transaction. Platform users only.
 */
@Injectable()
export class ThreatIntelSourcesService {
  private readonly logger = new Logger(ThreatIntelSourcesService.name);
  private readonly cipher: ThreatIntelCredentialCipher;
  private readonly fingerprintKey: Buffer;
  private readonly allowHttp: boolean;
  private readonly maliciousMinConfidence: number;

  constructor(
    private readonly sources: ThreatIntelSourcesRepository,
    private readonly idempotency: IdempotencyService,
    private readonly audit: AuditService,
    private readonly generations: IntelGenerationWriter,
    private readonly codec: CursorCodec,
    @Inject(API_CONFIG) config: SourcesConfig,
  ) {
    this.cipher = ThreatIntelCredentialCipher.fromConfig(config);
    // A key derived for request fingerprints only (never the encryption key itself).
    this.fingerprintKey = createHmac(
      'sha256',
      Buffer.from(config.THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY, 'hex'),
    )
      .update('ti-credential-fingerprint/1', 'utf8')
      .digest();
    this.allowHttp = config.TI_ALLOW_HTTP_SOURCES;
    this.maliciousMinConfidence = config.TI_MALICIOUS_MIN_CONFIDENCE;
  }

  /** Overridable clock (tests). */
  now(): Date {
    return new Date();
  }

  private keyed(credential: unknown): string {
    return (
      'hmac:' +
      createHmac('sha256', this.fingerprintKey)
        .update(JSON.stringify(credential ?? null), 'utf8')
        .digest('hex')
    );
  }

  private request(
    principal: UserPrincipal,
    operation: string,
    key: unknown,
    resourceId: string,
    body: unknown,
  ) {
    return {
      organizationId: scopeFromPrincipal(principal).organizationId,
      principal: principalKey(principal),
      operation,
      key: parseIdempotencyKey(key),
      resourceId,
      fingerprint: requestFingerprint({ operation, resourceId, body }),
    };
  }

  private auditEntry(
    principal: UserPrincipal,
    action: string,
    row: Pick<SourceRow, 'publicId' | 'sourceKey'>,
    sourceIp: string | null,
    metadata: Record<string, unknown> = {},
  ) {
    return {
      organizationId: null,
      actor: this.audit.actorFrom(principal),
      action,
      resourceType: TI_SOURCE_RESOURCE,
      resourceId: row.publicId,
      sourceIp,
      metadata: { sourceKey: row.sourceKey, ...metadata },
    };
  }

  private async lockLive(tx: Prisma.TransactionClient, publicId: string): Promise<SourceRow> {
    const row = await this.sources.lockByPublicId(tx, publicId);
    if (!row) throw sourceNotFound();
    if (row.status === 'deleting') throw sourceDeleting();
    return row;
  }

  private encrypt(
    credential: ThreatIntelCredential,
    publicId: string,
    credentialVersion: number,
  ): { ciphertext: string; keyId: string } {
    try {
      return this.cipher.encryptCredential(credential, {
        sourcePublicId: publicId,
        credentialVersion,
      });
    } catch (error) {
      if (error instanceof ThreatIntelCredentialInvalidError) {
        throw authInvalid(`credential.${error.field}`, 'The credential is not valid');
      }
      throw error;
    }
  }

  /** `GET /platform/threat-intel/sources` (replica, v1 cursor, newest first). */
  async list(principal: UserPrincipal, query: SourceListQuery): Promise<SourcePage> {
    assertPlatformUser(principal);
    const binding = listBinding({
      resource: TI_SOURCES_CURSOR_RESOURCE,
      principal,
      filters: query.filters,
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 1);
    const fetched = await this.sources.list({
      take: query.limit + 1,
      ...(decoded && { beforeId: decimalKey(decoded.keys[0]) }),
      ...(query.filters.enabled?.values && { enabled: query.filters.enabled.values[0] }),
      ...(query.filters.format?.values && { formats: query.filters.format.values }),
    });
    const decision = decideKeysetPage({ fetched, limit: query.limit, keyOf: (r) => r.id });
    const page = fetched.slice(0, decision.rows);
    const runs = await this.sources.runsByIds(
      page.map((r) => r.lastRunId).filter((id): id is bigint => id !== null),
    );
    const now = this.now();
    return {
      data: page.map((r) =>
        sourceView(r, r.lastRunId === null ? undefined : runs.get(r.lastRunId), now),
      ),
      nextCursor:
        decision.next === null
          ? null
          : encodeListCursor(this.codec, binding, [decision.next.toString()]),
    };
  }

  /** `GET /platform/threat-intel/sources/{publicId}` (replica). */
  async get(principal: UserPrincipal, publicId: string): Promise<SourceView> {
    assertPlatformUser(principal);
    const row = await this.sources.byPublicId(publicId);
    if (!row) throw sourceNotFound();
    const runs = await this.sources.runsByIds(row.lastRunId === null ? [] : [row.lastRunId]);
    return sourceView(
      row,
      row.lastRunId === null ? undefined : runs.get(row.lastRunId),
      this.now(),
    );
  }

  /**
   * `POST /platform/threat-intel/sources` (`201`): always disabled; optional credential
   * (encrypted with AAD `<publicId>:1`); `409 ti_source_exists`, `422 ti_source_url_invalid`,
   * `ti_source_config_invalid`, `ti_source_auth_invalid`.
   */
  async create(
    principal: UserPrincipal,
    body: CreateSourceBody,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const redacted = body.credential ? { ...body, credential: this.keyed(body.credential) } : body;
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.create,
      idempotencyKey,
      body.sourceKey,
      redacted,
    );
    const url = checkFeedUrl(body.url, this.allowHttp);
    if (!url.ok) throw urlInvalid(url.reason);
    const issues = configIssues(body.format, body.config);
    if (issues) throw configInvalid(issues);
    const authKind = body.authKind ?? body.credential?.kind ?? 'none';
    if (body.credential && body.credential.kind !== authKind) {
      throw authInvalid('authKind', 'authKind must be the kind of the credential');
    }
    if (authKind === 'header' && !validHeaderName(body.authHeaderName)) {
      throw authInvalid('authHeaderName', 'A header credential needs a valid authHeaderName');
    }
    if (authKind === 'none' && body.credential) {
      throw authInvalid('authKind', 'A source without authentication takes no credential');
    }
    const publicId = uuidv7();
    try {
      const result = await this.idempotency.execute<SourceView>(request, async (tx) => {
        if (await this.sources.keyTaken(tx, body.sourceKey)) throw sourceExists();
        const now = this.now();
        const encrypted = body.credential ? this.encrypt(body.credential, publicId, 1) : null;
        const row = await this.sources.create(tx, {
          publicId,
          sourceKey: body.sourceKey,
          displayName: body.displayName,
          description: body.description ?? null,
          format: body.format,
          url: body.url,
          config: body.config as Prisma.InputJsonValue,
          authKind,
          authHeaderName: authKind === 'header' ? (body.authHeaderName ?? null) : null,
          credentialCiphertext: encrypted?.ciphertext ?? null,
          credentialKeyId: encrypted?.keyId ?? null,
          credentialVersion: encrypted ? 1 : 0,
          credentialSetAt: encrypted ? now : null,
          trust: body.trust ?? 'low',
          defaultConfidence: body.defaultConfidence ?? 50,
          defaultSeverity: body.defaultSeverity ?? 'medium',
          defaultCategory: body.defaultCategory ?? null,
          defaultTtlDays: body.defaultTtlDays ?? null,
          removalMode:
            body.removalMode ??
            defaultRemovalMode(body.format, body.config as unknown as TiSourceConfig),
          scheduleMinutes: body.scheduleMinutes ?? 360,
          enabled: false,
          rspamdExport: body.rspamdExport ?? false,
          licenceName: body.licenceName ?? null,
          licenceUrl: body.licenceUrl ?? null,
          termsNote: body.termsNote ?? null,
          createdByUserId: principal.userId,
          updatedByUserId: principal.userId,
        });
        await this.audit.record(
          this.auditEntry(principal, TI_SOURCE_AUDIT.created, row, sourceIp, {
            format: row.format,
            urlHost: url.host,
            trust: row.trust,
            enabled: false,
            authKind: row.authKind,
            hasCredential: encrypted !== null,
            scheduleMinutes: row.scheduleMinutes,
            removalMode: row.removalMode,
          }),
          tx,
        );
        return { statusCode: 201, body: sourceView(row, undefined, now) };
      });
      if (!result.replayed) {
        this.logger.log({
          message: 'threat-intelligence source created',
          source: result.body.sourceKey,
          actor: principal.userPublicId,
        });
      }
      return result;
    } catch (error) {
      if (isUniqueViolation(error)) throw sourceExists();
      throw error;
    }
  }

  /**
   * `PATCH /platform/threat-intel/sources/{publicId}` (`version` CAS, `409 ti_source_conflict`):
   * a change of `licenceName`, `licenceUrl`, `termsNote` or `url` (the feed endpoint the licence
   * check covered) clears the confirmation and disables the source in the same update; a changed
   * `authKind` clears a credential of another kind. A trust raise of an enabled source into a
   * tier that can reach the `malicious` gate re-lists its gated rows (TI14).
   */
  async update(
    principal: UserPrincipal,
    publicId: string,
    body: UpdateSourceBody,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.update,
      idempotencyKey,
      publicId,
      body,
    );
    if (body.url !== undefined) {
      const url = checkFeedUrl(body.url, this.allowHttp);
      if (!url.ok) throw urlInvalid(url.reason);
    }
    return this.idempotency.execute<SourceView>(
      request,
      async (tx) => {
        const row = await this.lockLive(tx, publicId);
        if (row.version !== body.version) throw sourceConflict(row.version);
        const now = this.now();
        if (body.config !== undefined) {
          const issues = configIssues(row.format, body.config);
          if (issues) throw configInvalid(issues);
        }
        const data: Prisma.ThreatIntelSourceUncheckedUpdateInput = {};
        const changed: string[] = [];
        const set = <K extends keyof UpdateSourceBody>(key: K, current: unknown): void => {
          const value = body[key];
          if (value === undefined) return;
          if (JSON.stringify(value) === JSON.stringify(current)) return;
          (data as Record<string, unknown>)[key] = value;
          changed.push(key);
        };
        set('displayName', row.displayName);
        set('description', row.description);
        set('url', row.url);
        set('config', row.config);
        set('trust', row.trust);
        set('defaultConfidence', row.defaultConfidence);
        set('defaultSeverity', row.defaultSeverity);
        set('defaultCategory', row.defaultCategory);
        set('defaultTtlDays', row.defaultTtlDays);
        set('removalMode', row.removalMode);
        set('scheduleMinutes', row.scheduleMinutes);
        set('rspamdExport', row.rspamdExport);
        for (const field of LICENCE_FIELDS) set(field, row[field]);

        // Authentication: a kind change clears a stored credential; header needs a valid name.
        const authKind = body.authKind ?? row.authKind;
        const headerName =
          authKind === 'header'
            ? body.authHeaderName !== undefined
              ? body.authHeaderName
              : row.authHeaderName
            : null;
        if (authKind === 'header' && !validHeaderName(headerName)) {
          throw authInvalid('authHeaderName', 'A header credential needs a valid authHeaderName');
        }
        if (authKind !== row.authKind) {
          data.authKind = authKind;
          changed.push('authKind');
        }
        if (headerName !== row.authHeaderName) {
          data.authHeaderName = headerName;
          changed.push('authHeaderName');
        }
        const credentialCleared = authKind !== row.authKind && row.credentialSetAt !== null;
        if (credentialCleared) {
          data.credentialCiphertext = null;
          data.credentialKeyId = null;
          data.credentialSetAt = null;
        }

        if (changed.length === 0) {
          return { statusCode: 200, body: sourceView(row, undefined, now) };
        }
        const licenceRevoked = LICENCE_BOUND_FIELDS.some((f) => changed.includes(f));
        const disables = licenceRevoked && row.enabled;
        if (licenceRevoked) {
          data.licenceConfirmedAt = null;
          data.licenceConfirmedByUserId = null;
          data.licenceTermsSha256 = null;
          data.enabled = false;
        }
        data.updatedByUserId = principal.userId;
        const updated = await this.sources.update(tx, row.id, data);
        const trustChanged = changed.includes('trust');
        // Disabling, or a trust change of a source whose rows match, changes lookups at once.
        if (disables || (trustChanged && row.enabled)) await this.generations.bumpPlatform(tx);
        // TI14: rows of an enabled source whose trust now allows `malicious` were gated lower until
        // now — re-list them so the API-mode clawback sweep checks them again.
        const relisted =
          updated.enabled &&
          trustChanged &&
          !trustCanBeMalicious(row.trust) &&
          trustCanBeMalicious(updated.trust)
            ? await this.sources.relistGatedRows(tx, row.id, now, this.maliciousMinConfidence)
            : null;
        await this.audit.record(
          this.auditEntry(principal, TI_SOURCE_AUDIT.updated, row, sourceIp, {
            changed,
            ...(trustChanged && { trustChanged: { from: row.trust, to: updated.trust } }),
            ...(relisted && { relisted }),
            licenceRevoked,
            disabled: disables,
            credentialCleared,
            version: updated.version,
          }),
          tx,
        );
        return { statusCode: 200, body: sourceView(updated, undefined, now) };
      },
      { timeoutMs: RELIST_TX_TIMEOUT_MS },
    );
  }

  /**
   * `PUT /platform/threat-intel/sources/{publicId}/credential`: validates and encrypts the
   * credential under the incremented `credential_version`; the kind becomes the source's
   * `authKind`. Nothing of it is returned, logged, audited or stored in clear.
   */
  async setCredential(
    principal: UserPrincipal,
    publicId: string,
    body: SetCredentialBody,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.setCredential,
      idempotencyKey,
      publicId,
      { ...body, credential: this.keyed(body.credential) },
    );
    return this.idempotency.execute<SourceView>(request, async (tx) => {
      const row = await this.lockLive(tx, publicId);
      const kind = body.credential.kind;
      const headerName = kind === 'header' ? (body.authHeaderName ?? row.authHeaderName) : null;
      if (kind === 'header' && !validHeaderName(headerName)) {
        throw authInvalid('authHeaderName', 'A header credential needs a valid authHeaderName');
      }
      const credentialVersion = row.credentialVersion + 1;
      const encrypted = this.encrypt(body.credential, row.publicId, credentialVersion);
      const now = this.now();
      const updated = await this.sources.update(tx, row.id, {
        authKind: kind,
        authHeaderName: headerName,
        credentialCiphertext: encrypted.ciphertext,
        credentialKeyId: encrypted.keyId,
        credentialVersion,
        credentialSetAt: now,
        updatedByUserId: principal.userId,
      });
      await this.audit.record(
        this.auditEntry(principal, TI_SOURCE_AUDIT.credentialSet, row, sourceIp, {
          authKind: kind,
          credentialVersion,
          replaced: row.credentialSetAt !== null,
        }),
        tx,
      );
      return { statusCode: 200, body: sourceView(updated, undefined, now) };
    });
  }

  /** `DELETE /platform/threat-intel/sources/{publicId}/credential` (`204`; idempotent). */
  async clearCredential(
    principal: UserPrincipal,
    publicId: string,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<null>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.clearCredential,
      idempotencyKey,
      publicId,
      null,
    );
    return this.idempotency.execute<null>(request, async (tx) => {
      const row = await this.sources.lockByPublicId(tx, publicId);
      if (!row) throw sourceNotFound();
      if (row.credentialSetAt !== null) {
        await this.sources.update(tx, row.id, {
          credentialCiphertext: null,
          credentialKeyId: null,
          credentialSetAt: null,
          updatedByUserId: principal.userId,
        });
        await this.audit.record(
          this.auditEntry(principal, TI_SOURCE_AUDIT.credentialCleared, row, sourceIp, {
            authKind: row.authKind,
          }),
          tx,
        );
      }
      return { statusCode: 204, body: null };
    });
  }

  /**
   * `POST …/licence-confirmation`: records user, time and the terms hash; `termsSha256` must be
   * the hash of the current fields (`409 ti_source_licence_changed`); a source without a licence
   * name or terms note cannot be confirmed (`422 ti_source_licence_missing`).
   */
  async confirmLicence(
    principal: UserPrincipal,
    publicId: string,
    body: LicenceConfirmationBody,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.confirmLicence,
      idempotencyKey,
      publicId,
      body,
    );
    return this.idempotency.execute<SourceView>(request, async (tx) => {
      const row = await this.lockLive(tx, publicId);
      if (row.licenceName === null && row.termsNote === null) throw licenceMissing();
      const current = licenceTermsSha256(row);
      if (body.termsSha256 !== current) throw licenceChanged();
      const now = this.now();
      const updated = await this.sources.update(tx, row.id, {
        licenceConfirmedAt: now,
        licenceConfirmedByUserId: principal.userId,
        licenceTermsSha256: current,
        updatedByUserId: principal.userId,
      });
      await this.audit.record(
        this.auditEntry(principal, TI_SOURCE_AUDIT.licenceConfirmed, row, sourceIp, {
          termsSha256: current,
        }),
        tx,
      );
      return { statusCode: 200, body: sourceView(updated, undefined, now) };
    });
  }

  /**
   * `POST …/enable`: needs a current licence confirmation (`409 ti_source_licence_unconfirmed`),
   * a valid config (`422 ti_source_config_invalid`) and, when the source authenticates, a
   * credential (`422 ti_source_credential_missing`); the first sync is due now. Platform
   * generation bumped (rows already synced match again). A source whose trust can reach the
   * `malicious` gate re-lists its gated rows (TI14): rows the sweep passed as ineligible while the
   * source was disabled are checked again.
   */
  async enable(
    principal: UserPrincipal,
    publicId: string,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.enable,
      idempotencyKey,
      publicId,
      null,
    );
    return this.idempotency.execute<SourceView>(
      request,
      async (tx) => {
        const row = await this.lockLive(tx, publicId);
        const now = this.now();
        if (row.enabled) return { statusCode: 200, body: sourceView(row, undefined, now) };
        const current = licenceTermsSha256(row);
        if (row.licenceConfirmedAt === null || row.licenceTermsSha256 !== current) {
          throw licenceUnconfirmed();
        }
        const issues = configIssues(row.format, row.config);
        if (issues) throw configInvalid(issues);
        if (row.authKind !== 'none' && row.credentialSetAt === null) throw credentialMissing();
        const updated = await this.sources.update(tx, row.id, {
          enabled: true,
          nextRunAt: now,
          updatedByUserId: principal.userId,
        });
        await this.generations.bumpPlatform(tx);
        const relisted = trustCanBeMalicious(row.trust)
          ? await this.sources.relistGatedRows(tx, row.id, now, this.maliciousMinConfidence)
          : null;
        await this.audit.record(
          this.auditEntry(principal, TI_SOURCE_AUDIT.enabled, row, sourceIp, {
            trust: row.trust,
            ...(relisted && { relisted }),
          }),
          tx,
        );
        return { statusCode: 200, body: sourceView(updated, undefined, now) };
      },
      { timeoutMs: RELIST_TX_TIMEOUT_MS },
    );
  }

  /** `POST …/disable`: its rows stop matching at once (platform generation bumped). */
  async disable(
    principal: UserPrincipal,
    publicId: string,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.disable,
      idempotencyKey,
      publicId,
      null,
    );
    return this.idempotency.execute<SourceView>(request, async (tx) => {
      const row = await this.sources.lockByPublicId(tx, publicId);
      if (!row) throw sourceNotFound();
      const now = this.now();
      if (!row.enabled) return { statusCode: 200, body: sourceView(row, undefined, now) };
      const updated = await this.sources.update(tx, row.id, {
        enabled: false,
        updatedByUserId: principal.userId,
      });
      await this.generations.bumpPlatform(tx);
      await this.audit.record(
        this.auditEntry(principal, TI_SOURCE_AUDIT.disabled, row, sourceIp),
        tx,
      );
      return { statusCode: 200, body: sourceView(updated, undefined, now) };
    });
  }

  /**
   * `POST …/sync` (`202`): sets `sync_requested_at` (the intel-worker's scheduler starts a
   * `manual` run within its tick); `409 ti_source_disabled`. Not a configuration change: the
   * `version` stays.
   */
  async requestSync(
    principal: UserPrincipal,
    publicId: string,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.requestSync,
      idempotencyKey,
      publicId,
      null,
    );
    return this.idempotency.execute<SourceView>(request, async (tx) => {
      const row = await this.lockLive(tx, publicId);
      if (!row.enabled) throw sourceDisabled();
      const now = this.now();
      const updated = await this.sources.setSyncRequested(tx, row.id, now);
      await this.audit.record(
        this.auditEntry(principal, TI_SOURCE_AUDIT.syncRequested, row, sourceIp),
        tx,
      );
      return { statusCode: 202, body: sourceView(updated, undefined, now) };
    });
  }

  /**
   * `DELETE /platform/threat-intel/sources/{publicId}` (`202`): only a disabled source (`409
   * ti_source_enabled`); `status = deleting` — the intel-worker purges its indicators and hashes
   * in batches, then the source and its runs.
   */
  async remove(
    principal: UserPrincipal,
    publicId: string,
    idempotencyKey: unknown,
    sourceIp: string | null,
  ): Promise<IdempotentResult<SourceView>> {
    assertPlatformUser(principal);
    const request = this.request(
      principal,
      TI_SOURCE_OPERATIONS.remove,
      idempotencyKey,
      publicId,
      null,
    );
    return this.idempotency.execute<SourceView>(request, async (tx) => {
      const row = await this.sources.lockByPublicId(tx, publicId);
      if (!row) throw sourceNotFound();
      const now = this.now();
      if (row.status === 'deleting') {
        return { statusCode: 202, body: sourceView(row, undefined, now) };
      }
      if (row.enabled) throw sourceEnabled();
      const updated = await this.sources.update(tx, row.id, {
        status: 'deleting',
        updatedByUserId: principal.userId,
      });
      await this.audit.record(
        this.auditEntry(principal, TI_SOURCE_AUDIT.deletionRequested, row, sourceIp, {
          activeIndicatorCount: row.activeIndicatorCount,
        }),
        tx,
      );
      return { statusCode: 202, body: sourceView(updated, undefined, now) };
    });
  }

  /** `GET /platform/threat-intel/sources/{publicId}/sync-runs` (replica, v1, newest first). */
  async listRuns(
    principal: UserPrincipal,
    publicId: string,
    query: SyncRunListQuery,
  ): Promise<SyncRunPage> {
    assertPlatformUser(principal);
    const source = await this.sources.byPublicId(publicId);
    if (!source) throw sourceNotFound();
    const binding = listBinding({
      resource: TI_SYNC_RUNS_CURSOR_RESOURCE,
      principal,
      // The source is part of what the cursor is bound to.
      filters: { ...query.filters, source: { values: [source.publicId] } },
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 1);
    const fetched = await this.sources.runs({
      sourceId: source.id,
      take: query.limit + 1,
      ...(decoded && { beforeId: decimalKey(decoded.keys[0]) }),
      ...(query.filters.status?.values && { statuses: query.filters.status.values }),
    });
    const decision = decideKeysetPage({ fetched, limit: query.limit, keyOf: (r) => r.id });
    return {
      data: fetched.slice(0, decision.rows).map(syncRunView),
      nextCursor:
        decision.next === null
          ? null
          : encodeListCursor(this.codec, binding, [decision.next.toString()]),
    };
  }

  /** `GET /platform/threat-intel/sync-runs/{id}` (replica). */
  async getRun(principal: UserPrincipal, id: bigint): Promise<SyncRunView> {
    assertPlatformUser(principal);
    const run = await this.sources.run(id);
    if (!run) throw syncRunNotFound();
    return syncRunView(run);
  }
}
