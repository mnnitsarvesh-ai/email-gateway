import { Inject, Injectable, Logger } from '@nestjs/common';
import { uuidv7 } from '@email-gateway/common';
import { API_CONFIG } from '../../../api-config.token';
import { AuditService } from '../../../audit/audit.service';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { pageWindow, toPage } from '../../../http/pagination';
import type { ClientContext } from '../../auth/services/session.service';
import { isUniqueViolation } from '../../domains/repositories/domains.repository';
import {
  becExists,
  becLimitReached,
  becNotFound,
  becVersionConflict,
  recipientNotTenant,
  trustedDomainFreemail,
} from '../bec.errors';
import {
  checkRelationshipExpiry,
  normalizeRelationshipRecipient,
  normalizeTrustedValue,
} from '../domain/bec-inputs';
import type {
  BecTrustedRelationshipCreate,
  BecTrustedRelationshipListQuery,
  BecTrustedRelationshipPage,
  BecTrustedRelationshipUpdate,
  BecTrustedRelationshipView,
} from '../dto/bec.schemas';
import {
  BecBrandsRepository,
  type TrustedRelationshipRow,
} from '../repositories/bec-brands.repository';
import { BEC_AUDIT, BEC_RESOURCE, BecWriter, userIdOf } from './bec-writer';

export function trustedRelationshipView(
  row: TrustedRelationshipRow,
  now: Date,
): BecTrustedRelationshipView {
  return {
    id: row.publicId,
    senderKind: row.senderKind,
    senderValue: row.senderValue,
    recipientAddress: row.recipientAddress,
    reason: row.reason,
    expiresAt: row.expiresAt.toISOString(),
    expired: row.expiresAt.getTime() <= now.getTime(),
    version: row.version,
    createdByUserId: row.createdBy?.publicId ?? null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

const image = (row: TrustedRelationshipRow) => ({
  senderKind: row.senderKind,
  senderValue: row.senderValue,
  recipientAddress: row.recipientAddress,
  reason: row.reason,
  expiresAt: row.expiresAt.toISOString(),
  version: row.version,
});

/**
 * Trusted relationships of the caller's organization (step ATP-7 G2, ADR-0118): an external
 * sender (exact address or registrable domain; free-mail domains refused with
 * `422 trusted_domain_freemail`) and one internal recipient address on an active domain of the
 * organization (`422 recipient_not_tenant`), a reason and a required expiry (future, ≤ 365
 * days). Unique per (sender kind, sender value, recipient) (`409 trusted_relationship_exists`);
 * at most `BEC_MAX_TRUSTED_RELATIONSHIPS` per organization. The BEC engine applies one (T3) only
 * when every envelope recipient is covered and the message authenticates as From.
 */
@Injectable()
export class BecTrustedRelationshipsService {
  private readonly logger = new Logger(BecTrustedRelationshipsService.name);

  constructor(
    @Inject(API_CONFIG) private readonly limits: { BEC_MAX_TRUSTED_RELATIONSHIPS: number },
    private readonly repository: BecBrandsRepository,
    private readonly writer: BecWriter,
    private readonly audit: AuditService,
  ) {}

  async list(
    scope: TenantScope,
    query: BecTrustedRelationshipListQuery,
  ): Promise<BecTrustedRelationshipPage> {
    const now = new Date();
    const rows = await this.repository.listRelationships(scope, {
      ...pageWindow(query),
      ...(query.senderKind !== undefined && { senderKind: query.senderKind }),
    });
    return toPage(rows, query.limit, (row) => trustedRelationshipView(row, now));
  }

  async get(scope: TenantScope, id: string): Promise<BecTrustedRelationshipView> {
    const row = await this.repository.findRelationship(scope, id);
    if (!row) throw becNotFound('trusted_relationship');
    return trustedRelationshipView(row, new Date());
  }

  async create(
    principal: Principal,
    scope: TenantScope,
    body: BecTrustedRelationshipCreate,
    client: ClientContext,
  ): Promise<BecTrustedRelationshipView> {
    const now = new Date();
    const { value, freemail } = normalizeTrustedValue(
      body.senderKind,
      body.senderValue,
      'senderValue',
    );
    if (freemail) throw trustedDomainFreemail();
    const recipient = normalizeRelationshipRecipient(body.recipientAddress);
    const expiresAt = checkRelationshipExpiry(body.expiresAt, now);
    const key = {
      senderKind: body.senderKind,
      senderValue: value,
      recipientAddress: recipient.address,
    };
    try {
      const view = await this.writer.run(async (tx) => {
        await this.repository.lockOrganization(tx, scope);
        if (!(await this.repository.isActiveTenantDomain(tx, scope, recipient.domain))) {
          throw recipientNotTenant();
        }
        const existing = await this.repository.findRelationshipByKey(tx, scope, key);
        if (existing) throw becExists('trusted_relationship', existing.publicId);
        const count = await this.repository.countRelationships(tx, scope);
        if (count >= this.limits.BEC_MAX_TRUSTED_RELATIONSHIPS) {
          throw becLimitReached('trusted_relationships', this.limits.BEC_MAX_TRUSTED_RELATIONSHIPS);
        }
        const row = await this.repository.createRelationship(
          tx,
          scope,
          uuidv7(),
          { ...key, reason: body.reason, expiresAt },
          userIdOf(principal),
        );
        await this.record(
          principal,
          scope,
          client,
          BEC_AUDIT.relationshipCreated,
          row.publicId,
          { after: image(row) },
          tx,
        );
        return trustedRelationshipView(row, now);
      });
      this.logChange('created', scope, view.id, view.senderKind);
      return view;
    } catch (error) {
      if (isUniqueViolation(error)) throw becExists('trusted_relationship', null);
      throw error;
    }
  }

  async update(
    principal: Principal,
    scope: TenantScope,
    id: string,
    body: BecTrustedRelationshipUpdate,
    client: ClientContext,
  ): Promise<BecTrustedRelationshipView> {
    const now = new Date();
    const expiresAt =
      body.expiresAt === undefined ? undefined : checkRelationshipExpiry(body.expiresAt, now);
    const view = await this.writer.run(async (tx) => {
      const current = await this.repository.findRelationshipForUpdate(tx, scope, id);
      if (!current) throw becNotFound('trusted_relationship');
      if (current.version !== body.version) throw becVersionConflict(current.version);
      const updated = await this.repository.updateRelationship(
        tx,
        scope,
        current.id,
        body.version,
        { reason: body.reason ?? current.reason, expiresAt: expiresAt ?? current.expiresAt },
      );
      if (!updated) throw becVersionConflict(current.version);
      const row = await this.repository.relationshipById(tx, scope, current.id);
      await this.record(
        principal,
        scope,
        client,
        BEC_AUDIT.relationshipUpdated,
        row.publicId,
        { before: image(current), after: image(row) },
        tx,
      );
      return trustedRelationshipView(row, now);
    });
    this.logChange('updated', scope, view.id, view.senderKind);
    return view;
  }

  async remove(
    principal: Principal,
    scope: TenantScope,
    id: string,
    version: number | undefined,
    client: ClientContext,
  ): Promise<void> {
    const kind = await this.writer.run(async (tx) => {
      const current = await this.repository.findRelationshipForUpdate(tx, scope, id);
      if (!current) throw becNotFound('trusted_relationship');
      if (version !== undefined && current.version !== version) {
        throw becVersionConflict(current.version);
      }
      await this.repository.deleteRelationship(tx, scope, current.id);
      await this.record(
        principal,
        scope,
        client,
        BEC_AUDIT.relationshipDeleted,
        current.publicId,
        { before: image(current) },
        tx,
      );
      return current.senderKind;
    });
    this.logChange('deleted', scope, id, kind);
  }

  private record(
    principal: Principal,
    scope: TenantScope,
    client: ClientContext,
    action: string,
    resourceId: string,
    metadata: Record<string, unknown>,
    tx: Parameters<AuditService['record']>[1],
  ): Promise<void> {
    return this.audit.record(
      {
        organizationId: scope.organizationId,
        actor: this.audit.actorFrom(principal),
        action,
        resourceType: BEC_RESOURCE.relationship,
        resourceId,
        sourceIp: client.ip,
        metadata,
      },
      tx,
    );
  }

  /** Ids and kinds only: addresses and domains are never logged. */
  private logChange(change: string, scope: TenantScope, id: string, kind: string): void {
    this.logger.log({
      message: `bec trusted relationship ${change}`,
      organizationId: scope.organizationId.toString(),
      id,
      kind,
    });
  }
}
