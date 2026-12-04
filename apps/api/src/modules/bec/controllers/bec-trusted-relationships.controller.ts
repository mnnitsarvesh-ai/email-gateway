import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Patch,
  Post,
  Query,
} from '@nestjs/common';
import {
  ApiBody,
  ApiCreatedResponse,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
} from '@nestjs/swagger';
import {
  CurrentPrincipal,
  CurrentScope,
  CursorList,
  RequirePermissions,
} from '../../../auth-contracts/decorators';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { zodToOpenApi } from '../../../validation/zod-openapi';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { ApiErrors } from '../../auth/api-docs';
import { Client } from '../../auth/client-context.decorator';
import type { ClientContext } from '../../auth/services/session.service';
import { ApiQueryFrom } from '../../organizations/api-docs';
import {
  ApiBecId,
  ApiInconsistentRead,
  ApiRelationshipInvalid,
  ApiTrustedRelationshipConflict,
  ApiTrustedRelationshipNotFound,
  ApiVersionOnlyConflict,
  BEC_APPLY_NOTE,
  BEC_EXAMPLES,
  BEC_MANAGE,
  BEC_READ,
  becIdPipe,
} from '../api-docs';
import {
  type BecDeleteQuery,
  BecDeleteQuerySchema,
  type BecTrustedRelationshipCreate,
  BecTrustedRelationshipCreateSchema,
  type BecTrustedRelationshipListQuery,
  BecTrustedRelationshipListQuerySchema,
  type BecTrustedRelationshipPage,
  BecTrustedRelationshipPageSchema,
  type BecTrustedRelationshipUpdate,
  BecTrustedRelationshipUpdateSchema,
  type BecTrustedRelationshipView,
  BecTrustedRelationshipViewSchema,
} from '../dto/bec.schemas';
import { BecTrustedRelationshipsService } from '../services/bec-trusted-relationships.service';
import { BecController } from './bec-common';

/**
 * Trusted relationships of the caller's organization (step ATP-7 G2, ADR-0118). Translation
 * only; the logic is in BecTrustedRelationshipsService.
 */
@BecController()
@Controller({ path: 'bec/trusted-relationships', version: '1' })
export class BecTrustedRelationshipsController {
  constructor(private readonly relationships: BecTrustedRelationshipsService) {}

  @Get()
  @CursorList('v0')
  @RequirePermissions(BEC_READ)
  @ApiOperation({
    summary: 'List the trusted relationships',
    description:
      'Newest first, cursor-paginated, optionally one `senderKind`; expired entries are listed ' +
      'with `expired: true` (no longer applied). From the read replica.',
  })
  @ApiQueryFrom(BecTrustedRelationshipListQuerySchema)
  @ApiOkResponse({ schema: zodToOpenApi(BecTrustedRelationshipPageSchema) })
  @ApiErrors(400, 401, 403)
  list(
    @CurrentScope() scope: TenantScope,
    @Query(new ZodValidationPipe(BecTrustedRelationshipListQuerySchema))
    query: BecTrustedRelationshipListQuery,
  ): Promise<BecTrustedRelationshipPage> {
    return this.relationships.list(scope, query);
  }

  @Get(':id')
  @RequirePermissions(BEC_READ)
  @ApiOperation({
    summary: 'Get a trusted relationship',
    description:
      'An expired entry is returned with `expired: true`. Another organization’s id is a 404. ' +
      'From the read replica.',
  })
  @ApiBecId('Trusted relationship public id')
  @ApiOkResponse({
    schema: {
      ...zodToOpenApi(BecTrustedRelationshipViewSchema),
      example: BEC_EXAMPLES.trustedRelationship,
    },
  })
  @ApiErrors(400, 401, 403)
  @ApiTrustedRelationshipNotFound()
  get(
    @CurrentScope() scope: TenantScope,
    @Param('id', becIdPipe) id: string,
  ): Promise<BecTrustedRelationshipView> {
    return this.relationships.get(scope, id);
  }

  @Post()
  @RequirePermissions(BEC_MANAGE)
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Add a trusted relationship',
    description:
      'An external sender (exact address, or registrable domain; free-mail domains refused ' +
      'with `422 trusted_domain_freemail`) and one internal recipient address on an active ' +
      'domain of the organization (`422 recipient_not_tenant`), a reason and a required expiry ' +
      '(future, at most 365 days ahead). A message applies the relationship only when every ' +
      'envelope recipient has one with its From sender: authenticated as From it neutralizes ' +
      'the same findings as a trusted sender (`bec.trusted_relationship`), unauthenticated it ' +
      'adds `bec.trusted_relationship_unauthenticated`. Unique per (sender, recipient) (`409 ' +
      'trusted_relationship_exists`); at most BEC_MAX_TRUSTED_RELATIONSHIPS (`409 ' +
      'bec_limit_reached`). Audited as `bec_trusted_relationship.created`. ' +
      BEC_APPLY_NOTE,
  })
  @ApiBody({ schema: zodToOpenApi(BecTrustedRelationshipCreateSchema, { io: 'input' }) })
  @ApiCreatedResponse({ schema: zodToOpenApi(BecTrustedRelationshipViewSchema) })
  @ApiErrors(400, 401, 403)
  @ApiTrustedRelationshipConflict()
  @ApiRelationshipInvalid()
  @ApiInconsistentRead()
  create(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Body(new ZodValidationPipe(BecTrustedRelationshipCreateSchema))
    body: BecTrustedRelationshipCreate,
    @Client() client: ClientContext,
  ): Promise<BecTrustedRelationshipView> {
    return this.relationships.create(principal, scope, body, client);
  }

  @Patch(':id')
  @RequirePermissions(BEC_MANAGE)
  @ApiOperation({
    summary: 'Update a trusted relationship’s reason or expiry',
    description:
      '`version` must be the current version (`409 version_conflict`). Audited as ' +
      `\`bec_trusted_relationship.updated\` with the entry before and after. ${BEC_APPLY_NOTE}`,
  })
  @ApiBecId('Trusted relationship public id')
  @ApiBody({ schema: zodToOpenApi(BecTrustedRelationshipUpdateSchema, { io: 'input' }) })
  @ApiOkResponse({ schema: zodToOpenApi(BecTrustedRelationshipViewSchema) })
  @ApiErrors(400, 401, 403)
  @ApiTrustedRelationshipNotFound()
  @ApiVersionOnlyConflict()
  @ApiInconsistentRead()
  update(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('id', becIdPipe) id: string,
    @Body(new ZodValidationPipe(BecTrustedRelationshipUpdateSchema))
    body: BecTrustedRelationshipUpdate,
    @Client() client: ClientContext,
  ): Promise<BecTrustedRelationshipView> {
    return this.relationships.update(principal, scope, id, body, client);
  }

  @Delete(':id')
  @RequirePermissions(BEC_MANAGE)
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Remove a trusted relationship',
    description:
      'Optionally only at `?version=`. Audited as `bec_trusted_relationship.deleted` with the ' +
      `entry as it was. ${BEC_APPLY_NOTE}`,
  })
  @ApiBecId('Trusted relationship public id')
  @ApiQueryFrom(BecDeleteQuerySchema)
  @ApiNoContentResponse({ description: 'Removed' })
  @ApiErrors(400, 401, 403)
  @ApiTrustedRelationshipNotFound()
  @ApiVersionOnlyConflict()
  @ApiInconsistentRead()
  async remove(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('id', becIdPipe) id: string,
    @Query(new ZodValidationPipe(BecDeleteQuerySchema)) query: BecDeleteQuery,
    @Client() client: ClientContext,
  ): Promise<void> {
    await this.relationships.remove(principal, scope, id, query.version, client);
  }
}
