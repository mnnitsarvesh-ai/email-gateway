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
  ApiBrandDomainFreemail,
  ApiInconsistentRead,
  ApiProtectedBrandConflict,
  ApiProtectedBrandNotFound,
  BEC_APPLY_NOTE,
  BEC_EXAMPLES,
  BEC_MANAGE,
  BEC_READ,
  becIdPipe,
} from '../api-docs';
import {
  type BecDeleteQuery,
  BecDeleteQuerySchema,
  type BecProfileListQuery,
  BecProfileListQuerySchema,
  type BecProtectedBrandCreate,
  BecProtectedBrandCreateSchema,
  type BecProtectedBrandPage,
  BecProtectedBrandPageSchema,
  type BecProtectedBrandUpdate,
  BecProtectedBrandUpdateSchema,
  type BecProtectedBrandView,
  BecProtectedBrandViewSchema,
} from '../dto/bec.schemas';
import { BecProtectedBrandsService } from '../services/bec-protected-brands.service';
import { BecController } from './bec-common';

const URL_NOTE =
  'Brands with official domains are also lookalike targets of the url engine (per-organization ' +
  'in-process cache with the active-domain TTL); click-time recheck and landing-page title ' +
  'matching use the platform brands only.';

/**
 * Protected brands of the caller's organization (step ATP-7 G1, ADR-0118). Translation only; the
 * logic is in BecProtectedBrandsService.
 */
@BecController()
@Controller({ path: 'bec/protected-brands', version: '1' })
export class BecProtectedBrandsController {
  constructor(private readonly brands: BecProtectedBrandsService) {}

  @Get()
  @CursorList('v0')
  @RequirePermissions(BEC_READ)
  @ApiOperation({
    summary: 'List the protected brands',
    description:
      'Newest first, cursor-paginated, optionally only enabled or disabled brands. Each brand ' +
      'carries its `policyKey` for the policy field `brand.targets`. From the read replica.',
  })
  @ApiQueryFrom(BecProfileListQuerySchema)
  @ApiOkResponse({ schema: zodToOpenApi(BecProtectedBrandPageSchema) })
  @ApiErrors(400, 401, 403)
  list(
    @CurrentScope() scope: TenantScope,
    @Query(new ZodValidationPipe(BecProfileListQuerySchema)) query: BecProfileListQuery,
  ): Promise<BecProtectedBrandPage> {
    return this.brands.list(scope, query);
  }

  @Get(':id')
  @RequirePermissions(BEC_READ)
  @ApiOperation({
    summary: 'Get a protected brand',
    description: 'Another organization’s id is a 404. From the read replica.',
  })
  @ApiBecId('Protected brand public id')
  @ApiOkResponse({
    schema: { ...zodToOpenApi(BecProtectedBrandViewSchema), example: BEC_EXAMPLES.protectedBrand },
  })
  @ApiErrors(400, 401, 403)
  @ApiProtectedBrandNotFound()
  get(
    @CurrentScope() scope: TenantScope,
    @Param('id', becIdPipe) id: string,
  ): Promise<BecProtectedBrandView> {
    return this.brands.get(scope, id);
  }

  @Post()
  @RequirePermissions(BEC_MANAGE)
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Add a protected brand',
    description:
      'A brand name with up to 10 aliases (every name keeps ≥ 1 word after normalization; a ' +
      'one-word name needs ≥ 4 characters, else 400) and 0–20 official registrable domains ' +
      '(public suffixes refused with 400, free-mail domains with `422 brand_domain_freemail`). ' +
      'A display name containing the brand name or an alias from a domain that is neither an ' +
      'official brand domain nor a tenant domain fires `bec.display_name.brand_impersonation`. ' +
      'Unique per normalized name (`409 protected_brand_exists`); at most ' +
      'BEC_MAX_PROTECTED_BRANDS (`409 bec_limit_reached`). Audited as ' +
      `\`bec_protected_brand.created\`. ${URL_NOTE} ${BEC_APPLY_NOTE}`,
  })
  @ApiBody({ schema: zodToOpenApi(BecProtectedBrandCreateSchema, { io: 'input' }) })
  @ApiCreatedResponse({ schema: zodToOpenApi(BecProtectedBrandViewSchema) })
  @ApiErrors(400, 401, 403)
  @ApiProtectedBrandConflict()
  @ApiBrandDomainFreemail()
  @ApiInconsistentRead()
  create(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Body(new ZodValidationPipe(BecProtectedBrandCreateSchema)) body: BecProtectedBrandCreate,
    @Client() client: ClientContext,
  ): Promise<BecProtectedBrandView> {
    return this.brands.create(principal, scope, body, client);
  }

  @Patch(':id')
  @RequirePermissions(BEC_MANAGE)
  @ApiOperation({
    summary: 'Update a protected brand',
    description:
      'Fields given replace the stored ones; `version` must be the current version (`409 ' +
      'version_conflict`). Audited as `bec_protected_brand.updated` with the brand before and ' +
      `after. ${BEC_APPLY_NOTE}`,
  })
  @ApiBecId('Protected brand public id')
  @ApiBody({ schema: zodToOpenApi(BecProtectedBrandUpdateSchema, { io: 'input' }) })
  @ApiOkResponse({ schema: zodToOpenApi(BecProtectedBrandViewSchema) })
  @ApiErrors(400, 401, 403)
  @ApiProtectedBrandNotFound()
  @ApiProtectedBrandConflict()
  @ApiBrandDomainFreemail()
  @ApiInconsistentRead()
  update(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('id', becIdPipe) id: string,
    @Body(new ZodValidationPipe(BecProtectedBrandUpdateSchema)) body: BecProtectedBrandUpdate,
    @Client() client: ClientContext,
  ): Promise<BecProtectedBrandView> {
    return this.brands.update(principal, scope, id, body, client);
  }

  @Delete(':id')
  @RequirePermissions(BEC_MANAGE)
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Remove a protected brand',
    description:
      'Optionally only at `?version=`. Audited as `bec_protected_brand.deleted` with the brand ' +
      `as it was. Stored scan evidence keeps the brand id. ${BEC_APPLY_NOTE}`,
  })
  @ApiBecId('Protected brand public id')
  @ApiQueryFrom(BecDeleteQuerySchema)
  @ApiNoContentResponse({ description: 'Removed' })
  @ApiErrors(400, 401, 403)
  @ApiProtectedBrandNotFound()
  @ApiProtectedBrandConflict()
  @ApiInconsistentRead()
  async remove(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('id', becIdPipe) id: string,
    @Query(new ZodValidationPipe(BecDeleteQuerySchema)) query: BecDeleteQuery,
    @Client() client: ClientContext,
  ): Promise<void> {
    await this.brands.remove(principal, scope, id, query.version, client);
  }
}
