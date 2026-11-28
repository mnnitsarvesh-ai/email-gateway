import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  HttpStatus,
  Param,
  Patch,
  Post,
  Query,
  Res,
  UseFilters,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiBody,
  ApiNoContentResponse,
  ApiOperation,
  ApiParam,
  ApiResponse,
  ApiSecurity,
  ApiTags,
} from '@nestjs/swagger';
import type { Response } from 'express';
import {
  CurrentPrincipal,
  CurrentScope,
  CursorList,
  RequireMfa,
  RequirePermissions,
  UserOnly,
} from '../../../auth-contracts/decorators';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { ApiCodedError, CodedExceptionFilter } from '../../../http/coded-exception';
import {
  IDEMPOTENCY_KEY_HEADER,
  IDEMPOTENCY_REPLAYED_HEADER,
} from '../../../http/idempotency/idempotency-key';
import type { IdempotentResult } from '../../../http/idempotency/idempotency.service';
import { ACCESS_TOKEN_SCHEME, API_KEY_SCHEME } from '../../../http/openapi';
import { RateLimit } from '../../../rate-limit/rate-limit.decorator';
import { zodToOpenApi } from '../../../validation/zod-openapi';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { Client } from '../../auth/client-context.decorator';
import type { ClientContext } from '../../auth/services/session.service';
import { ApiListErrors, ApiListQuery, TransactionalIdempotency } from '../../messages/api-docs';
import { ApiOkExample } from '../../reports/api-docs';
import { TENANT_INDICATOR_ERRORS as C } from './threat-intel-indicators.errors';
import {
  BULK_BODY_EXAMPLE,
  BULK_RESULT_EXAMPLE,
  CREATE_TENANT_INDICATOR_EXAMPLE,
  TENANT_INDICATOR_EXAMPLE,
  TENANT_INDICATOR_LIST_PARAMETERS,
  TENANT_SUMMARY_EXAMPLE,
  UPDATE_TENANT_INDICATOR_EXAMPLE,
} from './threat-intel-indicators.examples';
import {
  BulkResultSchema,
  type BulkResult,
  type BulkTenantIndicatorsBody,
  BulkTenantIndicatorsBodySchema,
  type CreateTenantIndicatorBody,
  CreateTenantIndicatorBodySchema,
  TenantIndicatorIdSchema,
  type TenantIndicatorListQuery,
  TenantIndicatorListQuerySchema,
  type TenantIndicatorPage,
  TenantIndicatorPageSchema,
  type TenantIndicatorView,
  TenantIndicatorViewSchema,
  type TenantSummary,
  TenantSummarySchema,
  type UpdateTenantIndicatorBody,
  UpdateTenantIndicatorBodySchema,
} from './threat-intel-indicators.schemas';
import {
  TENANT_INDICATOR_OPERATIONS as OP,
  ThreatIntelIndicatorsService,
} from './threat-intel-indicators.service';

export const THREAT_INTEL_READ = 'threat_intel:read';
export const THREAT_INTEL_MANAGE = 'threat_intel:manage';

const idPipe = new ZodValidationPipe(TenantIndicatorIdSchema);

const WRITE_RULE =
  ' `threat_intel:manage`, MFA, users only (API keys `403`), 30 writes per caller per minute. ' +
  'Requires the Idempotency-Key header (transactional: the change, its audit row and the stored ' +
  'response commit together; a repeat returns the stored response with ' +
  '`Idempotency-Replayed: true`). Your cache generation is bumped in the same transaction, so ' +
  'the change applies to your next scan and click within about a second.';

function reply<T>(res: Response, result: IdempotentResult<T>): T {
  if (result.replayed) res.setHeader(IDEMPOTENCY_REPLAYED_HEADER, 'true');
  return result.body;
}

const ApiTenantIndicatorNotFound = (): MethodDecorator =>
  ApiCodedError(
    404,
    'No indicator of your organization with that id (another organization’s and platform ids ' +
      'answer the same)',
    [C.notFound],
  );

/**
 * The organization's own threat indicators (step ATP-1 TI4, §6.2): reads `threat_intel:read`
 * (users and API keys), writes `threat_intel:manage` with MFA (users only). The organization
 * always comes from the authenticated scope. Translation only; the logic is in
 * ThreatIntelIndicatorsService.
 */
@ApiTags('threat-intelligence')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@ApiSecurity(API_KEY_SCHEME)
@UseFilters(CodedExceptionFilter)
@Controller({ path: 'threat-intelligence', version: '1' })
export class ThreatIntelIndicatorsController {
  constructor(private readonly indicators: ThreatIntelIndicatorsService) {}

  @Get('indicators')
  @CursorList('v1')
  @RequirePermissions(THREAT_INTEL_READ)
  @ApiOperation({
    summary: 'List your organization’s threat indicators',
    description:
      'Your own URLs, domains, IPs and networks (never platform rows), newest first (signed v1 ' +
      'cursor; filters `type`, `status`, `expired`, `value` with one `type`, normalized like a ' +
      'new indicator). From the read replica.',
  })
  @ApiListQuery(TenantIndicatorListQuerySchema, TENANT_INDICATOR_LIST_PARAMETERS)
  @ApiOkExample(TenantIndicatorPageSchema, { data: [TENANT_INDICATOR_EXAMPLE], nextCursor: null })
  @ApiListErrors()
  list(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Query(new ZodValidationPipe(TenantIndicatorListQuerySchema)) query: TenantIndicatorListQuery,
  ): Promise<TenantIndicatorPage> {
    return this.indicators.list(principal, scope, query);
  }

  @Get('indicators/:id')
  @RequirePermissions(THREAT_INTEL_READ)
  @ApiOperation({
    summary: 'Get one of your organization’s threat indicators',
    description:
      'Your own indicator with its sightings in your mail. Another organization’s id or a ' +
      'platform indicator id is a `404`. From the read replica.',
  })
  @ApiParam({ name: 'id', description: 'Indicator id (decimal, from the list)' })
  @ApiOkExample(TenantIndicatorViewSchema, TENANT_INDICATOR_EXAMPLE)
  @ApiTenantIndicatorNotFound()
  get(
    @CurrentScope() scope: TenantScope,
    @Param('id', idPipe) id: string,
  ): Promise<TenantIndicatorView> {
    return this.indicators.get(scope, BigInt(id));
  }

  @Get('summary')
  @RequirePermissions(THREAT_INTEL_READ)
  @ApiOperation({
    summary: 'Threat intelligence summary of your organization',
    description:
      'Your indicator counts by type and status, expired rows and your limit; the freshness of ' +
      'the platform intelligence (number of enabled feed sources, latest successful sync) ' +
      'without source names.',
  })
  @ApiOkExample(TenantSummarySchema, TENANT_SUMMARY_EXAMPLE)
  summary(@CurrentScope() scope: TenantScope): Promise<TenantSummary> {
    return this.indicators.summary(scope);
  }

  @Post('indicators')
  @UserOnly()
  @RequirePermissions(THREAT_INTEL_MANAGE)
  @RequireMfa()
  @TransactionalIdempotency(OP.add)
  @RateLimit({ bucket: 'threat-intel-tenant', limit: 30, windowSeconds: 60, by: 'principal' })
  @ApiOperation({
    summary: 'Add a threat indicator for your organization',
    description:
      'A URL, domain, IP or network (`cidr`) that affects only your organization’s mail and ' +
      'clicks: `high`/`critical` → `malicious` (`url.tenant_indicator_malicious`, a hard block ' +
      'like your blocked domains), `low`/`medium` → `suspicious`. Normalized like platform ' +
      'indicators; public suffixes (`422 ti_value_invalid`), the platform’s protected domains ' +
      '(`422 ti_value_protected`) and types other than url/domain/ip/cidr (`422 ' +
      'ti_type_not_allowed`) are refused; `409 indicator_exists` (`id`), `409 ti_tenant_limit` ' +
      '(TI_TENANT_MAX_INDICATORS, default 10 000). Optional expiry ≤ 730 days, confidence ' +
      '(default 100), category, reason and tags. Audited `threat_indicator.tenant_added`.' +
      WRITE_RULE,
  })
  @ApiBody({
    schema: zodToOpenApi(CreateTenantIndicatorBodySchema, { io: 'input' }),
    examples: { domain: { value: CREATE_TENANT_INDICATOR_EXAMPLE } },
  })
  @ApiResponse({
    status: 201,
    description: 'Created',
    schema: { ...zodToOpenApi(TenantIndicatorViewSchema), example: TENANT_INDICATOR_EXAMPLE },
  })
  @ApiCodedError(
    409,
    '`indicator_exists` (`id`), `ti_tenant_limit` (`limit`)',
    [C.exists, C.limit],
    {
      id: { type: 'string' },
      limit: { type: 'integer' },
    },
  )
  @ApiCodedError(
    422,
    '`ti_value_invalid` (`reason`), `ti_value_protected`, `ti_type_not_allowed`',
    [C.valueInvalid, C.valueProtected, C.typeNotAllowed],
    { reason: { type: 'string' } },
  )
  async add(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Body(new ZodValidationPipe(CreateTenantIndicatorBodySchema)) body: CreateTenantIndicatorBody,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<TenantIndicatorView> {
    return reply(res, await this.indicators.add(principal, scope, body, idempotencyKey, client.ip));
  }

  @Post('indicators/bulk')
  @UserOnly()
  @RequirePermissions(THREAT_INTEL_MANAGE)
  @RequireMfa()
  @TransactionalIdempotency(OP.bulkAdd)
  @HttpCode(HttpStatus.OK)
  @RateLimit({ bucket: 'threat-intel-tenant', limit: 30, windowSeconds: 60, by: 'principal' })
  @RateLimit({ bucket: 'threat-intel-tenant-bulk', limit: 5, windowSeconds: 60, by: 'principal' })
  @ApiOperation({
    summary: 'Add many threat indicators for your organization',
    description:
      'At most TI_TENANT_BULK_MAX (default 500) entries (`422 ti_bulk_too_large`), each ' +
      'validated like a single add; the answer has one result per entry: `created`, `exists` ' +
      '(with its `id`) or `invalid:<reason>` (`invalid_value`, `unsupported_type`, ' +
      '`public_suffix`, `protected_value`, `too_long`, `duplicate`, `expired`, ' +
      '`limit_reached`). One audit row `threat_indicator.tenant_bulk_added` with the counts and ' +
      'the SHA-256 of the request. 5 bulk requests per caller per minute.' +
      WRITE_RULE,
  })
  @ApiBody({
    schema: zodToOpenApi(BulkTenantIndicatorsBodySchema, { io: 'input' }),
    examples: { paste: { value: BULK_BODY_EXAMPLE } },
  })
  @ApiOkExample(BulkResultSchema, BULK_RESULT_EXAMPLE)
  @ApiCodedError(422, '`ti_bulk_too_large` (`max`)', [C.bulkTooLarge], {
    max: { type: 'integer' },
  })
  async bulkAdd(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Body(new ZodValidationPipe(BulkTenantIndicatorsBodySchema)) body: BulkTenantIndicatorsBody,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<BulkResult> {
    return reply(
      res,
      await this.indicators.bulkAdd(principal, scope, body, idempotencyKey, client.ip),
    );
  }

  @Patch('indicators/:id')
  @UserOnly()
  @RequirePermissions(THREAT_INTEL_MANAGE)
  @RequireMfa()
  @TransactionalIdempotency(OP.update)
  @RateLimit({ bucket: 'threat-intel-tenant', limit: 30, windowSeconds: 60, by: 'principal' })
  @ApiOperation({
    summary: 'Change one of your organization’s threat indicators',
    description:
      'Severity, confidence, category, expiry (null = none; ≤ 730 days), reason and tags. ' +
      '`version` is the version read (`409 ti_indicator_conflict` with `currentVersion`). The ' +
      'value and type cannot change (delete and add). A rise of severity or confidence, or a ' +
      'current expiry for an expired indicator, re-lists it so the API-mode clawback sweep ' +
      'checks it again. Audited ' +
      '`threat_indicator.tenant_updated` with the changed fields.' +
      WRITE_RULE,
  })
  @ApiParam({ name: 'id', description: 'Indicator id (decimal, from the list)' })
  @ApiBody({
    schema: zodToOpenApi(UpdateTenantIndicatorBodySchema, { io: 'input' }),
    examples: { severity: { value: UPDATE_TENANT_INDICATOR_EXAMPLE } },
  })
  @ApiOkExample(TenantIndicatorViewSchema, TENANT_INDICATOR_EXAMPLE)
  @ApiTenantIndicatorNotFound()
  @ApiCodedError(409, '`ti_indicator_conflict` (`currentVersion`)', [C.conflict], {
    currentVersion: { type: 'integer' },
  })
  async update(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('id', idPipe) id: string,
    @Body(new ZodValidationPipe(UpdateTenantIndicatorBodySchema)) body: UpdateTenantIndicatorBody,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<TenantIndicatorView> {
    return reply(
      res,
      await this.indicators.update(principal, scope, BigInt(id), body, idempotencyKey, client.ip),
    );
  }

  @Delete('indicators/:id')
  @UserOnly()
  @RequirePermissions(THREAT_INTEL_MANAGE)
  @RequireMfa()
  @TransactionalIdempotency(OP.remove)
  @HttpCode(HttpStatus.NO_CONTENT)
  @RateLimit({ bucket: 'threat-intel-tenant', limit: 30, windowSeconds: 60, by: 'principal' })
  @ApiOperation({
    summary: 'Delete one of your organization’s threat indicators',
    description:
      'Your next scan and click no longer match it. Audited `threat_indicator.tenant_removed` ' +
      'with the indicator as it was.' +
      WRITE_RULE,
  })
  @ApiParam({ name: 'id', description: 'Indicator id (decimal, from the list)' })
  @ApiNoContentResponse({ description: 'Deleted' })
  @ApiTenantIndicatorNotFound()
  async remove(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('id', idPipe) id: string,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<void> {
    reply(
      res,
      await this.indicators.remove(principal, scope, BigInt(id), idempotencyKey, client.ip),
    );
  }
}
