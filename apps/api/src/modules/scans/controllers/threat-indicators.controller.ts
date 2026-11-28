import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Query,
  UseFilters,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiBody,
  ApiCreatedResponse,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
  ApiParam,
  ApiTags,
} from '@nestjs/swagger';
import { Idempotent } from '../../../http/idempotency/idempotency.interceptor';
import {
  CursorList,
  RequireMfa,
  RequirePermissions,
  UserOnly,
} from '../../../auth-contracts/decorators';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { CodedExceptionFilter } from '../../../http/coded-exception';
import { ACCESS_TOKEN_SCHEME } from '../../../http/openapi';
import { RateLimit } from '../../../rate-limit/rate-limit.decorator';
import { zodToOpenApi } from '../../../validation/zod-openapi';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { ApiErrors } from '../../auth/api-docs';
import { Client } from '../../auth/client-context.decorator';
import { CurrentUser } from '../../auth/current-user.decorator';
import type { ClientContext } from '../../auth/services/session.service';
import { ApiQueryFrom } from '../../organizations/api-docs';
import {
  ApiIndicatorExists,
  ApiIndicatorFeedManaged,
  ApiThreatIndicatorNotFound,
  PLATFORM_THREAT_INTEL_MANAGE,
  SUPPRESSION_BODY_EXAMPLE,
  THREAT_INDICATOR_EXAMPLE,
} from '../api-docs';
import {
  type ThreatIndicatorCreate,
  ThreatIndicatorCreateSchema,
  type ThreatIndicatorDeleteQuery,
  ThreatIndicatorDeleteQuerySchema,
  ThreatIndicatorIdSchema,
  type ThreatIndicatorListQuery,
  ThreatIndicatorListQuerySchema,
  type ThreatIndicatorPage,
  ThreatIndicatorPageSchema,
  type ThreatIndicatorView,
  ThreatIndicatorViewSchema,
  type SuppressionBody,
  SuppressionBodySchema,
} from '../dto/threat-indicators.schemas';
import { ThreatIndicatorsService } from '../services/threat-indicators.service';

const idPipe = new ZodValidationPipe(ThreatIndicatorIdSchema);

/**
 * The platform threat-indicator catalog (step 4.3 U16, step ATP-1 TI2/TI5/TI13): URLs, domains, IP
 * addresses and networks of every platform source (analysts, feeds), each with its gate result
 * (`malicious` only for authoritative or high trust at or above the malicious threshold). Analyst
 * rows are added and removed here; feed rows are suppressed. Every change bumps the platform
 * cache generation in its transaction. Platform users only (no API keys, no override tokens), MFA,
 * `platform:threat_intel_manage`, 60 calls per caller per minute. Translation only; the logic is
 * in ThreatIndicatorsService.
 */
@ApiTags('platform')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@UserOnly()
@UseFilters(CodedExceptionFilter)
@RateLimit({ bucket: 'threat-indicators', limit: 60, windowSeconds: 60, by: 'principal' })
@Controller({ path: 'platform/threat-indicators', version: '1' })
export class ThreatIndicatorsController {
  constructor(private readonly indicators: ThreatIndicatorsService) {}

  @Get()
  @CursorList('v0')
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @ApiOperation({
    summary: 'List the platform threat indicators (URLs, domains, IPs, networks)',
    description:
      'The platform rows the URL engine, the click-service, the ATO enrichment and the API-mode ' +
      'sweep consult (analysts and feed sources; tenant indicators are never listed), newest ' +
      'first, cursor-paginated, optionally one `type`, one `source` (`analyst`, ' +
      '`feed:<key>`), one `value` (normalized like a new indicator; requires `type`), one ' +
      'feed source (`sourceId`), one `status` or a `minConfidence`. Every row shows its trust, ' +
      'effective confidence and gate (step ATP-1 TI5). From the read replica: an indicator ' +
      'added a moment ago may not be listed yet. 60 calls per caller per minute (shared by the ' +
      'catalog routes).',
  })
  @ApiQueryFrom(ThreatIndicatorListQuerySchema)
  @ApiOkResponse({ schema: zodToOpenApi(ThreatIndicatorPageSchema) })
  @ApiErrors(400, 401, 403, 429)
  list(
    @CurrentUser() principal: UserPrincipal,
    @Query(new ZodValidationPipe(ThreatIndicatorListQuerySchema)) query: ThreatIndicatorListQuery,
  ): Promise<ThreatIndicatorPage> {
    return this.indicators.list(principal, query);
  }

  @Get(':id')
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @ApiOperation({
    summary: 'Get a platform threat indicator',
    description:
      'The indicator as the list shows it (URL, domain or IP address of the platform catalog); ' +
      'an expired indicator is returned with its past `expiresAt` (the lookup ignores it). An ' +
      'unknown id, an organization’s own indicator or another type is a 404. From the read ' +
      'replica: an indicator added a moment ago may not be found yet. 60 calls per caller per ' +
      'minute (shared by the catalog routes).',
  })
  @ApiParam({ name: 'id', description: 'Indicator id (decimal, from the list)' })
  @ApiOkResponse({
    schema: { ...zodToOpenApi(ThreatIndicatorViewSchema), example: THREAT_INDICATOR_EXAMPLE },
  })
  @ApiErrors(400, 401, 403, 429, 503)
  @ApiThreatIndicatorNotFound()
  get(
    @CurrentUser() principal: UserPrincipal,
    @Param('id', idPipe) id: string,
  ): Promise<ThreatIndicatorView> {
    return this.indicators.get(principal, BigInt(id));
  }

  @Post()
  @Idempotent({ operation: 'platform.threat_indicator_add', legacy: true })
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Add a platform threat indicator',
    description:
      'Adds a URL, domain, IP address or network with its severity, category, the reason, ' +
      'optional tags and an optional future `expiresAt`. The value is normalized by ' +
      '`@email-gateway/url-security`: a URL in its identity form (no userinfo, no fragment; ' +
      'matched exactly), a domain as lower-case ASCII (IDN as A-labels; matches the host and ' +
      'every subdomain; a public suffix is refused), an IP address canonical, a `cidr` as its ' +
      'network address (IPv4 /16–/31, IPv6 /32–/120 in steps of 8; a /32 or /128 is stored as ' +
      '`ip`). `source` is `analyst` (trust `authoritative`, confidence 100), the caller is ' +
      'recorded. The platform cache generation is bumped in the same transaction, so the change ' +
      'applies within about a second to the next scan and click of every organization: ' +
      '`high`/`critical` → gate `malicious` (`url.feed_malicious`), `low`/`medium` → ' +
      '`suspicious` (`url.feed_suspicious`). Audited as `threat_indicator.added`. `409 ' +
      'indicator_exists` when the normalized value is an analyst row already.',
  })
  @ApiBody({ schema: zodToOpenApi(ThreatIndicatorCreateSchema, { io: 'input' }) })
  @ApiCreatedResponse({ schema: zodToOpenApi(ThreatIndicatorViewSchema) })
  @ApiErrors(400, 401, 403, 429)
  @ApiIndicatorExists()
  add(
    @CurrentUser() principal: UserPrincipal,
    @Body(new ZodValidationPipe(ThreatIndicatorCreateSchema)) body: ThreatIndicatorCreate,
    @Client() client: ClientContext,
  ): Promise<ThreatIndicatorView> {
    return this.indicators.add(principal, body, client);
  }

  @Delete(':id')
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Remove a platform threat indicator',
    description:
      'Deletes an **analyst** indicator (the next scan and click no longer match it; platform ' +
      'cache generation bumped). Feed rows come back with the next sync: `409 ' +
      'ti_indicator_feed_managed`, suppress them instead. `reason` is required. Audited as ' +
      '`threat_indicator.removed` with the indicator as it was (before-image).',
  })
  @ApiParam({ name: 'id', description: 'Indicator id (decimal, from the list)' })
  @ApiQueryFrom(ThreatIndicatorDeleteQuerySchema)
  @ApiNoContentResponse({ description: 'Removed' })
  @ApiErrors(400, 401, 403, 429)
  @ApiThreatIndicatorNotFound()
  @ApiIndicatorFeedManaged()
  async remove(
    @CurrentUser() principal: UserPrincipal,
    @Param('id', idPipe) id: string,
    @Query(new ZodValidationPipe(ThreatIndicatorDeleteQuerySchema))
    query: ThreatIndicatorDeleteQuery,
    @Client() client: ClientContext,
  ): Promise<void> {
    await this.indicators.remove(principal, BigInt(id), query.reason, client);
  }

  @Post(':id/suppress')
  @Idempotent({ operation: 'platform.threat_indicator_suppress' })
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Suppress a platform threat indicator (false positive)',
    description:
      'Step ATP-1 TI13: the row (analyst or feed) stops matching at once (platform cache ' +
      'generation bumped in the same transaction); a feed that keeps listing it never undoes ' +
      'the suppression (its `lastSeenAt` still advances). `reason` is required. A row already ' +
      'suppressed is returned unchanged. Audited as `threat_indicator.suppressed`. Requires an ' +
      'Idempotency-Key.',
  })
  @ApiParam({ name: 'id', description: 'Indicator id (decimal, from the list)' })
  @ApiBody({
    schema: zodToOpenApi(SuppressionBodySchema, { io: 'input' }),
    examples: { suppress: { value: SUPPRESSION_BODY_EXAMPLE } },
  })
  @ApiOkResponse({
    schema: { ...zodToOpenApi(ThreatIndicatorViewSchema), example: THREAT_INDICATOR_EXAMPLE },
  })
  @ApiErrors(400, 401, 403, 429)
  @ApiThreatIndicatorNotFound()
  suppress(
    @CurrentUser() principal: UserPrincipal,
    @Param('id', idPipe) id: string,
    @Body(new ZodValidationPipe(SuppressionBodySchema)) body: SuppressionBody,
    @Client() client: ClientContext,
  ): Promise<ThreatIndicatorView> {
    return this.indicators.setSuppressed(principal, BigInt(id), true, body.reason, client);
  }

  @Post(':id/unsuppress')
  @Idempotent({ operation: 'platform.threat_indicator_unsuppress' })
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Unsuppress a platform threat indicator',
    description:
      'Step ATP-1 TI13: the row matches again (platform cache generation bumped; `listedAt` ' +
      'becomes now, so the API-mode clawback sweep evaluates it again). `reason` is required. ' +
      'An active row is returned unchanged. Audited as `threat_indicator.unsuppressed`. ' +
      'Requires an Idempotency-Key.',
  })
  @ApiParam({ name: 'id', description: 'Indicator id (decimal, from the list)' })
  @ApiBody({
    schema: zodToOpenApi(SuppressionBodySchema, { io: 'input' }),
    examples: { unsuppress: { value: SUPPRESSION_BODY_EXAMPLE } },
  })
  @ApiOkResponse({
    schema: { ...zodToOpenApi(ThreatIndicatorViewSchema), example: THREAT_INDICATOR_EXAMPLE },
  })
  @ApiErrors(400, 401, 403, 429)
  @ApiThreatIndicatorNotFound()
  unsuppress(
    @CurrentUser() principal: UserPrincipal,
    @Param('id', idPipe) id: string,
    @Body(new ZodValidationPipe(SuppressionBodySchema)) body: SuppressionBody,
    @Client() client: ClientContext,
  ): Promise<ThreatIndicatorView> {
    return this.indicators.setSuppressed(principal, BigInt(id), false, body.reason, client);
  }
}
