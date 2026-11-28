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
  ApiHashExists,
  ApiHashFeedManaged,
  ApiThreatHashNotFound,
  PLATFORM_THREAT_INTEL_MANAGE,
  SUPPRESSION_BODY_EXAMPLE,
  THREAT_HASH_EXAMPLE,
} from '../api-docs';
import { type SuppressionBody, SuppressionBodySchema } from '../dto/threat-indicators.schemas';
import {
  type ThreatHashCreate,
  ThreatHashCreateSchema,
  type ThreatHashDeleteQuery,
  ThreatHashDeleteQuerySchema,
  type ThreatHashListQuery,
  ThreatHashListQuerySchema,
  type ThreatHashPage,
  ThreatHashPageSchema,
  ThreatHashParamSchema,
  ThreatHashSourceParamSchema,
  type ThreatHashView,
  ThreatHashViewSchema,
} from '../dto/threat-hashes.schemas';
import { ThreatHashesService } from '../services/threat-hashes.service';

const sha256Pipe = new ZodValidationPipe(ThreatHashParamSchema);
const sourcePipe = new ZodValidationPipe(ThreatHashSourceParamSchema);

/**
 * The platform known-threat file hash catalog (step 4.2 A16, A17; step ATP-1 TI3, TI7, TI13): one
 * row per (SHA-256, source) — analyst, sandbox, feed sources — each with its gate (`malicious`
 * only for authoritative or high trust at or above the malicious threshold, `attachment-map/2`).
 * Analyst rows are added and removed here; any row can be suppressed. Platform users only (no API
 * keys, no override tokens), MFA, `platform:threat_intel_manage`, 60 calls per caller per minute.
 * Translation only; the logic is in ThreatHashesService.
 */
@ApiTags('platform')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@UserOnly()
@UseFilters(CodedExceptionFilter)
@RateLimit({ bucket: 'threat-hashes', limit: 60, windowSeconds: 60, by: 'principal' })
@Controller({ path: 'platform/threat-hashes', version: '1' })
export class ThreatHashesController {
  constructor(private readonly hashes: ThreatHashesService) {}

  @Get()
  @CursorList('v0')
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @ApiOperation({
    summary: 'List the known-threat file hashes',
    description:
      'The platform catalog the attachment engine consults, one row per (hash, source), newest ' +
      'first, cursor-paginated, optionally one `source` (`analyst`, `sandbox`, `feed:<key>`), ' +
      'one `sha256`, one feed source (`sourceId`) or one `status`. Every row shows its ' +
      'confidence, trust, effective confidence and gate (step ATP-1 TI5, TI7). From the read ' +
      'replica: a hash added a moment ago may not be listed yet. 60 calls per caller per minute ' +
      '(shared by the catalog routes).',
  })
  @ApiQueryFrom(ThreatHashListQuerySchema)
  @ApiOkResponse({ schema: zodToOpenApi(ThreatHashPageSchema) })
  @ApiErrors(400, 401, 403, 429)
  list(
    @CurrentUser() principal: UserPrincipal,
    @Query(new ZodValidationPipe(ThreatHashListQuerySchema)) query: ThreatHashListQuery,
  ): Promise<ThreatHashPage> {
    return this.hashes.list(principal, query);
  }

  @Post()
  @Idempotent({ operation: 'platform.threat_hash_add', legacy: true })
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Add a known-threat file hash',
    description:
      'Adds the analyst row of a SHA-256 (lower-case hex) with its severity, optional ' +
      'confidence (default 100), MD5, family, tags, the reason and an optional future ' +
      '`expiresAt`. `source` is `analyst` (trust `authoritative`), the caller is recorded, ' +
      'first/last seen are now; the platform cache generation is bumped in the same ' +
      'transaction. The gate decides (TI5, `attachment-map/2`): `high`/`critical` at or above ' +
      'TI_MALICIOUS_MIN_CONFIDENCE make an attachment `malicious` (`malware.known_hash`), ' +
      'otherwise `suspicious` (`hash.known_suspicious`) or informational ' +
      '(`hash.intel_low_confidence`). Audited as `threat_hash.added` (hash and metadata, never ' +
      'content). `409 hash_exists` only when an analyst row of the hash exists (feed and ' +
      'sandbox rows are separate rows).',
  })
  @ApiBody({ schema: zodToOpenApi(ThreatHashCreateSchema, { io: 'input' }) })
  @ApiCreatedResponse({ schema: zodToOpenApi(ThreatHashViewSchema) })
  @ApiErrors(400, 401, 403, 429)
  @ApiHashExists()
  add(
    @CurrentUser() principal: UserPrincipal,
    @Body(new ZodValidationPipe(ThreatHashCreateSchema)) body: ThreatHashCreate,
    @Client() client: ClientContext,
  ): Promise<ThreatHashView> {
    return this.hashes.add(principal, body, client);
  }

  @Delete(':sha256')
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Remove a known-threat file hash',
    description:
      'Deletes the **analyst** row of the hash (platform cache generation bumped). Only feed or ' +
      'sandbox rows → `409 ti_hash_feed_managed` (suppress them); no row → `404`. `reason` is ' +
      'required. Audited as `threat_hash.removed` with the entry as it was (before-image).',
  })
  @ApiParam({ name: 'sha256', description: 'Lower-case hex SHA-256' })
  @ApiQueryFrom(ThreatHashDeleteQuerySchema)
  @ApiNoContentResponse({ description: 'Removed' })
  @ApiErrors(400, 401, 403, 429)
  @ApiThreatHashNotFound()
  @ApiHashFeedManaged()
  async remove(
    @CurrentUser() principal: UserPrincipal,
    @Param('sha256', sha256Pipe) sha256: string,
    @Query(new ZodValidationPipe(ThreatHashDeleteQuerySchema)) query: ThreatHashDeleteQuery,
    @Client() client: ClientContext,
  ): Promise<void> {
    await this.hashes.remove(principal, sha256, query.reason, client);
  }

  @Post(':sha256/sources/:source/suppress')
  @Idempotent({ operation: 'platform.threat_hash_suppress' })
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Suppress one source’s row of a known-threat hash (false positive)',
    description:
      'Step ATP-1 TI13: the (hash, source) row stops matching at once (platform cache ' +
      'generation bumped); a feed that keeps listing it never undoes the suppression. ' +
      '`source` is URL-encoded (`feed%3Aabc`). `reason` is required. A row already suppressed ' +
      'is returned unchanged. Audited as `threat_hash.suppressed`. Requires an Idempotency-Key.',
  })
  @ApiParam({ name: 'sha256', description: 'Lower-case hex SHA-256' })
  @ApiParam({ name: 'source', description: '`analyst`, `sandbox` or `feed:<key>` (URL-encoded)' })
  @ApiBody({
    schema: zodToOpenApi(SuppressionBodySchema, { io: 'input' }),
    examples: { suppress: { value: SUPPRESSION_BODY_EXAMPLE } },
  })
  @ApiOkResponse({
    schema: { ...zodToOpenApi(ThreatHashViewSchema), example: THREAT_HASH_EXAMPLE },
  })
  @ApiErrors(400, 401, 403, 429)
  @ApiThreatHashNotFound()
  suppress(
    @CurrentUser() principal: UserPrincipal,
    @Param('sha256', sha256Pipe) sha256: string,
    @Param('source', sourcePipe) source: string,
    @Body(new ZodValidationPipe(SuppressionBodySchema)) body: SuppressionBody,
    @Client() client: ClientContext,
  ): Promise<ThreatHashView> {
    return this.hashes.setSuppressed(principal, sha256, source, true, body.reason, client);
  }

  @Post(':sha256/sources/:source/unsuppress')
  @Idempotent({ operation: 'platform.threat_hash_unsuppress' })
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Unsuppress one source’s row of a known-threat hash',
    description:
      'Step ATP-1 TI13: the (hash, source) row matches again (platform cache generation bumped; ' +
      '`listedAt` becomes now). `reason` is required. An active row is returned unchanged. ' +
      'Audited as `threat_hash.unsuppressed`. Requires an Idempotency-Key.',
  })
  @ApiParam({ name: 'sha256', description: 'Lower-case hex SHA-256' })
  @ApiParam({ name: 'source', description: '`analyst`, `sandbox` or `feed:<key>` (URL-encoded)' })
  @ApiBody({
    schema: zodToOpenApi(SuppressionBodySchema, { io: 'input' }),
    examples: { unsuppress: { value: SUPPRESSION_BODY_EXAMPLE } },
  })
  @ApiOkResponse({
    schema: { ...zodToOpenApi(ThreatHashViewSchema), example: THREAT_HASH_EXAMPLE },
  })
  @ApiErrors(400, 401, 403, 429)
  @ApiThreatHashNotFound()
  unsuppress(
    @CurrentUser() principal: UserPrincipal,
    @Param('sha256', sha256Pipe) sha256: string,
    @Param('source', sourcePipe) source: string,
    @Body(new ZodValidationPipe(SuppressionBodySchema)) body: SuppressionBody,
    @Client() client: ClientContext,
  ): Promise<ThreatHashView> {
    return this.hashes.setSuppressed(principal, sha256, source, false, body.reason, client);
  }
}
