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
  Put,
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
  ApiTags,
} from '@nestjs/swagger';
import type { Response } from 'express';
import {
  CursorList,
  RequireMfa,
  RequirePermissions,
  UserOnly,
} from '../../../auth-contracts/decorators';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { ApiCodedError, CodedExceptionFilter } from '../../../http/coded-exception';
import {
  IDEMPOTENCY_KEY_HEADER,
  IDEMPOTENCY_REPLAYED_HEADER,
} from '../../../http/idempotency/idempotency-key';
import type { IdempotentResult } from '../../../http/idempotency/idempotency.service';
import { ACCESS_TOKEN_SCHEME } from '../../../http/openapi';
import { RateLimit } from '../../../rate-limit/rate-limit.decorator';
import { zodToOpenApi } from '../../../validation/zod-openapi';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { Client } from '../../auth/client-context.decorator';
import { CurrentUser } from '../../auth/current-user.decorator';
import type { ClientContext } from '../../auth/services/session.service';
import { ApiListErrors, ApiListQuery } from '../../messages/api-docs';
import { ApiOkExample } from '../../reports/api-docs';
import { PLATFORM_THREAT_INTEL_MANAGE } from '../../scans/api-docs';
import {
  ApiSourceConflicts,
  ApiSourceId,
  ApiSourceNotFound,
  ApiSourceUnprocessable,
  CREATE_SOURCE_EXAMPLE,
  LICENCE_CONFIRMATION_EXAMPLE,
  SOURCE_EXAMPLE,
  SOURCE_LIST_PARAMETERS,
  SOURCE_PAGE_EXAMPLE,
  SYNC_RUN_LIST_PARAMETERS,
  SYNC_RUN_EXAMPLE,
  SYNC_RUN_PAGE_EXAMPLE,
  TI_KEYED_RULE,
  TiKeyedMutation,
  UPDATE_SOURCE_EXAMPLE,
} from '../api-docs';
import {
  type CreateSourceBody,
  CreateSourceBodySchema,
  type LicenceConfirmationBody,
  LicenceConfirmationBodySchema,
  type SetCredentialBody,
  SetCredentialBodySchema,
  SourceIdSchema,
  type SourceListQuery,
  SourceListQuerySchema,
  type SourcePage,
  SourcePageSchema,
  type SourceView,
  SourceViewSchema,
  SyncRunIdSchema,
  type SyncRunListQuery,
  SyncRunListQuerySchema,
  type SyncRunPage,
  SyncRunPageSchema,
  type SyncRunView,
  SyncRunViewSchema,
  type UpdateSourceBody,
  UpdateSourceBodySchema,
} from '../dto/threat-intel-sources.schemas';
import { TI_SOURCE_OPERATIONS as OP } from '../services/threat-intel-sources.service';
import { ThreatIntelSourcesService } from '../services/threat-intel-sources.service';
import { TI_SOURCE_ERROR_CODES as C } from '../threat-intel-sources.errors';
import { ThreatIntelSourceSyncRateLimit } from '../threat-intel-rate-limit';

const idPipe = new ZodValidationPipe(SourceIdSchema);
const runIdPipe = new ZodValidationPipe(SyncRunIdSchema);

function reply<T>(res: Response, result: IdempotentResult<T>): T {
  if (result.replayed) res.setHeader(IDEMPOTENCY_REPLAYED_HEADER, 'true');
  return result.body;
}

/**
 * Platform threat-intelligence sources (step ATP-1 §6.2, TI5, TI10, TI11, D2): feeds are created
 * disabled, enabled only after a recorded licence confirmation of the current licence fields,
 * synced by the intel-worker (the api never fetches a feed), `high` trust at most; credentials are
 * write-only. Platform users only (no API keys, no override sessions), MFA,
 * `platform:threat_intel_manage`, 60 calls per caller per minute (bucket shared with the search).
 * Translation only; the logic is in ThreatIntelSourcesService.
 */
@ApiTags('platform')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@UserOnly()
@RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
@RequireMfa()
@UseFilters(CodedExceptionFilter)
@RateLimit({ bucket: 'threat-intel-platform', limit: 60, windowSeconds: 60, by: 'principal' })
@Controller({ path: 'platform/threat-intel', version: '1' })
export class ThreatIntelSourcesController {
  constructor(private readonly sources: ThreatIntelSourcesService) {}

  @Get('sources')
  @CursorList('v1')
  @ApiOperation({
    summary: 'List the threat-intelligence sources',
    description:
      'Every feed source, newest first (signed v1 cursor; filters `enabled`, `format`), with ' +
      'its health (`lastSuccessAt`, `consecutiveFailures`, `stale`, `activeIndicatorCount`, ' +
      '`lastRun`) and licence state. Credentials are never returned (`hasCredential` only). ' +
      'From the read replica.',
  })
  @ApiListQuery(SourceListQuerySchema, SOURCE_LIST_PARAMETERS)
  @ApiOkExample(SourcePageSchema, SOURCE_PAGE_EXAMPLE)
  @ApiListErrors()
  list(
    @CurrentUser() principal: UserPrincipal,
    @Query(new ZodValidationPipe(SourceListQuerySchema)) query: SourceListQuery,
  ): Promise<SourcePage> {
    return this.sources.list(principal, query);
  }

  @Post('sources')
  @TiKeyedMutation(OP.create)
  @ApiOperation({
    summary: 'Create a threat-intelligence source (always disabled)',
    description:
      'Registers a feed (plain list, CSV, JSON, STIX 2.1 / TAXII 2.1, MISP feed): `https://` ' +
      'URL without userinfo, a `ti-source-config/1` document valid for the format, trust ' +
      '(`low` by default, `high` at most), defaults, schedule (15–10 080 minutes), removal mode ' +
      'and licence fields. The source is created `enabled: false` (D2): record the licence ' +
      'confirmation, then enable it. An optional write-only `credential` is encrypted with ' +
      'AES-256-GCM bound to the new source (version 1); the request fingerprint of the ' +
      'Idempotency-Key is an HMAC of it and the stored response never contains it (ADR-0057 ' +
      'redacted replay). `409 ti_source_exists` for a taken `sourceKey`. Audited ' +
      '`threat_intel_source.created` (no credential, no licence text, the URL host only).' +
      TI_KEYED_RULE,
  })
  @ApiBody({
    schema: zodToOpenApi(CreateSourceBodySchema, { io: 'input' }),
    examples: { plainList: { value: CREATE_SOURCE_EXAMPLE } },
  })
  @ApiResponse({
    status: 201,
    description: 'Created (disabled)',
    schema: { ...zodToOpenApi(SourceViewSchema), example: { ...SOURCE_EXAMPLE, enabled: false } },
  })
  @ApiSourceConflicts([C.exists], '`ti_source_exists`: the source key is taken')
  @ApiSourceUnprocessable(
    [C.urlInvalid, C.configInvalid, C.authInvalid],
    '`ti_source_url_invalid`, `ti_source_config_invalid` (`issues` name paths), ' +
      '`ti_source_auth_invalid` (`field`)',
  )
  async create(
    @CurrentUser() principal: UserPrincipal,
    @Body(new ZodValidationPipe(CreateSourceBodySchema)) body: CreateSourceBody,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(res, await this.sources.create(principal, body, idempotencyKey, client.ip));
  }

  @Get('sources/:publicId')
  @ApiOperation({
    summary: 'Get a threat-intelligence source',
    description:
      'The source with health, licence state (`licence.termsSha256` is what a confirmation ' +
      'must send) and the last run. Never the credential. From the read replica.',
  })
  @ApiSourceId()
  @ApiOkExample(SourceViewSchema, SOURCE_EXAMPLE)
  @ApiSourceNotFound()
  get(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
  ): Promise<SourceView> {
    return this.sources.get(principal, publicId);
  }

  @Patch('sources/:publicId')
  @TiKeyedMutation(OP.update)
  @ApiOperation({
    summary: 'Change a threat-intelligence source',
    description:
      'Changes the URL, config (validated for the format), trust (`high` at most: a high-trust ' +
      'source can block mail), defaults, schedule, removal mode, `rspamdExport`, authentication ' +
      'and licence fields. `version` is the version read (`409 ti_source_conflict` with ' +
      '`currentVersion`). Changing `licenceName`, `licenceUrl`, `termsNote` or `url` (the ' +
      'licence check covers the feed endpoint) clears the licence confirmation and disables ' +
      'the source in the same update; a different `authKind` clears the stored credential. ' +
      'Disabling and a trust change of an enabled source take effect at once (platform cache ' +
      'generation); a raise of an enabled source to `high` re-lists its rows that can now be ' +
      '`malicious` (`listedAt` = now) so the API-mode clawback sweep checks them again. ' +
      '`sourceKey` and `format` are immutable. Audited `threat_intel_source.updated` with the ' +
      'changed field names (trust changes, re-listed counts and licence revocations flagged).' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiBody({
    schema: zodToOpenApi(UpdateSourceBodySchema, { io: 'input' }),
    examples: { raiseTrust: { value: UPDATE_SOURCE_EXAMPLE } },
  })
  @ApiOkExample(SourceViewSchema, SOURCE_EXAMPLE)
  @ApiSourceNotFound()
  @ApiSourceConflicts(
    [C.conflict, C.deleting],
    '`ti_source_conflict` (`currentVersion`), `ti_source_deleting`',
  )
  @ApiSourceUnprocessable(
    [C.urlInvalid, C.configInvalid, C.authInvalid],
    '`ti_source_url_invalid`, `ti_source_config_invalid` (`issues`), `ti_source_auth_invalid`',
  )
  async update(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Body(new ZodValidationPipe(UpdateSourceBodySchema)) body: UpdateSourceBody,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(
      res,
      await this.sources.update(principal, publicId, body, idempotencyKey, client.ip),
    );
  }

  @Put('sources/:publicId/credential')
  @TiKeyedMutation(OP.setCredential)
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Set or replace the credential of a source (write-only)',
    description:
      '`{ kind: header | bearer | basic, … }`: validated, encrypted with AES-256-GCM under ' +
      'THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY bound to the source and the incremented ' +
      'credential version (TI11), never returned, logged or audited; the kind becomes the ' +
      'source’s `authKind` (a `header` credential needs `authHeaderName`). Only the ' +
      'intel-worker decrypts it. The request fingerprint of the Idempotency-Key is an HMAC of ' +
      'the credential and the stored response never contains it (ADR-0057 redacted replay). ' +
      'Audited `threat_intel_source.credential_set` (kind and version only).' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiBody({ schema: zodToOpenApi(SetCredentialBodySchema, { io: 'input' }) })
  @ApiOkExample(SourceViewSchema, SOURCE_EXAMPLE)
  @ApiSourceNotFound()
  @ApiSourceConflicts([C.deleting], '`ti_source_deleting`')
  @ApiSourceUnprocessable([C.authInvalid], '`ti_source_auth_invalid` (`field`, never a value)')
  async setCredential(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Body(new ZodValidationPipe(SetCredentialBodySchema)) body: SetCredentialBody,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(
      res,
      await this.sources.setCredential(principal, publicId, body, idempotencyKey, client.ip),
    );
  }

  @Delete('sources/:publicId/credential')
  @TiKeyedMutation(OP.clearCredential)
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Clear the credential of a source',
    description:
      'Removes the stored credential (`authKind` stays: runs of an authenticating source fail ' +
      'with `credential_unavailable` until a new one is set). Idempotent. Audited ' +
      '`threat_intel_source.credential_cleared`.' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiNoContentResponse({ description: 'Cleared (or there was none)' })
  @ApiSourceNotFound()
  async clearCredential(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<void> {
    reply(res, await this.sources.clearCredential(principal, publicId, idempotencyKey, client.ip));
  }

  @Post('sources/:publicId/licence-confirmation')
  @TiKeyedMutation(OP.confirmLicence)
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Record the licence confirmation of a source',
    description:
      'D2: the caller confirms the licence check of the current licence fields and feed URL. ' +
      '`termsSha256` must be the source’s current `licence.termsSha256` (`409 ' +
      'ti_source_licence_changed` when the fields changed since they were read); a source ' +
      'without a licence name or terms note cannot be confirmed (`422 ' +
      'ti_source_licence_missing`). Records the user, the time and the hash. Audited ' +
      '`threat_intel_source.licence_confirmed` (the hash, never the licence text).' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiBody({
    schema: zodToOpenApi(LicenceConfirmationBodySchema, { io: 'input' }),
    examples: { confirm: { value: LICENCE_CONFIRMATION_EXAMPLE } },
  })
  @ApiOkExample(SourceViewSchema, SOURCE_EXAMPLE)
  @ApiSourceNotFound()
  @ApiSourceConflicts(
    [C.licenceChanged, C.deleting],
    '`ti_source_licence_changed`, `ti_source_deleting`',
  )
  @ApiSourceUnprocessable([C.licenceMissing], '`ti_source_licence_missing`')
  async confirmLicence(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Body(new ZodValidationPipe(LicenceConfirmationBodySchema)) body: LicenceConfirmationBody,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(
      res,
      await this.sources.confirmLicence(principal, publicId, body, idempotencyKey, client.ip),
    );
  }

  @Post('sources/:publicId/enable')
  @TiKeyedMutation(OP.enable)
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Enable a threat-intelligence source',
    description:
      'Needs a recorded licence confirmation of the current licence fields and feed URL (`409 ' +
      'ti_source_licence_unconfirmed`), a config valid for the format (`422 ' +
      'ti_source_config_invalid`) and, when the source authenticates, a credential (`422 ' +
      'ti_source_credential_missing`). The first sync is due at once; rows synced earlier ' +
      'match again (platform cache generation bumped); for a `high`-trust source its rows that ' +
      'can be `malicious` are re-listed (`listedAt` = now) so the API-mode clawback sweep checks ' +
      'them again. An enabled source is returned unchanged. Audited ' +
      '`threat_intel_source.enabled`.' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiOkExample(SourceViewSchema, SOURCE_EXAMPLE)
  @ApiSourceNotFound()
  @ApiSourceConflicts(
    [C.licenceUnconfirmed, C.deleting],
    '`ti_source_licence_unconfirmed`, `ti_source_deleting`',
  )
  @ApiSourceUnprocessable(
    [C.configInvalid, C.credentialMissing],
    '`ti_source_config_invalid` (`issues`), `ti_source_credential_missing`',
  )
  async enable(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(res, await this.sources.enable(principal, publicId, idempotencyKey, client.ip));
  }

  @Post('sources/:publicId/disable')
  @TiKeyedMutation(OP.disable)
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Disable a threat-intelligence source',
    description:
      'Stops syncs and makes the source’s rows stop matching at once (platform cache ' +
      'generation bumped in the same transaction; the rows stay for re-enabling). A disabled ' +
      'source is returned unchanged. Audited `threat_intel_source.disabled`.' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiOkExample(SourceViewSchema, { ...SOURCE_EXAMPLE, enabled: false })
  @ApiSourceNotFound()
  async disable(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(res, await this.sources.disable(principal, publicId, idempotencyKey, client.ip));
  }

  @Post('sources/:publicId/sync')
  @TiKeyedMutation(OP.requestSync)
  @ThreatIntelSourceSyncRateLimit()
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Request a sync of a source now',
    description:
      'Sets `syncRequestedAt`: the intel-worker starts a `manual` run within its scheduler tick ' +
      '(follow it in the sync runs). `409 ti_source_disabled` for a disabled source. At most 10 ' +
      'requests per source per hour (`429 rate_limited`, `scope: route`). Audited ' +
      '`threat_intel_source.sync_requested`.' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiResponse({
    status: 202,
    description: 'Requested',
    schema: {
      ...zodToOpenApi(SourceViewSchema),
      example: { ...SOURCE_EXAMPLE, syncRequestedAt: '2026-11-28T10:00:00.000Z' },
    },
  })
  @ApiSourceNotFound()
  @ApiSourceConflicts([C.disabled, C.deleting], '`ti_source_disabled`, `ti_source_deleting`')
  async requestSync(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(
      res,
      await this.sources.requestSync(principal, publicId, idempotencyKey, client.ip),
    );
  }

  @Delete('sources/:publicId')
  @TiKeyedMutation(OP.remove)
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Delete a threat-intelligence source',
    description:
      'Only a disabled source (`409 ti_source_enabled`): `status` becomes `deleting` and the ' +
      'intel-worker deletes its indicators and hashes in batches, then the source and its runs. ' +
      'A source already deleting is returned unchanged. Audited ' +
      '`threat_intel_source.deletion_requested`.' +
      TI_KEYED_RULE,
  })
  @ApiSourceId()
  @ApiResponse({
    status: 202,
    description: 'Deletion requested',
    schema: {
      ...zodToOpenApi(SourceViewSchema),
      example: { ...SOURCE_EXAMPLE, enabled: false, status: 'deleting' },
    },
  })
  @ApiSourceNotFound()
  @ApiSourceConflicts([C.enabled], '`ti_source_enabled`: disable it first')
  async remove(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Headers(IDEMPOTENCY_KEY_HEADER) idempotencyKey: unknown,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    return reply(res, await this.sources.remove(principal, publicId, idempotencyKey, client.ip));
  }

  @Get('sources/:publicId/sync-runs')
  @CursorList('v1')
  @ApiOperation({
    summary: 'List the sync runs of a source',
    description:
      'Newest first (signed v1 cursor; filter `status`): trigger, status, timings, HTTP status, ' +
      'bytes, pages, entry counters, rejections by reason, error code and warnings. Runs are ' +
      'kept 90 days. From the read replica.',
  })
  @ApiSourceId()
  @ApiListQuery(SyncRunListQuerySchema, SYNC_RUN_LIST_PARAMETERS)
  @ApiOkExample(SyncRunPageSchema, SYNC_RUN_PAGE_EXAMPLE)
  @ApiListErrors()
  @ApiSourceNotFound()
  listRuns(
    @CurrentUser() principal: UserPrincipal,
    @Param('publicId', idPipe) publicId: string,
    @Query(new ZodValidationPipe(SyncRunListQuerySchema)) query: SyncRunListQuery,
  ): Promise<SyncRunPage> {
    return this.sources.listRuns(principal, publicId, query);
  }

  @Get('sync-runs/:id')
  @ApiOperation({
    summary: 'Get a sync run',
    description: 'One run of any source with every counter. From the read replica.',
  })
  @ApiParam({ name: 'id', description: 'Sync run id (decimal)' })
  @ApiOkExample(SyncRunViewSchema, SYNC_RUN_EXAMPLE)
  @ApiCodedError(404, 'No sync run with that id', [C.runNotFound])
  getRun(
    @CurrentUser() principal: UserPrincipal,
    @Param('id', runIdPipe) id: string,
  ): Promise<SyncRunView> {
    return this.sources.getRun(principal, BigInt(id));
  }
}
