import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post } from '@nestjs/common';
import { ApiBearerAuth, ApiBody, ApiOperation, ApiTags } from '@nestjs/swagger';
import {
  CurrentPrincipal,
  CurrentScope,
  RequireMfa,
  RequirePermissions,
  UserOnly,
} from '../../../auth-contracts/decorators';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { ApiCodedError } from '../../../http/coded-exception';
import { ACCESS_TOKEN_SCHEME } from '../../../http/openapi';
import { RateClass } from '../../../rate-limit/rate-class.decorator';
import { zodToOpenApi } from '../../../validation/zod-openapi';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { Client } from '../../auth/client-context.decorator';
import type { ClientContext } from '../../auth/services/session.service';
import { ApiAssistantResponse } from '../../assistant/api-docs';
import { AI_ANALYSIS_AUTHORIZE } from '../ai-analysis.constants';
import { AI_ANALYSIS_ERROR_CODES as C } from '../ai-analysis.errors';
import {
  ANALYSIS_USER_ONLY_RULE,
  ApiAnalysisForbidden,
  ApiAnalysisUnavailable,
  ApiAuthorizationIdParam,
  ApiAuthorizationWriteForbidden,
} from '../api-docs';
import {
  AI_ANALYSIS_EXAMPLES as X,
  AiAnalysisIdSchema,
  AuthorizationListSchema,
  AuthorizationViewSchema,
  type GrantAuthorizationBody,
  GrantAuthorizationBodySchema,
  type RevokeAuthorizationBody,
  RevokeAuthorizationBodySchema,
} from '../dto/ai-analysis.schemas';
import {
  AiAuthorizationService,
  type AuthorizationListView,
  type AuthorizationView,
} from '../services/ai-authorization.service';

const WRITE_RULE =
  ' Needs `ai_analysis:authorize`, a user session with MFA (`403 mfa_required`) and your own ' +
  'organization: under a platform override `403 assistant_own_organization_only`. Rate class ' +
  '`sensitive`. Audited in the same transaction (ids, feature, provider, region, categories, ' +
  'basis; never the reference text or the reason).';

/**
 * The per-feature authorizations of external AI processing (step ATP-8 A4, A10, B13.10,
 * contracts §48; ADR-0119): list, grant and revoke. Translation only; the rules are in
 * `AiAuthorizationService`.
 */
@ApiTags('ai-analysis')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@UserOnly()
@Controller({ path: 'ai-analysis/authorizations', version: '1' })
export class AiAuthorizationsController {
  constructor(private readonly authorizations: AiAuthorizationService) {}

  @Get()
  @RequirePermissions(AI_ANALYSIS_AUTHORIZE)
  @ApiOperation({
    summary: 'List the AI analysis authorizations',
    description:
      'The active authorization of each feature (at most one) and the newest 50 rows of any ' +
      'status (history): basis, reference, provider, region, data categories, provider-side ' +
      'retention, attestation, who granted and when, review date (`expired` once past it: AI ' +
      'is not used until a new grant; nothing auto-revokes) and the revocation. Your ' +
      'organization only; readable (not writable) under a platform override. Needs ' +
      '`ai_analysis:authorize`.' +
      ANALYSIS_USER_ONLY_RULE,
  })
  @ApiAssistantResponse(200, AuthorizationListSchema, X.list, 'Active and history rows')
  @ApiAnalysisForbidden()
  @ApiAnalysisUnavailable()
  list(@CurrentScope() scope: TenantScope): Promise<AuthorizationListView> {
    return this.authorizations.list(scope);
  }

  @Post()
  @RequirePermissions(AI_ANALYSIS_AUTHORIZE)
  @RequireMfa()
  @RateClass('sensitive')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Authorize AI-assisted analysis for a feature',
    description:
      'Records your organization’s authorization of external AI processing for one feature: ' +
      'legal basis and reference, the provider and region (one the platform offers now, else ' +
      '`422 ai_provider_not_offered`), the data categories (`security_facts` required, ' +
      '`message_metadata` optional, within the platform’s allowed list, else ' +
      '`422 ai_data_category_not_allowed`), the accepted provider-side retention, the ' +
      'attestation (`422 ai_authorization_attestation_required` unless true) and a review ' +
      'date in the future and at most AI_ANALYSIS_AUTHORIZATION_MAX_DAYS away ' +
      '(`422 ai_authorization_review_date_invalid`). One active authorization per feature ' +
      '(`409 ai_authorization_exists`: revoke it first). Audited ' +
      '`ai_analysis.authorization_granted`.' +
      WRITE_RULE +
      ANALYSIS_USER_ONLY_RULE,
  })
  @ApiBody({
    schema: {
      ...zodToOpenApi(GrantAuthorizationBodySchema, { io: 'input' }),
      example: X.grant,
    },
  })
  @ApiAssistantResponse(201, AuthorizationViewSchema, X.authorization, 'The new authorization')
  @ApiCodedError(400, 'The body is invalid', ['validation_failed'])
  @ApiAuthorizationWriteForbidden()
  @ApiCodedError(409, 'An active authorization exists for the feature', [C.authorizationExists])
  @ApiCodedError(422, 'The grant breaks a rule', [
    C.providerNotOffered,
    C.dataCategoryNotAllowed,
    C.attestationRequired,
    C.reviewDateInvalid,
  ])
  @ApiAnalysisUnavailable()
  grant(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Body(new ZodValidationPipe(GrantAuthorizationBodySchema)) body: GrantAuthorizationBody,
    @Client() client: ClientContext,
  ): Promise<AuthorizationView> {
    return this.authorizations.grant(
      principal,
      scope,
      { ...body, reviewDueAt: new Date(body.reviewDueAt) },
      client,
    );
  }

  @Post(':authorizationId/revoke')
  @RequirePermissions(AI_ANALYSIS_AUTHORIZE)
  @RequireMfa()
  @RateClass('sensitive')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Revoke an AI analysis authorization',
    description:
      'Revokes the active authorization with a reason (1–500 characters); the analysis of the ' +
      'feature answers the template (`not_authorized`) from the next request. The row stays as ' +
      'history. Another organization’s or an unknown id answers ' +
      '`404 ai_authorization_not_found`, an already revoked one ' +
      '`409 ai_authorization_not_active`. Audited `ai_analysis.authorization_revoked`.' +
      WRITE_RULE +
      ANALYSIS_USER_ONLY_RULE,
  })
  @ApiAuthorizationIdParam()
  @ApiBody({
    schema: {
      ...zodToOpenApi(RevokeAuthorizationBodySchema, { io: 'input' }),
      example: X.revoke,
    },
  })
  @ApiAssistantResponse(
    200,
    AuthorizationViewSchema,
    {
      ...X.authorization,
      status: 'revoked',
      revokedBy: X.authorization.grantedBy,
      revokedAt: '2026-12-04T10:00:00.000Z',
      revokeReason: X.revoke.reason,
    },
    'The revoked authorization',
  )
  @ApiCodedError(400, 'The id is not a UUID or the body is invalid', ['validation_failed'])
  @ApiAuthorizationWriteForbidden()
  @ApiCodedError(404, 'Unknown authorization or one of another organization', [
    C.authorizationNotFound,
  ])
  @ApiCodedError(409, 'The authorization is not active', [C.authorizationNotActive])
  @ApiAnalysisUnavailable()
  revoke(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('authorizationId', new ZodValidationPipe(AiAnalysisIdSchema)) authorizationId: string,
    @Body(new ZodValidationPipe(RevokeAuthorizationBodySchema)) body: RevokeAuthorizationBody,
    @Client() client: ClientContext,
  ): Promise<AuthorizationView> {
    return this.authorizations.revoke(principal, scope, authorizationId, body.reason, client);
  }
}
