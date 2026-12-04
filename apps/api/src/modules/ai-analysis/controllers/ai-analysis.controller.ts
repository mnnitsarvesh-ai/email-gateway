import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post } from '@nestjs/common';
import { ApiBearerAuth, ApiBody, ApiOperation, ApiParam, ApiTags } from '@nestjs/swagger';
import type { AiAnalysisView } from '@email-gateway/assistant';
import {
  CurrentPrincipal,
  CurrentScope,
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
import { ApiAssistantResponse } from '../../assistant/api-docs';
import { CAMPAIGN_ERROR_CODES } from '../../campaigns/campaigns.errors';
import { CAMPAIGN_READ } from '../../campaigns/dto/campaigns.schemas';
import { INCIDENT_ERROR_CODES } from '../../incidents/incidents.errors';
import { MESSAGE_READ } from '../../messages/api-docs';
import { MESSAGE_NOT_FOUND } from '../../messages/messages.errors';
import { AI_ANALYSIS_USE } from '../ai-analysis.constants';
import { AI_ANALYSIS_ERROR_CODES as C } from '../ai-analysis.errors';
import {
  ADVISORY_RULE,
  ANALYSIS_USER_ONLY_RULE,
  ApiAnalysisForbidden,
  ApiAnalysisUnavailable,
} from '../api-docs';
import {
  AI_ANALYSIS_EXAMPLES as X,
  AiAnalysisIdSchema,
  type AnalyzeBody,
  AnalyzeBodySchema,
  AnalysisStatusSchema,
  AnalysisViewSchema,
} from '../dto/ai-analysis.schemas';
import { AiAnalysisService, type AnalysisStatusView } from '../services/ai-analysis.service';

/** Incidents of this category only (ATO incidents: ATP-8F). */
const INCIDENT_READ = 'threat_incidents:read';

const BAD_ID = (): MethodDecorator =>
  ApiCodedError(400, 'The id is not a UUID or the body is invalid', ['validation_failed']);

const RATE_LIMITED = (): MethodDecorator =>
  ApiCodedError(429, 'Too many AI analyses by you this minute (`Retry-After` given)', [
    C.rateLimited,
    'rate_limited',
  ]);

const idPipe = () => new ZodValidationPipe(AiAnalysisIdSchema);
const bodyPipe = () => new ZodValidationPipe(AnalyzeBodySchema.optional());

/**
 * AI-assisted analysis of one message, incident or campaign and the per-feature status (step
 * ATP-8 A9, A10, contracts §48; ADR-0119). Translation only: `AiAnalysisService` collects the
 * facts through the existing read services (their permission, tenant and 404 checks), applies
 * the gates and validates the model output.
 */
@ApiTags('ai-analysis')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@UserOnly()
@Controller({ path: 'ai-analysis', version: '1' })
export class AiAnalysisController {
  constructor(private readonly analysis: AiAnalysisService) {}

  @Get('status')
  @RequirePermissions(AI_ANALYSIS_USE)
  @ApiOperation({
    summary: 'Get the AI-assisted analysis status',
    description:
      'Per feature (`message_analysis`, `incident_analysis`, `campaign_analysis`): whether ' +
      'the model would answer for you now (`aiAvailable`) or why the template would ' +
      '(`reason`, the first failing gate), the active authorization (provider, region, data ' +
      'categories, review date, expiry) and the provider/region pairs the platform offers. ' +
      'Under a platform override every feature reports `platform_override` (AI-assisted ' +
      'analysis works with your own organization only). Needs `ai_analysis:use`.' +
      ANALYSIS_USER_ONLY_RULE,
  })
  @ApiAssistantResponse(200, AnalysisStatusSchema, X.status, 'The status of each feature')
  @ApiAnalysisForbidden()
  @ApiAnalysisUnavailable()
  status(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
  ): Promise<AnalysisStatusView> {
    return this.analysis.status(principal, scope);
  }

  @Post('messages/:messageId')
  @RequirePermissions(MESSAGE_READ)
  @RateClass('expensive')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Analyse a message',
    description:
      'An evidence-cited summary, assessment and manual recommendations for one message of ' +
      'your organization, from its detail and newest scan round (ATP score and severity, ' +
      'signals, BEC rules, URL, attachment and QR findings, authentication, policy action). ' +
      'Needs `message:read`; another organization’s or an unknown message answers ' +
      '`404 message_not_found`.' +
      ADVISORY_RULE +
      ANALYSIS_USER_ONLY_RULE,
  })
  @ApiParam({ name: 'messageId', description: 'Message public id (UUID)', format: 'uuid' })
  @ApiBody({
    required: false,
    schema: { ...zodToOpenApi(AnalyzeBodySchema, { io: 'input' }), example: X.analyzeBody },
  })
  @ApiAssistantResponse(200, AnalysisViewSchema, X.analysis, 'The analysis (`ai-analysis/1`)')
  @BAD_ID()
  @ApiAnalysisForbidden()
  @ApiCodedError(404, 'Unknown message or one of another organization', [MESSAGE_NOT_FOUND])
  @RATE_LIMITED()
  @ApiAnalysisUnavailable()
  message(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('messageId', idPipe()) messageId: string,
    @Body(bodyPipe()) body: AnalyzeBody | undefined,
  ): Promise<AiAnalysisView> {
    return this.analysis.analyze(
      principal,
      scope,
      { type: 'message', id: messageId },
      body?.mode ?? 'auto',
    );
  }

  @Post('incidents/:incidentId')
  @RequirePermissions(INCIDENT_READ)
  @RateClass('expensive')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Analyse an email threat incident',
    description:
      'An evidence-cited summary of one `email_threat` incident of your organization: status, ' +
      'severity, title and reason codes, evidence counts, resolution code, the linked messages’ ' +
      'verdicts and finding codes and the timeline entry types (never a note or an actor). ' +
      'Needs `threat_incidents:read`; another category answers ' +
      '`422 ai_analysis_target_not_supported`, another organization’s or an unknown incident ' +
      '`404 incident_not_found`.' +
      ADVISORY_RULE +
      ANALYSIS_USER_ONLY_RULE,
  })
  @ApiParam({ name: 'incidentId', description: 'Incident public id (UUID)', format: 'uuid' })
  @ApiBody({
    required: false,
    schema: { ...zodToOpenApi(AnalyzeBodySchema, { io: 'input' }), example: X.analyzeBody },
  })
  @ApiAssistantResponse(200, AnalysisViewSchema, X.analysis, 'The analysis (`ai-analysis/1`)')
  @BAD_ID()
  @ApiAnalysisForbidden()
  @ApiCodedError(404, 'Unknown incident or one of another organization', [
    INCIDENT_ERROR_CODES.notFound,
  ])
  @ApiCodedError(422, 'Only email threat incidents can be analysed', [C.targetNotSupported])
  @RATE_LIMITED()
  @ApiAnalysisUnavailable()
  incident(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('incidentId', idPipe()) incidentId: string,
    @Body(bodyPipe()) body: AnalyzeBody | undefined,
  ): Promise<AiAnalysisView> {
    return this.analysis.analyze(
      principal,
      scope,
      { type: 'incident', id: incidentId },
      body?.mode ?? 'auto',
    );
  }

  @Post('campaigns/:campaignId')
  @RequirePermissions(CAMPAIGN_READ)
  @RateClass('expensive')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Analyse a threat campaign',
    description:
      'An evidence-cited summary of one threat campaign of your organization: status, ' +
      'severity, seed kind, member, threat, malicious, recipient and indicator counts, flagged ' +
      'indicators (kinds, verdicts, counts; domains only), top domains and event types; the ' +
      'members’ severities and verdicts only with `message:read` (else counts only). Never a ' +
      'URL, hash or recipient. Needs `threat_campaigns:read`; another organization’s or an ' +
      'unknown campaign answers `404 campaign_not_found`.' +
      ADVISORY_RULE +
      ANALYSIS_USER_ONLY_RULE,
  })
  @ApiParam({ name: 'campaignId', description: 'Campaign public id (UUID)', format: 'uuid' })
  @ApiBody({
    required: false,
    schema: { ...zodToOpenApi(AnalyzeBodySchema, { io: 'input' }), example: X.analyzeBody },
  })
  @ApiAssistantResponse(200, AnalysisViewSchema, X.analysis, 'The analysis (`ai-analysis/1`)')
  @BAD_ID()
  @ApiAnalysisForbidden()
  @ApiCodedError(404, 'Unknown campaign or one of another organization', [
    CAMPAIGN_ERROR_CODES.notFound,
  ])
  @RATE_LIMITED()
  @ApiAnalysisUnavailable()
  campaign(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('campaignId', idPipe()) campaignId: string,
    @Body(bodyPipe()) body: AnalyzeBody | undefined,
  ): Promise<AiAnalysisView> {
    return this.analysis.analyze(
      principal,
      scope,
      { type: 'campaign', id: campaignId },
      body?.mode ?? 'auto',
    );
  }
}
