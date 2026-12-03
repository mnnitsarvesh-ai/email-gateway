import { Controller, Get, Param, Query, UseFilters } from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiParam, ApiSecurity, ApiTags } from '@nestjs/swagger';
import {
  CurrentPrincipal,
  CurrentScope,
  CursorList,
  RequirePermissions,
} from '../../../auth-contracts/decorators';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { ApiCodedError, CodedExceptionFilter } from '../../../http/coded-exception';
import { ACCESS_TOKEN_SCHEME, API_KEY_SCHEME } from '../../../http/openapi';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { ApiErrors } from '../../auth/api-docs';
import {
  ApiInconsistentRead,
  ApiListErrors,
  ApiListQuery,
  ApiOkExample,
  MESSAGE_READ,
} from '../../messages/api-docs';
import { CAMPAIGN_ERROR_CODES } from '../campaigns.errors';
import {
  CAMPAIGN_EXAMPLES as X,
  CAMPAIGN_INDICATOR_PARAMETERS,
  CAMPAIGN_LIST_PARAMETERS,
  CAMPAIGN_PAGE_PARAMETERS,
  CAMPAIGN_READ,
  CampaignDetailSchema,
  type CampaignDetailView,
  type CampaignIndicatorPage,
  CampaignIndicatorPageSchema,
  type CampaignIndicatorsQuery,
  CampaignIndicatorsQuerySchema,
  type CampaignListQuery,
  CampaignListQuerySchema,
  type CampaignMemberPage,
  CampaignMemberPageSchema,
  type CampaignMembersQuery,
  CampaignMembersQuerySchema,
  type CampaignPage,
  CampaignPageSchema,
  CampaignTimelineSchema,
  type CampaignTimelineView,
} from '../dto/campaigns.schemas';
import { CampaignsService } from '../services/campaigns.service';

const SCOPE_RULE =
  ' Your organization’s campaigns only: correlation never crosses organizations (ADR-0117). A ' +
  'campaign id of another organization answers `404 campaign_not_found`, exactly like an ' +
  'unknown one. Requires `threat_campaigns:read`. Not audited (metadata only).';

const ApiCampaignId = (): MethodDecorator =>
  ApiParam({ name: 'campaignId', description: 'Campaign public id (UUID)', format: 'uuid' });
const ApiCampaignNotFound = (): MethodDecorator =>
  ApiCodedError(404, 'Unknown campaign or one of another organization', [
    CAMPAIGN_ERROR_CODES.notFound,
  ]);
const ApiBadId = (): MethodDecorator =>
  ApiCodedError(400, 'The id is not a UUID, or a query parameter is invalid', [
    'validation_failed',
    'cursor_invalid',
  ]);

/**
 * Tenant campaigns of the cross-email correlation (step ATP-5 C11,
 * docs/plan/steps/45-atp-campaign-correlation.md; ADR-0117). Translation only; the logic is in
 * CampaignsService.
 */
@ApiTags('campaigns')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@ApiSecurity(API_KEY_SCHEME)
@UseFilters(CodedExceptionFilter)
@Controller({ path: 'campaigns', version: '1' })
export class CampaignsController {
  constructor(private readonly campaigns: CampaignsService) {}

  @Get()
  @RequirePermissions(CAMPAIGN_READ)
  @CursorList('v1')
  @ApiOperation({
    summary: 'List threat campaigns',
    description:
      'Campaigns of related inbound messages (shared email template, flagged URL, URL domain or ' +
      'attachment) correlated by the gateway, newest activity first: status, severity ' +
      '(`campaign-severity/1`, never decreasing), the key kind that seeded it, member, threat, ' +
      'malicious and recipient counts, first/last seen and the linked `email_threat` incident ' +
      '(holders of `threat_incidents:read`). Filters `status`, `severity`, `lastSeenAt` ranges ' +
      'and `messageId` (the campaigns of one message).' +
      SCOPE_RULE,
  })
  @ApiListQuery(CampaignListQuerySchema, CAMPAIGN_LIST_PARAMETERS)
  @ApiOkExample(CampaignPageSchema, X.page, 'One page of campaigns')
  @ApiListErrors()
  @ApiErrors(401, 403)
  @ApiInconsistentRead()
  list(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Query(new ZodValidationPipe(CampaignListQuerySchema)) query: CampaignListQuery,
  ): Promise<CampaignPage> {
    return this.campaigns.list(principal, scope, query);
  }

  @Get(':campaignId')
  @RequirePermissions(CAMPAIGN_READ)
  @ApiOperation({
    summary: 'Get a threat campaign',
    description:
      'The campaign with its indicator counts per kind, the top flagged URL domains and sender ' +
      'domains (display values) and the inputs of the severity rule.' +
      SCOPE_RULE,
  })
  @ApiCampaignId()
  @ApiOkExample(CampaignDetailSchema, X.detail, 'The campaign')
  @ApiBadId()
  @ApiErrors(401, 403)
  @ApiCampaignNotFound()
  @ApiInconsistentRead()
  get(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('campaignId') campaignId: string,
  ): Promise<CampaignDetailView> {
    return this.campaigns.get(principal, scope, campaignId);
  }

  @Get(':campaignId/members')
  @RequirePermissions(CAMPAIGN_READ, MESSAGE_READ)
  @CursorList('v1')
  @ApiOperation({
    summary: 'List the member messages of a threat campaign',
    description:
      'The related emails, newest first, in the Email Explorer summary shape and masking ' +
      '(subject withheld, recipients not listed) plus the member facts at join (threat, ATP ' +
      'severity, risk score, matched key kind, join time, campaign severity at join). Also ' +
      'requires `message:read`. Purged messages are left out.' +
      SCOPE_RULE,
  })
  @ApiCampaignId()
  @ApiListQuery(CampaignMembersQuerySchema, CAMPAIGN_PAGE_PARAMETERS)
  @ApiOkExample(CampaignMemberPageSchema, X.members, 'One page of member messages')
  @ApiListErrors()
  @ApiErrors(401, 403)
  @ApiCampaignNotFound()
  @ApiInconsistentRead()
  members(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('campaignId') campaignId: string,
    @Query(new ZodValidationPipe(CampaignMembersQuerySchema)) query: CampaignMembersQuery,
  ): Promise<CampaignMemberPage> {
    return this.campaigns.members(principal, scope, campaignId, query);
  }

  @Get(':campaignId/indicators')
  @RequirePermissions(CAMPAIGN_READ)
  @CursorList('v1')
  @ApiOperation({
    summary: 'List the indicators of a threat campaign',
    description:
      'Indicators (most messages first): template fingerprint, URLs (display value at most 512 ' +
      'characters, never fetched; show it defanged), flagged URL domains, attachment SHA-256, ' +
      'sender networks and domains, From / Reply-To / DKIM domains and impersonation targets, ' +
      'with message counts, first/last seen and (URL, attachment) the worst verdict seen. ' +
      'Filter `kind`.' +
      SCOPE_RULE,
  })
  @ApiCampaignId()
  @ApiListQuery(CampaignIndicatorsQuerySchema, CAMPAIGN_INDICATOR_PARAMETERS)
  @ApiOkExample(CampaignIndicatorPageSchema, X.indicators, 'One page of indicators')
  @ApiListErrors()
  @ApiErrors(401, 403)
  @ApiCampaignNotFound()
  @ApiInconsistentRead()
  indicators(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('campaignId') campaignId: string,
    @Query(new ZodValidationPipe(CampaignIndicatorsQuerySchema)) query: CampaignIndicatorsQuery,
  ): Promise<CampaignIndicatorPage> {
    return this.campaigns.indicators(principal, scope, campaignId, query);
  }

  @Get(':campaignId/timeline')
  @RequirePermissions(CAMPAIGN_READ)
  @ApiOperation({
    summary: 'Get the timeline of a threat campaign',
    description:
      'Member counts per hour (campaigns spanning at most 14 days) or per day (at most 400 ' +
      'buckets, by receive time) and the newest 200 campaign events (detected, severity raised, ' +
      'member milestones, reactivated, dormant, incident opened / linked) with their counts.' +
      SCOPE_RULE,
  })
  @ApiCampaignId()
  @ApiOkExample(CampaignTimelineSchema, X.timeline, 'The timeline')
  @ApiBadId()
  @ApiErrors(401, 403)
  @ApiCampaignNotFound()
  @ApiInconsistentRead()
  timeline(
    @CurrentScope() scope: TenantScope,
    @Param('campaignId') campaignId: string,
  ): Promise<CampaignTimelineView> {
    return this.campaigns.timeline(scope, campaignId);
  }
}
