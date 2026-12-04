import {
  applyDecorators,
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Put,
  Query,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiBody,
  ApiOperation,
  ApiParam,
  ApiSecurity,
  ApiTags,
} from '@nestjs/swagger';
import {
  CurrentPrincipal,
  CurrentScope,
  CursorList,
  RequirePermissions,
} from '../../../auth-contracts/decorators';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { ApiCodedError } from '../../../http/coded-exception';
import { ACCESS_TOKEN_SCHEME, API_KEY_SCHEME } from '../../../http/openapi';
import { zodToOpenApi } from '../../../validation/zod-openapi';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { Client } from '../../auth/client-context.decorator';
import { ApiErrors } from '../../auth/api-docs';
import type { ClientContext } from '../../auth/services/session.service';
import {
  ApiInconsistentRead,
  ApiListErrors,
  ApiListQuery,
  ApiOkExample,
} from '../../messages/api-docs';
import {
  FALSE_POSITIVE_CANDIDATE_EXAMPLE as EXAMPLE,
  FALSE_POSITIVE_SOURCES,
  FALSE_POSITIVES_READ,
  FALSE_POSITIVES_REVIEW,
  FalsePositiveCandidateSchema,
  type FalsePositiveCandidateView,
  type FalsePositiveListQuery,
  FalsePositiveListQuerySchema,
  type FalsePositivePage,
  FalsePositivePageSchema,
  type FalsePositiveReviewBody,
  FalsePositiveReviewBodySchema,
} from '../dto/false-positives.schemas';
import { FALSE_POSITIVE_ERROR_CODES } from '../false-positives.errors';
import { FalsePositivesService } from '../services/false-positives.service';

const SCOPE_RULE =
  ' Your organization’s signals only (tenant from the authenticated session or API key, never ' +
  'from a header). Content-free: public ids, enums, reason codes and times, never an address, ' +
  'subject, URL or file name.';

/** Query parameter descriptions of the candidate list. */
export const FALSE_POSITIVE_LIST_PARAMETERS: Record<string, string> = {
  from: 'Inclusive start (ISO 8601); default `to` minus 7 days; the window is at most 90 days',
  to: 'Exclusive end (ISO 8601); default now',
  source: '`bec_feedback`, `quarantine_release` or `url_warn_continue`',
  review: '`pending` (no review yet, default), `reviewed` or `all`',
  detector: '`bec`, `url`, or the released quarantine entry’s primary engine',
  cursor: '`nextCursor` of the previous page',
  limit: 'Page size, 1-100 (default 50)',
};

const PAGE_EXAMPLE: FalsePositivePage = {
  data: [EXAMPLE],
  nextCursor: null,
};

const ApiSourceParams = (): MethodDecorator =>
  applyDecorators(
    ApiParam({ name: 'source', description: 'Signal source', enum: [...FALSE_POSITIVE_SOURCES] }),
    ApiParam({
      name: 'sourceId',
      description:
        'Source event public id (UUID): the BEC feedback id, the released quarantine entry id or ' +
        'the click id',
      format: 'uuid',
    }),
  );

/**
 * False-positive signals and review decisions (step ATP-9 M5,
 * docs/plan/steps/48-atp-monitoring-acceptance.md; contracts §49; ADR-0120). Translation only;
 * the logic is in FalsePositivesService.
 */
@ApiTags('false-positives')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@ApiSecurity(API_KEY_SCHEME)
@Controller({ path: 'false-positives', version: '1' })
export class FalsePositivesController {
  constructor(private readonly falsePositives: FalsePositivesService) {}

  @Get()
  @RequirePermissions(FALSE_POSITIVES_READ)
  @CursorList('v1')
  @ApiOperation({
    summary: 'List false-positive candidates',
    description:
      'Signals that a detection was probably wrong, computed on read from the read replica (no ' +
      'copy): the first false-positive feedback of a BEC result (`bec_feedback`; a later ' +
      'marking of the same result by another analyst is not a second signal), the first ' +
      'dispatched or delivered ' +
      'release of a policy quarantine entry (`quarantine_release`) and clicks that continued ' +
      'past a URL warning (`url_warn_continue`), newest first (`occurredAt` desc, then source ' +
      'and source id), each with its detector, the message (public id and receive time), up to ' +
      '16 reason codes, source details and the stored review decision (`null` while pending). ' +
      'Filters `source`, `detector` and `review` (`pending` by default). Window default the ' +
      'last 7 days, at most 90 days (`400 validation_failed`). Pages follow the v1 list ' +
      'contract (`{ data, nextCursor }`); the signed cursor is bound to the filters, your ' +
      'organization and the first page’s window. Requires `false_positives:read`.' +
      SCOPE_RULE,
  })
  @ApiListQuery(FalsePositiveListQuerySchema, FALSE_POSITIVE_LIST_PARAMETERS)
  @ApiOkExample(FalsePositivePageSchema, PAGE_EXAMPLE, 'One page of candidates')
  @ApiListErrors()
  @ApiErrors(401, 403)
  @ApiInconsistentRead()
  list(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Query(new ZodValidationPipe(FalsePositiveListQuerySchema)) query: FalsePositiveListQuery,
  ): Promise<FalsePositivePage> {
    return this.falsePositives.list(principal, scope, query);
  }

  @Put(':source/:sourceId/review')
  @RequirePermissions(FALSE_POSITIVES_REVIEW)
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Record a false-positive review decision',
    description:
      'Stores your decision on one signal: `verdict` `confirmed_false_positive`, ' +
      '`not_false_positive` or `inconclusive`, and an optional `note` (at most 500 characters; ' +
      'never put addresses or message content in it). One decision per signal: the same body ' +
      'again changes nothing (no new audit row), a different verdict or note replaces it. ' +
      'The decision keeps a content-free snapshot (detector, reason codes) so the report does ' +
      'not depend on source rows that expire. A review never changes the message, the ' +
      'quarantine entry, BEC suppressions or the policy: tune in those tools. Audited ' +
      '`false_positive.reviewed` (before and after verdict; the note’s length only) and ' +
      'counted in `fp_reviews_total`. A source event of another organization, an unknown one, ' +
      'a malformed id or an event that is not a signal (a click with another decision, a ' +
      'release of a non-policy entry, a false-negative feedback) answers ' +
      '`404 false_positive_not_found`. Returns the candidate with its review. Requires ' +
      '`false_positives:review`.' +
      SCOPE_RULE,
  })
  @ApiSourceParams()
  @ApiBody({
    schema: zodToOpenApi(FalsePositiveReviewBodySchema, { io: 'input' }),
    examples: {
      confirmed: {
        value: { verdict: 'confirmed_false_positive', note: 'Vendor portal; allow-listed' },
      },
      notFalsePositive: { value: { verdict: 'not_false_positive' } },
    },
  })
  @ApiOkExample(FalsePositiveCandidateSchema, EXAMPLE, 'The candidate with the stored review')
  @ApiCodedError(400, 'The body is invalid (`validation_failed`)', ['validation_failed'])
  @ApiErrors(401, 403)
  @ApiCodedError(
    404,
    'Unknown signal, one of another organization, or an event that is not a false-positive signal',
    [FALSE_POSITIVE_ERROR_CODES.notFound],
  )
  review(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('source') source: string,
    @Param('sourceId') sourceId: string,
    @Body(new ZodValidationPipe(FalsePositiveReviewBodySchema)) body: FalsePositiveReviewBody,
    @Client() client: ClientContext,
  ): Promise<FalsePositiveCandidateView> {
    return this.falsePositives.review(principal, scope, source, sourceId, body, client.ip);
  }
}
