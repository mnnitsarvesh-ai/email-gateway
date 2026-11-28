import { Controller, Get, Query, UseFilters } from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { RequireMfa, RequirePermissions, UserOnly } from '../../../auth-contracts/decorators';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { CodedExceptionFilter } from '../../../http/coded-exception';
import { ACCESS_TOKEN_SCHEME } from '../../../http/openapi';
import { RateLimit } from '../../../rate-limit/rate-limit.decorator';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import { Client } from '../../auth/client-context.decorator';
import { CurrentUser } from '../../auth/current-user.decorator';
import type { ClientContext } from '../../auth/services/session.service';
import { ApiQueryFrom } from '../../organizations/api-docs';
import { ApiOkExample } from '../../reports/api-docs';
import { PLATFORM_THREAT_INTEL_MANAGE } from '../../scans/api-docs';
import { SEARCH_EXAMPLE } from '../api-docs';
import {
  type SearchQuery,
  SearchQuerySchema,
  type SearchResponse,
  SearchResponseSchema,
} from '../dto/threat-intel-sources.schemas';
import { ThreatIntelSearchService } from '../services/threat-intel-search.service';

/**
 * `GET /platform/threat-intel/search` (step ATP-1 §6.2): every platform row listing a value across
 * sources. Platform users only, MFA, `platform:threat_intel_manage`, the shared 60/min bucket.
 */
@ApiTags('platform')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@UserOnly()
@UseFilters(CodedExceptionFilter)
@RateLimit({ bucket: 'threat-intel-platform', limit: 60, windowSeconds: 60, by: 'principal' })
@Controller({ path: 'platform/threat-intel', version: '1' })
export class ThreatIntelSearchController {
  constructor(private readonly searches: ThreatIntelSearchService) {}

  @Get('search')
  @RequirePermissions(PLATFORM_THREAT_INTEL_MANAGE)
  @RequireMfa()
  @ApiOperation({
    summary: 'Search a value across every platform threat-intelligence source',
    description:
      'Normalizes `value` like the engines (a domain also finds rows of its parent domains, an ' +
      'IP the networks covering it) and returns every platform row listing it — indicators and ' +
      'hashes, every source, every status, expired included — with source name and kind, trust, ' +
      'severity, category, stored and effective confidence, gate, status, whether the engines ' +
      'use it (`matching`), dates, sightings and tags; plus the deciding gate over the matching ' +
      'rows, the display-only reputation score and the number of sources. Tenant indicators ' +
      'are never read. Audited `threat_intel.searched` (the value’s SHA-256 only). From the ' +
      'read replica.',
  })
  @ApiQueryFrom(SearchQuerySchema)
  @ApiOkExample(SearchResponseSchema, SEARCH_EXAMPLE)
  search(
    @CurrentUser() principal: UserPrincipal,
    @Query(new ZodValidationPipe(SearchQuerySchema)) query: SearchQuery,
    @Client() client: ClientContext,
  ): Promise<SearchResponse> {
    return this.searches.search(principal, query, client);
  }
}
