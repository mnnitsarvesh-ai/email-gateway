/**
 * Route coverage of step ATP-5 (docs/plan/steps/45-atp-campaign-correlation.md C11): the 5
 * tenant campaign reads with their `@covers` files, the cross-tenant assertion (another
 * organization's campaign answers like an unknown id on every route) and the cursor encoding.
 * Consumed by the route inventory.
 */
import type { RouteCoverage } from './insights';

const E2E = 'apps/api/test/campaigns.e2e.test.ts';
const INT = 'apps/api/integration/campaigns.test.ts';
const ISOLATION = 'apps/api/integration/tenant-isolation-campaigns.test.ts';

const entry = (route: string, cursor?: 'v1'): RouteCoverage => ({
  route,
  e2e: E2E,
  integration: INT,
  crossTenant: ISOLATION,
  ...(cursor && { cursor }),
});

/** The routes of `NEW_IN_ATP_5` of the `campaigns` tag, in C11 order. */
export const COVERAGE: readonly RouteCoverage[] = Object.freeze([
  entry('get /api/v1/campaigns', 'v1'),
  entry('get /api/v1/campaigns/:campaignId'),
  entry('get /api/v1/campaigns/:campaignId/members', 'v1'),
  entry('get /api/v1/campaigns/:campaignId/indicators', 'v1'),
  entry('get /api/v1/campaigns/:campaignId/timeline'),
]);
