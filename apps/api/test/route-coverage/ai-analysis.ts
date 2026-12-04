/**
 * Route coverage of step ATP-8 (docs/plan/steps/47-atp-ai-assisted-analysis.md A10, contracts
 * §48): the status, the three analyses and the authorization list, grant and revoke, with their
 * `@covers` files and the cross-tenant assertion (another organization's message, incident,
 * campaign or authorization answers like an unknown id; authorizations are never listed across
 * organizations). Consumed by the route inventory.
 */
import type { RouteCoverage } from './insights';

const E2E = 'apps/api/test/ai-analysis.e2e.test.ts';
const INT = 'apps/api/integration/ai-analysis.test.ts';
const ISOLATION = 'apps/api/integration/tenant-isolation-ai-analysis.test.ts';

const entry = (route: string): RouteCoverage => ({
  route,
  e2e: E2E,
  integration: INT,
  crossTenant: ISOLATION,
});

/** The routes of `NEW_IN_ATP_8` of the `ai-analysis` tag, in A10 order. */
export const COVERAGE: readonly RouteCoverage[] = Object.freeze([
  entry('get /api/v1/ai-analysis/status'),
  entry('post /api/v1/ai-analysis/messages/:messageId'),
  entry('post /api/v1/ai-analysis/incidents/:incidentId'),
  entry('post /api/v1/ai-analysis/campaigns/:campaignId'),
  entry('get /api/v1/ai-analysis/authorizations'),
  entry('post /api/v1/ai-analysis/authorizations'),
  entry('post /api/v1/ai-analysis/authorizations/:authorizationId/revoke'),
]);
