/**
 * Route coverage of step ATP-9 (docs/plan/steps/48-atp-monitoring-acceptance.md M5, contracts
 * §49): the false-positive candidate list, the review decision and the per-tenant
 * false-positive report, with their `@covers` files and the cross-tenant assertion (another
 * organization's signals and reviews are never listed, a review of another organization's
 * source event answers `404 false_positive_not_found`, report counts never cross
 * organizations). Consumed by the route inventory.
 */
import type { RouteCoverage } from './insights';

const E2E = 'apps/api/test/false-positives.e2e.test.ts';
const INT = 'apps/api/integration/false-positives.test.ts';
const ISOLATION = 'apps/api/integration/tenant-isolation-false-positives.test.ts';

const entry = (route: string, cursor?: 'v1'): RouteCoverage => ({
  route,
  e2e: E2E,
  integration: INT,
  crossTenant: ISOLATION,
  ...(cursor && { cursor }),
});

/** The routes of `NEW_IN_ATP_9`, in M5 order. */
export const COVERAGE: readonly RouteCoverage[] = Object.freeze([
  entry('get /api/v1/reports/false-positives'),
  entry('get /api/v1/false-positives', 'v1'),
  entry('put /api/v1/false-positives/:source/:sourceId/review'),
]);
