/**
 * Route coverage of step ATP-7 G11 (docs/plan/steps/46-atp-bec-impersonation-ato.md, ADR-0118):
 * the 10 protected brand and trusted relationship routes with their `@covers` files, the
 * cross-tenant assertion (another organization's id answers like an unknown id on every route)
 * and the cursor encoding (v0, like the sibling BEC tenant data lists of the same module).
 * Consumed by the route inventory.
 */
import type { RouteCoverage } from './insights';

const E2E = 'apps/api/test/bec.e2e.test.ts';
const INT = 'apps/api/integration/bec.test.ts';
const ISOLATION = 'apps/api/integration/tenant-isolation-bec-brands.test.ts';

const entry = (route: string, cursor?: 'v0'): RouteCoverage => ({
  route,
  e2e: E2E,
  integration: INT,
  crossTenant: ISOLATION,
  ...(cursor && { cursor }),
});

export const COVERAGE: readonly RouteCoverage[] = Object.freeze([
  entry('get /api/v1/bec/protected-brands', 'v0'),
  entry('get /api/v1/bec/protected-brands/:id'),
  entry('post /api/v1/bec/protected-brands'),
  entry('patch /api/v1/bec/protected-brands/:id'),
  entry('delete /api/v1/bec/protected-brands/:id'),
  entry('get /api/v1/bec/trusted-relationships', 'v0'),
  entry('get /api/v1/bec/trusted-relationships/:id'),
  {
    ...entry('post /api/v1/bec/trusted-relationships'),
    // The recipient-on-another-organization refusal is asserted there.
    crossTenant: ISOLATION,
  },
  entry('patch /api/v1/bec/trusted-relationships/:id'),
  entry('delete /api/v1/bec/trusted-relationships/:id'),
]);
