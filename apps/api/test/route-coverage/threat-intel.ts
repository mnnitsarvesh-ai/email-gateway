/**
 * Route coverage of step ATP-1 (docs/plan/steps/39-atp-threat-intelligence.md §6.2, §10.4): the 25
 * new threat-intelligence operations with the test files that carry their `@covers` marker, their
 * cross-tenant assertion and their cursor encoding. Platform routes (sources, sync runs, search,
 * suppression) are platform-only (`platform:threat_intel_manage`, platform users; tenants get 403,
 * and the isolation suite also proves they never return tenant rows); the tenant indicator routes
 * take the organization from the authenticated scope (another organization's indicators answer
 * like unknown ids: tenant-isolation-threat-intel). The changed lookup stays in the insights
 * manifest. Consumed by the route inventory (`route-coverage/index.ts`).
 */
import type { RouteCoverage } from './insights';

const E2E_PLATFORM = 'apps/api/test/threat-intel-platform.e2e.test.ts';
const E2E_TENANT = 'apps/api/test/threat-intel-tenant.e2e.test.ts';
const INT_PLATFORM = 'apps/api/integration/threat-intel-platform.test.ts';
const INT_TENANT = 'apps/api/integration/threat-intel-tenant.test.ts';
const ISOLATION = 'apps/api/integration/tenant-isolation-threat-intel.test.ts';

const PLATFORM_ONLY = {
  na: 'platform-only',
  why:
    'Platform permission only (platform organization users; tenants get 403); platform tables ' +
    'and platform rows only, never tenant indicators (asserted in tenant-isolation-threat-intel)',
} as const;

const platform = (route: string, cursor?: 'v1'): RouteCoverage => ({
  route,
  e2e: E2E_PLATFORM,
  integration: INT_PLATFORM,
  crossTenant: PLATFORM_ONLY,
  ...(cursor && { cursor }),
});

const tenant = (route: string, cursor?: 'v1'): RouteCoverage => ({
  route,
  e2e: E2E_TENANT,
  integration: INT_TENANT,
  crossTenant: ISOLATION,
  ...(cursor && { cursor }),
});

export const COVERAGE: readonly RouteCoverage[] = Object.freeze([
  platform('get /api/v1/platform/threat-intel/sources', 'v1'),
  platform('post /api/v1/platform/threat-intel/sources'),
  platform('get /api/v1/platform/threat-intel/sources/:publicId'),
  platform('patch /api/v1/platform/threat-intel/sources/:publicId'),
  platform('delete /api/v1/platform/threat-intel/sources/:publicId'),
  platform('put /api/v1/platform/threat-intel/sources/:publicId/credential'),
  platform('delete /api/v1/platform/threat-intel/sources/:publicId/credential'),
  platform('post /api/v1/platform/threat-intel/sources/:publicId/licence-confirmation'),
  platform('post /api/v1/platform/threat-intel/sources/:publicId/enable'),
  platform('post /api/v1/platform/threat-intel/sources/:publicId/disable'),
  platform('post /api/v1/platform/threat-intel/sources/:publicId/sync'),
  platform('get /api/v1/platform/threat-intel/sources/:publicId/sync-runs', 'v1'),
  platform('get /api/v1/platform/threat-intel/sync-runs/:id'),
  platform('get /api/v1/platform/threat-intel/search'),
  platform('post /api/v1/platform/threat-indicators/:id/suppress'),
  platform('post /api/v1/platform/threat-indicators/:id/unsuppress'),
  platform('post /api/v1/platform/threat-hashes/:sha256/sources/:source/suppress'),
  platform('post /api/v1/platform/threat-hashes/:sha256/sources/:source/unsuppress'),
  tenant('get /api/v1/threat-intelligence/indicators', 'v1'),
  tenant('post /api/v1/threat-intelligence/indicators'),
  tenant('post /api/v1/threat-intelligence/indicators/bulk'),
  tenant('get /api/v1/threat-intelligence/indicators/:id'),
  tenant('patch /api/v1/threat-intelligence/indicators/:id'),
  tenant('delete /api/v1/threat-intelligence/indicators/:id'),
  tenant('get /api/v1/threat-intelligence/summary'),
]);
