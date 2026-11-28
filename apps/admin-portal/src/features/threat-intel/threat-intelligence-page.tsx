'use client';

import { PageHeader } from '@/components/page-header';
import { useMe } from '@/lib/auth/me';
import { RouteGate } from '@/lib/auth/route-gate';
import { GatedTabs, type TabDefinition } from '@/features/reports/gated-tabs';
import { navGate } from '@/features/reports/nav-gate';
import { LookupTab } from './lookup-tab';
import { PlatformHashesTab, PlatformIndicatorsTab } from './platform-catalog-tabs';
import { SearchTab } from './search-tab';
import { SourcesTab } from './sources-tab';
import { TenantIndicatorsTab } from './tenant-indicators-tab';

export { CATALOG_URL_SHAPE, HASHES_URL_SHAPE } from './platform-catalog-tabs';

/**
 * Page 15 tabs (step 6.1 lookup, steps 4.2/4.3 catalogue, step ATP-1 §10.5): tenant tabs for
 * `threat_intel:read` (writes in "Our indicators" need `threat_intel:manage` + MFA), platform
 * tabs only for `platform:threat_intel_manage`. Ids `hashes` and `indicators` keep the links of
 * earlier steps working.
 */
const TENANT_TABS: readonly TabDefinition[] = [
  { id: 'lookup', label: 'Lookup', ops: ['ThreatIntelligenceController_lookup_v1'] },
  { id: 'ours', label: 'Our indicators', ops: ['ThreatIntelIndicatorsController_list_v1'] },
];
const PLATFORM_TABS: readonly TabDefinition[] = [
  { id: 'feeds', label: 'Platform — Feeds', ops: ['ThreatIntelSourcesController_list_v1'] },
  { id: 'indicators', label: 'Platform — Indicators', ops: ['ThreatIndicatorsController_list_v1'] },
  { id: 'hashes', label: 'Platform — Hashes', ops: ['ThreatHashesController_list_v1'] },
  { id: 'search', label: 'Platform — Search', ops: ['ThreatIntelSearchController_search_v1'] },
];

/** `/threat-intelligence` (design §1.3 row 15; step ATP-1). */
export function ThreatIntelligencePage() {
  const me = useMe();
  // A platform organization has no tenant indicators of its own (an override acts as a tenant).
  const platformOrg = me.data?.organization.kind === 'platform';
  const tabs = [
    ...TENANT_TABS.filter((tab) => !(platformOrg && tab.id === 'ours')),
    ...PLATFORM_TABS,
  ];
  return (
    <RouteGate gate={navGate('threat-intelligence')}>
      <div className="flex flex-col gap-4">
        <PageHeader
          title="Threat intelligence"
          description="Check a hash, URL, domain or IP address against threat intelligence, and manage your organization's own indicators."
        />
        <GatedTabs
          tabs={tabs}
          label="Threat intelligence"
          keepParams={[]}
          render={(tab) => {
            switch (tab) {
              case 'lookup':
                return <LookupTab />;
              case 'ours':
                return <TenantIndicatorsTab />;
              case 'feeds':
                return <SourcesTab />;
              case 'indicators':
                return <PlatformIndicatorsTab />;
              case 'hashes':
                return <PlatformHashesTab />;
              default:
                return <SearchTab />;
            }
          }}
        />
      </div>
    </RouteGate>
  );
}
