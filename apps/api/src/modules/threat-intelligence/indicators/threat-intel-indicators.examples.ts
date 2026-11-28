import type {
  BulkResult,
  BulkTenantIndicatorsBody,
  CreateTenantIndicatorBody,
  TenantIndicatorView,
  TenantSummary,
  UpdateTenantIndicatorBody,
} from './threat-intel-indicators.schemas';

/** OpenAPI examples of the tenant threat indicators (synthetic `.example` names only). */

export const TENANT_INDICATOR_LIST_PARAMETERS: Record<string, string> = {
  limit: 'Page size (1–100, default 25)',
  cursor: 'Signed cursor of the previous page (`nextCursor`)',
  sort: '`-id` (newest first)',
  type: 'Only these types (comma separated: url, domain, ip, cidr)',
  status: 'Only `active` or `suppressed` rows',
  expired: 'Only expired (`true`) or unexpired (`false`) rows',
  value: 'Only this value (normalized like a new indicator; needs exactly one `type`)',
};

export const CREATE_TENANT_INDICATOR_EXAMPLE = {
  type: 'domain',
  value: 'invoice-portal.example',
  severity: 'high',
  confidence: 100,
  category: 'phishing',
  reason: 'Lookalike of our billing portal seen in a campaign',
  tags: ['tlp:amber'],
  expiresAt: '2027-05-28T00:00:00.000Z',
} satisfies CreateTenantIndicatorBody;

export const TENANT_INDICATOR_EXAMPLE = {
  id: '61234',
  type: 'domain',
  value: 'invoice-portal.example',
  valueSha256: '5f8a3d2b1c0e9f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a',
  severity: 'high',
  confidence: 100,
  category: 'phishing',
  reason: 'Lookalike of our billing portal seen in a campaign',
  tags: ['tlp:amber'],
  status: 'active',
  expiresAt: '2027-05-28T00:00:00.000Z',
  expired: false,
  hitCount: 2,
  lastHitAt: '2026-11-28T08:00:00.000Z',
  addedByUserId: '0190f0f0-0000-7000-8000-0000000000a1',
  createdAt: '2026-11-28T09:30:00.000Z',
  updatedAt: '2026-11-28T09:30:00.000Z',
  version: 1795858200000,
} satisfies TenantIndicatorView;

export const BULK_BODY_EXAMPLE = {
  entries: [
    { type: 'domain', value: 'invoice-portal.example', severity: 'high' },
    { type: 'cidr', value: '198.51.100.0/24', severity: 'medium', category: 'spam' },
    { type: 'url', value: 'https://files.example/payload?id=7', severity: 'critical' },
  ],
} satisfies BulkTenantIndicatorsBody;

export const BULK_RESULT_EXAMPLE = {
  created: 2,
  exists: 1,
  invalid: 0,
  results: [
    { index: 0, result: 'exists', id: '61234' },
    { index: 1, result: 'created', id: '61240' },
    { index: 2, result: 'created', id: '61241' },
  ],
} satisfies BulkResult;

export const UPDATE_TENANT_INDICATOR_EXAMPLE = {
  version: 1795858200000,
  severity: 'medium',
  reason: 'Downgraded: the campaign has ended',
} satisfies UpdateTenantIndicatorBody;

export const TENANT_SUMMARY_EXAMPLE = {
  total: 42,
  limit: 10000,
  byType: { url: 10, domain: 25, ip: 4, cidr: 3 },
  byStatus: { active: 42, suppressed: 0 },
  expired: 5,
  platform: { enabledSources: 3, latestSuccessAt: '2026-11-28T09:10:12.000Z' },
} satisfies TenantSummary;
