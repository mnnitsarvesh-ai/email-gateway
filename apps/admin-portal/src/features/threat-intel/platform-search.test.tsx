import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ListItem } from '@/lib/api/types';
import {
  apiErrorJson,
  currentTestUrl,
  expectNoAxeViolations,
  expectRequestMatchesContract,
  mockApi,
  okJson,
  renderWithProviders,
} from '@/test';
import { searchSchema } from './schemas';
import { source } from './test-data';
import { ThreatIntelligencePage } from './threat-intelligence-page';

const feedRow: ListItem<'ThreatIndicatorsController_list_v1'> = {
  id: '801',
  type: 'domain',
  value: 'phish.feed.example.test',
  valueSha256: 'd'.repeat(64),
  severity: 'critical',
  category: 'phishing',
  source: 'feed:acme-phish',
  reason: null,
  expiresAt: null,
  addedByUserId: null,
  firstSeenAt: '2026-11-20T00:00:00.000Z',
  lastSeenAt: '2026-11-27T00:00:00.000Z',
  createdAt: '2026-11-20T00:00:00.000Z',
  updatedAt: '2026-11-27T00:00:00.000Z',
  confidence: 95,
  sourceKind: 'feed',
  sourcePublicId: source().id,
  trust: 'medium',
  effectiveConfidence: 70,
  gate: 'suspicious',
  status: 'active',
  suppressedAt: null,
  suppressionReason: null,
  tags: ['tlp:green'],
  listedAt: '2026-11-20T00:00:00.000Z',
  hitCount: 12,
  lastHitAt: '2026-11-27T00:00:00.000Z',
};

const hashRow: ListItem<'ThreatHashesController_list_v1'> = {
  sha256: 'e'.repeat(64),
  md5: null,
  severity: 'high',
  family: null,
  source: 'feed:acme-phish',
  reason: null,
  expiresAt: null,
  addedByUserId: null,
  firstSeenAt: '2026-11-20T00:00:00.000Z',
  lastSeenAt: '2026-11-27T00:00:00.000Z',
  createdAt: '2026-11-20T00:00:00.000Z',
  updatedAt: '2026-11-27T00:00:00.000Z',
  confidence: 90,
  sourceKind: 'feed',
  sourcePublicId: source().id,
  trust: 'high',
  effectiveConfidence: 90,
  gate: 'malicious',
  status: 'suppressed',
  suppressedAt: '2026-11-27T10:00:00.000Z',
  suppressionReason: 'False positive: vendor installer',
  tags: [],
  listedAt: '2026-11-20T00:00:00.000Z',
  hitCount: 0,
  lastHitAt: null,
};

describe('Threat intelligence: platform indicators, hashes and search (step ATP-1)', () => {
  it('indicators: gate, trust, confidence, filters (source, status, minimum confidence); suppress a feed row with a reason', async () => {
    const seen: URLSearchParams[] = [];
    let suppress: { id: string; body: unknown } | null = null;
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [source()], nextCursor: null }),
      ThreatIndicatorsController_list_v1: ({ url }) => (
        seen.push(url.searchParams),
        okJson({ data: [feedRow], nextCursor: null })
      ),
      ThreatIndicatorsController_suppress_v1: ({ params, body }) => (
        (suppress = { id: params.id!, body }),
        okJson({ ...feedRow, status: 'suppressed', suppressionReason: 'FP' })
      ),
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: '/threat-intelligence?tab=indicators',
      role: 'platform_admin',
    });
    expect(await screen.findByText('phish.feed.example.test')).toBeInTheDocument();
    expect(screen.getByText('Suspicious')).toBeInTheDocument();
    expect(screen.getByText('95 → 70')).toBeInTheDocument();
    await expectNoAxeViolations(container);
    await user.click(screen.getByRole('combobox', { name: 'Status' }));
    await user.click(await screen.findByRole('option', { name: 'Active' }));
    await waitFor(() => expect(currentTestUrl()).toContain('status=active'));
    await user.click(screen.getByRole('combobox', { name: 'Minimum confidence' }));
    await user.click(await screen.findByRole('option', { name: '80 or more' }));
    await waitFor(() => expect(seen.at(-1)?.get('minConfidence')).toBe('80'));
    await user.click(screen.getByRole('combobox', { name: 'Feed' }));
    await user.click(await screen.findByRole('option', { name: /Acme phishing list/ }));
    await waitFor(() => expect(seen.at(-1)?.get('sourceId')).toBe(source().id));

    await user.click(screen.getByRole('button', { name: /Actions for domain indicator/ }));
    // Feed rows cannot be removed (suppress instead).
    expect(screen.queryByRole('menuitem', { name: 'Remove' })).not.toBeInTheDocument();
    await user.click(await screen.findByRole('menuitem', { name: 'Suppress' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText(/Syncs never undo a suppression/)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/^Reason/), 'False positive: partner portal');
    await user.click(within(dialog).getByRole('button', { name: 'Suppress' }));
    await waitFor(() =>
      expect(suppress).toEqual({ id: '801', body: { reason: 'False positive: partner portal' } }),
    );
    expectRequestMatchesContract('ThreatIndicatorsController_suppress_v1', suppress!.body);
  });

  it('hashes: one row per hash and source; unsuppress keyed by the composite (hash, source)', async () => {
    let unsuppress: { sha256: string; source: string } | null = null;
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [], nextCursor: null }),
      ThreatHashesController_list_v1: () =>
        okJson({
          data: [
            hashRow,
            {
              ...hashRow,
              source: 'analyst',
              sourceKind: 'analyst',
              status: 'active',
              trust: 'authoritative',
              confidence: 100,
              effectiveConfidence: 100,
              suppressionReason: null,
            },
          ],
          nextCursor: null,
        }),
      ThreatHashesController_unsuppress_v1: ({ params }) => (
        (unsuppress = { sha256: params.sha256!, source: params.source! }),
        okJson({ ...hashRow, status: 'active' })
      ),
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: '/threat-intelligence?tab=hashes',
      role: 'platform_admin',
    });
    expect(await screen.findByText('False positive: vendor installer')).toBeInTheDocument();
    expect(screen.getByText('Suppressed')).toBeInTheDocument();
    expect(screen.getByText('Authoritative (analyst)')).toBeInTheDocument();
    await expectNoAxeViolations(container);
    await user.click(screen.getByRole('button', { name: /from feed:acme-phish/ }));
    expect(screen.queryByRole('menuitem', { name: 'Remove' })).not.toBeInTheDocument();
    await user.click(await screen.findByRole('menuitem', { name: 'Unsuppress' }));
    const dialog = await screen.findByRole('alertdialog');
    await user.type(within(dialog).getByLabelText(/^Reason/), 'Vendor fixed');
    await user.click(within(dialog).getByRole('button', { name: 'Unsuppress' }));
    await waitFor(() =>
      expect(unsuppress).toEqual({ sha256: 'e'.repeat(64), source: 'feed:acme-phish' }),
    );
  });

  it('search: aggregate gate, score and per-source rows with names (platform view)', async () => {
    let params: URLSearchParams | null = null;
    mockApi({
      ThreatIntelSearchController_search_v1: ({ url }) => (
        (params = url.searchParams),
        okJson({
          type: 'domain',
          valueSha256: 'd'.repeat(64),
          gate: 'suspicious',
          reputationScore: 75,
          sources: 2,
          rows: [
            {
              table: 'indicator',
              id: '801',
              type: 'domain',
              value: 'phish.feed.example.test',
              sourceKind: 'feed',
              source: 'feed:acme-phish',
              sourceId: source().id,
              sourceName: 'Acme phishing list',
              sourceEnabled: true,
              trust: 'medium',
              severity: 'critical',
              category: 'phishing',
              confidence: 95,
              effectiveConfidence: 70,
              gate: 'suspicious',
              status: 'active',
              matching: true,
              expiresAt: null,
              firstSeenAt: '2026-11-20T00:00:00.000Z',
              lastSeenAt: '2026-11-27T00:00:00.000Z',
              listedAt: '2026-11-20T00:00:00.000Z',
              hitCount: 12,
              lastHitAt: null,
              tags: ['tlp:green'],
            },
            {
              table: 'indicator',
              id: '802',
              type: 'domain',
              value: 'phish.feed.example.test',
              sourceKind: 'feed',
              source: 'feed:old-list',
              sourceId: '01930000-0000-7000-8000-00000000a009',
              sourceName: 'Old list',
              sourceEnabled: false,
              trust: 'low',
              severity: 'high',
              category: null,
              confidence: 50,
              effectiveConfidence: 50,
              gate: 'suspicious',
              status: 'suppressed',
              matching: false,
              expiresAt: null,
              firstSeenAt: '2026-11-20T00:00:00.000Z',
              lastSeenAt: '2026-11-21T00:00:00.000Z',
              listedAt: '2026-11-20T00:00:00.000Z',
              hitCount: 0,
              lastHitAt: null,
              tags: [],
            },
          ],
        })
      ),
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: '/threat-intelligence?tab=search',
      role: 'platform_admin',
    });
    const form = await screen.findByRole('form', { name: 'Cross-source search' });
    await user.type(within(form).getByLabelText(/^Value/), 'phish.feed.example.test');
    await user.click(within(form).getByRole('button', { name: 'Search' }));
    expect(await screen.findByText('Acme phishing list')).toBeInTheDocument();
    expect(params!.get('type')).toBe('domain');
    expect(screen.getByText('75 / 100')).toBeInTheDocument();
    expect(screen.getByText('feed:old-list (disabled)')).toBeInTheDocument();
    await expectNoAxeViolations(container);
    expect(searchSchema.parse({ type: 'sha256', value: 'A'.repeat(64) }).value).toBe(
      'a'.repeat(64),
    );
    expect(searchSchema.safeParse({ type: 'cidr', value: '10.0.0.0/8' }).success).toBe(false);
    expect(searchSchema.safeParse({ type: 'email', value: 'User@Example.test' }).success).toBe(
      true,
    );
  });

  it('search errors show the code and request id', async () => {
    mockApi({
      ThreatIntelSearchController_search_v1: () =>
        apiErrorJson(429, 'rate_limited', 'Too many searches', { requestId: 'req-s-1' }),
    });
    const { user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: '/threat-intelligence?tab=search',
      role: 'platform_admin',
    });
    const form = await screen.findByRole('form', { name: 'Cross-source search' });
    await user.type(within(form).getByLabelText(/^Value/), 'x.example.test');
    await user.click(within(form).getByRole('button', { name: 'Search' }));
    expect(await screen.findByText('rate_limited')).toBeInTheDocument();
    expect(screen.getByText('req-s-1')).toBeInTheDocument();
  });
});
