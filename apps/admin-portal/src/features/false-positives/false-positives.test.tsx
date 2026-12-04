import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { expectNoAxeViolations, mockApi, okJson, renderWithProviders } from '@/test';
import { FalsePositivesPage } from './false-positives-page';
import {
  type FalsePositiveCandidate,
  type FalsePositivesReport,
  formatRate,
  tuningLinks,
} from './model';

const SOURCE_ID = '0193b0a0-1c2d-7e3f-8a4b-5c6d7e8f9a11';
const MESSAGE_ID = '0193b0a0-3333-7e3f-8a4b-5c6d7e8f9a13';

const candidate = (patch: Partial<FalsePositiveCandidate> = {}): FalsePositiveCandidate => ({
  id: `quarantine_release:${SOURCE_ID}`,
  source: 'quarantine_release',
  sourceId: SOURCE_ID,
  occurredAt: '2026-12-03T14:05:12.000Z',
  detector: 'url',
  message: { id: MESSAGE_ID, receivedAt: '2026-12-03T13:58:40.120Z' },
  reasonCodes: ['url.credential_form'],
  detail: { releaseMode: 'operator', releaseStatus: 'delivered' },
  review: null,
  ...patch,
});

const report = (): FalsePositivesReport => ({
  version: 'fp-report/1',
  window: { from: '2026-11-27T09:00:00.000Z', to: '2026-12-04T10:00:00.000Z' },
  generatedAt: '2026-12-04T09:30:00.000Z',
  sources: [
    { source: 'bec_feedback', signals: 3, base: 41, rate: 0.0732 },
    { source: 'quarantine_release', signals: 12, base: 310, rate: 0.0387 },
    { source: 'url_warn_continue', signals: 0, base: 0, rate: null },
  ],
  byDetector: [{ detector: 'url', signals: 12 }],
  reviews: {
    confirmedFalsePositive: 6,
    notFalsePositive: 4,
    inconclusive: 1,
    pending: 13,
    confirmedRate: 0.6,
  },
  topConfirmedReasonCodes: [{ code: 'url.credential_form', count: 4 }],
});

const page = (data: FalsePositiveCandidate[]) => ({ data, nextCursor: null });

describe('false-positive page (step ATP-9 M8)', () => {
  it('shows the rate cards and the pending candidates; filters go to the query', async () => {
    const queries: URLSearchParams[] = [];
    mockApi({
      ReportsController_falsePositives_v1: () => okJson(report()),
      FalsePositivesController_list_v1: ({ url }) => {
        queries.push(url.searchParams);
        return okJson(page([candidate()]));
      },
    });
    const { container } = renderWithProviders(<FalsePositivesPage />, {
      route: '/false-positives?source=quarantine_release',
      role: 'security_analyst',
    });
    const table = await screen.findByRole('table', { name: 'False-positive candidates' });
    await within(table).findByText('Policy quarantine release');
    expect(within(table).getByText('url.credential_form')).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: /Email details/ })).toHaveAttribute(
      'href',
      `/messages/${MESSAGE_ID}`,
    );
    expect(await screen.findByText('7.3 %')).toBeInTheDocument();
    expect(screen.getByText('12 signals of 310')).toBeInTheDocument();
    // The zero-base source shows no rate.
    expect(screen.getByText('No base in this range')).toBeInTheDocument();
    expect(screen.getByText('60.0 %')).toBeInTheDocument();
    expect(queries[0]?.get('source')).toBe('quarantine_release');
    expect(queries[0]?.get('review')).toBe('pending');
    expect(queries[0]?.get('from')).toEqual(expect.any(String));
    await expectNoAxeViolations(container);
  });

  it('records a review from the drawer and refreshes the list', async () => {
    const bodies: unknown[] = [];
    let reviewed = false;
    mockApi({
      ReportsController_falsePositives_v1: () => okJson(report()),
      FalsePositivesController_list_v1: () => okJson(page(reviewed ? [] : [candidate()])),
      FalsePositivesController_review_v1: ({ params, body }) => {
        bodies.push({ params, body });
        reviewed = true;
        return okJson(
          candidate({
            review: {
              verdict: 'confirmed_false_positive',
              note: 'Vendor portal',
              reviewedBy: { id: '0193b0a0-aaaa-7bbb-8ccc-0123456789ab', name: 'Dana' },
              reviewedAt: '2026-12-04T09:00:00.000Z',
            },
          }),
        );
      },
    });
    const { user } = renderWithProviders(<FalsePositivesPage />, {
      route: '/false-positives',
      role: 'security_analyst',
    });
    const table = await screen.findByRole('table', { name: 'False-positive candidates' });
    await within(table).findByText('Policy quarantine release');
    await user.click(screen.getByRole('button', { name: /Actions for/ }));
    await user.click(await screen.findByRole('menuitem', { name: 'Review' }));
    const drawer = await screen.findByRole('dialog', { name: 'Review false-positive signal' });
    expect(within(drawer).getByRole('link', { name: 'Open Email Details' })).toHaveAttribute(
      'href',
      `/messages/${MESSAGE_ID}`,
    );
    expect(within(drawer).getByRole('link', { name: 'Tune in URL protection' })).toHaveAttribute(
      'href',
      '/url-protection',
    );
    await user.click(within(drawer).getByRole('radio', { name: /Confirmed false positive/ }));
    await user.type(within(drawer).getByLabelText('Note (optional)'), 'Vendor portal');
    await user.click(within(drawer).getByRole('button', { name: 'Save review' }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      params: { source: 'quarantine_release', sourceId: SOURCE_ID },
      body: { verdict: 'confirmed_false_positive', note: 'Vendor portal' },
    });
    await waitFor(() =>
      expect(
        screen.queryByRole('dialog', { name: 'Review false-positive signal' }),
      ).not.toBeInTheDocument(),
    );
    expect(await screen.findByText('Nothing to review')).toBeInTheDocument();
  });

  it('shows no review control without false_positives:review', async () => {
    mockApi({
      ReportsController_falsePositives_v1: () => okJson(report()),
      FalsePositivesController_list_v1: () => okJson(page([candidate()])),
    });
    renderWithProviders(<FalsePositivesPage />, {
      route: '/false-positives',
      role: 'compliance_auditor',
    });
    const table = await screen.findByRole('table', { name: 'False-positive candidates' });
    await within(table).findByText('Policy quarantine release');
    expect(screen.queryByRole('button', { name: /Actions for/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save review' })).not.toBeInTheDocument();
  });

  it('is refused without false_positives:read', async () => {
    renderWithProviders(<FalsePositivesPage />, { role: 'read_only_user' });
    expect(await screen.findByText(/false_positives:read/)).toBeInTheDocument();
  });
});

describe('false-positive model', () => {
  it('formats rates and picks the tuning pages per source', () => {
    expect(formatRate(null)).toBe('—');
    expect(formatRate(0.4091)).toBe('40.9 %');
    expect(tuningLinks({ source: 'bec_feedback', detector: 'bec' }).map((l) => l.href)).toEqual([
      '/policies?tab=bec',
    ]);
    expect(
      tuningLinks({ source: 'quarantine_release', detector: 'rspamd' }).map((l) => l.href),
    ).toEqual(['/policies']);
    expect(
      tuningLinks({ source: 'url_warn_continue', detector: 'url' }).map((l) => l.href),
    ).toEqual(['/url-protection']);
  });
});
