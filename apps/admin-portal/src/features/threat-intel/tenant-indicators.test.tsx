import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { onSessionEvent, type SessionEvent } from '@/lib/session/events';
import {
  apiErrorJson,
  currentTestUrl,
  expectNoAxeViolations,
  expectRequestMatchesContract,
  makeMe,
  mockApi,
  noContentResponse,
  okJson,
  renderWithProviders,
} from '@/test';
import { SUMMARY, tenantIndicator } from './test-data';
import { ThreatIntelligencePage } from './threat-intelligence-page';

const ROUTE = '/threat-intelligence?tab=ours';
/** A security analyst signed in with MFA (writes need `threat_intel:manage` + MFA). */
const analystMfa = () =>
  makeMe({
    role: 'security_analyst',
    overrides: { mfaEnabled: true, session: { id: 's-1', mfaAuthenticated: true } },
  });

let unsubscribe: (() => void) | null = null;
afterEach(() => {
  unsubscribe?.();
  unsubscribe = null;
});
function captureSessionEvents(): SessionEvent[] {
  const events: SessionEvent[] = [];
  unsubscribe = onSessionEvent((event) => events.push(event));
  return events;
}

const listOf = (rows = [tenantIndicator()]) => okJson({ data: rows, nextCursor: null });

describe('Threat intelligence: our indicators (step ATP-1, TI4)', () => {
  it('lists own indicators with summary tiles (platform freshness without source names); filters write the URL', async () => {
    const seen: URLSearchParams[] = [];
    mockApi({
      ThreatIntelIndicatorsController_summary_v1: () => okJson(SUMMARY),
      ThreatIntelIndicatorsController_list_v1: ({ url }) => (
        seen.push(url.searchParams),
        listOf([
          tenantIndicator(),
          tenantIndicator({ id: '3102', type: 'cidr', value: '198.51.100.0/24', expired: true }),
        ])
      ),
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: ROUTE,
      me: analystMfa(),
    });
    expect(await screen.findByText('tenant-only.example.test')).toBeInTheDocument();
    expect(screen.getAllByText('Reported by our SOC <b>').length).toBe(2);
    expect(screen.getAllByText('Expired').length).toBeGreaterThanOrEqual(2);
    expect(await screen.findByText('Platform intelligence')).toBeInTheDocument();
    expect(screen.getByText(/Latest update/)).toBeInTheDocument();
    expect(screen.queryByText(/Requires a session with multi-factor/)).not.toBeInTheDocument();
    await expectNoAxeViolations(container);
    await user.click(screen.getByRole('combobox', { name: 'Type' }));
    await user.click(await screen.findByRole('option', { name: 'Network (CIDR)' }));
    await waitFor(() => expect(currentTestUrl()).toContain('type=cidr'));
    await waitFor(() => expect(seen.at(-1)?.get('type')).toBe('cidr'));
  });

  it('shows the empty and error states (code and request id)', async () => {
    mockApi({
      ThreatIntelIndicatorsController_summary_v1: () =>
        apiErrorJson(500, 'internal_error', 'Unexpected error', { requestId: 'req-sum-1' }),
      ThreatIntelIndicatorsController_list_v1: () => okJson({ data: [], nextCursor: null }),
    });
    renderWithProviders(<ThreatIntelligencePage />, { route: ROUTE, me: analystMfa() });
    expect(await screen.findByText('No indicators yet')).toBeInTheDocument();
    expect((await screen.findAllByText('internal_error')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('req-sum-1').length).toBeGreaterThan(0);
  });

  it('adds an indicator (contract, Idempotency-Key); a 403 mfa_required raises the MFA step-up', async () => {
    const events = captureSessionEvents();
    let body: unknown = null;
    let key: string | null = null;
    let answer: 'mfa' | 'ok' = 'mfa';
    mockApi({
      ThreatIntelIndicatorsController_summary_v1: () => okJson(SUMMARY),
      ThreatIntelIndicatorsController_list_v1: () => listOf(),
      ThreatIntelIndicatorsController_add_v1: ({ body: b, request }) => {
        body = b;
        key = request.headers.get('idempotency-key');
        return answer === 'mfa'
          ? apiErrorJson(
              403,
              'mfa_required',
              'This operation requires an MFA-authenticated session',
            )
          : okJson(tenantIndicator({ id: '3200', value: 'new-bad.example.test' }), 201);
      },
    });
    const { user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: ROUTE,
      role: 'organization_admin',
    });
    // Without an MFA session the write controls stay, with the step-up notice.
    expect(
      await screen.findByText('Requires a session with multi-factor authentication'),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Add indicator' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/^Value/), 'new-bad.example.test');
    await user.clear(within(dialog).getByLabelText(/^Confidence/));
    await user.type(within(dialog).getByLabelText(/^Confidence/), '85');
    await user.type(within(dialog).getByLabelText(/^Tags/), 'tlp:green');
    await user.click(within(dialog).getByRole('button', { name: 'Add indicator' }));
    await waitFor(() => expect(events).toContainEqual({ type: 'mfa-required' }));
    expect(body).toEqual({
      type: 'domain',
      value: 'new-bad.example.test',
      severity: 'high',
      confidence: 85,
      tags: ['tlp:green'],
    });
    expect(key).toMatch(/^[0-9a-f-]{36}$/);
    expectRequestMatchesContract('ThreatIntelIndicatorsController_add_v1', body);
    answer = 'ok';
    await user.click(within(dialog).getByRole('button', { name: 'Add indicator' }));
    expect(await screen.findByText('Indicator added.')).toBeInTheDocument();
  });

  it('refuses invalid values in the form and shows an api 422 in the summary', async () => {
    mockApi({
      ThreatIntelIndicatorsController_summary_v1: () => okJson(SUMMARY),
      ThreatIntelIndicatorsController_list_v1: () => listOf(),
      ThreatIntelIndicatorsController_add_v1: () =>
        apiErrorJson(422, 'ti_value_protected', 'The value is a protected platform host'),
    });
    const { user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: ROUTE,
      me: analystMfa(),
    });
    await user.click(await screen.findByRole('button', { name: 'Add indicator' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/^Value/), 'not a domain!');
    await user.click(within(dialog).getByRole('button', { name: 'Add indicator' }));
    expect(await within(dialog).findByText(/Enter a domain name/)).toBeInTheDocument();
    await user.clear(within(dialog).getByLabelText(/^Value/));
    await user.type(within(dialog).getByLabelText(/^Value/), 'mail-gateway.example.test');
    await user.click(within(dialog).getByRole('button', { name: 'Add indicator' }));
    expect(
      await within(dialog).findByText('The value is a protected platform host'),
    ).toBeInTheDocument();
  });

  it('bulk paste: parsed in the browser, sent to the bulk route, per-row results shown', async () => {
    let body: { entries: { value: string }[] } | null = null;
    mockApi({
      ThreatIntelIndicatorsController_summary_v1: () => okJson(SUMMARY),
      ThreatIntelIndicatorsController_list_v1: () => listOf(),
      ThreatIntelIndicatorsController_bulkAdd_v1: ({ body: b }) => {
        body = b as typeof body;
        return okJson({
          created: 1,
          exists: 1,
          invalid: 1,
          results: [
            { index: 0, result: 'created', id: '3300' },
            { index: 1, result: 'exists', id: '3101' },
            { index: 2, result: 'invalid:public_suffix', id: null },
          ],
        });
      },
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: ROUTE,
      me: analystMfa(),
    });
    await user.click(await screen.findByRole('button', { name: 'Bulk add' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Indicators'), {
      target: {
        value: [
          '# synthetic',
          'one.example.test',
          'tenant-only.example.test',
          'co.uk',
          '10.0.0.0/8',
        ].join('\n'),
      },
    });
    expect(
      within(dialog).getByText('3 ready to send, 1 refused in the browser.'),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/IPv4 prefixes/)).toBeInTheDocument();
    await expectNoAxeViolations(container);
    await user.click(within(dialog).getByRole('button', { name: 'Add 3 indicators' }));
    expect(
      await within(dialog).findByText(/1 added, 1 already listed, 1 refused by the server/),
    ).toBeInTheDocument();
    expect(body!.entries.map((e) => e.value)).toEqual([
      'one.example.test',
      'tenant-only.example.test',
      'co.uk',
    ]);
    expectRequestMatchesContract('ThreatIntelIndicatorsController_bulkAdd_v1', body);
    const results = within(dialog).getByRole('table', { name: 'Result per row' });
    expect(within(results).getByText('Added')).toBeInTheDocument();
    expect(within(results).getByText('Already listed')).toBeInTheDocument();
    expect(within(results).getByText(/public suffix/)).toBeInTheDocument();
    expect(within(results).getByText(/Not sent: IPv4 prefixes/)).toBeInTheDocument();
  });

  it('edits with the CAS version (conflict message) and deletes after confirmation', async () => {
    const patches: unknown[] = [];
    let deleted: string | null = null;
    mockApi({
      ThreatIntelIndicatorsController_summary_v1: () => okJson(SUMMARY),
      ThreatIntelIndicatorsController_list_v1: () => listOf(),
      ThreatIntelIndicatorsController_update_v1: ({ body }) => {
        patches.push(body);
        return patches.length === 1
          ? apiErrorJson(409, 'ti_indicator_conflict', 'The indicator changed')
          : okJson(tenantIndicator({ severity: 'medium' }));
      },
      ThreatIntelIndicatorsController_remove_v1: ({ params }) => (
        (deleted = params.id!),
        noContentResponse()
      ),
    });
    const { user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: ROUTE,
      me: analystMfa(),
    });
    await screen.findByText('tenant-only.example.test');
    await user.click(screen.getByRole('button', { name: /Actions for domain indicator/ }));
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('combobox', { name: /Severity/ }));
    await user.click(await screen.findByRole('option', { name: 'Medium' }));
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    expect(
      await within(dialog).findByText(/Someone else changed this indicator/),
    ).toBeInTheDocument();
    expect(patches[0]).toEqual({
      version: 1_763_632_800_000,
      severity: 'medium',
      confidence: 100,
      category: 'phishing',
      reason: 'Reported by our SOC <b>',
      tags: ['tlp:green'],
      expiresAt: null,
    });
    expectRequestMatchesContract('ThreatIntelIndicatorsController_update_v1', patches[0]);
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: /Actions for domain indicator/ }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    const confirm = await screen.findByRole('alertdialog');
    await user.click(within(confirm).getByRole('button', { name: 'Delete indicator' }));
    await waitFor(() => expect(deleted).toBe('3101'));
  });

  it('a reader without threat_intel:manage sees the list but no write controls', async () => {
    mockApi({
      ThreatIntelIndicatorsController_summary_v1: () => okJson(SUMMARY),
      ThreatIntelIndicatorsController_list_v1: () => listOf(),
    });
    renderWithProviders(<ThreatIntelligencePage />, {
      route: ROUTE,
      permissions: ['threat_intel:read'],
      role: 'read_only_user',
    });
    expect(await screen.findByText('tenant-only.example.test')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add indicator' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Bulk add' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Actions for/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/multi-factor/)).not.toBeInTheDocument();
  });
});
