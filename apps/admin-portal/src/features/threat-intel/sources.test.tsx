import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import {
  apiErrorJson,
  currentTestUrl,
  expectNoAxeViolations,
  expectRequestMatchesContract,
  mockApi,
  noContentResponse,
  okJson,
  renderWithProviders,
} from '@/test';
import { HIGH_TRUST_WARNING } from './source-editor';
import { run, source } from './test-data';
import { ThreatIntelligencePage } from './threat-intelligence-page';

const ID = source().id;
const runs = (rows = [run()]) => okJson({ data: rows, nextCursor: null });

describe('Threat intelligence: platform feeds (step ATP-1 §6.2)', () => {
  it('lists sources with their health; filters write the URL', async () => {
    const seen: URLSearchParams[] = [];
    mockApi({
      ThreatIntelSourcesController_list_v1: ({ url }) => (
        seen.push(url.searchParams),
        okJson({
          data: [
            source({
              enabled: true,
              stale: true,
              consecutiveFailures: 3,
              lastErrorCode: 'http_status',
              activeIndicatorCount: 1234,
              lastRun: {
                id: '9002',
                trigger: 'retry',
                status: 'failed',
                startedAt: '2026-11-27T09:00:00.000Z',
                finishedAt: '2026-11-27T09:00:01.000Z',
                errorCode: 'http_status',
              },
            }),
            source({
              id: '01930000-0000-7000-8000-00000000a002',
              sourceKey: 'second-list',
              displayName: 'Second <list>',
              trust: 'high',
            }),
          ],
          nextCursor: null,
        })
      ),
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: '/threat-intelligence?tab=feeds',
      role: 'platform_admin',
    });
    expect(await screen.findByText('Acme phishing list')).toBeInTheDocument();
    expect(screen.getByText('Second <list>')).toBeInTheDocument();
    expect(screen.getByText('Stale')).toBeInTheDocument();
    expect(screen.getByText('3 failed runs')).toBeInTheDocument();
    expect(screen.getByText('1,234')).toBeInTheDocument();
    expect(screen.getAllByText('http_status').length).toBeGreaterThan(0);
    await expectNoAxeViolations(container);
    await user.click(screen.getByRole('combobox', { name: 'State' }));
    await user.click(await screen.findByRole('option', { name: 'Enabled' }));
    await waitFor(() => expect(currentTestUrl()).toContain('enabled=true'));
    await waitFor(() => expect(seen.at(-1)?.get('enabled')).toBe('true'));
  });

  it('creates a source (disabled): format settings, high-trust warning and acknowledgement, write-only credential', async () => {
    let body: Record<string, unknown> | null = null;
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [], nextCursor: null }),
      ThreatIntelSourcesController_create_v1: ({ body: b }) => (
        (body = b as Record<string, unknown>),
        okJson(source({ format: 'csv', trust: 'high' }), 201)
      ),
      ThreatIntelSourcesController_get_v1: () => okJson(source({ trust: 'high' })),
      ThreatIntelSourcesController_listRuns_v1: () => runs([]),
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: '/threat-intelligence?tab=feeds',
      role: 'platform_admin',
    });
    expect(await screen.findByText('No sources yet')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Add source' }));
    const drawer = await screen.findByRole('dialog');
    const form = within(drawer).getByRole('form', { name: 'Add source' });
    await user.type(within(form).getByLabelText(/^Source key/), 'acme-phish');
    await user.type(within(form).getByLabelText(/^Display name/), 'Acme phishing list');
    await user.click(within(form).getByRole('combobox', { name: /^Format/ }));
    await user.click(await screen.findByRole('option', { name: 'CSV' }));
    await user.type(
      within(form).getByLabelText(/^Feed URL/),
      'https://feeds.example.test/feed.csv',
    );
    await user.clear(within(form).getByLabelText(/^Value column/));
    await user.type(within(form).getByLabelText(/^Value column/), 'indicator');
    await user.type(within(form).getByLabelText(/^Severity column/), 'sev');
    await user.click(within(form).getByRole('combobox', { name: /^Trust/ }));
    await user.click(await screen.findByRole('option', { name: 'High (may block mail)' }));
    expect(within(form).getByText(HIGH_TRUST_WARNING)).toBeInTheDocument();
    await user.click(within(form).getByRole('combobox', { name: /^Authentication/ }));
    await user.click(await screen.findByRole('option', { name: 'API key header' }));
    await user.type(within(form).getByLabelText(/^Header name/), 'X-Api-Key');
    const secret = within(form).getByLabelText(/^Header value/);
    expect(secret).toHaveAttribute('type', 'password');
    await user.type(secret, 'fixture-token-one');
    await user.type(within(form).getByLabelText(/^Licence name/), 'Example licence 1.0');
    await expectNoAxeViolations(container);
    await user.click(within(form).getByRole('button', { name: 'Add source' }));
    expect(
      await within(form).findByText(/Confirm that a high-trust source may block mail/),
    ).toBeInTheDocument();
    expect(body).toBeNull();
    await user.click(
      within(form).getByRole('checkbox', { name: /this source may block mail for every/ }),
    );
    await user.click(within(form).getByRole('button', { name: 'Add source' }));
    await waitFor(() => expect(body).not.toBeNull());
    expect(body).toMatchObject({
      sourceKey: 'acme-phish',
      format: 'csv',
      trust: 'high',
      authKind: 'header',
      authHeaderName: 'X-Api-Key',
      credential: { kind: 'header', value: 'fixture-token-one' },
      config: {
        delimiter: ',',
        quote: '"',
        header: true,
        columns: { value: 'indicator', severity: 'sev' },
      },
      licenceName: 'Example licence 1.0',
    });
    expect('enabled' in body!).toBe(false);
    expectRequestMatchesContract('ThreatIntelSourcesController_create_v1', body);
    await waitFor(() => expect(currentTestUrl()).toContain(`source=${ID}`));
  });

  it('source page: licence confirmation with the current fields, enable, sync now, disable', async () => {
    let current = source();
    const calls: string[] = [];
    let confirmBody: unknown = null;
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [current], nextCursor: null }),
      ThreatIntelSourcesController_get_v1: () => okJson(current),
      ThreatIntelSourcesController_listRuns_v1: () => runs(),
      ThreatIntelSourcesController_confirmLicence_v1: ({ body }) => {
        confirmBody = body;
        calls.push('confirm');
        current = source({
          licence: { ...current.licence, confirmed: true, confirmedAt: '2026-11-28T10:00:00.000Z' },
        });
        return okJson(current);
      },
      ThreatIntelSourcesController_enable_v1: () => {
        calls.push('enable');
        if (calls.filter((c) => c === 'enable').length === 1)
          return apiErrorJson(422, 'ti_source_credential_missing', 'Set the credential first');
        current = { ...current, enabled: true };
        return okJson(current);
      },
      ThreatIntelSourcesController_requestSync_v1: () => {
        calls.push('sync');
        current = { ...current, syncRequestedAt: '2026-11-28T10:01:00.000Z' };
        return okJson(current, 202);
      },
      ThreatIntelSourcesController_disable_v1: () => {
        calls.push('disable');
        current = { ...current, enabled: false };
        return okJson(current);
      },
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: `/threat-intelligence?tab=feeds&source=${ID}`,
      role: 'platform_admin',
    });
    const sheet = await screen.findByRole('dialog');
    expect(await within(sheet).findByText('Not confirmed')).toBeInTheDocument();
    expect(within(sheet).getByRole('button', { name: 'Enable' })).toBeDisabled();
    expect(within(sheet).getByRole('button', { name: 'Sync now' })).toBeDisabled();
    expect(within(sheet).getByText('Checked by the platform team')).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await user.click(within(sheet).getByRole('button', { name: 'Confirm licence…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Confirm the licence' });
    expect(within(dialog).getByText('Example licence 1.0')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Confirm licence' })).toBeDisabled();
    await user.click(within(dialog).getByRole('checkbox'));
    await user.click(within(dialog).getByRole('button', { name: 'Confirm licence' }));
    await waitFor(() =>
      expect(confirmBody).toEqual({ confirm: true, termsSha256: 'b'.repeat(64) }),
    );
    expectRequestMatchesContract('ThreatIntelSourcesController_confirmLicence_v1', confirmBody);

    expect(await within(sheet).findByText('Confirmed')).toBeInTheDocument();
    await user.click(within(sheet).getByRole('button', { name: 'Enable' }));
    expect(await within(sheet).findByText(/set its credential first/)).toBeInTheDocument();
    expect(within(sheet).getByText('ti_source_credential_missing')).toBeInTheDocument();
    await user.click(within(sheet).getByRole('button', { name: 'Enable' }));
    await user.click(await within(sheet).findByRole('button', { name: 'Sync now' }));
    await waitFor(() => expect(calls).toContain('sync'));
    await user.click(within(sheet).getByRole('button', { name: 'Disable' }));
    await waitFor(() => expect(calls).toEqual(['confirm', 'enable', 'enable', 'sync', 'disable']));
    expect(await within(sheet).findByRole('button', { name: 'Delete…' })).toBeInTheDocument();
  });

  it('credential is write-only (set/replace/clear, never prefilled); delete needs the typed key', async () => {
    let put: unknown = null;
    let cleared = false;
    let deleted = false;
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [source()], nextCursor: null }),
      ThreatIntelSourcesController_get_v1: () => okJson(source()),
      ThreatIntelSourcesController_listRuns_v1: () => runs(),
      ThreatIntelSourcesController_setCredential_v1: ({ body }) => ((put = body), okJson(source())),
      ThreatIntelSourcesController_clearCredential_v1: () => (
        (cleared = true),
        noContentResponse()
      ),
      ThreatIntelSourcesController_remove_v1: () => (
        (deleted = true),
        okJson(source({ status: 'deleting' }), 202)
      ),
    });
    const { user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: `/threat-intelligence?tab=feeds&source=${ID}`,
      role: 'platform_admin',
    });
    const sheet = await screen.findByRole('dialog');
    expect(await within(sheet).findByText(/write-only, never shown/)).toBeInTheDocument();
    await user.click(within(sheet).getByRole('button', { name: 'Replace credential…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Replace the credential' });
    const value = within(dialog).getByLabelText(/^Header value/);
    expect(value).toHaveValue('');
    expect(value).toHaveAttribute('type', 'password');
    await user.type(value, 'fixture-token-two');
    await user.click(within(dialog).getByRole('button', { name: 'Save credential' }));
    await waitFor(() =>
      expect(put).toEqual({
        credential: { kind: 'header', value: 'fixture-token-two' },
        authHeaderName: 'X-Api-Key',
      }),
    );
    expectRequestMatchesContract('ThreatIntelSourcesController_setCredential_v1', put);
    await waitFor(() =>
      expect(
        screen.queryByRole('dialog', { name: 'Replace the credential' }),
      ).not.toBeInTheDocument(),
    );

    await user.click(within(sheet).getByRole('button', { name: 'Clear credential' }));
    const clear = await screen.findByRole('alertdialog');
    await user.click(within(clear).getByRole('button', { name: 'Clear credential' }));
    await waitFor(() => expect(cleared).toBe(true));

    await user.click(within(sheet).getByRole('button', { name: 'Delete…' }));
    const del = await screen.findByRole('alertdialog');
    const confirm = within(del).getByRole('button', { name: 'Delete source' });
    expect(confirm).toBeDisabled();
    await user.type(within(del).getByRole('textbox'), 'acme-phish');
    await user.click(confirm);
    await waitFor(() => expect(deleted).toBe(true));
  });

  it('sync history and run detail: counters, rejected reasons, warnings, error code', async () => {
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [source()], nextCursor: null }),
      ThreatIntelSourcesController_get_v1: () => okJson(source()),
      ThreatIntelSourcesController_listRuns_v1: () =>
        runs([
          run(),
          run({ id: '9003', status: 'partial', warnings: ['removal_guard'], removed: 0 }),
          run({ id: '9004', status: 'failed', errorCode: 'too_large', inserted: 0 }),
        ]),
      ThreatIntelSourcesController_getRun_v1: ({ params }) =>
        params.id === '9003'
          ? okJson(run({ id: '9003', status: 'partial', warnings: ['removal_guard'] }))
          : apiErrorJson(404, 'ti_sync_run_not_found', 'No sync run with that id'),
    });
    const { container, user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: `/threat-intelligence?tab=feeds&source=${ID}`,
      role: 'platform_admin',
    });
    const sheet = await screen.findByRole('dialog');
    const table = await within(sheet).findByRole('table', { name: 'Sync runs of this source' });
    expect(within(table).getByText('Partial')).toBeInTheDocument();
    expect(within(table).getByText('too_large')).toBeInTheDocument();
    await user.click(within(table).getByRole('button', { name: /Actions for run 9003/ }));
    await user.click(await screen.findByRole('menuitem', { name: 'Details' }));
    await waitFor(() => expect(currentTestUrl()).toContain('run=9003'));
    const detail = await screen.findByRole('dialog', { name: 'Sync run' });
    expect(await within(detail).findByText('removal_guard')).toBeInTheDocument();
    expect(within(detail).getByText('public_suffix')).toBeInTheDocument();
    expect(within(detail).getByText(/8 added, 1 updated, 1 unchanged/)).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it('tenant users never see the platform tabs (a direct ?tab=feeds falls back)', async () => {
    mockApi({
      ThreatIntelligenceController_lookup_v1: () =>
        okJson({ type: 'domain', valueSha256: 'a'.repeat(64), known: false, matches: [] }),
    });
    renderWithProviders(<ThreatIntelligencePage />, {
      route: '/threat-intelligence?tab=feeds',
      role: 'organization_admin',
    });
    expect(await screen.findByRole('tab', { name: 'Lookup', selected: true })).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /Platform/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add source' })).not.toBeInTheDocument();
  });

  it('the edit drawer sends only the changed fields with the version and flags licence edits', async () => {
    const patches: unknown[] = [];
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [source()], nextCursor: null }),
      ThreatIntelSourcesController_get_v1: () => okJson(source()),
      ThreatIntelSourcesController_listRuns_v1: () => runs([]),
      ThreatIntelSourcesController_update_v1: ({ body }) => {
        patches.push(body);
        return patches.length === 1
          ? apiErrorJson(409, 'ti_source_conflict', 'The source changed')
          : okJson(source({ version: 4 }));
      },
    });
    const { user } = renderWithProviders(<ThreatIntelligencePage />, {
      route: `/threat-intelligence?tab=feeds&source=${ID}`,
      role: 'platform_admin',
    });
    const sheet = await screen.findByRole('dialog');
    await user.click(await within(sheet).findByRole('button', { name: 'Edit' }));
    const form = await screen.findByRole('form', { name: 'Edit source' });
    await user.clear(within(form).getByLabelText(/^Terms note/));
    await user.type(within(form).getByLabelText(/^Terms note/), 'Re-checked');
    expect(within(form).getByText(/licence confirmation is revoked/)).toBeInTheDocument();
    await user.click(within(form).getByRole('button', { name: 'Save changes' }));
    expect(await within(form).findByText(/Someone else changed this source/)).toBeInTheDocument();
    expect(patches[0]).toEqual({ version: 3, termsNote: 'Re-checked' });
    expectRequestMatchesContract('ThreatIntelSourcesController_update_v1', patches[0]);
  });
});

describe('Threat intelligence: deletion of a deleting source', () => {
  it('a source in deletion offers no actions', async () => {
    mockApi({
      ThreatIntelSourcesController_list_v1: () => okJson({ data: [], nextCursor: null }),
      ThreatIntelSourcesController_get_v1: () => okJson(source({ status: 'deleting' })),
      ThreatIntelSourcesController_listRuns_v1: () => runs([]),
      ThreatIntelSourcesController_remove_v1: () => noContentResponse(),
    });
    renderWithProviders(<ThreatIntelligencePage />, {
      route: `/threat-intelligence?tab=feeds&source=${ID}`,
      role: 'platform_admin',
    });
    const sheet = await screen.findByRole('dialog');
    expect(await within(sheet).findAllByText('Deleting')).not.toHaveLength(0);
    expect(within(sheet).queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(within(sheet).queryByRole('button', { name: 'Delete…' })).not.toBeInTheDocument();
  });
});
