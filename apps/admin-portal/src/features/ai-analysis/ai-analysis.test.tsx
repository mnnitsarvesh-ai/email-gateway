import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { apiErrorJson, expectNoAxeViolations, mockApi, okJson, renderWithProviders } from '@/test';
import { AnalysisPanel } from './analysis-panel';
import {
  type AnalysisStatus,
  type AnalysisView,
  type Authorization,
  evidenceHref,
  reviewDueInstant,
} from './model';
import { AiAnalysisSettingsPage } from './settings-page';

const MESSAGE_ID = '0193b0a0-3333-7e3f-8a4b-5c6d7e8f9a03';
const AUTH_ID = '0193b0a0-4444-7e3f-8a4b-5c6d7e8f9a04';

const view = (patch: Partial<AnalysisView> = {}): AnalysisView => ({
  version: 'ai-analysis/1',
  feature: 'message_analysis',
  target: { type: 'message', id: MESSAGE_ID },
  generatedAt: '2026-12-04T10:00:00.000Z',
  generatedBy: 'ai',
  advisory: true,
  label: 'AI-generated and advisory: verify against the cited evidence. No action was taken.',
  ai: {
    provider: 'fake',
    model: 'fake',
    promptVersion: 'atp-analysis/1',
    droppedSentences: 1,
    droppedRecommendations: 0,
  },
  fallbackReason: null,
  summary: [
    { text: '<b>The ATP score is critical</b> [click](https://x.example)', citations: ['E1'] },
  ],
  assessment: [],
  recommendations: [
    { action: 'keep_quarantined', text: 'Keep it held.', citations: ['E1'], manual: true },
  ],
  evidence: [
    {
      id: 'E1',
      kind: 'risk_score',
      code: 'atp_score',
      label: 'ATP score',
      severity: 'critical',
      link: { type: 'message', id: MESSAGE_ID, anchor: 'risk' },
    },
  ],
  ...patch,
});

const status = (aiAvailable: boolean, reason: string | null = null): AnalysisStatus => ({
  features: (['message_analysis', 'incident_analysis', 'campaign_analysis'] as const).map(
    (feature) => ({
      feature,
      aiAvailable,
      reason: reason as AnalysisStatus['features'][number]['reason'],
      authorization: null,
    }),
  ),
  offer: [{ provider: 'fake', region: 'test-local', model: 'fake', role: 'primary' }],
});

const authorization = (patch: Partial<Authorization> = {}): Authorization => ({
  id: AUTH_ID,
  feature: 'message_analysis',
  status: 'active',
  expired: false,
  basis: 'contract',
  reference: 'DPA-17',
  provider: 'fake',
  region: 'test-local',
  dataCategories: ['security_facts'],
  providerRetention: 'zero_retention',
  attested: true,
  grantedBy: null,
  grantedAt: '2026-12-01T09:00:00.000Z',
  reviewDueAt: '2027-06-01T00:00:00.000Z',
  revokedBy: null,
  revokedAt: null,
  revokeReason: null,
  ...patch,
});

describe('model', () => {
  it('links evidence to Email Details sections, scans, incidents and campaign tabs', () => {
    expect(evidenceHref({ type: 'message', id: MESSAGE_ID, anchor: 'risk' })).toBe(
      `/messages/${MESSAGE_ID}?section=risk`,
    );
    expect(evidenceHref({ type: 'message_scans', id: MESSAGE_ID, anchor: 'urls' })).toBe(
      `/messages/${MESSAGE_ID}/scans`,
    );
    expect(evidenceHref({ type: 'campaign', id: 'c1', anchor: 'timeline' })).toBe(
      '/campaigns/c1?tab=timeline',
    );
    expect(evidenceHref({ type: 'incident', id: 'i1' })).toBe('/incidents/i1');
    expect(evidenceHref(null)).toBeNull();
    expect(reviewDueInstant('2027-01-31')).toBe('2027-01-31T23:59:59.000Z');
    expect(reviewDueInstant('31/01/2027')).toBeNull();
  });
});

describe('AnalysisPanel', () => {
  it('generates an AI analysis: badge, label, plain text, citation chips, manual recommendation', async () => {
    let body: unknown = null;
    mockApi({
      AiAnalysisController_status_v1: () => okJson(status(true)),
      AiAnalysisController_message_v1: ({ body: sent }) => {
        body = sent;
        return okJson(view());
      },
    });
    const { user, container } = renderWithProviders(
      <AnalysisPanel targetType="message" targetId={MESSAGE_ID} />,
    );
    await user.click(await screen.findByRole('button', { name: 'Generate AI analysis' }));
    const result = await screen.findByTestId('ai-analysis-result');
    expect(body).toEqual({ mode: 'auto' });
    expect(within(result).getByText('AI-generated · advisory')).toBeInTheDocument();
    expect(within(result).getByText(/No action was taken/)).toBeInTheDocument();
    // Plain text: markup and Markdown are shown literally, never rendered or linked.
    expect(within(result).getByText(/<b>The ATP score is critical<\/b>/)).toBeInTheDocument();
    expect(result.querySelector('b')).toBeNull();
    expect(result.querySelector('a[href^="https:"]')).toBeNull();
    const chip = within(result).getAllByRole('link', { name: /E1 · ATP score/ })[0]!;
    expect(chip).toHaveAttribute('href', `/messages/${MESSAGE_ID}?section=risk`);
    expect(within(result).getByText('Keep quarantined')).toBeInTheDocument();
    expect(within(result).getByText('Manual action — nothing was executed.')).toBeInTheDocument();
    expect(within(result).getByText(/Validation removed 1 sentence/)).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it('Summarize answers the template; no AI button without availability; fallback reason shown', async () => {
    let body: unknown = null;
    mockApi({
      AiAnalysisController_status_v1: () => okJson(status(false, 'not_authorized')),
      AiAnalysisController_message_v1: ({ body: sent }) => {
        body = sent;
        return okJson(
          view({
            generatedBy: 'template',
            ai: null,
            label: 'Template summary generated from the evidence (no AI).',
            fallbackReason: 'template_requested',
          }),
        );
      },
    });
    const { user } = renderWithProviders(
      <AnalysisPanel targetType="message" targetId={MESSAGE_ID} />,
    );
    expect(await screen.findByTestId('ai-analysis-unavailable')).toHaveTextContent(
      'has not authorized AI processing',
    );
    expect(screen.queryByRole('button', { name: 'Generate AI analysis' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Summarize' }));
    expect(await screen.findByText('Template (no AI)')).toBeInTheDocument();
    expect(body).toEqual({ mode: 'template' });
  });

  it('without ai_analysis:use only Summarize is offered (no status call); 429 explained', async () => {
    mockApi({
      AiAnalysisController_message_v1: () =>
        apiErrorJson(429, 'ai_analysis_rate_limited', 'Too many', {
          headers: { 'retry-after': '12' },
        }),
    });
    const { user } = renderWithProviders(
      <AnalysisPanel targetType="message" targetId={MESSAGE_ID} />,
      { role: 'read_only_user' },
    );
    expect(screen.queryByRole('button', { name: 'Generate AI analysis' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Summarize' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Too many AI analyses');
  });

  it('shows an AI-produced fallback reason', async () => {
    mockApi({
      AiAnalysisController_status_v1: () => okJson(status(true)),
      AiAnalysisController_message_v1: () =>
        okJson(view({ generatedBy: 'template', ai: null, fallbackReason: 'output_rejected' })),
    });
    const { user } = renderWithProviders(
      <AnalysisPanel targetType="message" targetId={MESSAGE_ID} />,
    );
    await user.click(await screen.findByRole('button', { name: 'Generate AI analysis' }));
    expect(await screen.findByTestId('ai-analysis-fallback')).toHaveTextContent(
      'failed validation',
    );
  });
});

describe('AiAnalysisSettingsPage', () => {
  it('lists features and history, grants with the attestation and revokes with a reason', async () => {
    let granted: unknown = null;
    let revoked: unknown = null;
    mockApi({
      AiAuthorizationsController_list_v1: () =>
        okJson({ active: [authorization()], history: [authorization()] }),
      AiAnalysisController_status_v1: () => okJson(status(false, 'not_authorized')),
      AiAuthorizationsController_grant_v1: ({ body }) => {
        granted = body;
        return okJson(authorization({ feature: 'incident_analysis' }), 201);
      },
      AiAuthorizationsController_revoke_v1: ({ body, params }) => {
        revoked = { body, params };
        return okJson(authorization({ status: 'revoked' }));
      },
    });
    const { user, container } = renderWithProviders(<AiAnalysisSettingsPage />);
    const features = await screen.findByRole('table', { name: 'Analysis features' });
    expect(within(features).getByText('Authorized')).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Authorization history' })).toHaveTextContent(
      'DPA-17',
    );
    await expectNoAxeViolations(container);

    const authorize = within(features).getAllByRole('button', { name: 'Authorize' })[0]!;
    await user.click(authorize);
    const dialog = await screen.findByRole('alertdialog');
    await user.type(within(dialog).getByLabelText('Reference'), 'DPA-2026-17');
    await user.click(within(dialog).getByRole('button', { name: 'Authorize' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Confirm the attestation');
    expect(granted).toBeNull();
    await user.click(within(dialog).getByLabelText(/I confirm the legal basis/));
    await user.click(within(dialog).getByRole('button', { name: 'Authorize' }));
    await waitFor(() => expect(granted).not.toBeNull());
    expect(granted).toMatchObject({
      feature: 'incident_analysis',
      basis: 'contract',
      reference: 'DPA-2026-17',
      provider: 'fake',
      region: 'test-local',
      dataCategories: ['security_facts'],
      providerRetention: 'zero_retention',
      attested: true,
    });

    await user.click(within(features).getByRole('button', { name: 'Revoke' }));
    const revokeDialog = await screen.findByRole('alertdialog');
    await user.type(within(revokeDialog).getByLabelText('Reason (required)'), 'Contract ended');
    await user.click(within(revokeDialog).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => expect(revoked).not.toBeNull());
    expect(revoked).toEqual({
      body: { reason: 'Contract ended' },
      params: { authorizationId: AUTH_ID },
    });
  });

  it('is forbidden without ai_analysis:authorize', async () => {
    renderWithProviders(<AiAnalysisSettingsPage />, { role: 'security_analyst' });
    expect(await screen.findByText(/permission/i)).toBeInTheDocument();
  });
});
