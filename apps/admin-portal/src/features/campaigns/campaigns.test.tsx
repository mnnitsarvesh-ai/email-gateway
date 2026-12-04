import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { apiErrorJson, expectNoAxeViolations, mockApi, okJson, renderWithProviders } from '@/test';
import { CampaignChips } from './campaign-chips';
import { CampaignPageView } from './campaign-page';
import { CampaignsPage } from './campaigns-page';
import { defangUrl, type CampaignDetail, type CampaignSummary } from './model';

const CAMPAIGN_ID = '0193b0a0-1c2d-7e3f-8a4b-5c6d7e8f9a01';
const INCIDENT_ID = '0193b0a0-2222-7e3f-8a4b-5c6d7e8f9a02';
const MESSAGE_ID = '0193b0a0-3333-7e3f-8a4b-5c6d7e8f9a03';

const summary = (patch: Partial<CampaignSummary> = {}): CampaignSummary => ({
  id: CAMPAIGN_ID,
  status: 'active',
  severity: 'high',
  seedKind: 'template_band',
  memberCount: 14,
  threatMemberCount: 6,
  maliciousMemberCount: 1,
  recipientTotal: 41,
  indicatorCount: 3,
  firstSeenAt: '2026-12-01T08:12:00.000Z',
  lastSeenAt: '2026-12-02T16:40:00.000Z',
  detectedAt: '2026-12-01T08:30:05.000Z',
  incident: { id: INCIDENT_ID, status: 'investigating' },
  ...patch,
});

const detail = (): CampaignDetail => ({
  ...summary(),
  indicatorCounts: {
    template: 1,
    url: 1,
    url_domain: 1,
    attachment_sha256: 0,
    sender_network: 0,
    sender_domain: 1,
    from_domain: 0,
    reply_to_domain: 0,
    dkim_domain: 0,
    impersonation_target: 0,
  },
  topDomains: [{ kind: 'url_domain', value: 'login-portal.example.net', messageCount: 12 }],
  severityRule: {
    version: 'campaign-severity/1',
    threatMembersBySeverity: { low: 0, medium: 4, high: 2, critical: 0 },
    maliciousMembers: 1,
    memberCount: 14,
    recipientTotal: 41,
  },
});

const page = <T,>(data: T[]) => ({ data, nextCursor: null });

function mockCampaign() {
  mockApi({
    // Step ATP-8: the AI analysis panel on the overview reads the status.
    AiAnalysisController_status_v1: () =>
      okJson({
        features: [
          {
            feature: 'message_analysis',
            aiAvailable: false,
            reason: 'ai_disabled',
            authorization: null,
          },
          {
            feature: 'incident_analysis',
            aiAvailable: false,
            reason: 'ai_disabled',
            authorization: null,
          },
          {
            feature: 'campaign_analysis',
            aiAvailable: false,
            reason: 'ai_disabled',
            authorization: null,
          },
        ],
        offer: [],
      }),
    CampaignsController_get_v1: ({ params }) =>
      params.campaignId === CAMPAIGN_ID
        ? okJson(detail())
        : apiErrorJson(404, 'campaign_not_found', 'Campaign not found'),
    CampaignsController_members_v1: () =>
      okJson(
        page([
          {
            id: MESSAGE_ID,
            receivedAt: '2026-12-02T16:40:00.000Z',
            direction: 'inbound',
            status: 'quarantined',
            statusChangedAt: '2026-12-02T16:40:03.000Z',
            subject: null,
            subjectMasked: true,
            envelopeFrom: 'billing@invoices.example.org',
            headerFrom: 'billing@invoices.example.org',
            recipientCount: 3,
            attachmentCount: 0,
            sizeBytes: 18_204,
            finalVerdict: 'phishing',
            finalAction: 'quarantine',
            riskScore: 640,
            atp: { score: 64, severity: 'high' },
            domainId: null,
            member: {
              isThreat: true,
              atpSeverity: 'high',
              riskScore: 640,
              matchedKind: 'template_band',
              joinedAt: '2026-12-02T16:40:04.000Z',
              campaignSeverity: 'high',
            },
          },
        ]),
      ),
    CampaignsController_indicators_v1: () =>
      okJson(
        page([
          {
            kind: 'url',
            displayValue: 'https://login-portal.example.net/verify',
            messageCount: 12,
            firstSeenAt: '2026-12-01T08:12:00.000Z',
            lastSeenAt: '2026-12-02T16:40:00.000Z',
            verdict: 'malicious',
          },
        ]),
      ),
    CampaignsController_timeline_v1: () =>
      okJson({
        bucket: 'hour',
        buckets: [
          { at: '2026-12-01T08:00:00.000Z', members: 3 },
          { at: '2026-12-02T16:00:00.000Z', members: 1 },
        ],
        events: [
          { type: 'detected', occurredAt: '2026-12-01T08:30:05.000Z', data: { memberCount: 3 } },
        ],
      }),
  });
}

describe('campaigns list (step ATP-5 C12)', () => {
  it('lists campaigns with severity, counts and the incident link; filters go to the URL', async () => {
    const queries: URLSearchParams[] = [];
    mockApi({
      CampaignsController_list_v1: ({ url }) => {
        queries.push(url.searchParams);
        return okJson(page([summary()]));
      },
    });
    const { user, container } = renderWithProviders(<CampaignsPage />, {
      route: '/campaigns?severity=high',
    });
    const table = await screen.findByRole('table', { name: 'Threat campaigns' });
    await within(table).findByText('14 messages');
    expect(
      within(table).getByRole('link', { name: /^Similar email template, campaign/ }),
    ).toHaveAttribute('href', `/campaigns/${CAMPAIGN_ID}`);
    expect(within(table).getByText('14 messages')).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: 'Incident (investigating)' })).toHaveAttribute(
      'href',
      `/incidents/${INCIDENT_ID}`,
    );
    expect(queries[0]?.get('severity')).toBe('high');
    expect(queries[0]?.get('sort')).toBe('-lastSeenAt');
    void user;
    await expectNoAxeViolations(container);
  });

  it('is refused without threat_campaigns:read', async () => {
    renderWithProviders(<CampaignsPage />, { role: 'read_only_user' });
    expect(await screen.findByText(/threat_campaigns:read/)).toBeInTheDocument();
  });
});

describe('campaign details (step ATP-5 C12)', () => {
  it('shows the overview with the severity rule and the explorer link', async () => {
    mockCampaign();
    const { container } = renderWithProviders(<CampaignPageView campaignId={CAMPAIGN_ID} />, {
      route: `/campaigns/${CAMPAIGN_ID}`,
    });
    expect(
      await screen.findByRole('heading', { name: 'Similar email template campaign' }),
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open in Email Explorer/ })).toHaveAttribute(
      'href',
      `/messages?campaign=${CAMPAIGN_ID}&range=30d`,
    );
    expect(screen.getByText('Critical 0 · High 2 · Medium 4 · Low 0')).toBeInTheDocument();
    expect(screen.getByText('login-portal.example.net')).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it('opens the related emails, URLs (defanged) and timeline tabs', async () => {
    mockCampaign();
    const { user } = renderWithProviders(<CampaignPageView campaignId={CAMPAIGN_ID} />, {
      route: `/campaigns/${CAMPAIGN_ID}`,
    });
    await user.click(await screen.findByRole('tab', { name: 'Related emails' }));
    const members = await screen.findByRole('table', { name: 'Messages of the campaign' });
    expect(within(members).getByText('billing@invoices.example.org')).toBeInTheDocument();
    expect(within(members).getByText('Threat')).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'URLs' }));
    const urls = await screen.findByRole('table', { name: 'URLs of the campaign' });
    expect(
      within(urls).getByText('hxxps://login-portal[.]example[.]net/verify'),
    ).toBeInTheDocument();
    expect(within(urls).queryByRole('link')).not.toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Timeline' }));
    expect(
      await screen.findByRole('img', { name: 'Campaign messages per hour. Total 4' }),
    ).toBeInTheDocument();
    expect(screen.getByText('Campaign detected')).toBeInTheDocument();
  });

  it('shows not found for another organization’s or an unknown campaign', async () => {
    mockCampaign();
    renderWithProviders(<CampaignPageView campaignId="0193b0a0-9999-7e3f-8a4b-5c6d7e8f9a09" />);
    await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toBeInTheDocument());
    expect(screen.queryByRole('tab', { name: 'Overview' })).not.toBeInTheDocument();
  });
});

describe('campaign chips of Email Details (step ATP-5 C12)', () => {
  it('lists the message’s campaigns from the messageId filter', async () => {
    const queries: URLSearchParams[] = [];
    mockApi({
      CampaignsController_list_v1: ({ url }) => {
        queries.push(url.searchParams);
        return okJson(page([summary()]));
      },
    });
    renderWithProviders(<CampaignChips messageId={MESSAGE_ID} />);
    const list = await screen.findByRole('list', { name: 'Campaigns of this message' });
    expect(within(list).getByRole('link')).toHaveAttribute('href', `/campaigns/${CAMPAIGN_ID}`);
    expect(queries[0]?.get('messageId')).toBe(MESSAGE_ID);
  });

  it('renders nothing without the campaign permission', async () => {
    renderWithProviders(<CampaignChips messageId={MESSAGE_ID} />, { role: 'read_only_user' });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole('list', { name: 'Campaigns of this message' })).toBeNull();
    expect(screen.queryByText('Loading …')).toBeNull();
  });
});

describe('defangUrl', () => {
  it('never leaves a clickable scheme or dot', () => {
    expect(defangUrl('http://a.example.com/x.y')).toBe('hxxp://a[.]example[.]com/x[.]y');
  });
});
