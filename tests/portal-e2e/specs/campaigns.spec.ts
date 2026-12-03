/**
 * Threat campaigns (step ATP-5 C12, docs/plan/steps/45-atp-campaign-correlation.md) against the
 * real api over the alpha campaign of seed/campaigns.ts (written as the policy-engine correlator
 * writes it; its incident opened through the library's campaign hand-off): the list with the
 * severity filter in the URL, the detail tabs (overview with the severity rule, related emails,
 * domains, URLs defanged and never links, hashes, timeline), "Open in Email Explorer" (the
 * `campaign` filter), the Email Details chips, the incident's campaign panel, a beta user who
 * gets "not found" for the alpha campaign, and axe on every view.
 */
import { signIn } from '../support/auth';
import { expect, test } from '../support/fixtures';
import { expectNoSeriousA11yViolations, expectSettled } from '../support/pages';
import { readState } from '../support/state';

test.describe.configure({ timeout: 180_000 });

test('campaign list and details: filters, tabs, defanged URLs, explorer link; axe', async ({
  page,
}) => {
  const { alpha } = readState().campaigns;
  await signIn(page, 'alphaAnalyst', { next: '/campaigns?severity=high' });
  await expect(page.getByRole('heading', { level: 1, name: 'Campaigns' })).toBeVisible();
  const table = page.getByRole('table', { name: 'Threat campaigns' });
  const link = table.getByRole('link', { name: new RegExp(`campaign ${alpha.campaignId}$`) });
  await expect(link).toBeVisible();
  await expect(table).toContainText('3 messages');
  await expectNoSeriousA11yViolations(page, '/campaigns');
  // A filter without a match leaves the campaign out.
  await page.goto('/campaigns?severity=low');
  await expect(page.getByText('No results match these filters')).toBeVisible();

  await page.goto(`/campaigns/${alpha.campaignId}`);
  await expect(
    page.getByRole('heading', { level: 1, name: 'Similar email template campaign' }),
  ).toBeVisible();
  await expectSettled(page, '/campaigns/[id]');
  await expect(page.locator('main')).toContainText('campaign-severity/1');
  await expect(page.getByRole('link', { name: /^Incident \(open\)/ })).toHaveAttribute(
    'href',
    `/incidents/${alpha.incidentId}`,
  );
  await expectNoSeriousA11yViolations(page, '/campaigns/[id] overview');

  await page.getByRole('tab', { name: 'Related emails' }).click();
  const members = page.getByRole('table', { name: 'Messages of the campaign' });
  for (const id of alpha.memberIds) {
    await expect(
      members.getByRole('link', { name: new RegExp(`Open message ${id}`) }),
    ).toBeVisible();
  }
  await expect(members).toContainText('Threat');
  await expectNoSeriousA11yViolations(page, '/campaigns/[id] related emails');

  await page.getByRole('tab', { name: 'URLs' }).click();
  const urls = page.getByRole('table', { name: 'URLs of the campaign' });
  await expect(urls).toContainText('hxxps://login-portal[.]e2e-campaign[.]example[.]net/verify');
  await expect(urls.getByRole('link')).toHaveCount(0);

  await page.getByRole('tab', { name: 'Domains' }).click();
  await expect(page.getByRole('table', { name: 'Domains of the campaign' })).toContainText(
    'invoices.e2e-campaign.example.org',
  );
  await page.getByRole('tab', { name: 'Hashes' }).click();
  await expect(page.getByRole('table', { name: 'Hashes of the campaign' })).toContainText(
    'bdef54dcc3bf5b87',
  );
  await page.getByRole('tab', { name: 'Timeline' }).click();
  await expect(
    page.getByRole('img', { name: /^Campaign messages per hour\. Total 3$/ }),
  ).toBeVisible();
  await expect(page.getByRole('list', { name: 'Campaign events' })).toContainText(
    'Campaign detected',
  );
  await expectNoSeriousA11yViolations(page, '/campaigns/[id] timeline');

  // Open in Email Explorer: the campaign filter lists exactly the members.
  await page.getByRole('link', { name: 'Open in Email Explorer' }).click();
  await expect(page).toHaveURL(new RegExp(`/messages\\?campaign=${alpha.campaignId}`));
  await expect(page.getByText('Showing the messages of')).toBeVisible();
  const explorer = page.getByRole('table', { name: 'Messages' });
  for (const id of alpha.memberIds) {
    await expect(explorer.locator(`a[href="/messages/${id}"]`).first()).toBeVisible();
  }
});

test('Email Details chips and the incident’s campaign panel', async ({ page }) => {
  const { alpha } = readState().campaigns;
  await signIn(page, 'alphaAnalyst', { next: `/messages/${alpha.memberIds[0]}` });
  const chips = page.getByRole('list', { name: 'Campaigns of this message' });
  await expect(chips.getByRole('link')).toHaveAttribute('href', `/campaigns/${alpha.campaignId}`);

  await page.goto(`/incidents/${alpha.incidentId}`);
  await expect(page.getByRole('heading', { level: 2, name: 'Threat campaign' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Open the campaign' })).toHaveAttribute(
    'href',
    `/campaigns/${alpha.campaignId}`,
  );
  await expect(page.locator('main')).not.toContainText('@');
  await expectNoSeriousA11yViolations(page, '/incidents/[id] (campaign)');
});

test('another tenant never sees the campaign', async ({ page }) => {
  const { alpha } = readState().campaigns;
  await signIn(page, 'betaAdmin', { next: '/campaigns' });
  await expect(page.getByRole('heading', { level: 1, name: 'Campaigns' })).toBeVisible();
  await expect(page.locator(`a[href="/campaigns/${alpha.campaignId}"]`)).toHaveCount(0);
  await page.goto(`/campaigns/${alpha.campaignId}`);
  await expect(page.getByText(/Page not found/i).first()).toBeVisible();
});
