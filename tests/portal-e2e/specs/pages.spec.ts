/**
 * Every page of design §1.3 (22 pages, their tabs and sub-routes) and the routes linked from
 * emails (§1.2) render with the seeded data, show no error state, and pass axe (no serious or
 * critical violation). The unavailable states of step 8.3 and the "Not offered" state of the
 * billing page are present where the design puts them; step ATP-1 replaced the threat-intelligence
 * one with the organization's own indicators (step 8.1 replaced its states with the
 * Compliance pages and the Settings archive tab, step 8.2 the Integrations card with the
 * Microsoft 365 and Google Workspace connections); since step 7.2 the explorer, the
 * details and the scan rounds page carry no "arrives in 7.2" state any more, and since step 7.3
 * the policy pages carry no "arrives in 7.3" state (the builder, the management flows and the
 * DLP/BEC editors replaced them). Step 8.6 split the archive area: Settings → Journaling (capture,
 * organization admins) and the Archive section (storage and use, archive roles only).
 */
import { signIn } from '../support/auth';
import { expect, test } from '../support/fixtures';
import { checkPage, expectNoSeriousA11yViolations, type PageCheck } from '../support/pages';
import { readState } from '../support/state';

test.describe.configure({ timeout: 300_000 });

test('public pages: login, forgot password and the emailed auth links', async ({ page }) => {
  for (const [path, heading] of [
    ['/login', 'Sign in'],
    ['/forgot-password', /forgot|reset/i],
    ['/auth/reset-password', /password/i],
    ['/auth/accept-invitation', /invitation/i],
    ['/auth/verify-email', /verif/i],
  ] as const) {
    await page.goto(path);
    await expect(page.getByRole('heading', { level: 1, name: heading }).first()).toBeVisible();
    await expectNoSeriousA11yViolations(page, path);
  }
});

test('organization admin: overview, mail and security pages', async ({ page }) => {
  const s = readState();
  await signIn(page, 'alphaAdmin', { next: '/dashboard' });
  const checks: PageCheck[] = [
    { path: '/dashboard', heading: 'Dashboard', markers: ['Total emails processed'] },
    { path: '/reports', heading: 'Reports', markers: [/traffic/i] },
    { path: '/reports?tab=threats', heading: 'Reports' },
    { path: '/reports?tab=delivery', heading: 'Reports' },
    { path: '/reports?tab=processing', heading: 'Reports' },
    { path: '/reports?tab=top-domains', heading: 'Reports', markers: [s.alpha.domainName] },
    // Step 7.2: pages 9 and 10 are real (subjects masked; no "arrives in 7.2" state left).
    {
      path: '/messages?range=7d',
      heading: 'Email explorer',
      markers: ['sender0@external.e2e-portal.test', 'Hidden'],
      absent: ['Arrives in step 7.2', 'Alpha clean message 000'],
    },
    {
      path: `/messages/${s.alpha.messageId}`,
      heading: 'Email details',
      markers: ['sender0@external.e2e-portal.test', 'Message summary'],
      absent: ['Arrives in step 7.2', 'Detailed view arrives in 7.2', 'Alpha clean message 000'],
    },
    {
      path: `/messages/${s.alpha.messageId}/scans`,
      heading: /scan/i,
      absent: ['Arrives in step 7.2', 'arrives in 7.2'],
    },
    { path: '/quarantine', heading: 'Quarantine', markers: [s.alpha.domainName] },
    {
      path: `/quarantine/${s.alpha.previewEntryId}`,
      heading: /quarantine|entry/i,
      markers: ['E2E preview message'],
    },
    { path: '/quarantine/approvals', heading: 'Quarantine', markers: [/pending/i] },
    { path: `/quarantine/approvals/${s.alpha.pendingApprovalId}`, heading: /approval/i },
    { path: '/quarantine/settings', heading: 'Quarantine' },
    { path: '/mail-servers', heading: 'Mail servers', markers: [s.alpha.domainName] },
    { path: '/mail-servers?tab=connectors', heading: 'Mail servers' },
    { path: '/mail-servers?tab=suppressions', heading: 'Mail servers' },
    { path: '/mail-servers?tab=deliveries', heading: 'Mail servers' },
    {
      path: '/policies',
      heading: 'Policy management',
      markers: [s.policies.policyName],
      absent: ['Arrives in step 7.3'],
    },
    { path: '/policies?tab=executions', heading: 'Policy management' },
    { path: '/policies?tab=settings', heading: 'Policy management' },
    { path: '/policies?tab=risk', heading: 'Policy management' },
    { path: '/policies?tab=scanning', heading: 'Policy management' },
    { path: '/policies?tab=dlp', heading: 'Policy management' },
    { path: '/policies?tab=bec', heading: 'Policy management' },
    {
      path: '/policies/builder',
      heading: 'Policy builder',
      absent: ['Arrives in step 7.3'],
    },
    {
      path: `/policies/${s.policies.policyId}`,
      heading: s.policies.policyName,
      markers: ['Sender department is one of E2E Finance'],
    },
    { path: `/policies/${s.policies.policyId}?tab=versions`, heading: s.policies.policyName },
    { path: `/policies/${s.policies.policyId}?tab=audit`, heading: s.policies.policyName },
    {
      path: `/policies/${s.policies.policyId}/versions/3`,
      heading: `${s.policies.policyName} · v3`,
    },
    { path: `/policies/${s.policies.policyId}/compare?from=1&to=2`, heading: /compare/i },
    { path: '/policies/new', heading: 'New policy' },
    // Step ATP-1: tenant indicators are offered (the "Not offered" state of step 7.1 is gone).
    { path: '/threat-intelligence', heading: 'Threat intelligence', absent: ['Not offered'] },
    {
      path: '/threat-intelligence?tab=ours',
      heading: 'Threat intelligence',
      markers: ['Our indicators'],
    },
    {
      path: '/url-protection?range=7d',
      heading: 'URL protection',
      markers: [/link\d\.external\.e2e-portal\.test/],
    },
    { path: '/attachments', heading: 'Attachment analysis' },
  ];
  for (const check of checks) await checkPage(page, check);
});

test('organization admin: directory and administration pages', async ({ page }) => {
  const s = readState();
  await signIn(page, 'alphaAdmin', { next: '/domains' });
  const checks: PageCheck[] = [
    { path: '/domains', heading: 'Domains', markers: [s.alpha.domainName] },
    { path: `/domains/${s.alpha.domainId}`, heading: s.alpha.domainName },
    { path: '/domains/onboarding', heading: /add a domain|domain onboarding|add domain/i },
    { path: '/users', heading: 'Users', markers: ['member32@alpha.e2e-portal.test'] },
    { path: `/users/${s.alpha.memberUserId}`, heading: 'Alpha Member 01' },
    { path: '/roles', heading: 'Roles and permissions', markers: ['Organization Admin'] },
    { path: '/roles/organization_admin', heading: 'Organization Admin' },
    { path: '/organizations', heading: s.orgs.alpha.name, unavailable: ['8.3'] },
    {
      path: '/integrations',
      heading: 'Integrations',
      markers: ['Alpha SIEM (e2e)', 'Journaling and archive', 'Microsoft 365 and Google Workspace'],
      absent: ['Arrives in step 8.1', 'Arrives in step 8.2'],
    },
    { path: '/integrations/api-keys', heading: /api keys|integrations/i },
    { path: `/webhooks/${s.alpha.webhookId}`, heading: 'Alpha SIEM (e2e)' },
    {
      path: '/audit-logs?range=7d&action=user.invited',
      heading: 'Audit logs',
      markers: ['user.invited'],
    },
    { path: '/audit-logs?tab=sign-in', heading: 'Audit logs', markers: [/admin@alpha/] },
    { path: '/billing', heading: /usage and billing/i, notOffered: 1 },
    { path: '/settings', heading: 'Settings', markers: ['Organization profile'] },
    { path: '/settings?tab=notifications', heading: 'Settings' },
    { path: '/settings?tab=preferences', heading: 'Settings' },
    {
      path: '/settings?tab=security',
      heading: 'Settings',
      markers: ['Multi-factor authentication'],
    },
    { path: '/settings?tab=scanning', heading: 'Settings' },
    // Step 8.6: the capture half of the former archive tab (the old link redirects here).
    {
      path: '/settings?tab=journaling',
      heading: 'Settings',
      markers: ['Journaling and the archive', 'Journal intake sources'],
      absent: ['Arrives in step 8.1'],
    },
    // Archive configuration stays readable to organization admins (archive:read), not records.
    {
      path: '/archive/retention',
      heading: 'Retention and lock',
      markers: [s.archive.policyName],
    },
    {
      path: '/archive/retention?tab=immutability',
      heading: 'Retention and lock',
      markers: ['Encryption key versions', /Immutable storage/],
    },
    { path: '/archive/retention?tab=access', heading: 'Retention and lock' },
    { path: '/archive/retention?tab=capture', heading: 'Retention and lock' },
  ];
  for (const check of checks) await checkPage(page, check);
});

test('compliance officer: the Archive section (search, retention and lock, holds, eDiscovery, access audit)', async ({
  page,
}) => {
  const s = readState();
  await signIn(page, 'alphaCompliance', { next: '/archive?range=7d' });
  const checks: PageCheck[] = [
    { path: '/archive?range=7d', heading: 'Archive', absent: ['Arrives in step 8.1'] },
    {
      path: '/archive/retention',
      heading: 'Retention and lock',
      markers: [s.archive.policyName],
    },
    { path: '/archive/retention?tab=immutability', heading: 'Retention and lock' },
    { path: '/archive/retention?tab=access', heading: 'Retention and lock' },
    { path: '/archive/retention?tab=review', heading: 'Retention and lock' },
    { path: '/archive/retention?tab=disposals', heading: 'Retention and lock' },
    { path: '/legal-holds', heading: 'Legal holds' },
    { path: '/ediscovery', heading: 'eDiscovery' },
    { path: '/archive/access-audit?range=7d', heading: 'Access audit' },
  ];
  for (const check of checks) await checkPage(page, check);
});

test('mailbox user: the emailed self-service links', async ({ page }) => {
  const s = readState();
  await signIn(page, 'alphaMailbox', { next: '/quarantine/me' });
  await checkPage(page, {
    path: '/quarantine/me',
    heading: /my quarantine/i,
    markers: ['E2E preview message'],
  });
  await checkPage(page, {
    path: `/quarantine/me/${s.alpha.previewEntryId}`,
    heading: /quarantine|message/i,
    markers: ['E2E preview message'],
  });
});

test('platform admin: organization catalogue, platform audit, threat intel and rescans', async ({
  page,
}) => {
  const s = readState();
  await signIn(page, 'platformAdmin', { next: '/organizations' });
  const checks: PageCheck[] = [
    {
      path: '/organizations',
      heading: /organizations/i,
      markers: [s.orgs.alpha.name, s.orgs.beta.name],
    },
    { path: `/organizations/${s.orgs.alpha.id}`, heading: s.orgs.alpha.name, unavailable: ['8.3'] },
    {
      path: '/dashboard',
      heading: 'Dashboard',
      markers: [/platform health|readiness|dependencies/i],
    },
    {
      path: `/audit-logs?tab=platform&organizationId=${s.orgs.alpha.id}&range=7d&action=user.invited`,
      heading: 'Audit logs',
      markers: ['user.invited'],
    },
    { path: '/threat-intelligence', heading: 'Threat intelligence' },
    { path: '/attachments', heading: 'Attachment analysis' },
  ];
  for (const check of checks) await checkPage(page, check);
});
