/**
 * Step ATP-1 (docs/plan/steps/39-atp-threat-intelligence.md §10.5): page 15 in the browser
 * against the real api (MySQL writer/replica, Redis), on the synthetic tenant theta and the
 * seeded platform feed (seed/threat-intel.ts):
 *
 * - tenant: the MFA step-up (an admin without MFA is asked to sign in again), then an analyst
 *   with MFA adds, edits and deletes an indicator and bulk-pastes a list with per-row results;
 *   the lookup shows tenant and platform reputation without any platform source name;
 * - platform: a platform admin creates a source (disabled), sets its credential (write-only:
 *   never shown, not in the page), confirms the licence, enables it, requests a sync, sees the
 *   seeded sync history and run detail and the health columns, suppresses a feed indicator and
 *   searches across sources; then disables and deletes the source;
 * - a user holding only `threat_intel:read` sees no write control and no platform tab; a
 *   read-only user has no access.
 *
 * Nothing is fetched by the browser outside the portal (fixture guard). The intel-worker may or
 * may not run during the suite: the spec asserts the api's state (`sync_requested_at`), never a
 * worker's run; the seeded runs carry the history.
 */
import { randomBytes } from 'node:crypto';
import type { Page } from '@playwright/test';
import { signIn } from '../support/auth';
import { expect, test } from '../support/fixtures';
import { writerDb } from '../support/messages';
import { expectNoSeriousA11yViolations } from '../support/pages';
import { readState } from '../support/state';

test.describe.configure({ mode: 'serial', timeout: 240_000 });

const ti = () => readState().threatIntel;
const suffix = randomBytes(3).toString('hex');
const UI_SOURCE_KEY = `e2e-portal-ui-${suffix}`;
/** Synthetic, not secret-shaped (TI-I8). */
const CREDENTIAL = `fixture-token-${suffix}`;
const NEW_INDICATOR = `added-${suffix}.theta.e2e-portal.test`;

async function thetaId(): Promise<bigint> {
  const org = await writerDb().organization.findUniqueOrThrow({
    where: { publicId: readState().orgs.theta.id },
    select: { id: true },
  });
  return org.id;
}

async function pickOption(page: Page, label: RegExp | string, option: RegExp | string) {
  await page.getByRole('combobox', { name: label }).click();
  await page.getByRole('option', { name: option }).click();
}

test('tenant: an admin without MFA is asked to step up before a write', async ({ page }) => {
  await signIn(page, 'thetaAdmin', { next: '/threat-intelligence?tab=ours' });
  const main = page.locator('main');
  await expect(main.getByText(ti().thetaIndicators.domain)).toBeVisible();
  await expect(main.getByText('Requires a session with multi-factor authentication')).toBeVisible();
  await main.getByRole('button', { name: 'Add indicator' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add an indicator' });
  await dialog
    .getByRole('textbox', { name: 'Value (required)' })
    .fill(`stepup-${suffix}.theta.e2e-portal.test`);
  await dialog.getByRole('button', { name: 'Add indicator' }).click();
  const mfa = page.getByRole('dialog', { name: 'This action needs an MFA session' });
  await expect(mfa).toBeVisible();
  await expect(mfa.getByRole('button', { name: 'Sign in again with MFA' })).toBeVisible();
  await mfa.getByRole('button', { name: 'Not now' }).click();
  const rows = await writerDb().threatIndicator.count({
    where: { organizationId: await thetaId(), value: { startsWith: 'stepup-' } },
  });
  expect(rows).toBe(0);
});

test('tenant: add, edit and delete an indicator; bulk paste with per-row results', async ({
  page,
}) => {
  await signIn(page, 'thetaAnalyst', { next: '/threat-intelligence?tab=ours' });
  const main = page.locator('main');
  await expect(main.getByText(ti().thetaIndicators.domain)).toBeVisible();
  await expect(main.getByText('Platform intelligence')).toBeVisible();
  await expect(main.getByText('Requires a session with multi-factor authentication')).toHaveCount(
    0,
  );
  await expectNoSeriousA11yViolations(page, 'threat intelligence: our indicators');

  // Add.
  await main.getByRole('button', { name: 'Add indicator' }).click();
  const add = page.getByRole('dialog', { name: 'Add an indicator' });
  await add.getByRole('textbox', { name: 'Value (required)' }).fill(NEW_INDICATOR);
  await add.getByRole('textbox', { name: 'Tags', exact: true }).fill('tlp:green');
  await add.getByRole('button', { name: 'Add indicator' }).click();
  await expect(add).toBeHidden();
  await expect(main.getByText(NEW_INDICATOR)).toBeVisible();
  const created = await writerDb().threatIndicator.findFirstOrThrow({
    where: { organizationId: await thetaId(), value: NEW_INDICATOR },
    select: { id: true, source: true, severity: true, sourceId: true },
  });
  expect(created).toMatchObject({ source: 'tenant', severity: 'high', sourceId: null });

  // Edit (CAS version from the list).
  await main.getByRole('button', { name: `Actions for domain indicator ${NEW_INDICATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Edit' }).click();
  const edit = page.getByRole('dialog', { name: 'Edit indicator' });
  await pickOption(page, /^Severity/, 'Medium');
  await edit.getByRole('button', { name: 'Save changes' }).click();
  await expect(edit).toBeHidden();
  await expect
    .poll(
      async () =>
        (await writerDb().threatIndicator.findUnique({ where: { id: created.id } }))?.severity,
    )
    .toBe('medium');

  // Delete.
  await main.getByRole('button', { name: `Actions for domain indicator ${NEW_INDICATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Delete' }).click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'Delete indicator' }).click();
  await expect(main.getByText(NEW_INDICATOR)).toHaveCount(0);
  expect(await writerDb().threatIndicator.count({ where: { id: created.id } })).toBe(0);

  // Bulk paste: one new, one existing, one refused by the api, one refused in the browser.
  await main.getByRole('button', { name: 'Bulk add' }).click();
  const bulk = page.getByRole('dialog', { name: 'Bulk add indicators' });
  await bulk
    .getByLabel('Indicators')
    .fill(
      [
        '# e2e bulk',
        `bulk-${suffix}.theta.e2e-portal.test`,
        ti().thetaIndicators.domain,
        'co.uk',
        '10.0.0.0/8',
      ].join('\n'),
    );
  await expect(bulk.getByText('3 ready to send, 1 refused in the browser.')).toBeVisible();
  await bulk.getByRole('button', { name: 'Add 3 indicators' }).click();
  await expect(bulk.getByText(/1 added, 1 already listed, 1 refused by the server/)).toBeVisible();
  const results = bulk.getByRole('table', { name: 'Result per row' });
  await expect(results.getByText('Added')).toBeVisible();
  await expect(results.getByText('Already listed')).toBeVisible();
  await expect(results.getByText(/Refused: /)).toBeVisible();
  await expect(results.getByText(/Not sent: IPv4 prefixes/)).toBeVisible();
  await expectNoSeriousA11yViolations(page, 'threat intelligence: bulk results');
});

test('tenant: the lookup shows tenant and platform reputation without source names', async ({
  page,
}) => {
  await signIn(page, 'thetaAnalyst', { next: '/threat-intelligence?tab=lookup' });
  const main = page.locator('main');
  const form = main.getByRole('form', { name: 'Threat lookup' });
  await form.getByRole('textbox', { name: 'Value (required)' }).fill(ti().feedIndicator);
  await form.getByRole('button', { name: 'Look up' }).click();
  await expect(main.getByText('Known threat')).toBeVisible();
  await expect(main.getByText('Threat feed')).toBeVisible();
  await expect(main.getByText('Malicious').first()).toBeVisible();
  await expect(main.getByText(/\/ 100/)).toBeVisible();
  // Never the platform source's name, key or licence (TI-I7).
  const text = (await main.textContent()) ?? '';
  expect(text).not.toContain(ti().feedSourceName);
  expect(text).not.toContain(ti().feedSourceKey);
  expect(text).not.toContain('Synthetic e2e licence');

  await form.getByRole('textbox', { name: 'Value (required)' }).fill(ti().thetaIndicators.domain);
  await form.getByRole('button', { name: 'Look up' }).click();
  await expect(main.getByText('Your indicator')).toBeVisible();
  await expect(main.getByText('Not gated')).toBeVisible();
  await expectNoSeriousA11yViolations(page, 'threat intelligence: lookup');
});

test('platform: create a source (disabled), write-only credential, licence, enable, sync now', async ({
  page,
}) => {
  await signIn(page, 'platformTi', { next: '/threat-intelligence?tab=feeds' });
  const main = page.locator('main');
  await expect(main.getByRole('button', { name: ti().feedSourceName })).toBeVisible();
  await expect(main.getByRole('tab', { name: 'Our indicators' })).toHaveCount(0);
  await expectNoSeriousA11yViolations(page, 'threat intelligence: feeds');

  await main.getByRole('button', { name: 'Add source' }).click();
  const form = page.getByRole('form', { name: 'Add source' });
  await form.getByRole('textbox', { name: 'Source key (required)' }).fill(UI_SOURCE_KEY);
  await form
    .getByRole('textbox', { name: 'Display name (required)' })
    .fill(`E2E UI source ${suffix}`);
  await form.getByRole('textbox', { name: 'Feed URL (required)' }).fill(ti().fixtureFeedUrl);
  await pickOption(page, /^Entry type/, 'Domain');
  await pickOption(page, /^Authentication/, 'API key header');
  await form.getByRole('textbox', { name: 'Header name (required)' }).fill('X-Api-Key');
  await form.getByRole('textbox', { name: 'Header value', exact: true }).fill(CREDENTIAL);
  await form
    .getByRole('textbox', { name: 'Licence name', exact: true })
    .fill('Synthetic e2e licence 2.0');
  await form
    .getByRole('textbox', { name: 'Terms note', exact: true })
    .fill('Checked in the e2e run');
  await form.getByRole('button', { name: 'Add source' }).click();

  const sheet = page.getByRole('dialog', { name: `E2E UI source ${suffix}` });
  await expect(sheet).toBeVisible();
  await expect(sheet.getByText('Not confirmed', { exact: true })).toBeVisible();
  await expect(sheet.getByText(/write-only, never shown/)).toBeVisible();
  await expect(sheet.getByRole('button', { name: 'Enable' })).toBeDisabled();
  expect(await page.content()).not.toContain(CREDENTIAL);
  const row = await writerDb().threatIntelSource.findUniqueOrThrow({
    where: { sourceKey: UI_SOURCE_KEY },
    select: { enabled: true, credentialCiphertext: true, credentialVersion: true },
  });
  expect(row.enabled).toBe(false);
  expect(row.credentialCiphertext).toMatch(/^v1\./);
  expect(row.credentialCiphertext).not.toContain(CREDENTIAL);

  // Replace the credential: the field is empty (never prefilled) and the value never returns.
  await sheet.getByRole('button', { name: 'Replace credential…' }).click();
  const cred = page.getByRole('dialog', { name: 'Replace the credential' });
  await expect(cred.getByLabel('Header value (required)')).toHaveValue('');
  await cred.getByLabel('Header value (required)').fill(`${CREDENTIAL}-2`);
  await cred.getByRole('button', { name: 'Save credential' }).click();
  await expect(cred).toBeHidden();
  expect(await page.content()).not.toContain(`${CREDENTIAL}-2`);
  await expect
    .poll(
      async () =>
        (
          await writerDb().threatIntelSource.findUniqueOrThrow({
            where: { sourceKey: UI_SOURCE_KEY },
            select: { credentialVersion: true },
          })
        ).credentialVersion,
    )
    .toBe(row.credentialVersion + 1);

  // Licence confirmation shows the current fields; then enable and sync now.
  await sheet.getByRole('button', { name: 'Confirm licence…' }).click();
  const licence = page.getByRole('dialog', { name: 'Confirm the licence' });
  await expect(licence.getByText('Synthetic e2e licence 2.0')).toBeVisible();
  await expect(licence.getByText('Checked in the e2e run')).toBeVisible();
  await licence.getByRole('checkbox').check();
  await licence.getByRole('button', { name: 'Confirm licence' }).click();
  await expect(licence).toBeHidden();
  await expect(sheet.getByText('Confirmed', { exact: true })).toBeVisible();
  await sheet.getByRole('button', { name: 'Enable' }).click();
  await expect(sheet.getByRole('button', { name: 'Disable' })).toBeVisible();
  await sheet.getByRole('button', { name: 'Sync now' }).click();
  // Either still requested, or an intel-worker already picked it up (and cleared the flag).
  await expect
    .poll(
      async () => {
        const r = await writerDb().threatIntelSource.findUniqueOrThrow({
          where: { sourceKey: UI_SOURCE_KEY },
          select: {
            enabled: true,
            licenceConfirmedAt: true,
            syncRequestedAt: true,
            lastRunId: true,
          },
        });
        return (
          r.enabled &&
          r.licenceConfirmedAt !== null &&
          (r.syncRequestedAt !== null || r.lastRunId !== null)
        );
      },
      { timeout: 20_000 },
    )
    .toBe(true);
  const audit = await writerDb().auditLog.findMany({
    where: {
      action: { startsWith: 'threat_intel_source.' },
      createdAt: { gte: new Date(Date.now() - 10 * 60_000) },
    },
    select: { action: true, metadata: true },
  });
  const actions = audit.map((a) => a.action);
  for (const action of [
    'created',
    'credential_set',
    'licence_confirmed',
    'enabled',
    'sync_requested',
  ])
    expect(actions).toContain(`threat_intel_source.${action}`);
  expect(JSON.stringify(audit)).not.toContain(CREDENTIAL);

  // Disable, then delete (only a disabled source may be deleted).
  await sheet.getByRole('button', { name: 'Disable' }).click();
  await sheet.getByRole('button', { name: 'Delete…' }).click();
  const del = page.getByRole('alertdialog');
  await del.getByRole('textbox').fill(UI_SOURCE_KEY);
  await del.getByRole('button', { name: 'Delete source' }).click();
  await expect
    .poll(async () => {
      const r = await writerDb().threatIntelSource.findUnique({
        where: { sourceKey: UI_SOURCE_KEY },
        select: { status: true },
      });
      return r?.status ?? 'gone';
    })
    .toMatch(/deleting|gone/);
});

test('platform: seeded sync history and health, suppression, cross-source search', async ({
  page,
}) => {
  await signIn(page, 'platformTi', { next: '/threat-intelligence?tab=feeds' });
  // The source drawer is modal (the shell is hidden from assistive technology meanwhile), so the
  // sign-in lands on the list and the drawer is opened from the source's name.
  await page.locator('main').getByRole('button', { name: ti().feedSourceName }).click();
  await expect(page).toHaveURL(new RegExp(`source=${ti().feedSourceId}`));
  const sheet = page.getByRole('dialog', { name: ti().feedSourceName });
  await expect(sheet.getByText('Confirmed', { exact: true })).toBeVisible();
  await expect(sheet.getByText('Enabled').first()).toBeVisible();
  const runs = sheet.getByRole('table', { name: 'Sync runs of this source' });
  await expect(runs.getByText('Succeeded')).toBeVisible();
  await expect(runs.getByText('Partial')).toBeVisible();
  await expect(runs.getByText('http_status')).toBeVisible();
  const partial = await writerDb().threatIntelSyncRun.findFirstOrThrow({
    where: { source: { publicId: ti().feedSourceId }, status: 'partial' },
    select: { id: true },
  });
  await runs.getByRole('button', { name: `Actions for run ${partial.id.toString()}` }).click();
  await page.getByRole('menuitem', { name: 'Details' }).click();
  const detail = page.getByRole('dialog', { name: 'Sync run' });
  await expect(detail.getByText('removal_guard')).toBeVisible();
  await expect(detail.getByText('public_suffix')).toBeVisible();
  await expectNoSeriousA11yViolations(page, 'threat intelligence: run detail');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');

  // Suppress a feed indicator (feed rows are suppressed, never removed).
  await page.goto('/threat-intelligence?tab=indicators');
  const main = page.locator('main');
  await pickOption(page, 'Feed', new RegExp(ti().feedSourceName));
  await expect(main.getByText(ti().suppressIndicator)).toBeVisible();
  await main
    .getByRole('button', { name: `Actions for domain indicator ${ti().suppressIndicator}` })
    .click();
  await expect(page.getByRole('menuitem', { name: 'Remove' })).toHaveCount(0);
  await page.getByRole('menuitem', { name: 'Suppress' }).click();
  const dialog = page.getByRole('alertdialog');
  await dialog.getByLabel(/^Reason/).fill('False positive in the e2e run');
  await dialog.getByRole('button', { name: 'Suppress' }).click();
  await expect(dialog).toBeHidden();
  await expect
    .poll(
      async () =>
        (
          await writerDb().threatIndicator.findFirstOrThrow({
            where: { value: ti().suppressIndicator, organizationId: null },
            select: { status: true },
          })
        ).status,
    )
    .toBe('suppressed');
  await expect(main.getByText('Suppressed').first()).toBeVisible();

  // Cross-source search names the platform source (platform view only).
  await page.goto('/threat-intelligence?tab=search');
  const search = main.getByRole('form', { name: 'Cross-source search' });
  await search.getByRole('textbox', { name: 'Value (required)' }).fill(ti().feedIndicator);
  await search.getByRole('button', { name: 'Search' }).click();
  await expect(main.getByText(ti().feedSourceName)).toBeVisible();
  await expect(main.getByText(`feed:${ti().feedSourceKey}`)).toBeVisible();
  await expect(main.getByText('Malicious').first()).toBeVisible();
  await expectNoSeriousA11yViolations(page, 'threat intelligence: search');
});

test('read-only: a threat_intel:read-only user sees no write control; a read-only user has no access', async ({
  page,
}) => {
  await signIn(page, 'thetaViewer', { next: '/threat-intelligence?tab=ours' });
  const main = page.locator('main');
  await expect(main.getByText(ti().thetaIndicators.domain)).toBeVisible();
  await expect(main.getByRole('button', { name: 'Add indicator' })).toHaveCount(0);
  await expect(main.getByRole('button', { name: 'Bulk add' })).toHaveCount(0);
  await expect(main.getByRole('button', { name: /^Actions for / })).toHaveCount(0);
  await expect(main.getByRole('tab', { name: /Platform/ })).toHaveCount(0);
  await expectNoSeriousA11yViolations(page, 'threat intelligence: viewer');
  await page.context().clearCookies();

  await signIn(page, 'thetaReadOnly', { next: '/threat-intelligence' });
  await expect(
    page.getByRole('heading', { name: 'You do not have access to this page' }),
  ).toBeVisible();
});
