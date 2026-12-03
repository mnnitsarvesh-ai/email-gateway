/**
 * Settings → Scanning → URLs, "Suspicious TLDs" (step ATP-3 SA7, SA14) against the real api: the
 * read-only platform list `url-tld/1`, the tiers applied to the organization, saving a tenant
 * addition and removal (`PUT /scan-settings/url`), the effective tiers after the save, and the
 * reset back to the platform settings (the spec leaves no override behind).
 */
import { signIn } from '../support/auth';
import { expect, test } from '../support/fixtures';
import { expectNoSeriousA11yViolations, expectSettled } from '../support/pages';

test.describe.configure({ timeout: 180_000 });

test('step ATP-3: suspicious TLDs: platform list, tenant add/remove, effective tiers, reset', async ({
  page,
}) => {
  await signIn(page, 'alphaAdmin', { next: '/settings?tab=scanning' });
  const card = page.getByRole('region', { name: 'URLs' });
  await expect(card).toBeVisible({ timeout: 20_000 });
  await expectSettled(page, '/settings?tab=scanning');
  const tlds = card.getByRole('region', { name: 'Suspicious TLDs' });
  await expect(tlds).toContainText('url-tld/1');
  await expect(tlds).toContainText('zip');
  await expectNoSeriousA11yViolations(page, 'settings scanning (suspicious TLDs)');

  await card.getByRole('button', { name: 'Edit' }).click();
  const form = card.getByRole('form', { name: 'URLs settings' });
  await form.getByRole('checkbox', { name: 'Override Suspicious TLDs: add as high risk' }).click();
  await form
    .getByRole('textbox', { name: 'Suspicious TLDs: add as high risk', exact: true })
    .fill('top');
  await form.getByRole('checkbox', { name: 'Override Suspicious TLDs: never flag' }).click();
  await form.getByRole('textbox', { name: 'Suspicious TLDs: never flag', exact: true }).fill('zip');
  const saved = page.waitForResponse(
    (res) => res.url().includes('/scan-settings/url') && res.request().method() === 'PUT',
  );
  await form.getByRole('button', { name: 'Save override' }).click();
  expect((await saved).status()).toBe(200);

  // The applied high-risk tier now holds `top` and no longer `zip`.
  const appliedHigh = tlds
    .locator('dt', { hasText: 'Applied to your organization: high risk' })
    .locator('xpath=following-sibling::dd[1]');
  await expect(appliedHigh).toContainText('top');
  await expect(appliedHigh).not.toContainText('zip');

  // Leave the organization on the platform settings.
  await card.getByRole('button', { name: 'Reset to platform' }).click();
  const reset = page.waitForResponse(
    (res) => res.url().includes('/scan-settings/url') && res.request().method() === 'DELETE',
  );
  await page.getByRole('alertdialog').getByRole('button', { name: 'Reset to platform' }).click();
  expect((await reset).status()).toBe(200);
  await expect(appliedHigh).toContainText('zip');
});
