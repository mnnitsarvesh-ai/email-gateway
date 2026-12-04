/**
 * False positives (step ATP-9 M8, docs/plan/steps/48-atp-monitoring-acceptance.md) against the
 * real api over alpha's two continued URL clicks of seed/false-positives.ts: the page renders the
 * rate cards of `GET /reports/false-positives` and the pending candidates; an analyst
 * (`false_positives:review`) reviews one in the drawer and it moves from pending to reviewed; a
 * compliance auditor (`false_positives:read` only) sees the page without any review control; axe
 * on the page and the drawer. Content-free: no address, subject or URL on the page.
 */
import { signIn } from '../support/auth';
import { expect, test } from '../support/fixtures';
import { expectNoSeriousA11yViolations, expectSettled } from '../support/pages';
import { readState } from '../support/state';

test.describe.configure({ timeout: 180_000 });

const SIGNAL = 'URL warning continued';

test('rates render; a pending candidate is reviewed and moves to reviewed; axe', async ({
  page,
}) => {
  const [target, other] = readState().falsePositives.alpha.clickIds;
  await signIn(page, 'alphaAnalyst', { next: '/false-positives' });
  await expect(page.getByRole('heading', { level: 1, name: 'False positives' })).toBeVisible();
  await expect(page.getByRole('heading', { level: 2, name: 'False-positive rates' })).toBeVisible();
  // The URL source has the two continued clicks as signals over a non-zero base.
  await expect(page.locator('main')).toContainText(/2 signals of [1-9]\d*/);
  const table = page.getByRole('table', { name: 'False-positive candidates' });
  const targetActions = table.getByRole('button', { name: `Actions for ${SIGNAL} ${target}` });
  await expect(targetActions).toBeVisible();
  await expect(table.getByRole('button', { name: `Actions for ${SIGNAL} ${other}` })).toBeVisible();
  await expectSettled(page, '/false-positives');
  await expect(page.locator('main')).not.toContainText('@');
  await expectNoSeriousA11yViolations(page, '/false-positives');

  await targetActions.click();
  await page.getByRole('menuitem', { name: 'Review' }).click();
  const drawer = page.getByRole('dialog', { name: 'Review false-positive signal' });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole('link', { name: 'Open Email Details' })).toHaveAttribute(
    'href',
    /^\/messages\//,
  );
  await expect(drawer.getByRole('link', { name: 'Tune in URL protection' })).toHaveAttribute(
    'href',
    '/url-protection',
  );
  await expectNoSeriousA11yViolations(page, '/false-positives review drawer');
  await drawer.getByRole('radio', { name: /Confirmed false positive/ }).click();
  await drawer.getByLabel('Note (optional)').fill('Known training link (e2e)');
  await drawer.getByRole('button', { name: 'Save review' }).click();
  await expect(drawer).toBeHidden();

  // Pending: the reviewed click is gone, the other stays.
  await expect(targetActions).toHaveCount(0);
  await expect(table.getByRole('button', { name: `Actions for ${SIGNAL} ${other}` })).toBeVisible();

  // Reviewed: the click with its verdict.
  await page.goto('/false-positives?review=reviewed');
  const reviewed = page.getByRole('table', { name: 'False-positive candidates' });
  const row = reviewed.getByRole('row').filter({
    has: page.getByRole('button', { name: `Actions for ${SIGNAL} ${target}` }),
  });
  await expect(row).toContainText('Confirmed false positive');
});

test('a role without the review permission sees no review control', async ({ page }) => {
  const [, other] = readState().falsePositives.alpha.clickIds;
  await signIn(page, 'alphaAuditor', { next: '/false-positives?review=all' });
  await expect(page.getByRole('heading', { level: 1, name: 'False positives' })).toBeVisible();
  const table = page.getByRole('table', { name: 'False-positive candidates' });
  await expect(table).toContainText(SIGNAL);
  await expect(table.locator('a[href^="/messages/"]').first()).toBeVisible();
  await expect(table.getByRole('button', { name: /^Actions for/ })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Save review' })).toHaveCount(0);
  expect(other).toBeTruthy();
});
