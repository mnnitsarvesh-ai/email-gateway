/**
 * AI-assisted analysis (step ATP-8 A13, docs/plan/steps/47-atp-ai-assisted-analysis.md) against
 * the real api with the deterministic fake provider (tests/portal-e2e/assistant.override.yml:
 * `AI_ANALYSIS_ENABLED=true`, `ASSISTANT_PROVIDER_REGION=test-local`; nothing reaches an LLM or
 * the internet):
 *
 * - delta's MFA organization admin (delta has the `ai_assistant` feature) authorizes message
 *   analysis on Settings → AI-assisted analysis (attestation, MFA session), generates an AI
 *   analysis in the Email Details "AI analysis" section (badge, advisory label, manual
 *   recommendations, citation chips, never a link to another origin), asks for the template, and
 *   revokes the authorization again (history row), so the run leaves no active authorization;
 * - alpha (no `ai_assistant` feature): the analyst sees why AI is not available and gets the
 *   template on the campaign and its email threat incident;
 * - alpha's read-only user cannot open the settings page.
 *
 * axe on every view.
 */
import type { Page } from '@playwright/test';
import { DELTA } from '../seed/assistant';
import { signIn } from '../support/auth';
import { expect, test } from '../support/fixtures';
import { writerDb } from '../support/messages';
import { expectNoSeriousA11yViolations, expectSettled } from '../support/pages';
import { readState } from '../support/state';

test.describe.configure({ timeout: 180_000 });

const SETTINGS = '/settings/ai-analysis';

const featureRow = (page: Page, label: string) =>
  page
    .getByRole('table', { name: 'Analysis features' })
    .getByRole('row')
    .filter({ hasText: label });

/** Revokes the feature's active authorization through the page (a previous failed run). */
async function revokeIfActive(page: Page, label: string, reason: string): Promise<void> {
  const row = featureRow(page, label);
  // Wait until the row shows its state (the list has loaded) before deciding.
  await expect(row.getByText(/^(Authorized|Not authorized|Review overdue)$/)).toBeVisible({
    timeout: 20_000,
  });
  const revoke = row.getByRole('button', { name: 'Revoke' });
  if ((await revoke.count()) === 0) return;
  await revoke.click();
  const dialog = page.getByRole('alertdialog');
  await dialog.getByLabel('Reason (required)').fill(reason);
  await dialog.getByRole('button', { name: 'Revoke' }).click();
  await expect(row.getByText('Not authorized')).toBeVisible();
}

async function deltaMessageId(): Promise<string> {
  const rows = await writerDb().$queryRaw<Array<{ public_id: string }>>`
    SELECT mi.public_id FROM message_identities mi
    JOIN organizations o ON o.id = mi.organization_id
    JOIN email_messages m ON m.id = mi.id AND m.received_at = mi.received_at
    WHERE o.slug = ${DELTA.slug}
    ORDER BY mi.received_at DESC LIMIT 1`;
  const id = rows[0]?.public_id;
  if (!id) throw new Error('No seeded delta message');
  return id;
}

test('authorize, generate an AI analysis and the template, revoke; axe', async ({ page }) => {
  const messageId = await deltaMessageId();
  await signIn(page, 'deltaMfaAdmin', { next: SETTINGS });
  await expect(page.getByRole('heading', { level: 1, name: 'AI-assisted analysis' })).toBeVisible();
  await expectSettled(page, SETTINGS);
  await revokeIfActive(page, 'Message analysis', 'Reset before the e2e run');
  await expectNoSeriousA11yViolations(page, SETTINGS);

  // Grant: the attestation is required; the provider and region come from the platform offer.
  await featureRow(page, 'Message analysis').getByRole('button', { name: 'Authorize' }).click();
  const dialog = page.getByRole('alertdialog');
  await expect(dialog.getByLabel('Provider and region')).toContainText('test-local');
  await dialog.getByLabel('Reference').fill('E2E-DPA-ATP8');
  await dialog.getByRole('button', { name: 'Authorize' }).click();
  await expect(dialog.getByRole('alert')).toContainText('Confirm the attestation');
  await dialog.getByLabel(/I confirm the legal basis/).check();
  await expectNoSeriousA11yViolations(page, `${SETTINGS} grant dialog`);
  await dialog.getByRole('button', { name: 'Authorize' }).click();
  await expect(featureRow(page, 'Message analysis').getByText('Authorized')).toBeVisible();

  // Email Details → AI analysis: the model (fake) answers; advisory, cited, manual only.
  await page.goto(`/messages/${messageId}?section=ai_analysis`);
  const main = page.locator('main');
  await expect(main.getByRole('heading', { level: 2, name: 'AI analysis' })).toBeVisible({
    timeout: 20_000,
  });
  await main.getByRole('button', { name: 'Generate AI analysis' }).click();
  const result = main.getByTestId('ai-analysis-result');
  await expect(result.getByText('AI-generated · advisory')).toBeVisible({ timeout: 20_000 });
  await expect(result).toContainText('No action was taken');
  await expect(result.getByText('Manual action — nothing was executed.').first()).toBeVisible();
  await expect(result.getByRole('link', { name: /^E1/ }).first()).toHaveAttribute(
    'href',
    /^\/messages\//,
  );
  await expect(result.locator('a[href^="http"]')).toHaveCount(0);
  await expectNoSeriousA11yViolations(page, '/messages/[id] ai analysis');

  await main.getByRole('button', { name: 'Summarize' }).click();
  await expect(result.getByText('Template (no AI)')).toBeVisible();

  // Revoke: the row goes back to "Not authorized" and the history keeps the revoked row.
  await page.goto(SETTINGS);
  await revokeIfActive(page, 'Message analysis', 'E2E run finished');
  await expect(page.getByRole('table', { name: 'Authorization history' })).toContainText(
    'E2E-DPA-ATP8',
  );
  await expect(page.getByRole('table', { name: 'Authorization history' })).toContainText(
    'E2E run finished',
  );
});

test('alpha analyst: AI not available (feature off); template on campaign and incident', async ({
  page,
}) => {
  const { alpha } = readState().campaigns;
  await signIn(page, 'alphaAnalyst', { next: `/campaigns/${alpha.campaignId}` });
  await expectSettled(page, '/campaigns/[id]');
  const main = page.locator('main');
  await expect(main.getByTestId('ai-analysis-unavailable')).toContainText('turned off');
  await expect(main.getByRole('button', { name: 'Generate AI analysis' })).toHaveCount(0);
  await main.getByRole('button', { name: 'Summarize' }).click();
  await expect(main.getByTestId('ai-analysis-result').getByText('Template (no AI)')).toBeVisible();
  await expectNoSeriousA11yViolations(page, '/campaigns/[id] ai analysis');

  await page.goto(`/incidents/${alpha.incidentId}`);
  await expectSettled(page, '/incidents/[id]');
  await main.getByRole('button', { name: 'Summarize' }).click();
  await expect(main.getByTestId('ai-analysis-result').getByText('Template (no AI)')).toBeVisible();
  await expectNoSeriousA11yViolations(page, '/incidents/[id] ai analysis');
});

test('read-only user: the AI analysis settings page is forbidden', async ({ page }) => {
  await signIn(page, 'alphaReadOnly', { next: SETTINGS });
  await expect(page.getByText(/permission/i).first()).toBeVisible();
  await expect(page.getByRole('table', { name: 'Analysis features' })).toHaveCount(0);
});
