/*
 * File name sorts after auth.spec.ts on purpose: these tests sign the platform admin in (which
 * completes its MFA enrolment), and auth.spec.ts proves that admin's first login is forced to
 * /mfa/enroll. With one worker, specs run in file-name order.
 */
/**
 * Step AI-7a (docs/plan/steps/40-assistant-own-org-scope.md §10, D1, D5, D7; ADR-0111): the AI
 * assistant works only with the signed-in user's own organization, for every role, platform staff
 * and super administrators included, and is blocked during a platform override. The api runs the
 * deterministic fake provider (`ASSISTANT_PROVIDER=fake`, tests/portal-e2e/assistant.override.yml);
 * nothing reaches an LLM or the internet, and the origin guard of support/fixtures.ts fails any
 * request leaving the portal.
 *
 * Seeded tenants (seed/assistant.ts): `delta` has the assistant on; `epsilon` is another
 * organization (its public id is the foreign id below). Only the e2e-portal-* organizations are
 * used; the platform organization's features and settings are never changed.
 *
 * Covered: (a) the platform admin starts an override into delta through the tenant switcher (the
 * flow of isolation.spec.ts); "Ask AI" and `/assistant` show "The AI assistant is not available
 * during a platform override" with no composer and no request to a blocked chat route; a portal
 * page (policies) still loads under the override; ending the override removes the banner; axe
 * (WCAG 2.2 A/AA, serious and critical) on the refusal state. (b) A delta admin (customer) forces
 * `organizations_get` with epsilon's id through a fake directive: the chat shows the
 * own-organization refusal (`assistant_foreign_organization`, no request to the api); `auth_me`
 * then answers with delta's own name. (c) A platform user's own-organization answer runs only with
 * `E2E_PLATFORM_ORG_ASSISTANT=1` (design AI7A-9: it needs the assistant enabled in the platform
 * organization, which the shared local database must never change); the integration suite
 * `apps/api/integration/assistant-own-organization.test.ts` proves it locally.
 */
import type { Locator, Page, Response } from '@playwright/test';
import { signIn } from '../support/auth';
import { me } from '../support/contract';
import { expect, test } from '../support/fixtures';
import { expectNoSeriousA11yViolations } from '../support/pages';
import { readState } from '../support/state';

test.describe.configure({ timeout: 180_000 });

const TURNS = /\/bff\/api\/v1\/assistant\/conversations\/[0-9a-f-]{36}\/turns$/;
/** Every chat route the portal must not request during an override (D7). */
const BLOCKED =
  /\/bff\/api\/v1\/assistant\/(tools|conversations|executions|confirmations|reports|search|messages|turns)(\/|$|\?)/;
const OVERRIDE_TITLE = 'The AI assistant is not available during a platform override';
const FOREIGN_MESSAGE =
  'The assistant works only with your own organization; it cannot read or change another organization.';

function panel(page: Page): Locator {
  return page.getByRole('dialog', { name: 'AI assistant' });
}

function composer(scope: Locator | Page): Locator {
  return scope.getByRole('textbox', { name: 'Message to the AI assistant' });
}

async function ask(page: Page, scope: Locator | Page, message: string): Promise<Response> {
  const turn = page.waitForResponse(
    (res) => TURNS.test(new URL(res.url()).pathname) && res.request().method() === 'POST',
  );
  await composer(scope).fill(message);
  await composer(scope).press('Enter');
  return turn;
}

async function expectTurnDone(scope: Locator | Page): Promise<void> {
  await expect(scope.getByRole('button', { name: 'Stop the answer' })).toHaveCount(0, {
    timeout: 30_000,
  });
}

/**
 * Test instrumentation (as in assistant.spec.ts): keeps a copy of every turn event stream the page
 * receives, in the page's memory only, so the test can read the `tool.denied` events.
 */
async function recordTurnStreams(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const streams: string[] = [];
    (window as unknown as { __egTurnStreams: string[] }).__egTurnStreams = streams;
    const original = window.fetch.bind(window);
    window.fetch = async (input, init) => {
      const response = await original(input, init);
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (
        /\/assistant\/conversations\/[0-9a-f-]{36}\/turns$/.test(
          new URL(url, location.href).pathname,
        )
      ) {
        void response
          .clone()
          .text()
          .then((text) => streams.push(text))
          .catch(() => undefined);
      }
      return response;
    };
  });
}

/** The `tool.denied` events of the turns streamed in this page (recordTurnStreams). */
async function deniedEvents(page: Page): Promise<Array<Record<string, unknown>>> {
  const streams = await page.evaluate(
    () => (window as unknown as { __egTurnStreams?: string[] }).__egTurnStreams ?? [],
  );
  return [...streams.join('\n').matchAll(/event: tool\.denied\ndata: (.+)\n/g)].map(
    (e) => JSON.parse(e[1]!) as Record<string, unknown>,
  );
}

test('platform override: the assistant is blocked with an explanation, portal pages keep working', async ({
  page,
}) => {
  const s = readState();
  const blocked: string[] = [];
  page.on('request', (req) => {
    const path = new URL(req.url()).pathname;
    if (BLOCKED.test(path)) blocked.push(`${req.method()} ${path}`);
  });

  await signIn(page, 'platformAdmin', { next: '/organizations' });
  await page.getByRole('button', { name: 'Switch tenant' }).click();
  const dialog = page.getByRole('dialog', { name: 'Act in a customer organization' });
  await dialog.getByRole('combobox', { name: 'Search organizations' }).fill(s.orgs.delta.slug);
  await dialog.getByRole('option', { name: new RegExp(s.orgs.delta.name) }).click();
  await dialog.getByLabel('Reason').fill('E2E own-organization check of the assistant (synthetic)');
  await dialog.getByLabel('Duration (minutes)').fill('10');
  await dialog
    .getByRole('button', { name: /start|act/i })
    .last()
    .click();
  const banner = page.getByRole('region', { name: 'Tenant override' });
  await expect(banner).toBeVisible();
  await expect(banner).toContainText(`Acting in ${s.orgs.delta.name}`);

  // The status explains the refusal (200, reason platform_override); the chat routes refuse.
  const status = await page.request.get('/bff/api/v1/assistant/status');
  expect(status.status()).toBe(200);
  expect(await status.json()).toMatchObject({ available: false, reason: 'platform_override' });
  const tools = await page.request.get('/bff/api/v1/assistant/tools');
  expect(tools.status()).toBe(403);
  expect((await tools.json()) as { code?: string }).toMatchObject({
    code: 'assistant_own_organization_only',
  });

  // Ask AI is shown to every assistant:use holder during an override and explains the refusal.
  await page.goto('/policies');
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 20_000 });
  const profile = await me(page);
  expect(profile.permissions).toContain('assistant:use');
  const launcher = page.getByRole('button', { name: 'Ask AI (unavailable)' });
  await expect(launcher).toBeVisible();
  await launcher.click();
  const sheet = panel(page);
  const reason = sheet.getByRole('region', { name: 'AI assistant unavailable' });
  await expect(reason).toContainText(OVERRIDE_TITLE);
  await expect(reason).toContainText("works only with your own organization's data");
  await expect(reason.getByRole('link')).toHaveCount(0);
  await expect(composer(sheet)).toHaveCount(0);
  await expectNoSeriousA11yViolations(page, 'assistant panel (platform override)');
  await page.keyboard.press('Escape');
  await expect(panel(page)).toHaveCount(0);

  // The full page shows the same explanation instead of the chat.
  await page.goto('/assistant');
  await expect(page.getByRole('heading', { level: 1, name: 'AI assistant' })).toBeVisible({
    timeout: 20_000,
  });
  const pageReason = page.getByRole('region', { name: 'AI assistant unavailable' });
  await expect(pageReason).toContainText(OVERRIDE_TITLE);
  await expect(composer(page)).toHaveCount(0);
  await expectNoSeriousA11yViolations(page, 'assistant page (platform override)');

  // A portal page keeps working under the override: delta's seeded policies.
  await page.goto('/policies');
  const policies = readState().assistant.delta.policies;
  await expect(page.getByRole('table').first()).toContainText(policies[0]!.name, {
    timeout: 20_000,
  });
  expect(blocked, 'no chat route is requested during the override').toEqual([]);

  await banner.getByRole('button', { name: 'End now' }).click();
  await expect(banner).toHaveCount(0);
});

test('customer admin: another organization is refused, the own organization answers', async ({
  page,
}) => {
  const s = readState();
  await recordTurnStreams(page);
  await signIn(page, 'deltaAdmin', { next: '/assistant' });
  await expect(page.getByRole('heading', { level: 1, name: 'AI assistant' })).toBeVisible({
    timeout: 20_000,
  });
  const history = page.getByRole('complementary', { name: 'Conversation history' });
  await history.getByRole('button', { name: 'New conversation' }).click();
  const conversation = page.getByRole('region', { name: 'Conversation' });
  await expect(composer(conversation)).toBeVisible();

  // (b1) A forced call naming epsilon is refused before any request (D5, AI7A-11).
  const foreign = s.orgs.epsilon.id;
  const apiCalls: string[] = [];
  page.on('request', (req) => {
    if (new URL(req.url()).pathname.includes(`/organizations/${foreign}`)) apiCalls.push(req.url());
  });
  const first = await ask(page, conversation, `/tool organizations_get {"id":"${foreign}"}`);
  expect(first.status()).toBe(200);
  await expectTurnDone(conversation);
  const denied = conversation
    .getByRole('region', { name: /^Result: / })
    .filter({ hasText: FOREIGN_MESSAGE })
    .last();
  await expect(denied).toBeVisible({ timeout: 30_000 });
  await expect(denied).not.toContainText(s.orgs.epsilon.name);
  await expect(conversation).not.toContainText(s.orgs.epsilon.name);
  await expect
    .poll(() => deniedEvents(page))
    .toContainEqual(
      expect.objectContaining({
        tool: 'organizations_get',
        decision: 'denied_permission',
        message: FOREIGN_MESSAGE,
      }),
    );
  expect(apiCalls, 'the browser never addresses the foreign organization').toEqual([]);
  // The stored execution keeps the code (the refusal was recorded, never sent to the api).
  await expect(page).toHaveURL(/\/assistant\?conversation=[0-9a-f-]{36}$/);
  const conversationId = new URL(page.url()).searchParams.get('conversation');
  const messages = await page.request.get(
    `/bff/api/v1/assistant/conversations/${conversationId}/messages`,
  );
  expect(messages.status()).toBe(200);
  expect(await messages.text()).toContain('assistant_foreign_organization');

  // (b2) The own-account read answers with delta's own organization.
  const second = await ask(page, conversation, '/tool auth_me {}');
  expect(second.status()).toBe(200);
  await expectTurnDone(conversation);
  const account = conversation.getByRole('region', { name: 'Result: Your account' }).last();
  await expect(account).toBeVisible({ timeout: 30_000 });
  await expect(account).toContainText(s.orgs.delta.name);
  await expect(account).not.toContainText(s.orgs.epsilon.name);
  await expectNoSeriousA11yViolations(page, 'assistant conversation (own-organization refusal)');
});

test('platform user: the own (platform) organization answers', async ({ page }) => {
  test.skip(
    process.env.E2E_PLATFORM_ORG_ASSISTANT !== '1',
    'Needs the assistant enabled in the platform organization (design note 40 AI7A-9), which the ' +
      'shared local database must never change; set E2E_PLATFORM_ORG_ASSISTANT=1 on a disposable ' +
      'database. Proven locally by apps/api/integration/assistant-own-organization.test.ts.',
  );
  const s = readState();
  await signIn(page, 'platformAdmin', { next: '/assistant' });
  await expect(page.getByRole('heading', { level: 1, name: 'AI assistant' })).toBeVisible({
    timeout: 20_000,
  });
  await page
    .getByRole('complementary', { name: 'Conversation history' })
    .getByRole('button', { name: 'New conversation' })
    .click();
  const conversation = page.getByRole('region', { name: 'Conversation' });
  await ask(page, conversation, '/tool auth_me {}');
  await expectTurnDone(conversation);
  const account = conversation.getByRole('region', { name: 'Result: Your account' }).last();
  await expect(account).toBeVisible({ timeout: 30_000 });
  const profile = await me(page);
  expect(profile.organization.kind).toBe('platform');
  await expect(account).toContainText(profile.organization.name);
  for (const org of [s.orgs.delta, s.orgs.epsilon, s.orgs.alpha]) {
    await expect(account).not.toContainText(org.name);
  }

  // organizations_list returns the platform organization only (the narrowed loopback).
  await ask(page, conversation, '/tool organizations_list {}');
  await expectTurnDone(conversation);
  const list = conversation.getByRole('region', { name: 'Result: List organizations' }).last();
  await expect(list).toBeVisible({ timeout: 30_000 });
  await expect(list.getByText(/^1 row/)).toBeVisible();
  for (const org of [s.orgs.delta, s.orgs.epsilon, s.orgs.alpha]) {
    await expect(list).not.toContainText(org.name);
  }
});
