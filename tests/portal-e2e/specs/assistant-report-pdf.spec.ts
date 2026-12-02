/**
 * Step AI-7b (docs/plan/steps/41-assistant-report-pdf.md D7, D9, §8 "Playwright"; ADR-0112;
 * contracts §42): Download PDF of an assistant report and the report preview, in the portal
 * against the real api with the deterministic fake provider (`ASSISTANT_PROVIDER=fake`) and the
 * REAL report renderer (headless Chromium, `pnpm --filter @email-gateway/report-renderer dev` on
 * the host with the api's `REPORT_RENDER_URL`/`REPORT_RENDER_TOKEN` from `.env`; see
 * docs/frontend/running-and-testing.md). Nothing reaches an LLM or the internet; the origin guard
 * of support/fixtures.ts fails any request leaving the portal.
 *
 * File name: sorts after assistant-admin.spec.ts and before assistant.spec.ts; it signs in only
 * its own seeded delta administrator `deltaReporter` and generates its own reports, so the
 * ordering assumptions of auth.spec.ts and own-organization-assistant.spec.ts are unaffected and
 * assistant.spec.ts still reads its own newest report. A separate user because its report turns
 * would otherwise fill deltaAdmin's per-user turn window (ASSISTANT_TURNS_PER_USER_PER_MINUTE, 6)
 * and assistant.spec.ts's deltaAdmin turns right after it would get `429 rate_limited`.
 *
 * Covered: (a) "generate a security report" in chat → the card's Download PDF (right after
 * Download HTML) answers `application/pdf` as an attachment through the BFF and saves
 * `security-report-<YYYY-MM-DD>.pdf` starting with `%PDF-`; the same from the full-size page; axe
 * (WCAG 2.2 A/AA, serious and critical) on the card with the new button. (b) Preview acceptance
 * P-1 (D9): with the assistant panel at 544 and 832 px and on `/assistant/reports/<id>` at
 * 1440 px the frame spans its container's content width (± 2 px); inside the frame the document
 * is scrolled to its top and the `h1` starts at or below the frame's top edge; no horizontal
 * overflow; below 960 px of frame width every chart grid has one column track (template
 * `assistant-report/2`). Screenshots of each width go to the test output (not committed).
 *
 * The frame is `sandbox=""` (scripts off), so its document is read through a DevTools isolated
 * world (the mechanism Playwright's own locators use); a script in the frame's main world would
 * never run.
 */
import type { CDPSession, Locator, Page, Response, TestInfo } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { signIn } from '../support/auth';
import { expect, test } from '../support/fixtures';
import { expectNoSeriousA11yViolations } from '../support/pages';

test.describe.configure({ timeout: 240_000 });

const TURNS = /\/bff\/api\/v1\/assistant\/conversations\/[0-9a-f-]{36}\/turns$/;
const PDF_ROUTE = /\/bff\/api\/v1\/assistant\/reports\/[0-9a-f-]{36}\/pdf$/;
const PDF_NAME = /^security-report-\d{4}-\d{2}-\d{2}\.pdf$/;
const REPORT_PATH = /^\/assistant\/reports\/([0-9a-f-]{36})$/;
const FRAME = 'iframe[title="Security report"]';
/** The template's chart grid breakpoint (assistant-report/2, D8). */
const ONE_COLUMN_BELOW = 960;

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

/** The newest report card of a scope (`Result: Security report: …`). */
function reportCard(scope: Locator | Page): Locator {
  return scope.getByRole('region', { name: /^Result: Security report/ }).last();
}

/** Generates a report in `scope` (conversation or panel) and waits for its loaded frame. */
async function generateReport(page: Page, scope: Locator): Promise<Locator> {
  const turn = await ask(page, scope, 'generate a security report');
  expect(turn.status()).toBe(200);
  await expectTurnDone(scope);
  const card = reportCard(scope);
  await expect(card).toBeVisible({ timeout: 30_000 });
  await expectFrameLoaded(card);
  return card;
}

async function expectFrameLoaded(scope: Locator): Promise<void> {
  const iframe = scope.locator(FRAME);
  await expect(iframe).toBeVisible({ timeout: 30_000 });
  await expect(iframe).toHaveAttribute('sandbox', '');
  await expect(
    scope.frameLocator(FRAME).getByRole('heading', { level: 1, name: 'Security report' }),
  ).toBeVisible({ timeout: 30_000 });
}

/**
 * Clicks Download PDF in `scope` and checks the BFF response and the saved file (D7): content
 * type `application/pdf`, an attachment, a `security-report-<date>.pdf` name and `%PDF-` bytes.
 */
async function downloadPdf(page: Page, scope: Locator): Promise<void> {
  const actions = scope.getByRole('group', { name: 'Report actions' });
  const names = await actions.locator('a, button').allTextContents();
  const html = names.indexOf('Download HTML');
  expect(html, names.join(' | ')).toBeGreaterThanOrEqual(0);
  expect(names[html + 1]).toBe('Download PDF');
  const button = actions.getByRole('button', { name: 'Download PDF' });
  await expect(button).toBeEnabled();
  const [response, download] = await Promise.all([
    page.waitForResponse((res) => PDF_ROUTE.test(new URL(res.url()).pathname), {
      timeout: 60_000,
    }),
    page.waitForEvent('download', { timeout: 60_000 }),
    button.click(),
  ]);
  expect(response.status()).toBe(200);
  const headers = response.headers();
  expect(headers['content-type']).toBe('application/pdf');
  expect(headers['content-disposition']).toMatch(/^attachment;\s*filename="?security-report-/);
  expect(download.suggestedFilename()).toMatch(PDF_NAME);
  const path = await download.path();
  const bytes = readFileSync(path);
  expect(bytes.subarray(0, 5).toString('latin1')).toBe('%PDF-');
  expect(bytes.length).toBeGreaterThan(1_000);
  // No error under the actions; the button is ready again.
  await expect(scope.getByRole('alert')).toHaveCount(0);
  await expect(button).toBeEnabled();
}

interface FrameTreeNode {
  frame: { id: string; url: string };
  childFrames?: FrameTreeNode[];
}

function flatten(node: FrameTreeNode): FrameTreeNode['frame'][] {
  return [node.frame, ...(node.childFrames ?? []).flatMap(flatten)];
}

interface InsideFrame {
  width: number;
  scrollTop: number;
  h1Top: number;
  scrollWidth: number;
  clientWidth: number;
  gridTracks: number[];
}

/**
 * Evaluates `expression` in a DevTools isolated world of the report frame marked with
 * `data-p1-measure` (scripts are off in the `sandbox=""` frame's own world).
 */
async function evaluateInFrame<T>(cdp: CDPSession, marker: string, expression: string): Promise<T> {
  const { frameTree } = (await cdp.send('Page.getFrameTree')) as { frameTree: FrameTreeNode };
  for (const frame of flatten(frameTree)) {
    if (frame.id === frameTree.frame.id) continue;
    const owner = await cdp.send('DOM.getFrameOwner', { frameId: frame.id }).catch(() => null);
    if (!owner) continue;
    const { object } = await cdp.send('DOM.resolveNode', { backendNodeId: owner.backendNodeId });
    const mark = (await cdp.send('Runtime.callFunctionOn', {
      objectId: object.objectId!,
      functionDeclaration: 'function () { return this.getAttribute("data-p1-measure"); }',
      returnByValue: true,
    })) as { result: { value: unknown } };
    if (mark.result.value !== marker) continue;
    const { executionContextId } = await cdp.send('Page.createIsolatedWorld', {
      frameId: frame.id,
      worldName: 'p1-measure',
    });
    const result = (await cdp.send('Runtime.evaluate', {
      expression,
      contextId: executionContextId,
      returnByValue: true,
    })) as { result: { value: T }; exceptionDetails?: unknown };
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  }
  throw new Error(`no report frame marked ${marker}`);
}

const INSIDE = `(() => {
  const root = document.scrollingElement;
  const h1 = document.querySelector('h1');
  return {
    width: window.innerWidth,
    scrollTop: root ? root.scrollTop : -1,
    h1Top: h1 ? h1.getBoundingClientRect().top : -1,
    scrollWidth: root ? root.scrollWidth : -1,
    clientWidth: root ? root.clientWidth : -1,
    gridTracks: [...document.querySelectorAll('.grid')].map(
      (grid) => getComputedStyle(grid).gridTemplateColumns.split(' ').filter(Boolean).length,
    ),
  };
})()`;

/**
 * Preview acceptance P-1 (D9) of the single report frame in `container`: frame width equals the
 * content width of its parent (± 2 px), top of the document visible, no horizontal overflow and
 * one chart column below 960 px. Saves a screenshot to the test output.
 */
async function expectPreviewP1(
  page: Page,
  container: Locator,
  label: string,
  testInfo: TestInfo,
): Promise<InsideFrame> {
  const iframe = container.locator(FRAME);
  await expect(iframe).toHaveCount(1);
  await expectFrameLoaded(container);
  const marker = `p1-${label}`;
  const outer = await iframe.evaluate((element, mark) => {
    element.setAttribute('data-p1-measure', mark);
    const parent = element.parentElement!;
    const style = getComputedStyle(parent);
    const content =
      parent.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    return { frame: element.getBoundingClientRect().width, content };
  }, marker);
  expect(
    Math.abs(outer.frame - outer.content),
    `${label}: frame ${outer.frame} px, content ${outer.content} px`,
  ).toBeLessThanOrEqual(2);
  const cdp = await page.context().newCDPSession(page);
  try {
    await cdp.send('DOM.enable');
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    const inside = await evaluateInFrame<InsideFrame>(cdp, marker, INSIDE);
    const detail = `${label}: ${JSON.stringify(inside)}`;
    expect(inside.scrollTop, detail).toBe(0);
    expect(inside.h1Top, detail).toBeGreaterThanOrEqual(0);
    expect(inside.scrollWidth, detail).toBeLessThanOrEqual(inside.clientWidth);
    expect(inside.gridTracks.length, detail).toBeGreaterThan(0);
    if (inside.width < ONE_COLUMN_BELOW)
      expect(
        inside.gridTracks.every((n) => n === 1),
        detail,
      ).toBe(true);
    await iframe.screenshot({ path: testInfo.outputPath(`preview-${label}.png`) });
    await testInfo.attach(`preview-${label}`, {
      body: JSON.stringify({ outer, inside }),
      contentType: 'application/json',
    });
    return inside;
  } finally {
    await iframe.evaluate((element) => element.removeAttribute('data-p1-measure'));
    await cdp.detach();
  }
}

/** Sets the assistant panel width with the keyboard of its window splitter (Home = 384 px). */
async function setPanelWidth(page: Page, panel: Locator, width: number): Promise<void> {
  const splitter = panel.getByRole('separator', { name: 'Resize the AI assistant panel' });
  await splitter.focus();
  await splitter.press('Home');
  await expect(splitter).toHaveAttribute('aria-valuenow', '384');
  for (let w = 384; w < width; w += 32) await splitter.press('ArrowLeft');
  await expect(splitter).toHaveAttribute('aria-valuenow', String(width));
  // The width transition (200 ms) has ended when the panel's box matches.
  await expect
    .poll(async () => Math.round((await panel.boundingBox())?.width ?? 0), { timeout: 5_000 })
    .toBe(width);
}

test('reports: Download PDF from the card and the full-size page; preview at full width from the top (P-1)', async ({
  page,
}, testInfo) => {
  await signIn(page, 'deltaReporter', { next: '/assistant' });
  await expect(page.getByRole('heading', { level: 1, name: 'AI assistant' })).toBeVisible();
  const conversation = page.getByRole('region', { name: 'Conversation' });
  await page
    .getByRole('complementary', { name: 'Conversation history' })
    .getByRole('button', { name: 'New conversation' })
    .click();
  const card = await generateReport(page, conversation);

  // (a) The card: Download PDF right after Download HTML; a real PDF from the renderer.
  await downloadPdf(page, card);
  await expectNoSeriousA11yViolations(page, 'report card with Download PDF');

  // The full-size page at 1440 px: the same button, the frame at its container's width.
  await card.getByRole('link', { name: 'Open full size' }).click();
  await expect(page).toHaveURL((url) => REPORT_PATH.test(url.pathname));
  const main = page.locator('main');
  await expect(main.getByRole('heading', { level: 1, name: /^Security report/ })).toBeVisible({
    timeout: 20_000,
  });
  expect(page.viewportSize()?.width).toBe(1440);
  await expectPreviewP1(page, main, 'page-1440', testInfo);
  await downloadPdf(page, main);
  await expectNoSeriousA11yViolations(page, 'full-size report page with Download PDF');
});

test('reports: preview in the assistant panel at 544 and 832 px (P-1)', async ({
  page,
}, testInfo) => {
  await signIn(page, 'deltaReporter', { next: '/policies' });
  await page.getByRole('button', { name: 'Ask AI', exact: true }).click();
  const panel = page.getByRole('dialog', { name: 'AI assistant' });
  await expect(panel).toBeVisible();
  await panel.getByRole('button', { name: 'New', exact: true }).click();
  const card = await generateReport(page, panel);
  await expect(panel.locator(FRAME)).toHaveCount(1);

  for (const width of [544, 832]) {
    await setPanelWidth(page, panel, width);
    const inside = await expectPreviewP1(page, card, `panel-${width}`, testInfo);
    expect(inside.width).toBeLessThan(ONE_COLUMN_BELOW);
  }
  await expect(card.getByRole('button', { name: 'Download PDF' })).toBeEnabled();
  await expectNoSeriousA11yViolations(page, 'report card in the assistant panel');
});
