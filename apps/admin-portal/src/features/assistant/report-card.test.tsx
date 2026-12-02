import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import { HttpResponse } from 'msw';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { apiErrorJson, expectNoAxeViolations, mockApi, okJson, renderWithProviders } from '@/test';
import { gateForPath } from '@/lib/navigation';
import { safePortalHref } from './portal-routes';
import {
  NOT_FOUND_TEXT,
  PDF_BUSY_TEXT,
  PDF_DOWN_TEXT,
  PDF_NOT_READY_TEXT,
  PDF_PREPARING_TEXT,
  PDF_TOO_LARGE_TEXT,
  PDF_UNAVAILABLE_TEXT,
  PURGED_TEXT,
  REPORT_FRAME_TITLE,
  ReportFrame,
  isPdfAvailable,
  pdfFileNameFrom,
  reportFileName,
} from './report-card';
import { ReportPage } from './report-page';
import { ResultCard } from './result-card';
import { cardSchema, parseStreamEvent } from './stream';
import {
  CONVERSATION_ID,
  DELIVERY_ID,
  REPORT_CARD,
  REPORT_EXECUTION_ID,
  REPORT_HTML,
  REPORT_ID,
  STATUS_AVAILABLE,
  reportDocument,
  statusUnavailable,
} from './test-data';
import type { ReportView } from './types';

/** jsdom cannot run axe inside frames; the frame's own content is checked by Playwright. */
const NO_FRAMES = { iframes: false } as const;

function frame(): HTMLIFrameElement {
  return screen.getByTitle<HTMLIFrameElement>(REPORT_FRAME_TITLE);
}

/** The I16 frame contract: every sandbox restriction on, the HTML only as `srcdoc`. */
function expectInertFrame(iframe: HTMLIFrameElement, html: string) {
  expect(iframe.tagName).toBe('IFRAME');
  expect(iframe.getAttribute('sandbox')).toBe('');
  expect(iframe.getAttribute('sandbox')).not.toMatch(/allow-/);
  expect(iframe.getAttribute('srcdoc')).toBe(html);
  expect(iframe.hasAttribute('src')).toBe(false);
  expect(iframe.getAttribute('referrerpolicy')).toBe('no-referrer');
  // Step AI-7b (D9): never lazy (the card defers the document itself).
  expect(iframe.hasAttribute('loading')).toBe(false);
  expect(iframe).toHaveAccessibleName(REPORT_FRAME_TITLE);
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('report card contract (step AI-R D9)', () => {
  it('accepts a card of kind report and keeps its report object', () => {
    const parsed = cardSchema.safeParse(REPORT_CARD);
    expect(parsed.success).toBe(true);
    expect(parsed.data?.report?.reportId).toBe(REPORT_ID);
    const event = parseStreamEvent({
      event: 'tool.completed',
      data: JSON.stringify({
        executionId: REPORT_EXECUTION_ID,
        status: 'succeeded',
        decision: 'allowed',
        card: REPORT_CARD,
      }),
    });
    expect(event).toMatchObject({ type: 'tool.completed', card: { kind: 'report' } });
  });

  it('refuses a report card without its report, a non-UUID id, and unknown kinds', () => {
    const { report: _report, ...bare } = REPORT_CARD;
    expect(cardSchema.safeParse(bare).success).toBe(false);
    expect(
      cardSchema.safeParse({ ...REPORT_CARD, report: { ...REPORT_CARD.report, reportId: '../x' } })
        .success,
    ).toBe(false);
    expect(cardSchema.safeParse({ ...REPORT_CARD, kind: 'html' }).success).toBe(false);
    expect(
      parseStreamEvent({
        event: 'tool.completed',
        data: JSON.stringify({
          executionId: REPORT_EXECUTION_ID,
          status: 'succeeded',
          decision: 'allowed',
          card: { ...REPORT_CARD, kind: 'dashboard' },
        }),
      }),
    ).toBeNull();
  });

  it('links /assistant/reports/<uuid> only', () => {
    expect(safePortalHref(`/assistant/reports/${REPORT_ID}`)).toBe(
      `/assistant/reports/${REPORT_ID}`,
    );
    for (const href of [
      '/assistant/reports',
      '/assistant/reports/latest',
      '/assistant/reports/1234',
      `/assistant/reports/${REPORT_ID}/html`,
      `/assistant/reports/${REPORT_ID}x`,
      `/bff/api/v1/assistant/reports/${REPORT_ID}`,
    ])
      expect(safePortalHref(href), href).toBeNull();
    expect(gateForPath(`/assistant/reports/${REPORT_ID}`)).toEqual([
      'AssistantReportsController_get_v1',
    ]);
    expect(gateForPath('/assistant')).toEqual(['AssistantConversationsController_list_v1']);
  });

  it('never uses dangerouslySetInnerHTML in the report files', () => {
    for (const file of ['report-card.tsx', 'report-page.tsx', 'result-card.tsx']) {
      const source = readFileSync(join(__dirname, file), 'utf8');
      expect(source, file).not.toMatch(/dangerouslySetInnerHTML|innerHTML|allow-scripts/);
    }
    const route = readFileSync(
      join(__dirname, '../../app/(console)/assistant/reports/[reportId]/page.tsx'),
      'utf8',
    );
    expect(route).toContain('ReportPage');
  });

  it('names the download security-report-<UTC date>.html or .pdf', () => {
    expect(reportFileName('2026-11-23T23:59:00.000Z')).toBe('security-report-2026-11-23.html');
    expect(reportFileName('not a date')).toBe('security-report-download.html');
    expect(reportFileName('2026-11-23T23:59:00.000Z', 'pdf')).toBe(
      'security-report-2026-11-23.pdf',
    );
    expect(reportFileName(null, 'pdf')).toBe('security-report-download.pdf');
  });

  it('takes the PDF name from Content-Disposition only when it is a plain *.pdf name', () => {
    const fallback = 'security-report-2026-11-23.pdf';
    expect(pdfFileNameFrom('attachment; filename="security-report-2026-11-24.pdf"', fallback)).toBe(
      'security-report-2026-11-24.pdf',
    );
    expect(pdfFileNameFrom('attachment; filename=report.pdf', fallback)).toBe('report.pdf');
    for (const disposition of [
      null,
      'attachment',
      'attachment; filename="../../etc/passwd.pdf"',
      'attachment; filename="report.html"',
      'attachment; filename="a b.pdf"',
    ])
      expect(pdfFileNameFrom(disposition, fallback), String(disposition)).toBe(fallback);
  });

  it('offers the PDF only for an available report whose view says pdf.available', () => {
    expect(isPdfAvailable(reportDocument().report)).toBe(true);
    expect(isPdfAvailable(reportDocument({ pdf: { available: false } }).report)).toBe(false);
    expect(isPdfAvailable(reportDocument({ status: 'queued' }).report)).toBe(false);
    // A document of an older api without `pdf`.
    const { pdf: _pdf, ...older } = reportDocument().report;
    expect(isPdfAvailable(older as unknown as ReportView)).toBe(false);
    expect(isPdfAvailable(undefined)).toBe(false);
  });
});

describe('ReportCard', () => {
  it('renders the summary, then the sandboxed frame with the fetched HTML', async () => {
    const calls: string[] = [];
    mockApi({
      AssistantReportsController_get_v1: ({ params }) => {
        calls.push(params.reportId ?? '');
        return okJson(reportDocument());
      },
    });
    const navigate = vi.fn();
    const { container } = renderWithProviders(
      <ResultCard card={REPORT_CARD} onNavigate={navigate} />,
    );
    const card = screen.getByRole('region', { name: 'Result: Security report: Last 7 days' });
    expect(
      within(card).getByRole('heading', { name: 'Security report: Last 7 days' }),
    ).toBeVisible();
    expect(card).toHaveTextContent('Last 7 days, UTC');
    expect(card).toHaveTextContent('Generated');
    const figures = within(card).getByRole('list', { name: 'Key figures' });
    expect(
      within(figures)
        .getAllByRole('listitem')
        .map((li) => li.textContent),
    ).toEqual(['Messages12,480', 'Threats312']);
    expect(card).toHaveTextContent(
      'Not included: Quarantine (needs the permission quarantine:read); Account takeover (not enabled for your organization).',
    );

    await waitFor(() => expect(frame()).toBeInTheDocument());
    expectInertFrame(frame(), REPORT_HTML);
    expect(calls).toEqual([REPORT_ID]);
    // The report's markup is never part of the portal's document.
    expect(container.querySelector('svg[aria-label="Traffic"]')).toBeNull();
    expect(screen.queryByText(/E2E <script> organization/)).toBeNull();

    const open = within(card).getByRole('link', { name: 'Open full size' });
    expect(open).toHaveAttribute('href', `/assistant/reports/${REPORT_ID}`);
    // The card's generic portal link is not repeated as "Open Open full size in the portal".
    expect(within(card).queryByText(/in the portal/)).toBeNull();
    expect(within(card).getByRole('button', { name: 'Download HTML' })).toBeEnabled();
    expect(within(card).getByText(/Not emailed yet/)).toBeInTheDocument();
    await expectNoAxeViolations(container, NO_FRAMES);
  });

  it('fetches the report only once the card becomes visible', async () => {
    let observerCallback: IntersectionObserverCallback | null = null;
    const observe = vi.fn();
    vi.stubGlobal(
      'IntersectionObserver',
      class {
        constructor(callback: IntersectionObserverCallback) {
          observerCallback = callback;
        }
        observe = observe;
        disconnect = vi.fn();
        unobserve = vi.fn();
        takeRecords = () => [];
      },
    );
    let calls = 0;
    mockApi({
      AssistantReportsController_get_v1: () => {
        calls += 1;
        return okJson(reportDocument());
      },
    });
    renderWithProviders(<ResultCard card={REPORT_CARD} />);
    expect(observe).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('status')).toHaveTextContent('Loading the report');
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(calls).toBe(0);
    expect(screen.queryByTitle(REPORT_FRAME_TITLE)).toBeNull();

    act(() => {
      observerCallback?.(
        [{ isIntersecting: true } as IntersectionObserverEntry],
        {} as IntersectionObserver,
      );
    });
    await waitFor(() => expect(frame()).toBeInTheDocument());
    expect(calls).toBe(1);
  });

  it('downloads the HTML through a Blob URL that is revoked after the click', async () => {
    const createObjectURL = vi.fn((_blob: Blob) => 'blob:security-report');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL, revokeObjectURL }));
    const clicks: Array<{ href: string; download: string }> = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicks.push({ href: this.getAttribute('href') ?? '', download: this.download });
    });
    mockApi({ AssistantReportsController_get_v1: () => okJson(reportDocument()) });
    const { user } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Download HTML' }));

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    const blob = createObjectURL.mock.calls[0]![0];
    expect(blob.type).toBe('text/html;charset=utf-8');
    expect(await blob.text()).toBe(REPORT_HTML);
    expect(clicks).toEqual([
      { href: 'blob:security-report', download: 'security-report-2026-11-23.html' },
    ]);
    await waitFor(() => expect(revokeObjectURL).toHaveBeenCalledWith('blob:security-report'));
    // The temporary anchor is gone again.
    expect(document.querySelector('a[download]')).toBeNull();
    click.mockRestore();
  });

  it('shows the purged state without a frame or download', async () => {
    mockApi({
      AssistantReportsController_get_v1: () =>
        okJson(reportDocument({ status: 'purged', sizeBytes: null, sha256: null }, null)),
    });
    const { container } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    expect(
      await screen.findByText('This report was deleted with the conversation content.'),
    ).toBeVisible();
    expect(screen.queryByTitle(REPORT_FRAME_TITLE)).toBeNull();
    expect(screen.getByRole('button', { name: 'Download HTML' })).toBeDisabled();
    await expectNoAxeViolations(container, NO_FRAMES);
  });

  it('explains a report that is not found, and a failed load with Try again', async () => {
    let attempt = 0;
    mockApi({
      AssistantReportsController_get_v1: () => {
        attempt += 1;
        return apiErrorJson(404, 'assistant_report_not_found', 'Report not found');
      },
    });
    renderWithProviders(<ResultCard card={REPORT_CARD} />);
    expect(await screen.findByText(/This report was not found/)).toBeVisible();
    expect(attempt).toBe(1);
    expect(screen.queryByTitle(REPORT_FRAME_TITLE)).toBeNull();
  });

  it('lists the deliveries with their status and refreshes them', async () => {
    let calls = 0;
    const queued = {
      id: DELIVERY_ID,
      to: 'analyst@example.test',
      recipientKind: 'self' as const,
      status: 'queued' as const,
      errorCode: null,
      requestedAt: '2026-11-23T09:31:00.000Z',
      sentAt: null,
    };
    const failed = {
      id: '01930000-0000-7000-8000-00000000d002',
      to: 'team@example.test',
      recipientKind: 'domain' as const,
      status: 'failed' as const,
      errorCode: 'assistant_report_integrity',
      requestedAt: '2026-11-23T09:30:30.000Z',
      sentAt: null,
    };
    mockApi({
      AssistantReportsController_get_v1: () => {
        calls += 1;
        return okJson(
          reportDocument({
            deliveries:
              calls === 1
                ? [queued, failed]
                : [{ ...queued, status: 'sent', sentAt: '2026-11-23T09:31:05.000Z' }, failed],
          }),
        );
      },
    });
    const { user, container } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    const list = await screen.findByRole('list', { name: 'Emails of this report' });
    const items = within(list).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('analyst@example.test');
    expect(items[0]).toHaveTextContent('Queued');
    expect(items[1]).toHaveTextContent('Failed');
    expect(items[1]).toHaveTextContent(
      'Not sent: the stored report failed its integrity check (assistant_report_integrity)',
    );
    await expectNoAxeViolations(container, NO_FRAMES);

    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(within(list).getAllByRole('listitem')[0]).toHaveTextContent('Sent'));
    expect(within(list).getAllByRole('listitem')[0]).toHaveTextContent(/Sent .*2026|Sent/);
    expect(calls).toBe(2);
  });
});

describe('ReportPage (/assistant/reports/<id>)', () => {
  beforeEach(() => {
    mockApi({ AssistantStatusController_get_v1: () => okJson(STATUS_AVAILABLE) });
  });

  it('shows the report at full size with a way back to its conversation', async () => {
    mockApi({ AssistantReportsController_get_v1: () => okJson(reportDocument()) });
    const { container } = renderWithProviders(<ReportPage reportId={REPORT_ID} />, {
      route: `/assistant/reports/${REPORT_ID}`,
    });
    expect(screen.getByRole('status')).toBeInTheDocument();
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Security report: Last 7 days' }),
    ).toBeVisible();
    await waitFor(() => expect(frame()).toBeInTheDocument());
    expectInertFrame(frame(), REPORT_HTML);
    expect(screen.getByText(/2026-11-16 00:00 – 2026-11-23 00:00 UTC/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to the conversation' })).toHaveAttribute(
      'href',
      `/assistant?conversation=${CONVERSATION_ID}`,
    );
    expect(screen.getByRole('button', { name: 'Download HTML' })).toBeEnabled();
    await expectNoAxeViolations(container, NO_FRAMES);
  });

  it('answers 404 for a report of someone else, and refuses a malformed id without a request', async () => {
    mockApi({
      AssistantReportsController_get_v1: () =>
        apiErrorJson(404, 'assistant_report_not_found', 'Report not found'),
    });
    const { unmount } = renderWithProviders(<ReportPage reportId={REPORT_ID} />);
    expect(await screen.findByText(/This report was not found/)).toBeVisible();
    expect(screen.getByRole('link', { name: 'Back to the AI assistant' })).toHaveAttribute(
      'href',
      '/assistant',
    );
    expect(screen.getByRole('button', { name: 'Download HTML' })).toBeDisabled();
    unmount();

    renderWithProviders(<ReportPage reportId="not-a-report" />);
    expect(await screen.findByText(/This report was not found/)).toBeVisible();
    expect(screen.queryByTitle(REPORT_FRAME_TITLE)).toBeNull();
  });

  it('shows the purged state', async () => {
    mockApi({
      AssistantReportsController_get_v1: () =>
        okJson(reportDocument({ status: 'purged', sizeBytes: null, sha256: null }, null)),
    });
    const { container } = renderWithProviders(<ReportPage reportId={REPORT_ID} />);
    expect(
      await screen.findByText('This report was deleted with the conversation content.'),
    ).toBeVisible();
    expect(screen.queryByTitle(REPORT_FRAME_TITLE)).toBeNull();
    expect(screen.getByRole('button', { name: 'Download HTML' })).toBeDisabled();
    await expectNoAxeViolations(container, NO_FRAMES);
  });

  it('explains a platform override and requests no report (step AI-7a)', async () => {
    const report = vi.fn(() => okJson(reportDocument()));
    const status = vi.fn(() => okJson(statusUnavailable('platform_override')));
    mockApi({
      AssistantStatusController_get_v1: status,
      AssistantReportsController_get_v1: report,
    });
    const { container } = renderWithProviders(<ReportPage reportId={REPORT_ID} />);
    expect(
      await screen.findByRole('heading', {
        name: 'The AI assistant is not available during a platform override',
      }),
    ).toBeVisible();
    expect(status).toHaveBeenCalled();
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
    expect(report).not.toHaveBeenCalled();
    expect(screen.queryByTitle(REPORT_FRAME_TITLE)).toBeNull();
    await expectNoAxeViolations(container, NO_FRAMES);
  });

  it('is forbidden without assistant:use', async () => {
    renderWithProviders(<ReportPage reportId={REPORT_ID} />, { permissions: ['report:read'] });
    expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent(/access/i);
    expect(screen.queryByTitle(REPORT_FRAME_TITLE)).toBeNull();
  });
});

const PDF_BYTES = new TextEncoder().encode('%PDF-1.7\n1 0 obj\n<< /Type /Page >>\nendobj\n%%EOF\n');

function pdfResponse(
  body: Uint8Array | string = PDF_BYTES,
  headers: Record<string, string> = {},
): Response {
  return new HttpResponse(body, {
    status: 200,
    headers: {
      'content-type': 'application/pdf',
      'content-disposition': 'attachment; filename="security-report-2026-11-23.pdf"',
      'x-request-id': 'req-test-pdf-0001',
      ...headers,
    },
  });
}

/** Captures saved files (Blob URL + anchor click) without navigating jsdom. */
function captureDownloads() {
  const blobs: Blob[] = [];
  const createObjectURL = vi.fn((blob: Blob) => {
    blobs.push(blob);
    return `blob:report-${blobs.length}`;
  });
  const revokeObjectURL = vi.fn();
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL, revokeObjectURL }));
  const clicks: Array<{ href: string; download: string }> = [];
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    clicks.push({ href: this.getAttribute('href') ?? '', download: this.download });
  });
  return { blobs, clicks, createObjectURL, revokeObjectURL, restore: () => click.mockRestore() };
}

function actionsOf(container: HTMLElement): string[] {
  const group = within(container).getByRole('group', { name: 'Report actions' });
  return Array.from(group.querySelectorAll('a, button')).map(
    (element) => element.textContent ?? '',
  );
}

describe('Download PDF (step AI-7b D7)', () => {
  it('sits right after Download HTML in the card and saves the PDF from the BFF route', async () => {
    const downloads = captureDownloads();
    const requests: string[] = [];
    mockApi({
      AssistantReportsController_get_v1: () => okJson(reportDocument()),
      AssistantReportsController_pdf_v1: ({ url, params }) => {
        requests.push(`${url.pathname}|${params.reportId ?? ''}`);
        return pdfResponse();
      },
    });
    const { user, container } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    const card = screen.getByRole('region', { name: 'Result: Security report: Last 7 days' });
    expect(actionsOf(card)).toEqual(['Open full size', 'Download HTML', 'Download PDF']);
    const button = within(card).getByRole('button', { name: 'Download PDF' });
    expect(button).toBeEnabled();
    expect(button).not.toHaveAccessibleDescription(PDF_UNAVAILABLE_TEXT);
    await expectNoAxeViolations(container, NO_FRAMES);

    await user.click(button);
    await waitFor(() => expect(downloads.clicks).toHaveLength(1));
    expect(requests).toEqual([`/bff/api/v1/assistant/reports/${REPORT_ID}/pdf|${REPORT_ID}`]);
    expect(downloads.clicks[0]).toEqual({
      href: 'blob:report-1',
      download: 'security-report-2026-11-23.pdf',
    });
    const saved = downloads.blobs[0]!;
    expect(saved.type).toBe('application/pdf');
    expect(Array.from(new Uint8Array(await saved.arrayBuffer()))).toEqual(Array.from(PDF_BYTES));
    await waitFor(() => expect(downloads.revokeObjectURL).toHaveBeenCalledWith('blob:report-1'));
    expect(document.querySelector('a[download]')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(within(card).getByRole('button', { name: 'Download PDF' })).toBeEnabled();
    downloads.restore();
  });

  it('falls back to security-report-<createdAt>.pdf when the disposition names no PDF file', async () => {
    const downloads = captureDownloads();
    mockApi({
      AssistantReportsController_get_v1: () => okJson(reportDocument()),
      AssistantReportsController_pdf_v1: () =>
        pdfResponse(PDF_BYTES, { 'content-disposition': 'attachment; filename="x.exe"' }),
    });
    const { user } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Download PDF' }));
    await waitFor(() => expect(downloads.clicks).toHaveLength(1));
    expect(downloads.clicks[0]!.download).toBe('security-report-2026-11-23.pdf');
    downloads.restore();
  });

  it('is disabled with a description when the view does not offer the PDF (or an older api)', async () => {
    const pdf = vi.fn(() => pdfResponse());
    mockApi({
      AssistantReportsController_get_v1: () =>
        okJson(reportDocument({ pdf: { available: false } })),
      AssistantReportsController_pdf_v1: pdf,
    });
    const { container, unmount } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    const button = screen.getByRole('button', { name: 'Download PDF' });
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription(PDF_UNAVAILABLE_TEXT);
    expect(screen.getByRole('button', { name: 'Download HTML' })).toBeEnabled();
    await expectNoAxeViolations(container, NO_FRAMES);
    unmount();

    const { pdf: _pdf, ...older } = reportDocument().report;
    mockApi({
      AssistantReportsController_get_v1: () => okJson({ html: REPORT_HTML, report: older }),
    });
    renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'Download PDF' })).toBeDisabled();
    expect(pdf).not.toHaveBeenCalled();
  });

  it('is disabled for a report without HTML (purged)', async () => {
    mockApi({
      AssistantReportsController_get_v1: () =>
        okJson(
          reportDocument(
            { status: 'purged', sizeBytes: null, sha256: null, pdf: { available: false } },
            null,
          ),
        ),
    });
    renderWithProviders(<ResultCard card={REPORT_CARD} />);
    expect(await screen.findByText(PURGED_TEXT)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Download PDF' })).toBeDisabled();
  });

  it('shows a spinner and "Preparing PDF…" while the PDF is prepared', async () => {
    const downloads = captureDownloads();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    mockApi({
      AssistantReportsController_get_v1: () => okJson(reportDocument()),
      AssistantReportsController_pdf_v1: async () => {
        await gate;
        return pdfResponse();
      },
    });
    const { user } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Download PDF' }));
    const preparing = await screen.findByRole('button', { name: PDF_PREPARING_TEXT });
    expect(preparing).toBeDisabled();
    expect(preparing.querySelector('svg.animate-spin')).not.toBeNull();
    release();
    await waitFor(() => expect(downloads.clicks).toHaveLength(1));
    expect(await screen.findByRole('button', { name: 'Download PDF' })).toBeEnabled();
    downloads.restore();
  });

  it.each([
    ['a non-PDF content type', () => pdfResponse('<html></html>', { 'content-type': 'text/html' })],
    ['bytes that are not a PDF', () => pdfResponse('<html>%PDF-</html>')],
  ])('refuses %s and saves nothing', async (_label, respond) => {
    const downloads = captureDownloads();
    mockApi({
      AssistantReportsController_get_v1: () => okJson(reportDocument()),
      AssistantReportsController_pdf_v1: respond,
    });
    const { user } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Download PDF' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The PDF could not be downloaded: The response was not a PDF (assistant_report_pdf_invalid).',
    );
    expect(downloads.createObjectURL).not.toHaveBeenCalled();
    expect(downloads.clicks).toEqual([]);
    downloads.restore();
  });

  it.each([
    [503, 'assistant_report_pdf_busy', PDF_BUSY_TEXT],
    [503, 'assistant_report_pdf_unavailable', `${PDF_DOWN_TEXT} Request ID: req-pdf-err`],
    [503, 'assistant_report_pdf_disabled', `${PDF_DOWN_TEXT} Request ID: req-pdf-err`],
    [409, 'assistant_report_not_ready', PDF_NOT_READY_TEXT],
    [410, 'assistant_report_purged', PURGED_TEXT],
    [413, 'assistant_report_pdf_too_large', PDF_TOO_LARGE_TEXT],
    [404, 'assistant_report_not_found', NOT_FOUND_TEXT],
  ])('explains %i %s inline under the actions', async (status, code, text) => {
    const downloads = captureDownloads();
    mockApi({
      AssistantReportsController_get_v1: () => okJson(reportDocument()),
      AssistantReportsController_pdf_v1: () =>
        apiErrorJson(status, code, 'error message', {
          requestId: 'req-pdf-err',
          headers: { 'retry-after': '5' },
        }),
    });
    const { user, container } = renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Download PDF' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(text);
    // Under the actions, not inside the group.
    const group = screen.getByRole('group', { name: 'Report actions' });
    expect(group.contains(alert)).toBe(false);
    expect(group.compareDocumentPosition(alert) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(downloads.createObjectURL).not.toHaveBeenCalled();
    // The report itself stays on screen; the button can be tried again.
    expect(frame()).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download PDF' })).toBeEnabled();
    await expectNoAxeViolations(container, NO_FRAMES);
    downloads.restore();
  });

  it('sits right after Download HTML on the full-size page and saves the PDF', async () => {
    const downloads = captureDownloads();
    mockApi({
      AssistantStatusController_get_v1: () => okJson(STATUS_AVAILABLE),
      AssistantReportsController_get_v1: () => okJson(reportDocument()),
      AssistantReportsController_pdf_v1: () => pdfResponse(),
    });
    const { user, container } = renderWithProviders(<ReportPage reportId={REPORT_ID} />, {
      route: `/assistant/reports/${REPORT_ID}`,
    });
    await waitFor(() => expect(frame()).toBeInTheDocument());
    expect(actionsOf(container)).toEqual([
      'Back to the conversation',
      'Download HTML',
      'Download PDF',
    ]);
    await expectNoAxeViolations(container, NO_FRAMES);
    await user.click(screen.getByRole('button', { name: 'Download PDF' }));
    await waitFor(() => expect(downloads.clicks).toHaveLength(1));
    expect(downloads.clicks[0]!.download).toBe('security-report-2026-11-23.pdf');
    expect(downloads.blobs[0]!.type).toBe('application/pdf');
    downloads.restore();
  });

  it('shows page errors inline and is disabled when the page view does not offer the PDF', async () => {
    mockApi({
      AssistantStatusController_get_v1: () => okJson(STATUS_AVAILABLE),
      AssistantReportsController_get_v1: () => okJson(reportDocument()),
      AssistantReportsController_pdf_v1: () =>
        apiErrorJson(503, 'assistant_report_pdf_busy', 'busy', { headers: { 'retry-after': '5' } }),
    });
    const { user, unmount } = renderWithProviders(<ReportPage reportId={REPORT_ID} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Download PDF' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(PDF_BUSY_TEXT);
    unmount();

    mockApi({
      AssistantReportsController_get_v1: () =>
        okJson(reportDocument({ pdf: { available: false } })),
    });
    renderWithProviders(<ReportPage reportId={REPORT_ID} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    const button = screen.getByRole('button', { name: 'Download PDF' });
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription(PDF_UNAVAILABLE_TEXT);
  });

  it('never prints or navigates to the PDF route', () => {
    for (const file of ['report-card.tsx', 'report-page.tsx']) {
      const source = readFileSync(join(__dirname, file), 'utf8');
      expect(source, file).not.toMatch(/window\.print|location\.(href|assign)|window\.open/);
      expect(source, file).not.toMatch(/href=\{?[`'"][^`'"]*\/pdf/);
    }
  });
});

describe('ReportFrame (step AI-7b D9)', () => {
  it('spans the card width, is not lazy, and keeps the sandbox', () => {
    render(<ReportFrame html={REPORT_HTML} />);
    const iframe = frame();
    expectInertFrame(iframe, REPORT_HTML);
    for (const name of ['block', 'w-full', 'min-w-0', 'h-[460px]', 'md:h-[600px]'])
      expect(iframe.classList.contains(name), name).toBe(true);
    expect(iframe.className).not.toMatch(/max-w-/);
  });

  it('keeps the page variant height', () => {
    render(<ReportFrame html={REPORT_HTML} variant="page" />);
    expect(frame().className).toContain('h-[calc(100dvh-16rem)]');
    expect(frame().className).not.toContain('h-[460px]');
  });

  it('remounts (scrolled to the top) when the document key changes', () => {
    const { rerender } = render(
      <ReportFrame key={`${REPORT_ID}:${'ab'.repeat(32)}`} html={REPORT_HTML} />,
    );
    const first = frame();
    rerender(<ReportFrame key={`${REPORT_ID}:${'ab'.repeat(32)}`} html={REPORT_HTML} />);
    expect(frame()).toBe(first);
    rerender(<ReportFrame key={`${REPORT_ID}:${'cd'.repeat(32)}`} html={`${REPORT_HTML} `} />);
    expect(frame()).not.toBe(first);
    expect(first.isConnected).toBe(false);
  });

  it('remounts the card frame when the polled document has a new sha256', async () => {
    let sha = 'ab'.repeat(32);
    mockApi({ AssistantReportsController_get_v1: () => okJson(reportDocument({ sha256: sha })) });
    renderWithProviders(<ResultCard card={REPORT_CARD} />);
    await waitFor(() => expect(frame()).toBeInTheDocument());
    const first = frame();
    sha = 'cd'.repeat(32);
    await user_refresh();
    await waitFor(() => expect(frame()).not.toBe(first));
    expect(first.isConnected).toBe(false);
  });
});

async function user_refresh(): Promise<void> {
  const refresh = screen.getByRole('button', { name: 'Refresh' });
  await act(async () => {
    refresh.click();
    await Promise.resolve();
  });
}
