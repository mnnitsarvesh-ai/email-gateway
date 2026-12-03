import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import {
  DownloadBlock,
  hasDocumentSource,
  isFirstSeen,
  sortedStaticFindings,
  StaticFindings,
  staticScopeLabel,
  type UrlDownload,
  urlDepthItems,
} from './depth';

const download: UrlDownload = {
  v: 1,
  sha256: 'a1b2c3d4e5f6'.padEnd(64, '0'),
  sizeBytes: 2048,
  truncated: false,
  contentType: 'application/octet-stream',
  detectedType: 'pe_executable',
  typeFamily: 'executable',
  clamavSignature: null,
  yaraRules: ['EG_Test_Marker_High'],
  knownHash: null,
  staticCodes: ['static.pe_packed'],
  verdict: 'suspicious',
};

describe('step ATP-3 Email Details helpers (design SA14)', () => {
  it('lists static findings strongest first with confidence and scope (never a name)', () => {
    render(
      <StaticFindings
        analysis={{
          v: 1,
          analyzerVersion: 'sandbox-static/1',
          partial: true,
          findings: [
            { code: 'static.embedded_urls', confidence: 'low', count: 3, scope: 'attachment' },
            { code: 'static.office_dde', confidence: 'high', count: 1, scope: '2/0' },
            { code: 'static.pdf_javascript', confidence: 'medium', count: 1, scope: 'attachment' },
          ],
        }}
      />,
    );
    const items = within(screen.getByRole('list', { name: 'Static analysis findings' }))
      .getAllByRole('listitem')
      .map((li) => li.textContent);
    expect(items).toEqual([
      'static.office_ddeHighEntry 2/0',
      'static.pdf_javascriptMediumAttachment',
      'static.embedded_urlsLowAttachment · 3×',
    ]);
    expect(screen.getByText(/partial/)).toBeInTheDocument();
    expect(staticScopeLabel('attachment')).toBe('Attachment');
    expect(sortedStaticFindings([])).toEqual([]);
  });

  it('shows nothing for rounds before ATP-3 (null analysis)', () => {
    const { container } = render(<StaticFindings analysis={null} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('detects hash.first_seen and the document source', () => {
    expect(isFirstSeen(['clean.no_findings', 'hash.first_seen'])).toBe(true);
    expect(isFirstSeen(['clean.no_findings'])).toBe(false);
    expect(isFirstSeen(undefined)).toBe(false);
    expect(hasDocumentSource({ document: 1 })).toBe(true);
    expect(hasDocumentSource({ html_href: 1 })).toBe(false);
  });

  it('renders the download block: type, size, 12-character hash prefix, scan result, static codes', () => {
    render(<DownloadBlock download={download} />);
    const block = screen.getByTestId('url-download');
    expect(within(block).getByText(/pe_executable/)).toBeInTheDocument();
    expect(within(block).getByText('a1b2c3d4e5f6…')).toBeInTheDocument();
    expect(within(block).getByText('YARA EG_Test_Marker_High')).toBeInTheDocument();
    expect(within(block).getByText('static.pe_packed')).toBeInTheDocument();
    expect(block.textContent).not.toContain(download.sha256!.slice(12, 20));
  });

  it('a truncated download has no hash and says so', () => {
    render(<DownloadBlock download={{ ...download, sha256: null, truncated: true }} />);
    expect(screen.getByText('Not hashed')).toBeInTheDocument();
    expect(screen.getByText(/truncated/)).toBeInTheDocument();
  });

  it('summarizes documents, downloads and the HTML body of a round (absent parts hidden)', () => {
    expect(urlDepthItems({})).toEqual([]);
    const items = urlDepthItems({
      documents: {
        v: 1,
        enabled: true,
        attachments: 2,
        extracted: 1,
        incomplete: 1,
        urls: 4,
        links: 1,
      },
      downloads: {
        v: 1,
        enabled: true,
        scanned: 2,
        malicious: 1,
        suspicious: 0,
        incomplete: 0,
        notScanned: 0,
        skipped: 1,
      },
      html: {
        v: 1,
        forms: 1,
        passwordInputs: 1,
        externalForms: 1,
        hiddenTextBlocks: 0,
        scripts: 0,
        remoteImages: 2,
        textChars: 40,
      },
    });
    expect(items.map((i) => i.label)).toEqual([
      'URLs from documents',
      'Downloads scanned',
      'HTML body',
    ]);
    expect(items[0]!.value).toBe('1 of 2 documents read, 1 incomplete, 4 URLs');
    expect(items[1]!.value).toBe('2 scanned, 1 malicious, 1 skipped');
    expect(items[2]!.value).toContain('1 password inputs');
  });
});
