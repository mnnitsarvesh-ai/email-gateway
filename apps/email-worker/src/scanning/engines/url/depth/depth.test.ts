import { describe, expect, it } from 'vitest';
import type { FetchResult } from '@email-gateway/url-security';
import { needsDownloadScan } from '../url.engine';
import type { UrlAttachmentRow } from '../url-store';
import { documentTypeOf } from './document-scanner';
import { downloadOutcome, notScannedOutcome } from './download-scanner';

const row = (detected: string | null, declared: string | null): UrlAttachmentRow => ({
  partIndex: 1,
  filename: 'x',
  declaredContentType: declared,
  detectedContentType: detected,
  sizeBytes: 10,
  sha256: 'a'.repeat(64),
  objectKey: 'org/7/part/x',
  disposition: 'attachment',
});

const scan = {
  v: 1 as const,
  sha256: 'b'.repeat(64),
  sizeBytes: 10,
  truncated: false,
  contentType: 'application/octet-stream',
  detectedType: 'unknown' as const,
  typeFamily: 'other' as const,
  clamavSignature: null,
  yaraRules: [],
  staticCodes: [],
  contentVerdict: 'clean' as const,
};

describe('document selection (step ATP-3 SA6)', () => {
  it('takes the detected type, else a specific declared type, of the document formats only', () => {
    expect(documentTypeOf(row('application/pdf', 'application/octet-stream'))).toBe('pdf');
    expect(
      documentTypeOf(
        row(null, 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'),
      ),
    ).toBe('ooxml_word');
    expect(documentTypeOf(row('application/octet-stream', 'application/msword'))).toBe(
      'ole_office',
    );
    expect(documentTypeOf(row('image/png', 'application/pdf'))).toBeNull();
    expect(documentTypeOf(row('application/zip', null))).toBeNull();
    // An OOXML package sniffs as a zip container: the declared type decides.
    expect(
      documentTypeOf(
        row(
          'application/zip',
          'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        ),
      ),
    ).toBe('ooxml_word');
    expect(documentTypeOf(row(null, null))).toBeNull();
  });
});

describe('download outcome (step ATP-3 SA10)', () => {
  it('maps content verdict, family, truncation and the known hash to url codes', () => {
    expect(downloadOutcome(scan, new Map())).toMatchObject({
      codes: [],
      result: { verdict: 'clean', knownHash: null },
    });
    expect(downloadOutcome({ ...scan, contentVerdict: 'malicious' }, new Map()).codes).toEqual([
      'url.download_malicious',
    ]);
    expect(
      downloadOutcome(
        { ...scan, detectedType: 'script_ps1', typeFamily: 'script', contentVerdict: 'suspicious' },
        new Map(),
      ).codes,
    ).toEqual(['url.download_executable', 'url.download_suspicious']);
    // Truncated: no hash, no lookup (a failed lookup does not matter).
    expect(downloadOutcome({ ...scan, sha256: null, truncated: true }, null).codes).toEqual([
      'url.download_incomplete',
    ]);
    // A failed lookup of a complete download: never clean.
    expect(downloadOutcome(scan, null)).toMatchObject({
      codes: ['url.download_not_scanned'],
      result: { verdict: 'unknown' },
    });
    const hit = {
      severity: 'medium' as const,
      family: null,
      gate: 'suspicious' as const,
      confidence: 80,
      sourceKind: 'feed' as const,
    };
    expect(downloadOutcome(scan, new Map([[scan.sha256, hit]]))).toMatchObject({
      codes: ['url.download_suspicious'],
      result: { knownHash: { gate: 'suspicious', severity: 'medium' }, verdict: 'suspicious' },
    });
    // Informational intelligence raises nothing and is not summarized.
    expect(
      downloadOutcome(scan, new Map([[scan.sha256, { ...hit, gate: 'informational' as const }]])),
    ).toMatchObject({ codes: [], result: { knownHash: null } });
    expect(
      notScannedOutcome({ bytes: Buffer.alloc(3), truncated: true, contentType: null }),
    ).toMatchObject({
      codes: ['url.download_incomplete', 'url.download_not_scanned'],
      result: { verdict: 'unknown', sizeBytes: 3 },
    });
  });

  it('knows which cached chains need a download scan', () => {
    const base: FetchResult = {
      status: 'completed',
      error: null,
      blockedReason: null,
      hops: [],
      finalUrl: 'http://a.test/',
      finalStatus: 200,
      landing: null,
      durationMs: 1,
      finalContentType: 'application/pdf',
    };
    expect(needsDownloadScan(base)).toBe(true);
    expect(needsDownloadScan({ ...base, downloadScan: scan })).toBe(false);
    expect(needsDownloadScan({ ...base, finalContentType: 'text/html' })).toBe(false);
    expect(needsDownloadScan({ ...base, finalStatus: 404 })).toBe(false);
    expect(needsDownloadScan({ ...base, status: 'error', error: 'timeout' })).toBe(false);
  });
});
