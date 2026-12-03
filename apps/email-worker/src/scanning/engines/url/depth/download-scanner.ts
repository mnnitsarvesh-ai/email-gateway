import { createHash } from 'node:crypto';
import { ClamdSizeLimitError, type ClamdScanResult } from '@email-gateway/clamav';
import type { Logger } from '@email-gateway/logger';
import {
  ATTACHMENT_STATIC_CODES,
  type AttachmentVerdict,
  attachmentVerdictRank,
  type UrlDownloadResult,
  type UrlDownloadsEvidence,
  URL_DOWNLOAD_MAX_STATIC_CODES,
  URL_DOWNLOAD_MAX_YARA_RULES,
} from '@email-gateway/security-contracts';
import type { DownloadScan, FetchedDownload } from '@email-gateway/url-security';
import { errorFields } from '../../../../mime-ingestion/error-fields';
import { type HashIntel, lookupKnownHashes } from '../../attachment/attachment-store';
import {
  type ContentResult,
  INSPECTOR_VERSION,
  type InspectLimits,
} from '../../attachment/content';
import type { InspectOutcome } from '../../attachment/inspector/pool';
import {
  type KnownHashHit,
  knownHashRule,
  mapAttachment,
  NEUTRAL_SETTINGS,
} from '../../attachment/verdict-mapper';
import type { UrlDepthMetrics } from './depth-metrics';

/**
 * Download scanning (step ATP-3 SA10, ADR-0114): the bytes of a fetched non-HTML final response
 * (in memory, at most `URL_DOWNLOAD_MAX_BYTES`) are hashed (when complete), scanned by ClamAV
 * (INSTREAM) and inspected in the url engine's own inspector child (`url-download-inspector`:
 * type, archive walk, the built-in YARA bundle, in-round static analysis). The content result is
 * mapped with the attachment mapper's neutral settings; the known-hash lookup (TI gate, as for
 * attachments) runs per round. Nothing is executed, stored, cached or logged but the summary.
 *
 * Per-URL codes (url-map/3): `url.download_malicious` (content verdict or known hash malicious),
 * `url.download_suspicious`, `url.download_executable` (family executable, script, disk_image),
 * `url.download_incomplete` (truncated: prefix scanned, no hash lookup) and
 * `url.download_not_scanned` (ClamAV, the pool or the intel lookup failed: never clean by error).
 */

/** The ClamAV client subset (a fake in unit tests). */
export interface DownloadClamd {
  scan(input: Uint8Array, signal?: AbortSignal): Promise<ClamdScanResult>;
}

/** The inspector pool subset (a fake in unit tests). */
export interface DownloadInspector {
  inspect(bytes: Buffer, limits: InspectLimits, signal: AbortSignal): Promise<InspectOutcome>;
  start(): Promise<void>;
  stop(): Promise<void>;
  readonly readyCount: number;
  readonly rlimitMode: 'prlimit' | 'none';
}

export interface DownloadScanLimits {
  maxPerMessage: number;
  maxBytes: number;
  /**
   * Wall budget of the whole download stage of one message (URL_DOWNLOAD_MESSAGE_BUDGET_MS): a
   * download whose ClamAV scan or inspection has not finished when it runs out is aborted and
   * reported `url.download_not_scanned` (unknown, never clean), so the stage (up to
   * `maxPerMessage` inspections on a small pool) stays inside the url engine's own timeout.
   */
  budgetMs: number;
  /** The attachment inspector's limits (with the static analysis budgets). */
  inspect: InspectLimits;
}

/** The scan of one download before the known-hash lookup (cacheable), or a failure. */
export type ContentScan = { kind: 'scanned'; scan: DownloadScan } | { kind: 'not_scanned' };

/** The per-URL outcome of a download (codes for the mapper, the stored summary). */
export interface DownloadOutcome {
  codes: string[];
  result: UrlDownloadResult;
}

const EXECUTABLE_FAMILIES: ReadonlySet<string> = new Set(['executable', 'script', 'disk_image']);
const STATIC: ReadonlySet<string> = new Set(ATTACHMENT_STATIC_CODES);

export const disabledDownloadsEvidence = (): UrlDownloadsEvidence => ({
  v: 1,
  enabled: false,
  scanned: 0,
  malicious: 0,
  suspicious: 0,
  incomplete: 0,
  notScanned: 0,
  skipped: 0,
});

export class DownloadScanner {
  constructor(
    private readonly options: {
      inspector: DownloadInspector;
      clamd: DownloadClamd;
      intel: HashIntel;
      limits: DownloadScanLimits;
      metrics: UrlDepthMetrics;
      logger: Logger;
    },
  ) {}

  get limits(): DownloadScanLimits {
    return this.options.limits;
  }

  get inspector(): DownloadInspector {
    return this.options.inspector;
  }

  start(): Promise<void> {
    return this.options.inspector.start();
  }

  /** `scan_url_downloads_total{result}` of one download (or a skipped one). */
  record(outcome: DownloadOutcome | 'skipped'): void {
    const { metrics } = this.options;
    if (outcome === 'skipped') {
      metrics.download('skipped');
      return;
    }
    const codes = outcome.codes;
    if (codes.includes('url.download_not_scanned')) metrics.download('not_scanned');
    else if (codes.includes('url.download_malicious')) metrics.download('malicious');
    else if (codes.includes('url.download_suspicious') || codes.includes('url.download_executable'))
      metrics.download('suspicious');
    else metrics.download('clean');
    if (codes.includes('url.download_incomplete')) metrics.download('incomplete');
  }

  stop(): Promise<void> {
    return this.options.inspector.stop();
  }

  /** ClamAV and the inspector in parallel over the bytes; the tenant-independent summary. */
  async scanContent(download: FetchedDownload, signal: AbortSignal): Promise<ContentScan> {
    const { clamd, inspector, limits, metrics } = this.options;
    const bytes = download.bytes;
    metrics.downloadBytes.inc(bytes.length);
    const [clamav, inspected] = await Promise.all([
      clamd.scan(bytes, signal).then(
        (result): ContentResult['clamav'] | null => ({
          status: result.status,
          signature: result.status === 'found' ? result.signature : null,
          engineVersion: result.engine,
          dbVersion: result.dbVersion,
        }),
        (error: unknown): ContentResult['clamav'] | null => {
          if (error instanceof ClamdSizeLimitError) {
            return {
              status: 'size_limit',
              signature: null,
              engineVersion: error.version?.engine ?? 'unknown',
              dbVersion: error.version?.dbVersion ?? 0,
            };
          }
          // Aborted by the stage budget or the engine timeout: not scanned, no warning.
          if (!signal.aborted) {
            this.options.logger.warn(errorFields(error), 'url download: ClamAV scan failed');
          }
          return null;
        },
      ),
      inspector.inspect(bytes, limits.inspect, signal),
    ]);
    if (clamav === null) return { kind: 'not_scanned' };
    let inspection: Omit<ContentResult, 'clamav'>;
    if (inspected.kind === 'result') inspection = inspected.result;
    else if (inspected.kind === 'limit') {
      // A CPU/memory kill is a property of the file (suspicious), as for attachments.
      inspection = {
        inspectorVersion: INSPECTOR_VERSION,
        type: { detected: 'unknown', family: 'other', executable: false, textLike: false },
        yara: null,
        archive: null,
        limits: [inspected.code],
        codes: [],
        static: null,
      };
    } else return { kind: 'not_scanned' };
    const content: ContentResult = { ...inspection, clamav };
    const mapped = mapAttachment(
      {
        facts: {
          partIndex: 0,
          sha256: '0'.repeat(64),
          sizeBytes: bytes.length,
          stored: true,
          extensionType: null,
          declaredType: null,
          flags: [],
        },
        content,
        hashes: { outer: null, inner: new Map() },
        cache: 'bypass',
        durationMs: 0,
      },
      NEUTRAL_SETTINGS,
    );
    const yaraRules = [...new Set((content.yara?.matches ?? []).map((m) => m.rule))].slice(
      0,
      URL_DOWNLOAD_MAX_YARA_RULES,
    );
    const staticCodes = [
      ...new Set(
        (mapped.staticAnalysis?.findings ?? []).map((f) => f.code).filter((c) => STATIC.has(c)),
      ),
    ].slice(0, URL_DOWNLOAD_MAX_STATIC_CODES);
    return {
      kind: 'scanned',
      scan: {
        v: 1,
        sha256: download.truncated ? null : createHash('sha256').update(bytes).digest('hex'),
        sizeBytes: bytes.length,
        truncated: download.truncated,
        contentType: download.contentType,
        detectedType: mapped.detectedType,
        typeFamily: mapped.typeFamily,
        clamavSignature: content.clamav.status === 'found' ? content.clamav.signature : null,
        yaraRules,
        staticCodes,
        contentVerdict: mapped.verdict,
      },
    };
  }

  /**
   * The known hashes of the complete downloads of a round (one lookup); null when the lookup
   * failed (those downloads are `not_scanned`).
   */
  async knownHashes(
    sha256s: readonly string[],
    signal: AbortSignal,
  ): Promise<Map<string, KnownHashHit> | null> {
    if (sha256s.length === 0) return new Map();
    try {
      return await lookupKnownHashes(this.options.intel, sha256s, signal);
    } catch (error) {
      this.options.logger.warn(errorFields(error), 'url download: known-hash lookup failed');
      return null;
    }
  }
}

const worst = (a: AttachmentVerdict, b: AttachmentVerdict): AttachmentVerdict =>
  attachmentVerdictRank(a) >= attachmentVerdictRank(b) ? a : b;

/**
 * The per-URL outcome of a scanned download (SA10): the codes and the stored summary. `known` is
 * the round's known-hash map (null: the lookup failed → `not_scanned` unless truncated).
 */
export function downloadOutcome(
  scan: DownloadScan,
  known: ReadonlyMap<string, KnownHashHit> | null,
): DownloadOutcome {
  const codes = new Set<string>();
  let verdict: AttachmentVerdict = scan.contentVerdict;
  let knownHash: UrlDownloadResult['knownHash'] = null;
  if (scan.sha256 !== null) {
    if (known === null) {
      codes.add('url.download_not_scanned');
      verdict = worst(verdict, 'unknown');
    } else {
      const hit = known.get(scan.sha256);
      if (hit) {
        const rule = knownHashRule(hit);
        if (rule.raise !== 'info') {
          knownHash = { gate: hit.gate, severity: hit.severity };
          verdict = worst(verdict, rule.raise);
        }
      }
    }
  }
  if (verdict === 'malicious') codes.add('url.download_malicious');
  else if (verdict === 'suspicious') codes.add('url.download_suspicious');
  else if (verdict === 'unknown') codes.add('url.download_not_scanned');
  if (EXECUTABLE_FAMILIES.has(scan.typeFamily)) codes.add('url.download_executable');
  if (scan.truncated) codes.add('url.download_incomplete');
  return {
    codes: [...codes].sort(),
    result: {
      v: 1,
      sha256: scan.sha256,
      sizeBytes: scan.sizeBytes,
      truncated: scan.truncated,
      contentType: scan.contentType,
      detectedType: scan.detectedType,
      typeFamily: scan.typeFamily,
      clamavSignature: scan.clamavSignature,
      yaraRules: [...scan.yaraRules],
      knownHash,
      staticCodes: [...scan.staticCodes],
      verdict,
    },
  };
}

/** A download that could not be scanned (ClamAV, the pool): `unknown`, never clean. */
export function notScannedOutcome(download: FetchedDownload): DownloadOutcome {
  return {
    codes: [
      'url.download_not_scanned',
      ...(download.truncated ? ['url.download_incomplete'] : []),
    ].sort(),
    result: {
      v: 1,
      sha256: null,
      sizeBytes: download.bytes.length,
      truncated: download.truncated,
      contentType: download.contentType,
      detectedType: null,
      typeFamily: null,
      clamavSignature: null,
      yaraRules: [],
      knownHash: null,
      staticCodes: [],
      verdict: 'unknown',
    },
  };
}
