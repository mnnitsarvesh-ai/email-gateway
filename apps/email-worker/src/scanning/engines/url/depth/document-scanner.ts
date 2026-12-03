import type { DlpExtraction, ExtractHint } from '@email-gateway/dlp/extract';
import type { Logger } from '@email-gateway/logger';
import {
  type FileTypeId,
  fileTypeIdForContentType,
  isGenericContentType,
  type UrlDocumentsEvidence,
} from '@email-gateway/security-contracts';
import type { ExtractionPart } from '@email-gateway/url-security';
import type { PoolOutcome } from '../../attachment/inspector/pool';
import type { DlpExtractJobLimits } from '../../dlp/extractor/extraction';
import type { PartSource } from '../../../parts/part-reader';
import type { UrlAttachmentRow } from '../url-store';
import type { UrlDepthMetrics } from './depth-metrics';

/**
 * URLs from PDF and Office attachments (step ATP-3 SA6, ADR-0114): up to
 * `URL_DOCUMENT_MAX_ATTACHMENTS` stored attachments whose detected (else declared) type is a
 * document format are read through the part source (org prefix, SHA-256 and size verified) and
 * extracted by the url engine's own instance of the DLP extractor child (`url-document-extractor`)
 * with `hint.links`. Each document becomes one `document` extraction part (its text and links,
 * newline separated; never rewritten). Text and links stay in worker memory: never stored or
 * logged. An extraction that is not complete (limit, encrypted, parse error, crash, kill,
 * unavailable pool, a document above the byte cap or beyond the count cap, or a document not
 * finished within the stage budget `URL_DOCUMENT_MESSAGE_BUDGET_MS`) is counted `incomplete`
 * (engine code `url.document_incomplete`, coverage) — never an attempt failure. The stage budget
 * keeps the documents of one message (up to `maxAttachments` sequential extractions, plus pool
 * queue time) inside the url engine's own timeout.
 */

/** Detected/declared types whose URLs are extracted (SA6). */
export const DOCUMENT_TYPES: ReadonlySet<FileTypeId> = new Set<FileTypeId>([
  'pdf',
  'ooxml_word',
  'ooxml_excel',
  'ooxml_powerpoint',
  'ooxml_macro',
  'ole_office',
  'rtf',
  'odf',
]);

/** Reasons that do not make a document's URL extraction incomplete (it was read completely). */
const COMPLETE_REASONS: ReadonlySet<string> = new Set(['no_text_layer', 'image']);

/** The pool subset the scanner uses (a fake in unit tests). */
export interface DocumentExtractor {
  extract(
    bytes: Buffer,
    limits: DlpExtractJobLimits,
    hint: ExtractHint,
    signal: AbortSignal,
  ): Promise<PoolOutcome<DlpExtraction>>;
  start(): Promise<void>;
  stop(): Promise<void>;
  readonly readyCount: number;
  readonly rlimitMode: 'prlimit' | 'none';
  readonly permissionModel: boolean;
}

export interface DocumentScanLimits {
  maxAttachments: number;
  maxBytes: number;
  /**
   * Wall budget of the whole document stage of one message (URL_DOCUMENT_MESSAGE_BUDGET_MS): when
   * it runs out, the extraction in flight is aborted and the remaining documents are incomplete.
   */
  budgetMs: number;
  /** The extractor job limits (walk + extract; the DLP extractor's CPU/RSS, no static analysis). */
  job: DlpExtractJobLimits;
}

export interface DocumentScanResult {
  parts: ExtractionPart[];
  evidence: UrlDocumentsEvidence;
  /** At least one document was not extracted completely (`url.document_incomplete`). */
  incomplete: boolean;
}

/** A part of a document that cannot be read (as for the engine's extra parts: not retryable). */
export class DocumentPartFailure extends Error {
  constructor(readonly code: 'part_key_mismatch' | 'part_unavailable' | 'part_integrity') {
    super(code);
    this.name = 'DocumentPartFailure';
  }
}

export const disabledDocumentsEvidence = (): UrlDocumentsEvidence => ({
  v: 1,
  enabled: false,
  attachments: 0,
  extracted: 0,
  incomplete: 0,
  urls: 0,
  links: 0,
});

/**
 * The document type of an attachment row: its detected type, else a specific declared type. A
 * detected `zip` defers to the declared type (OOXML/ODF packages sniff as zip containers).
 */
export function documentTypeOf(row: UrlAttachmentRow): FileTypeId | null {
  for (const contentType of [row.detectedContentType, row.declaredContentType]) {
    if (!contentType || isGenericContentType(contentType)) continue;
    const type = fileTypeIdForContentType(contentType);
    if (type === null || type === 'zip') continue;
    return DOCUMENT_TYPES.has(type) ? type : null;
  }
  return null;
}

/** The extension of a filename (lower case, no dot) for the extractor hint; the name is dropped. */
const extensionOf = (filename: string | null): string | null => {
  const match = /\.([a-z0-9]{1,16})$/i.exec(filename ?? '');
  return match ? (match[1] as string).toLowerCase() : null;
};

/** Rough count of URL candidates in a text (metrics and evidence only). */
const URL_CANDIDATE = /\b(?:https?:\/\/|www\.)/gi;

export class DocumentUrlScanner {
  constructor(
    private readonly options: {
      extractor: DocumentExtractor;
      parts: PartSource;
      limits: DocumentScanLimits;
      metrics: UrlDepthMetrics;
      logger: Logger;
    },
  ) {}

  get extractor(): DocumentExtractor {
    return this.options.extractor;
  }

  start(): Promise<void> {
    return this.options.extractor.start();
  }

  stop(): Promise<void> {
    return this.options.extractor.stop();
  }

  async scan(input: {
    organizationId: bigint;
    messageId: bigint;
    attachments: readonly UrlAttachmentRow[];
    signal: AbortSignal;
  }): Promise<DocumentScanResult> {
    const { limits } = this.options;
    const budget = new AbortController();
    const timer = setTimeout(() => budget.abort(), limits.budgetMs);
    timer.unref();
    try {
      return await this.scanWithin(input, budget.signal);
    } finally {
      clearTimeout(timer);
    }
  }

  private async scanWithin(
    input: {
      organizationId: bigint;
      messageId: bigint;
      attachments: readonly UrlAttachmentRow[];
      signal: AbortSignal;
    },
    budget: AbortSignal,
  ): Promise<DocumentScanResult> {
    const { limits, metrics, parts, extractor } = this.options;
    const prefix = `org/${input.organizationId.toString()}/part/`;
    const candidates = [...input.attachments]
      .filter((row) => row.objectKey !== null && documentTypeOf(row) !== null)
      .sort((a, b) => a.partIndex - b.partIndex);
    const evidence: UrlDocumentsEvidence = {
      ...disabledDocumentsEvidence(),
      enabled: true,
      attachments: candidates.length,
    };
    const out: ExtractionPart[] = [];
    let skipped = 0;
    let overBudget = 0;
    for (const [position, row] of candidates.entries()) {
      if (position >= limits.maxAttachments || row.sizeBytes > limits.maxBytes) {
        skipped += 1;
        continue;
      }
      if (input.signal.aborted) throw new DocumentScanAborted();
      if (budget.aborted) {
        // The stage budget is spent: the rest is not extracted (coverage, not a failure).
        overBudget += 1;
        continue;
      }
      const key = row.objectKey as string;
      if (!key.startsWith(prefix) || key.includes('..')) {
        throw new DocumentPartFailure('part_key_mismatch');
      }
      const read = await parts.read(key, row.sizeBytes, row.sha256, input.signal);
      if (read.kind === 'missing') throw new DocumentPartFailure('part_unavailable');
      if (read.kind === 'integrity') throw new DocumentPartFailure('part_integrity');
      const hint: ExtractHint = {
        declaredContentType: row.declaredContentType,
        filenameExt: extensionOf(row.filename),
        links: true,
      };
      const outcome = await extractor.extract(
        read.bytes,
        limits.job,
        hint,
        AbortSignal.any([input.signal, budget]),
      );
      if (outcome.kind === 'failure' && outcome.reason === 'aborted') {
        // The engine call timed out: the engine reports its own timeout.
        if (input.signal.aborted || !budget.aborted) throw new DocumentScanAborted();
        // Only the stage budget ran out: this document is incomplete.
        overBudget += 1;
        continue;
      }
      if (outcome.kind !== 'result') {
        evidence.incomplete += 1;
        metrics.document('incomplete');
        this.options.logger.debug(
          {
            messageId: input.messageId.toString(),
            partIndex: row.partIndex,
            outcome: outcome.kind === 'limit' ? outcome.code : outcome.reason,
          },
          'url document extraction incomplete',
        );
        continue;
      }
      const extraction = outcome.result;
      const links = extraction.links ?? [];
      const text = extraction.segments.map((s) => s.text).join('\n');
      const complete =
        extraction.status === 'extracted' ||
        (extraction.status === 'not_extracted' &&
          extraction.reasons.every((r) => COMPLETE_REASONS.has(r)));
      if (complete) {
        evidence.extracted += 1;
        metrics.document('extracted');
      } else {
        evidence.incomplete += 1;
        metrics.document('incomplete');
      }
      evidence.links = Math.min(1_000_000, evidence.links + links.length);
      const content = [text, ...links].filter((s) => s.length > 0).join('\n');
      const urls = (content.match(URL_CANDIDATE) ?? []).length;
      evidence.urls = Math.min(1_000_000, evidence.urls + urls);
      metrics.documentUrls.inc(urls);
      if (content.length > 0) out.push({ kind: 'document', origin: 'attachment', content });
    }
    if (skipped > 0) {
      evidence.incomplete += skipped;
      metrics.document('skipped', skipped);
    }
    if (overBudget > 0) {
      evidence.incomplete += overBudget;
      metrics.document('budget', overBudget);
      this.options.logger.debug(
        { messageId: input.messageId.toString(), documents: overBudget },
        'url document stage budget spent; remaining documents incomplete',
      );
    }
    return { parts: out, evidence, incomplete: evidence.incomplete > 0 };
  }
}

/** The engine call was aborted while a document was being extracted. */
export class DocumentScanAborted extends Error {
  constructor() {
    super('document scan aborted');
    this.name = 'DocumentScanAborted';
  }
}
