import { type FileTypeId, fileType } from '@email-gateway/security-contracts';
import {
  analyzeSample,
  ANALYZER_VERSION,
  looksLikeMarkup,
  STATIC_SUPPORTED_TYPES,
} from '@email-gateway/static-analysis';
import type {
  StaticAnalysisKind,
  StaticContent,
  StaticLimits,
  StaticPartialReason,
} from '../content';

/**
 * In-round static analysis (step ATP-3 SA2, SA4, ADR-0114), inside the inspector child: the pure
 * analyzers of `@email-gateway/static-analysis` over the attachment and the members of plain
 * archives, within soft budgets checked before each analysis (object bytes, analysed entries,
 * total bytes, cumulative time) and the child's hard CPU/RSS/wall kills. Only codes and counts
 * leave: the analyzers' hosts, IPs, facts and tokens stay in the child.
 */

/** Families whose types are format-analysed (SA2). */
const ANALYSED_FAMILIES = new Set(['document', 'script', 'markup', 'executable']);
/** Inflate output of one entry/stream inside an analysis (SA4: fixed). */
export const STATIC_INFLATE_ENTRY_BYTES = 8 * 1024 * 1024;

/** A detected type whose format the analyzers understand and that belongs to the four families. */
export function staticFormatType(type: FileTypeId): boolean {
  return STATIC_SUPPORTED_TYPES.includes(type) && ANALYSED_FAMILIES.has(fileType(type).family);
}

export class StaticRun {
  private readonly analyses: StaticContent['analyses'] = [];
  private readonly partialReasons = new Set<StaticPartialReason>();
  private entries = 0;
  private totalBytes = 0;
  private spentMs = 0;

  constructor(
    private readonly limits: StaticLimits,
    private readonly now: () => number = () => performance.now(),
  ) {}

  /** Budget check before one analysis of `bytes` (entries count only archive members). */
  private admit(bytes: number, entry: boolean): boolean {
    if (this.spentMs >= this.limits.budgetMs) {
      this.partialReasons.add('time');
      return false;
    }
    if (entry && this.entries >= this.limits.maxEntries) {
      this.partialReasons.add('entries');
      return false;
    }
    if (bytes > this.limits.maxBytes || this.totalBytes + bytes > this.limits.maxTotalBytes) {
      this.partialReasons.add('bytes');
      return false;
    }
    return true;
  }

  private run(
    bytes: Buffer,
    analyzedAs: FileTypeId,
    scope: string,
    kind: StaticAnalysisKind,
    countBytes = true,
  ): void {
    const started = this.now();
    const result = analyzeSample(bytes, analyzedAs, {
      bounds: {
        inflateTotalBytes: this.limits.inflateBytes,
        inflateEntryBytes: STATIC_INFLATE_ENTRY_BYTES,
      },
    });
    this.spentMs += Math.max(0, this.now() - started);
    if (countBytes) this.totalBytes += bytes.length;
    this.analyses.push({
      scope,
      kind,
      format: result.format.slice(0, 16),
      findings: result.findings.map((f) => ({ code: f.code, count: f.count })),
    });
  }

  /** A member of a plain archive (SA2), after its type was detected and refined. */
  entry(data: Buffer, path: string, type: FileTypeId): void {
    if (!staticFormatType(type)) return;
    if (!this.admit(data.length, true)) return;
    this.entries += 1;
    this.run(data, type, path, 'format');
  }

  /**
   * The attachment itself: its format when the detected type qualifies; a text-like attachment
   * (no magic, the cache is filename-independent) as a script and, when it looks like markup,
   * as markup — the mapper keeps each kind only for a matching effective type.
   */
  attachment(bytes: Buffer, detected: FileTypeId, textLike: boolean): void {
    if (staticFormatType(detected)) {
      if (this.admit(bytes.length, false)) this.run(bytes, detected, 'attachment', 'format');
      return;
    }
    if (detected !== 'text' || !textLike) return;
    if (!this.admit(bytes.length, false)) return;
    this.run(bytes, 'script_js', 'attachment', 'script');
    const markup = looksLikeMarkup(bytes);
    if (markup === null) return;
    // The same bytes again: counted once toward the byte budgets, the time budget still applies.
    if (this.spentMs >= this.limits.budgetMs) {
      this.partialReasons.add('time');
      return;
    }
    this.run(bytes, markup, 'attachment', 'markup', false);
  }

  result(): StaticContent {
    const partialReasons = [...this.partialReasons].sort();
    return {
      analyzerVersion: ANALYZER_VERSION,
      analyses: this.analyses,
      partial: partialReasons.length > 0,
      partialReasons,
    };
  }
}
