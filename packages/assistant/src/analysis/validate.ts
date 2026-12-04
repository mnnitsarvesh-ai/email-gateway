import { CANARY_PATTERN } from './prompt';
import {
  type AnalysisOutput,
  type AnalysisRecommendation,
  type AnalysisSentence,
  analysisOutputSchema,
  SENTENCE_MAX_CHARS,
} from './schema';
import { sanitizeModelText } from './text';
import { type AnalysisContext, BENIGN_ACTIONS, isDangerous } from './types';

/**
 * Server-side validation of a model answer (step ATP-8 A7), in this order:
 * 1. JSON parse + strict zod (`atp-analysis-output/1` with bounds) — else rejected;
 * 2. the request's canary anywhere in the raw text — rejected as a whole;
 * 3. text sanitation (control/bidi/zero-width stripped, URLs / `www.` / markdown links and
 *    images → `[link removed]`, HTML tags removed);
 * 4. citations: a sentence or recommendation citing an id that is not in the input, or none,
 *    is dropped;
 * 5. contradiction filter: `release_message` / `report_false_positive` are dropped when the
 *    deterministic severity is high/critical or the verdict is malicious;
 * 6. no surviving summary sentence — rejected.
 */

export const OUTPUT_DROP_REASONS = [
  'unknown_citation',
  'no_citation',
  'empty_text',
  'contradiction',
] as const;
export type OutputDropReason = (typeof OUTPUT_DROP_REASONS)[number];

export const OUTPUT_REJECT_REASONS = ['not_json', 'schema', 'canary', 'no_summary'] as const;
export type OutputRejectReason = (typeof OUTPUT_REJECT_REASONS)[number];

export interface ValidationDrops {
  sentences: number;
  recommendations: number;
  /** Per reason (metrics `ai_analysis_output_drops_total{reason}`). */
  reasons: Record<OutputDropReason, number>;
}

export type ValidationResult =
  | { ok: true; output: AnalysisOutput; drops: ValidationDrops }
  | { ok: false; reason: OutputRejectReason; drops: ValidationDrops };

export interface ValidationInput {
  rawText: string;
  canary: string;
  evidenceIds: ReadonlySet<string>;
  context: Pick<AnalysisContext, 'severity' | 'verdict'>;
}

function emptyDrops(): ValidationDrops {
  return {
    sentences: 0,
    recommendations: 0,
    reasons: { unknown_citation: 0, no_citation: 0, empty_text: 0, contradiction: 0 },
  };
}

export function validateAnalysisOutput(input: ValidationInput): ValidationResult {
  const drops = emptyDrops();
  let json: unknown;
  try {
    json = JSON.parse(input.rawText);
  } catch {
    return { ok: false, reason: 'not_json', drops };
  }
  const parsed = analysisOutputSchema.safeParse(json);
  if (!parsed.success) return { ok: false, reason: 'schema', drops };
  if (input.rawText.includes(input.canary) || CANARY_PATTERN.test(input.rawText))
    return { ok: false, reason: 'canary', drops };

  const citationProblem = (cited: readonly string[]): OutputDropReason | null => {
    if (cited.length === 0) return 'no_citation';
    return cited.every((id) => input.evidenceIds.has(id)) ? null : 'unknown_citation';
  };
  const keepSentence = (sentence: AnalysisSentence): AnalysisSentence | null => {
    const problem = citationProblem(sentence.citations);
    const text = sanitizeModelText(sentence.text, SENTENCE_MAX_CHARS);
    const reason = problem ?? (text.length === 0 ? 'empty_text' : null);
    if (reason) {
      drops.sentences += 1;
      drops.reasons[reason] += 1;
      return null;
    }
    return { text, citations: [...new Set(sentence.citations)] };
  };
  const dangerous = isDangerous(input.context);
  const keepRecommendation = (r: AnalysisRecommendation): AnalysisRecommendation | null => {
    const text = sanitizeModelText(r.text, SENTENCE_MAX_CHARS);
    const reason =
      citationProblem(r.citations) ??
      (text.length === 0 ? 'empty_text' : null) ??
      (dangerous && BENIGN_ACTIONS.has(r.action) ? 'contradiction' : null);
    if (reason) {
      drops.recommendations += 1;
      drops.reasons[reason] += 1;
      return null;
    }
    return { action: r.action, text, citations: [...new Set(r.citations)] };
  };
  const nonNull = <T>(value: T | null): value is T => value !== null;
  const output: AnalysisOutput = {
    summary: parsed.data.summary.map(keepSentence).filter(nonNull),
    assessment: parsed.data.assessment.map(keepSentence).filter(nonNull),
    recommendations: parsed.data.recommendations.map(keepRecommendation).filter(nonNull),
  };
  if (output.summary.length === 0) return { ok: false, reason: 'no_summary', drops };
  return { ok: true, output, drops };
}
