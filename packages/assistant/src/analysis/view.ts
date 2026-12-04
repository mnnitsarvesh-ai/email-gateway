import { z } from 'zod';
import { type AnalysisOutput, MAX_CITATIONS, SENTENCE_MAX_CHARS } from './schema';
import {
  type AnalysisFeature,
  type AnalysisTargetType,
  type EvidenceItem,
  type FallbackReason,
  ANALYSIS_FEATURES,
  ANALYSIS_TARGET_TYPES,
  EVIDENCE_KINDS,
  EVIDENCE_SEVERITIES,
  FALLBACK_REASONS,
  RECOMMENDATION_ACTIONS,
} from './types';

/**
 * The API view `ai-analysis/1` (step ATP-8 A9): what `POST /ai-analysis/{messages|incidents|
 * campaigns}/{id}` returns once (`Cache-Control: no-store`; outputs are not stored). WP2 reuses
 * these zod schemas for the DTO and OpenAPI. Sentences are plain text (the portal never renders
 * HTML or Markdown); every recommendation is `manual: true` (nothing was executed).
 */

export const AI_ANALYSIS_VIEW_VERSION = 'ai-analysis/1';

export const AI_ANALYSIS_LABEL =
  'AI-generated and advisory: verify against the cited evidence. No action was taken.';
export const TEMPLATE_ANALYSIS_LABEL = 'Template summary generated from the evidence (no AI).';

const citations = z.array(z.string().regex(/^E[1-9][0-9]{0,3}$/)).max(MAX_CITATIONS);

export const analysisViewSentenceSchema = z.object({
  text: z.string().max(SENTENCE_MAX_CHARS),
  citations: citations.describe('Evidence ids (`E1`…) this sentence is based on'),
});

export const analysisViewRecommendationSchema = z.object({
  action: z.enum(RECOMMENDATION_ACTIONS),
  text: z.string().max(SENTENCE_MAX_CHARS),
  citations,
  manual: z.literal(true).describe('Advice to a human: nothing was executed'),
});

export const evidenceLinkSchema = z.object({
  type: z.enum(['message', 'message_scans', 'incident', 'campaign']),
  id: z.string().describe('Public id of the linked record'),
  anchor: z.string().optional().describe('Section anchor of the linked page'),
});

export const analysisViewEvidenceSchema = z.object({
  id: z.string().regex(/^E[1-9][0-9]{0,3}$/),
  kind: z.enum(EVIDENCE_KINDS),
  code: z.string(),
  label: z.string(),
  severity: z.enum(EVIDENCE_SEVERITIES).optional(),
  link: evidenceLinkSchema.nullable(),
});

export const aiAnalysisViewSchema = z.object({
  version: z.literal(AI_ANALYSIS_VIEW_VERSION),
  feature: z.enum(ANALYSIS_FEATURES),
  target: z.object({ type: z.enum(ANALYSIS_TARGET_TYPES), id: z.uuid() }),
  generatedAt: z.iso.datetime(),
  generatedBy: z.enum(['ai', 'template']),
  advisory: z.literal(true),
  label: z.enum([AI_ANALYSIS_LABEL, TEMPLATE_ANALYSIS_LABEL]),
  ai: z
    .object({
      provider: z.string(),
      model: z.string(),
      promptVersion: z.string(),
      droppedSentences: z.number().int().min(0),
      droppedRecommendations: z.number().int().min(0),
    })
    .nullable()
    .describe('Set when the model answered (generatedBy `ai`)'),
  fallbackReason: z.enum(FALLBACK_REASONS).nullable(),
  summary: z.array(analysisViewSentenceSchema).max(5),
  assessment: z.array(analysisViewSentenceSchema).max(5),
  recommendations: z.array(analysisViewRecommendationSchema).max(5),
  evidence: z.array(analysisViewEvidenceSchema),
});
export type AiAnalysisView = z.infer<typeof aiAnalysisViewSchema>;

export interface BuildViewInput {
  feature: AnalysisFeature;
  target: { type: AnalysisTargetType; id: string };
  generatedAt: Date;
  output: AnalysisOutput;
  evidence: readonly EvidenceItem[];
  /** Set when the model's validated output is shown; null for the template. */
  ai: {
    provider: string;
    model: string;
    promptVersion: string;
    droppedSentences: number;
    droppedRecommendations: number;
  } | null;
  fallbackReason: FallbackReason | null;
}

/** The `ai-analysis/1` view (A9): fixed label, manual recommendations, evidence with links. */
export function buildAnalysisView(input: BuildViewInput): AiAnalysisView {
  const ai = input.ai;
  return {
    version: AI_ANALYSIS_VIEW_VERSION,
    feature: input.feature,
    target: { type: input.target.type, id: input.target.id },
    generatedAt: input.generatedAt.toISOString(),
    generatedBy: ai ? 'ai' : 'template',
    advisory: true,
    label: ai ? AI_ANALYSIS_LABEL : TEMPLATE_ANALYSIS_LABEL,
    ai,
    fallbackReason: input.fallbackReason,
    summary: input.output.summary.map((s) => ({ text: s.text, citations: [...s.citations] })),
    assessment: input.output.assessment.map((s) => ({ text: s.text, citations: [...s.citations] })),
    recommendations: input.output.recommendations.map((r) => ({
      action: r.action,
      text: r.text,
      citations: [...r.citations],
      manual: true as const,
    })),
    evidence: input.evidence.map((item) => ({
      id: item.id,
      kind: item.kind,
      code: item.code,
      label: item.label,
      ...(item.severity !== undefined && { severity: item.severity }),
      link: item.link ? { ...item.link } : null,
    })),
  };
}
