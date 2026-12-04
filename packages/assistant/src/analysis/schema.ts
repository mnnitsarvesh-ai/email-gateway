import { z } from 'zod';
import { RECOMMENDATION_ACTIONS } from './types';

/**
 * The model output `atp-analysis-output/1` (step ATP-8 A7): the provider JSON schema (types,
 * enums, `required`, `additionalProperties: false` only — every property required, as OpenAI's
 * strict mode demands; no bounds, which some providers reject) and the strict zod schema with
 * the bounds the server enforces.
 */

export const ANALYSIS_OUTPUT_VERSION = 'atp-analysis-output/1';
export const ANALYSIS_RESPONSE_FORMAT_NAME = 'atp_analysis';

export const SENTENCE_MAX_CHARS = 400;
export const MAX_SUMMARY = 5;
export const MAX_ASSESSMENT = 5;
export const MAX_RECOMMENDATIONS = 5;
export const MAX_CITATIONS = 6;

const sentenceJson = {
  type: 'object',
  properties: {
    text: { type: 'string' },
    citations: { type: 'array', items: { type: 'string' } },
  },
  required: ['text', 'citations'],
  additionalProperties: false,
} as const;

/** The JSON schema sent as `responseFormat.schema` (name `atp_analysis`). */
export const ANALYSIS_OUTPUT_JSON_SCHEMA: Record<string, unknown> = {
  type: 'object',
  properties: {
    summary: { type: 'array', items: sentenceJson },
    assessment: { type: 'array', items: sentenceJson },
    recommendations: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          action: { type: 'string', enum: [...RECOMMENDATION_ACTIONS] },
          text: { type: 'string' },
          citations: { type: 'array', items: { type: 'string' } },
        },
        required: ['action', 'text', 'citations'],
        additionalProperties: false,
      },
    },
  },
  required: ['summary', 'assessment', 'recommendations'],
  additionalProperties: false,
};

export const ANALYSIS_RESPONSE_FORMAT = {
  name: ANALYSIS_RESPONSE_FORMAT_NAME,
  schema: ANALYSIS_OUTPUT_JSON_SCHEMA,
} as const;

/**
 * 0–6 ids: an uncited sentence is not a schema failure of the whole answer but is dropped by the
 * citation rule (A7.4), so one bad sentence does not discard the rest.
 */
const citations = z.array(z.string().min(1).max(16)).max(MAX_CITATIONS);

export const analysisSentenceSchema = z.strictObject({
  text: z.string().min(1).max(SENTENCE_MAX_CHARS),
  citations,
});
export type AnalysisSentence = z.infer<typeof analysisSentenceSchema>;

export const analysisRecommendationSchema = z.strictObject({
  action: z.enum(RECOMMENDATION_ACTIONS),
  text: z.string().min(1).max(SENTENCE_MAX_CHARS),
  citations,
});
export type AnalysisRecommendation = z.infer<typeof analysisRecommendationSchema>;

export const analysisOutputSchema = z.strictObject({
  summary: z.array(analysisSentenceSchema).min(1).max(MAX_SUMMARY),
  assessment: z.array(analysisSentenceSchema).max(MAX_ASSESSMENT),
  recommendations: z.array(analysisRecommendationSchema).max(MAX_RECOMMENDATIONS),
});
export type AnalysisOutput = z.infer<typeof analysisOutputSchema>;
