import type { LlmProvider, LlmRequest } from '../providers/types';
import type { BuiltAnalysisInput } from './input';
import { analysisSystemPrompt } from './prompt';
import { ANALYSIS_RESPONSE_FORMAT } from './schema';

/**
 * The model request of one analysis (step ATP-8 A6): the versioned system prompt with the
 * request's canary, one user entry holding the serialized `atp-analysis-input/1`, no tools and
 * the `atp_analysis` structured-output format.
 */
export function buildAnalysisRequest(
  provider: Pick<LlmProvider, 'userEntry'>,
  input: Pick<BuiltAnalysisInput, 'serialized'>,
  canary: string,
  maxOutputTokens: number,
): LlmRequest {
  return {
    system: analysisSystemPrompt(canary),
    transcript: provider.userEntry(input.serialized),
    tools: [],
    maxOutputTokens,
    responseFormat: {
      name: ANALYSIS_RESPONSE_FORMAT.name,
      schema: ANALYSIS_RESPONSE_FORMAT.schema,
    },
  };
}
