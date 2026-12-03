/**
 * `@email-gateway/static-analysis` (step ATP-3 SA1): the pure static analyzers of step 4.6 X4,
 * shared by the sandbox's analyzer child (`sandbox-static/1`, unchanged) and the email-worker's
 * attachment inspector child (in-round static analysis, SA2). Node built-ins only, no runtime
 * dependencies; nothing here executes, renders or evaluates a sample.
 */
export {
  ANALYSIS_BOUNDS,
  ANALYZER_VERSION,
  STATIC_FINDING_CODES,
  countMatches,
  entropy,
  latin1,
  resolveBounds,
  type AnalysisBounds,
  type AnalysisResult,
  type AnalyzeOptions,
  type FactValue,
  type StaticFindingCode,
} from './analysis';
export { analyzeSample, STATIC_SUPPORTED_TYPES } from './analyze';
export { CfbError, CompoundFile, isCfb, type CfbEntry } from './cfb';
export { eicarTestString, hostOfAuthority, isCanonicalIpv4 } from './generic';
export { looksLikeMarkup } from './html';
export { decompressOvba, OvbaError } from './ovba';
