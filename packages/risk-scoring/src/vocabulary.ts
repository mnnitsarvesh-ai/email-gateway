import { z } from 'zod';

/**
 * Versions and vocabularies of the risk scorer (step 5.1 R1, R4, R8;
 * docs/plan/steps/15-risk-scoring.md; ADR-0041). Every result records the scorer, signal-map,
 * input and profile versions; a changed algorithm, map or input shape is a new id, never an edit.
 */
export const RISK_SCORER_VERSION = 'risk-score/1';
/**
 * The signal map new scorings use: `risk-signals/2` since step ATP-4 (ADR-0115: a confidence per
 * contribution, `qr_url_present`, sender TI). Stored `risk-signals/1` rows keep their version and
 * stay readable (`RISK_SIGNAL_MAP_VERSIONS`); they carry no confidence.
 */
export const RISK_SIGNAL_MAP_VERSION = 'risk-signals/2';
/** Every signal-map version a stored result may carry (the result and view schemas accept both). */
export const RISK_SIGNAL_MAP_VERSIONS = ['risk-signals/1', 'risk-signals/2'] as const;
export type RiskSignalMapVersion = (typeof RISK_SIGNAL_MAP_VERSIONS)[number];
/**
 * The scoring input version. `risk-input/1` for every input without the optional `account`
 * field (step ATP-7 G7); `risk-input/2` **exactly** when `account` is present, so the canonical
 * JSON and `inputSha256` of every other input (all inputs stored before ATP-7) are unchanged.
 */
export const RISK_INPUT_VERSION = 'risk-input/1';
/** Step ATP-7 G7: the version of an input carrying the ATO `account` fact. */
export const RISK_INPUT_VERSION_ACCOUNT = 'risk-input/2';
/** Every input version a stored result may carry. */
export const RISK_INPUT_VERSIONS = [RISK_INPUT_VERSION, RISK_INPUT_VERSION_ACCOUNT] as const;
export type RiskInputVersion = (typeof RISK_INPUT_VERSIONS)[number];

/** Risk levels, least to most severe (Prisma `RiskLevel`). */
export const RISK_LEVELS = ['none', 'low', 'medium', 'high', 'critical'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];
export const riskLevelSchema = z.enum(RISK_LEVELS);

/** Recommended actions in strictness order (Prisma `RiskAction`). */
export const RISK_ACTIONS = ['deliver', 'tag', 'require_approval', 'quarantine', 'block'] as const;
export type RiskAction = (typeof RISK_ACTIONS)[number];
export const riskActionSchema = z.enum(RISK_ACTIONS);

/** The Prisma `MessageVerdict` values (`bulk` is never produced by `risk-signals/1` or `/2`). */
export const RISK_VERDICTS = [
  'clean',
  'spam',
  'bulk',
  'phishing',
  'malware',
  'bec',
  'dlp_violation',
  'suspicious',
  'unknown',
] as const;
export type RiskVerdict = (typeof RISK_VERDICTS)[number];
export const riskVerdictSchema = z.enum(RISK_VERDICTS);

export const levelRank = (level: RiskLevel): number => RISK_LEVELS.indexOf(level);
export const actionRank = (action: RiskAction): number => RISK_ACTIONS.indexOf(action);

/** The more severe of two levels. */
export const maxLevel = (a: RiskLevel, b: RiskLevel): RiskLevel =>
  levelRank(a) >= levelRank(b) ? a : b;

/** The stricter of two actions. */
export const strictestAction = (a: RiskAction, b: RiskAction): RiskAction =>
  actionRank(a) >= actionRank(b) ? a : b;
