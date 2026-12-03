/**
 * Contracts of the security scan pipeline (docs/plan/steps/09-rspamd.md S4, S6–S9; ADR-0026,
 * which supersedes ADR-0007's engine contract; step 4.2 docs/plan/steps/10-attachment-scanning.md
 * §4, ADR-0028; step 4.3 docs/plan/steps/11-url-protection.md §4, ADR-0029): the standardized
 * verdicts and reason codes, the engine registry catalog, normalized engine and authentication
 * results, the Rspamd platform/tenant settings with their pure resolver, the attachment engine's
 * file-type vocabulary, reason codes, settings and per-attachment result, and the URL engine's
 * verdicts, reason codes, click decisions, rewrite skip reasons, settings and per-URL result, and
 * (step 4.4 docs/plan/steps/12-phishing-bec.md B6, B9, B13, B15, ADR-0033–0035) the BEC engine's
 * rule ids, reason codes, AI vocabularies, settings and read-view sub-schemas, and (step 4.5
 * docs/plan/steps/13-dlp.md, ADR-0036..0038) the DLP detector vocabulary, reason codes,
 * policy and rule-condition contracts, settings, read-view and evidence-document schemas, and
 * (step 4.6 docs/plan/steps/14-sandbox.md §4, X10, X14, X17, ADR-0039/0040) the sandbox
 * vocabularies (verdicts, backends, isolation classes, profiles, not-executed reasons, error
 * codes, skip reasons, finding codes with fixed severities, reason codes of `sandbox-map/1`),
 * artifact kinds, the observation and stored report schemas, the task limits and the settings,
 * and (step 5.1 docs/plan/steps/15-risk-scoring.md R18) the `rspamd-map/2` reason codes as a
 * contract list, and (step 8.4 docs/plan/steps/24-account-takeover-core.md D1, D23, D24, §3.3;
 * ADR-0070, ADR-0075) the account takeover vocabulary and subject keys and the vocabulary of the
 * security incident model shared by ATO and ATP, and (step ATP-1
 * docs/plan/steps/39-atp-threat-intelligence.md §6.1, TI5; ADR-0108/0109) the threat-intelligence
 * vocabularies and the confidence and source-trust gate, and (step ATP-4
 * docs/plan/steps/44-atp-score-response-incidents.md A1, A2; ADR-0115) the ATP view of the risk
 * score (severities, score and severity helpers) and the risk contribution confidences, and (step
 * ATP-5 docs/plan/steps/45-atp-campaign-correlation.md C2–C6; ADR-0117) the campaign
 * correlation vocabulary, severity rule and member milestones.
 *
 * Engines classify, policy decides (§2.0 invariant 8): nothing here rejects, quarantines or
 * delivers. The adapter interface itself lives with the adapters (email-worker
 * `scanning/engine.ts`).
 */
export * from './verdicts';
export * from './engines';
export * from './results';
export * from './settings';
export * from './file-types';
export * from './attachment';
export * from './url';
export * from './qr';
export * from './bec';
export * from './dlp';
export * from './sandbox';
export * from './rspamd';
export * from './ato';
export * from './security-incidents';
export * from './threat-intel';
export * from './atp';
export * from './campaign';
