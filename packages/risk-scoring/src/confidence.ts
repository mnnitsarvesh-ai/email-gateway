import {
  attachmentStaticCodesOf,
  ATTACHMENT_STATIC_CONFIDENCE,
  maxRiskConfidence,
  type RiskConfidence,
} from '@email-gateway/security-contracts';
import {
  engineFailedSignal,
  engineUnknownSignal,
  RISK_SIGNALS,
  ROUND_ENGINES,
  type RiskSignalDefinition,
} from './signals';

/**
 * Confidence of a `risk-signals/2` contribution (step ATP-4 A2.1, ADR-0115), as data. Every
 * signal has a default (`RISK_SIGNAL_CONFIDENCE`, a test enforces completeness); some asserted
 * codes refine it (`RISK_ASSERTION_CONFIDENCE`: the static-code confidences of
 * `ATTACHMENT_STATIC_CONFIDENCE`, the threat-intelligence gate, tenant indicators). A
 * contribution's confidence is the highest confidence among the assertions that fired it.
 * Deterministic, never changes points, never read by the scorer's arithmetic.
 *
 * - `high`: exact deterministic matches — known hashes, ClamAV/YARA high, malicious sandbox,
 *   DMARC/SPF/DKIM results, tenant-domain spoof, tenant indicators and the tenant's own block
 *   list, the feed `malicious` gate, the hard-block signals, deterministic type/name/archive facts;
 * - `medium`: heuristics — spam/bayes/fuzzy scores, reputation lists, URL structure, BEC intent,
 *   identity, impersonation and history, phishing content, lookalikes, QR, credential forms, the
 *   feed `suspicious` gate;
 * - `low`: failures, unknowns, coverage gaps, YARA low.
 */

const H: RiskConfidence = 'high';
const M: RiskConfidence = 'medium';
const L: RiskConfidence = 'low';

const engineSignals = (
  name: (engine: (typeof ROUND_ENGINES)[number]) => string,
  confidence: RiskConfidence,
): Record<string, RiskConfidence> =>
  Object.fromEntries(ROUND_ENGINES.map((engine) => [name(engine), confidence]));

/** Default confidence of every signal of `risk-signals/2`. */
export const RISK_SIGNAL_CONFIDENCE: Readonly<Record<string, RiskConfidence>> = Object.freeze({
  // auth_dmarc, auth_other
  auth_dmarc_reject: H,
  auth_tenant_domain_spoof: H,
  auth_dmarc_quarantine: H,
  auth_dmarc_fail: H,
  auth_spf_fail: H,
  auth_dkim_fail: H,
  auth_arc_fail: H,
  auth_none: H,
  auth_temperror: L,
  trusted_sender_unauthenticated: H,
  header_anomaly: M,
  // spam
  spam_gtube: H,
  spam_reject_action: M,
  spam_score: M,
  spam_fuzzy: M,
  spam_suspicious_score: M,
  spam_bayes: M,
  // reputation
  ip_listed: M,
  domain_feed_suspicious: M,
  domain_listed: M,
  domain_new: M,
  sender_new_domain: M,
  sender_ti_suspicious: M,
  // url_threat
  url_known_phishing: H,
  url_known_malware: H,
  sender_ti_malicious: H,
  url_tenant_blocked: H,
  url_unsafe_scheme: H,
  // lookalike
  lookalike_sender_tenant: M,
  lookalike_sender_vendor: M,
  lookalike_sender_brand: M,
  lookalike_url: M,
  // credential
  credential_form_cross_origin: M,
  credential_form: M,
  credential_link_malicious: H,
  html_body_password_form: M,
  // url_structure
  url_redirect_internal: M,
  url_obfuscation: M,
  url_ip_host: M,
  url_text_mismatch: M,
  url_redirects: M,
  url_too_long: M,
  url_suspicious_tld: M,
  url_heuristics_combined: M,
  url_executable_path: M,
  qr_url_present: M,
  // phishing_content
  phish_link_mismatch_auth: M,
  phish_link_mismatch: M,
  phish_brand_display_name: M,
  qr_url_threat: M,
  // Step ATP-5 C9: tenant campaign membership (a correlation heuristic).
  campaign_member: M,
  // attachment_malware
  attachment_malware: H,
  url_download_malware: H,
  // attachment_risky
  attachment_disguised_exec: H,
  attachment_known_suspicious: M,
  attachment_denied_type: H,
  attachment_archive_attack: H,
  attachment_yara_medium: M,
  attachment_pua: M,
  attachment_encrypted: H,
  attachment_not_allowed: H,
  attachment_name_tricks: H,
  attachment_type_mismatch: H,
  attachment_malformed: M,
  attachment_macros: H,
  attachment_yara_low: L,
  attachment_static_high: H,
  attachment_static_medium: M,
  url_download_suspicious: M,
  // bec_impersonation, bec_identity, bec_intent, bec_history
  bec_exec_freemail: M,
  bec_vendor_unauthenticated: M,
  bec_exec_name: M,
  bec_vendor_name: M,
  // Step ATP-7 G7: the ATO account snapshot (exact stored score levels).
  ato_account_risk_critical: H,
  ato_account_risk_high: H,
  bec_vendor_unknown_sender: M,
  bec_display_name_tricks: M,
  bec_forged_return_path: M,
  bec_reply_to_freemail: M,
  bec_from_invalid: M,
  bec_reply_to_mismatch: M,
  bec_sender_mismatch: M,
  bec_payment_change: M,
  bec_gift_card: M,
  bec_credential_request: M,
  bec_wire_or_invoice: M,
  bec_payment_request: M,
  bec_outbound_compromised_request: M,
  bec_secrecy: M,
  bec_urgency: M,
  bec_financial_identifiers: M,
  bec_first_contact_payment: M,
  bec_reply_without_history: M,
  bec_new_infrastructure: M,
  bec_first_contact: M,
  bec_sender_domain_changed: M,
  bec_forged_reply: M,
  // dlp: the tenant's DLP decision and the detectors' severities (deterministic matches)
  dlp_action_quarantine: H,
  dlp_action_require_approval: H,
  dlp_severity_critical: H,
  dlp_severity_high: H,
  dlp_action_alert: H,
  dlp_severity_medium: H,
  // coverage, engine_failure, engine_unknown
  coverage_not_scanned: L,
  coverage_input_missing: L,
  coverage_limits: L,
  coverage_reputation_unavailable: L,
  coverage_dlp_partial: L,
  ...engineSignals(engineFailedSignal, L),
  ...engineSignals(engineUnknownSignal, L),
  // sandbox (revision 1)
  sandbox_suspicious: M,
  sandbox_failed: L,
});

/**
 * Code-level refinements (`engine:code` → confidence): where a signal groups codes of different
 * certainty, the asserted code decides. Only assertions of the map are listed (a test checks).
 */
export const RISK_ASSERTION_CONFIDENCE: Readonly<Record<string, RiskConfidence>> = Object.freeze({
  // Threat intelligence (TI gate, ADR-0109): feed `malicious` and tenant indicators high, feed
  // `suspicious` medium.
  'url:url.feed_malicious': H,
  'url:url.tenant_indicator_malicious': H,
  'url:url.tenant_indicator_suspicious': H,
  'url:url.feed_suspicious': M,
  'attachment:malware.known_hash': H,
  'attachment:hash.known_suspicious': M,
  'attachment:clamav.heuristic': M,
  'bec:bec.sender.ti_malicious': H,
  'bec:bec.sender.ti_suspicious': M,
  // Heuristic assertions inside otherwise deterministic signals.
  'url:url.phishing_high_confidence': M,
  'rspamd:fuzzy.phish': M,
  'url:url.dynamic_phishing': M,
  'url:url.dynamic_download': M,
  // Static analysis (ATP-3 SA3): the fixed confidence of every scored static code (the `low`
  // codes are informational and never assert a signal).
  ...Object.fromEntries(
    [...attachmentStaticCodesOf('high'), ...attachmentStaticCodesOf('medium')].map((code) => [
      `attachment:${code}`,
      ATTACHMENT_STATIC_CONFIDENCE[code],
    ]),
  ),
});

/** The default confidence of a signal (throws for a signal without an entry: a contract bug). */
export function signalConfidence(def: Pick<RiskSignalDefinition, 'id'>): RiskConfidence {
  const confidence = RISK_SIGNAL_CONFIDENCE[def.id];
  if (confidence === undefined) throw new Error(`no confidence for signal ${def.id}`);
  return confidence;
}

/**
 * The confidence of one contribution: the highest confidence among its asserted codes, each
 * refined by `RISK_ASSERTION_CONFIDENCE` or else the signal default.
 */
export function contributionConfidence(
  def: Pick<RiskSignalDefinition, 'id'>,
  assertions: Iterable<string>,
): RiskConfidence {
  const fallback = signalConfidence(def);
  let best: RiskConfidence | null = null;
  for (const assertion of assertions) {
    const c = RISK_ASSERTION_CONFIDENCE[assertion] ?? fallback;
    best = best === null ? c : maxRiskConfidence(best, c);
  }
  return best ?? fallback;
}

/** Every signal id of the map has a default (checked at load: a missing entry is a build bug). */
for (const s of RISK_SIGNALS) signalConfidence(s);
