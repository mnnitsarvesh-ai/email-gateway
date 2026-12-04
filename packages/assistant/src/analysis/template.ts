import type { AnalysisOutput, AnalysisRecommendation, AnalysisSentence } from './schema';
import { MAX_CITATIONS } from './schema';
import {
  type AnalysisContext,
  type EvidenceItem,
  type EvidenceKind,
  isDangerous,
  type RecommendationAction,
  SEVERITY_RANK,
} from './types';

/**
 * The deterministic template `atp-analysis-template/1` (step ATP-8 A8): the same output shape
 * as the model, built from the same evidence by fixed sentences (score and severity, top
 * signals, BEC rules, URL/attachment/QR findings, authentication, campaign membership, incident
 * status and counts, campaign size and severity) and a fixed recommendation map. Every sentence
 * cites the evidence it is built from. No model, no randomness, no clock.
 */

export const ANALYSIS_TEMPLATE_VERSION = 'atp-analysis-template/1';

const of = (evidence: readonly EvidenceItem[], kind: EvidenceKind) =>
  evidence.filter((item) => item.kind === kind);

const ids = (items: readonly EvidenceItem[]) => items.slice(0, MAX_CITATIONS).map((i) => i.id);

const list = (items: readonly EvidenceItem[], max = 3) =>
  [...new Set(items.map((i) => i.code))].slice(0, max).join(', ');

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

const sentence = (text: string, items: readonly EvidenceItem[]): AnalysisSentence | null =>
  items.length === 0 ? null : { text, citations: ids(items) };

const byStrength = (items: readonly EvidenceItem[]) =>
  [...items].sort(
    (a, b) => SEVERITY_RANK[b.severity ?? 'info'] - SEVERITY_RANK[a.severity ?? 'info'],
  );

function messageSentences(evidence: readonly EvidenceItem[]) {
  const summary: Array<AnalysisSentence | null> = [];
  const assessment: Array<AnalysisSentence | null> = [];
  const score = of(evidence, 'risk_score')[0];
  const verdict = of(evidence, 'verdict')[0];
  const scoreText = typeof score?.value === 'number' ? String(score.value) : 'unknown';
  if (score && verdict) {
    summary.push(
      sentence(
        `The message has an ATP score of ${scoreText}` +
          `${score.severity ? ` (${score.severity} severity)` : ''} and the final verdict ${verdict.code}.`,
        [score, verdict],
      ),
    );
  } else if (verdict) {
    summary.push(sentence(`The final verdict of the message is ${verdict.code}.`, [verdict]));
  } else if (score) {
    summary.push(sentence(`The message has an ATP score of ${scoreText}.`, [score]));
  }
  const signals = byStrength(of(evidence, 'risk_signal').filter((s) => s.severity !== 'info'));
  if (signals.length > 0)
    summary.push(sentence(`The strongest risk signals are ${list(signals)}.`, signals.slice(0, 3)));
  const bec = of(evidence, 'bec_rule');
  if (bec.length > 0) summary.push(sentence(`BEC rules fired: ${list(bec, 4)}.`, bec));
  const urls = of(evidence, 'url_finding');
  if (urls.length > 0)
    assessment.push(
      sentence(
        `URL analysis reported ${plural(urls.length, 'finding', 'findings')}: ${list(urls)}.`,
        urls,
      ),
    );
  const ti = of(evidence, 'ti_match');
  if (ti.length > 0) assessment.push(sentence(`Threat intelligence matched: ${list(ti)}.`, ti));
  const attachments = of(evidence, 'attachment_finding');
  if (attachments.length > 0)
    assessment.push(
      sentence(
        `Attachment analysis reported ${plural(attachments.length, 'finding', 'findings')}: ${list(attachments)}.`,
        attachments,
      ),
    );
  const qr = of(evidence, 'qr_finding');
  if (qr.length > 0) assessment.push(sentence(`QR codes were decoded: ${list(qr)}.`, qr));
  const failedAuth = of(evidence, 'auth_result').filter((a) => a.severity !== 'info');
  if (failedAuth.length > 0)
    assessment.push(
      sentence(`Sender authentication did not pass: ${list(failedAuth, 4)}.`, failedAuth),
    );
  const campaign = of(evidence, 'campaign_membership');
  if (campaign.length > 0)
    assessment.push(sentence('The message belongs to a correlated threat campaign.', campaign));
  return { summary, assessment, anchor: [score, verdict].filter((i): i is EvidenceItem => !!i) };
}

function incidentSentences(evidence: readonly EvidenceItem[]) {
  const state = of(evidence, 'incident_state');
  const find = (prefix: string) => state.find((s) => s.code.startsWith(prefix));
  const severity = find('severity:');
  const status = find('status:');
  const category = find('category:');
  const head = [category, status, severity].filter((i): i is EvidenceItem => !!i);
  const summary: Array<AnalysisSentence | null> = [];
  const assessment: Array<AnalysisSentence | null> = [];
  if (head.length > 0)
    summary.push(
      sentence(
        `The incident (${category?.code.slice(9) ?? 'unknown category'}) is ` +
          `${status?.code.slice(7) ?? 'in an unknown state'} with ${severity?.code.slice(9) ?? 'unknown'} severity.`,
        head,
      ),
    );
  const messages = of(evidence, 'incident_message');
  if (messages.length > 0)
    summary.push(
      sentence(
        `It links ${plural(messages.length, 'message', 'messages')}, with verdicts ${list(messages)}.`,
        messages,
      ),
    );
  const findings = byStrength(of(evidence, 'risk_signal'));
  if (findings.length > 0)
    assessment.push(
      sentence(`The most frequent findings are ${list(findings)}.`, findings.slice(0, 3)),
    );
  const timeline = of(evidence, 'timeline_event');
  if (timeline.length > 0)
    assessment.push(sentence(`Timeline events: ${list(timeline, 4)}.`, timeline));
  return { summary, assessment, anchor: head };
}

function campaignSentences(evidence: readonly EvidenceItem[]) {
  const state = of(evidence, 'campaign_state');
  const find = (code: string) =>
    state.find((s) => s.code === code || s.code.startsWith(`${code}:`));
  const severity = find('severity');
  const status = find('status');
  const members = find('members');
  const threats = find('threat_members');
  const malicious = find('malicious_members');
  const recipients = find('recipients');
  const head = [status, severity, members].filter((i): i is EvidenceItem => !!i);
  const summary: Array<AnalysisSentence | null> = [];
  const assessment: Array<AnalysisSentence | null> = [];
  if (head.length > 0)
    summary.push(
      sentence(
        `The campaign is ${status?.code.slice(7) ?? 'in an unknown state'} with ` +
          `${severity?.code.slice(9) ?? 'unknown'} severity and ${plural(members?.count ?? 0, 'member', 'members')}.`,
        head,
      ),
    );
  const size = [threats, malicious, recipients].filter((i): i is EvidenceItem => !!i);
  if (size.length > 0)
    summary.push(
      sentence(
        `${plural(threats?.count ?? 0, 'member is', 'members are')} threats, ` +
          `${String(malicious?.count ?? 0)} malicious, reaching ${plural(recipients?.count ?? 0, 'recipient', 'recipients')}.`,
        size,
      ),
    );
  const flagged = of(evidence, 'campaign_indicator').filter((i) => i.severity !== 'info');
  if (flagged.length > 0)
    assessment.push(sentence(`Flagged indicators: ${list(flagged)}.`, flagged));
  const listed = of(evidence, 'campaign_member');
  if (listed.length > 0)
    assessment.push(sentence(`Listed members have the verdicts ${list(listed)}.`, listed));
  const incident = of(evidence, 'incident_state');
  if (incident.length > 0)
    assessment.push(
      sentence(`A threat incident exists (${incident[0]!.code.slice(9)}).`, incident),
    );
  return { summary, assessment, anchor: head };
}

const RECOMMENDATION_TEXT: Readonly<Record<RecommendationAction, string>> = {
  review_evidence: 'Review the cited evidence before deciding on an action.',
  keep_quarantined: 'Keep the message quarantined until the evidence has been reviewed.',
  release_message: 'Consider releasing the message after review.',
  rescan_message: 'Consider rescanning the message.',
  add_threat_indicator: 'Consider adding the flagged indicators as threat indicators.',
  block_sender: 'Consider blocking the sender.',
  report_false_positive: 'Consider reporting a false positive.',
  notify_recipients: 'Consider notifying the recipients.',
  reset_account_credentials: 'Consider resetting the affected account credentials.',
  review_campaign_members: 'Review the other members of the campaign.',
  escalate_incident: 'Consider escalating the incident.',
  resolve_incident: 'Consider resolving the incident after review.',
  no_action: 'No action appears necessary based on the evidence.',
};

function recommendations(
  evidence: readonly EvidenceItem[],
  context: AnalysisContext,
  anchor: readonly EvidenceItem[],
): AnalysisRecommendation[] {
  const cite = anchor.length > 0 ? anchor : evidence.slice(0, 1);
  if (cite.length === 0) return [];
  const out: Array<[RecommendationAction, readonly EvidenceItem[]]> = [];
  const dangerous = isDangerous(context);
  const medium = context.severity === 'medium';
  switch (context.targetType) {
    case 'message': {
      if (dangerous && context.held) out.push(['keep_quarantined', cite]);
      if (dangerous || medium) out.push(['review_evidence', cite]);
      const bec = of(evidence, 'bec_rule');
      if (dangerous && bec.length > 0) out.push(['block_sender', bec]);
      const ti = of(evidence, 'ti_match');
      if (dangerous && ti.length > 0) out.push(['add_threat_indicator', ti]);
      if (context.campaignRelated)
        out.push(['review_campaign_members', of(evidence, 'campaign_membership')]);
      if (!dangerous && !medium) out.push(['no_action', cite]);
      break;
    }
    case 'incident':
      if (context.incidentOpen && dangerous) out.push(['escalate_incident', cite]);
      if (context.incidentOpen) out.push(['review_evidence', cite]);
      else out.push(['no_action', cite]);
      break;
    case 'campaign': {
      out.push(['review_campaign_members', cite]);
      const flagged = of(evidence, 'campaign_indicator').filter((i) => i.severity !== 'info');
      if (dangerous && flagged.length > 0) out.push(['add_threat_indicator', flagged]);
      const incident = of(evidence, 'incident_state');
      if (dangerous && context.incidentOpen && incident.length > 0)
        out.push(['escalate_incident', incident]);
      break;
    }
  }
  return out
    .filter(([, items]) => items.length > 0)
    .slice(0, 5)
    .map(([action, items]) => ({
      action,
      text: RECOMMENDATION_TEXT[action],
      citations: ids(items),
    }));
}

/** The template output of a target (A8): same shape as the model's, every sentence cited. */
export function buildTemplateAnalysis(
  evidence: readonly EvidenceItem[],
  context: AnalysisContext,
): AnalysisOutput {
  const parts =
    context.targetType === 'message'
      ? messageSentences(evidence)
      : context.targetType === 'incident'
        ? incidentSentences(evidence)
        : campaignSentences(evidence);
  const present = <T>(value: T | null): value is T => value !== null;
  return {
    summary: parts.summary.filter(present).slice(0, 5),
    assessment: parts.assessment.filter(present).slice(0, 5),
    recommendations: recommendations(evidence, context, parts.anchor),
  };
}
