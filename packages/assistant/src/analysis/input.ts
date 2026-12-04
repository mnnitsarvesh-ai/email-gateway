import { createHash } from 'node:crypto';
import type { AnalysisFacts, CampaignFacts, IncidentFacts, MessageFacts } from './facts';
import { sanitizeUntrusted } from './text';
import {
  type AnalysisContext,
  type AnalysisTargetType,
  type AtpSeverityLevel,
  CODE_PATTERN,
  type Confidence,
  type DataCategory,
  type EvidenceItem,
  type EvidenceKind,
  type EvidenceLink,
  type EvidenceSeverity,
  SEVERITY_RANK,
} from './types';
import type { UntrustedText } from '../results/types';

/**
 * The input builder (step ATP-8 A5, A6): typed facts → evidence items `E1…En` and the model
 * input `atp-analysis-input/1`. Every item is constructed field by field; a code that does not
 * match `CODE_PATTERN` is dropped; metadata strings (subject ≤ 200, From display name and
 * address, From/URL/attachment/campaign-indicator domains, attachment file names ≤ 120) are
 * added only when `message_metadata` is granted, sanitized and wrapped as `{ untrusted_text }`.
 * Links stay server-side: the model sees evidence ids, kinds, codes and scalars only.
 */

export const ANALYSIS_INPUT_VERSION = 'atp-analysis-input/1';
export const SUBJECT_MAX = 200;
export const FILE_NAME_MAX = 120;
/** Display names, addresses and domains (RFC limits; truncated beyond). */
export const METADATA_MAX = 254;
/** Reason codes taken from one URL or attachment. */
const CODES_PER_ITEM = 3;
/** Individually listed incident messages and campaign members. */
const LISTED_MEMBERS = 20;

export interface ModelEvidence {
  id: string;
  kind: EvidenceKind;
  code: string;
  severity?: EvidenceSeverity;
  confidence?: Confidence;
  count?: number;
  value?: number | string | UntrustedText;
}

export interface AnalysisModelInput {
  version: typeof ANALYSIS_INPUT_VERSION;
  target: { type: AnalysisTargetType };
  facts: Record<string, string | number | boolean | null>;
  evidence: ModelEvidence[];
}

export interface BuiltAnalysisInput {
  evidence: EvidenceItem[];
  modelInput: AnalysisModelInput;
  serialized: string;
  inputSha256: string;
  context: AnalysisContext;
  /** Candidates dropped because their code failed `CODE_PATTERN`. */
  droppedCodes: number;
}

export interface BuildOptions {
  categories: readonly DataCategory[];
  maxEvidence: number;
}

interface Candidate {
  kind: EvidenceKind;
  code: string;
  severity?: EvidenceSeverity;
  confidence?: Confidence;
  count?: number;
  value?: number | string | UntrustedText;
  link: EvidenceLink | null;
}

const KIND_LABELS: Readonly<Record<EvidenceKind, string>> = {
  risk_score: 'Risk score',
  risk_signal: 'Risk signal',
  verdict: 'Verdict',
  bec_rule: 'BEC rule',
  url_finding: 'URL finding',
  attachment_finding: 'Attachment finding',
  qr_finding: 'QR code finding',
  auth_result: 'Authentication result',
  ti_match: 'Threat intelligence match',
  policy_action: 'Policy action',
  campaign_membership: 'Campaign membership',
  incident_state: 'Incident',
  incident_message: 'Incident message',
  campaign_state: 'Campaign',
  campaign_member: 'Campaign member',
  campaign_indicator: 'Campaign indicator',
  timeline_event: 'Timeline event',
  metadata: 'Message metadata (untrusted)',
};

/** The fixed label of an evidence item (view only). */
export function evidenceLabel(kind: EvidenceKind, code: string): string {
  return `${KIND_LABELS[kind]}: ${code}`;
}

const lower = (value: string | null | undefined): string | null =>
  value === null || value === undefined ? null : value.toLowerCase();

/** A code-safe token or null (`CODE_PATTERN`). */
export function safeCode(value: string | null | undefined): string | null {
  const code = lower(value);
  return code !== null && CODE_PATTERN.test(code) ? code : null;
}

function severityOfVerdict(verdict: string | null): EvidenceSeverity {
  switch (verdict) {
    case 'malicious':
    case 'malware':
    case 'phishing':
    case 'bec':
      return 'high';
    case 'suspicious':
    case 'spam':
    case 'dlp_violation':
      return 'medium';
    case 'bulk':
      return 'low';
    default:
      return 'info';
  }
}

function severityOfLevel(level: string | null): EvidenceSeverity {
  switch (level) {
    case 'critical':
      return 'critical';
    case 'high':
      return 'high';
    case 'medium':
      return 'medium';
    case 'low':
      return 'low';
    default:
      return 'info';
  }
}

function severityOfPoints(applied: number): EvidenceSeverity {
  if (applied >= 300) return 'high';
  if (applied >= 100) return 'medium';
  if (applied > 0) return 'low';
  return 'info';
}

function authSeverity(result: string): EvidenceSeverity {
  if (result === 'fail' || result === 'permerror') return 'medium';
  if (result === 'softfail' || result === 'temperror' || result === 'none') return 'low';
  return 'info';
}

class Collector {
  readonly items: Candidate[] = [];
  dropped = 0;

  constructor(private readonly metadata: boolean) {}

  add(candidate: Omit<Candidate, 'code'> & { code: string | null }): void {
    if (candidate.code === null || !CODE_PATTERN.test(candidate.code)) {
      this.dropped += 1;
      return;
    }
    this.items.push({ ...candidate, code: candidate.code });
  }

  /** An untrusted metadata value (only with `message_metadata`). */
  untrusted(value: string | null | undefined, max: number): UntrustedText | undefined {
    if (!this.metadata || value === null || value === undefined) return undefined;
    const text = sanitizeUntrusted(value, max);
    return text.length > 0 ? { untrusted_text: text } : undefined;
  }

  /** Adds a metadata evidence item when allowed and non-empty. */
  meta(code: string, value: string | null | undefined, max: number, link: EvidenceLink | null) {
    const wrapped = this.untrusted(value, max);
    if (wrapped)
      this.items.push({ kind: 'metadata', code, severity: 'info', value: wrapped, link });
  }
}

/** Groups codes and counts them (stable first-seen order). */
function counted(codes: Iterable<string>): Array<[string, number]> {
  const map = new Map<string, number>();
  for (const code of codes) map.set(code, (map.get(code) ?? 0) + 1);
  return [...map.entries()];
}

function messageCandidates(
  facts: MessageFacts,
  c: Collector,
): Record<string, string | number | boolean | null> {
  const { message, scans } = facts.links;
  const risk = { ...scans, anchor: 'risk' };
  if (facts.atp) {
    c.add({
      kind: 'risk_score',
      code: 'atp_score',
      value: facts.atp.score,
      ...(facts.atp.severity ? { severity: facts.atp.severity } : {}),
      ...(facts.atp.confidence ? { confidence: facts.atp.confidence } : {}),
      link: { ...message, anchor: 'risk' },
    });
  }
  // Always present (the template's anchor sentence); `pending` before a final verdict.
  c.add({
    kind: 'verdict',
    code: facts.finalVerdict === null ? 'pending' : safeCode(facts.finalVerdict),
    severity: severityOfVerdict(lower(facts.finalVerdict)),
    link: { ...message, anchor: 'overview' },
  });
  if (facts.risk) {
    for (const block of facts.risk.hardBlocks)
      c.add({
        kind: 'risk_signal',
        code: safeCode(`hard_block:${block}`),
        severity: 'critical',
        link: risk,
      });
    for (const signal of facts.risk.signals) {
      c.add({
        kind: 'risk_signal',
        code: safeCode(signal.signal),
        severity: severityOfPoints(signal.applied),
        ...(signal.confidence ? { confidence: signal.confidence } : {}),
        value: signal.applied,
        link: risk,
      });
    }
  }
  if (facts.bec) {
    for (const rule of facts.bec.rules) {
      if (rule.suppressed) continue;
      c.add({
        kind: 'bec_rule',
        code: safeCode(rule.code),
        severity: severityOfLevel(lower(rule.severity)),
        link: { ...scans, anchor: 'bec' },
      });
    }
  }
  const urlLink = { ...scans, anchor: 'urls' };
  for (const url of facts.urls) {
    if (url.verdict === 'clean') continue;
    const value = c.untrusted(url.domain, METADATA_MAX);
    const severity = severityOfVerdict(lower(url.verdict));
    const codes = url.reasonCodes
      .filter((code) => code !== 'clean.no_findings')
      .slice(0, CODES_PER_ITEM);
    for (const code of codes.length > 0 ? codes : [url.verdict])
      c.add({
        kind: 'url_finding',
        code: safeCode(code),
        severity,
        ...(value ? { value } : {}),
        link: urlLink,
      });
    for (const rule of url.lookalikeRules)
      c.add({
        kind: 'url_finding',
        code: safeCode(`lookalike:${rule}`),
        severity: 'medium',
        ...(value ? { value } : {}),
        link: urlLink,
      });
    for (const category of url.listedCategories)
      c.add({
        kind: 'ti_match',
        code: safeCode(`ti:${category}`),
        severity: 'high',
        ...(value ? { value } : {}),
        link: urlLink,
      });
  }
  const attachmentLink = { ...scans, anchor: 'attachments' };
  for (const attachment of facts.attachments) {
    if (attachment.verdict === 'clean' && !attachment.typeMismatch) continue;
    const value = c.untrusted(attachment.fileName, FILE_NAME_MAX);
    const severity = severityOfVerdict(lower(attachment.verdict));
    const codes = attachment.reasonCodes
      .filter((code) => code !== 'clean.no_findings')
      .slice(0, CODES_PER_ITEM);
    for (const code of codes.length > 0 ? codes : [attachment.verdict])
      c.add({
        kind: 'attachment_finding',
        code: safeCode(code),
        severity,
        ...(value ? { value } : {}),
        link: attachmentLink,
      });
    if (attachment.typeMismatch)
      c.add({
        kind: 'attachment_finding',
        code: 'type_mismatch',
        severity: 'medium',
        ...(value ? { value } : {}),
        link: attachmentLink,
      });
  }
  const qrCodes = facts.qr
    .filter((qr) => qr.status === 'decoded' && qr.payloadKind)
    .map((qr) => `qr:${qr.payloadKind!}`);
  for (const [code, count] of counted(qrCodes))
    c.add({
      kind: 'qr_finding',
      code: safeCode(code),
      severity: code === 'qr:url' ? 'medium' : 'low',
      count,
      link: { ...scans, anchor: 'qr' },
    });
  if (facts.auth) {
    const authLink = { ...message, anchor: 'authentication' };
    for (const [name, result] of [
      ['spf', facts.auth.spf],
      ['dkim', facts.auth.dkim],
      ['dmarc', facts.auth.dmarc],
      ['arc', facts.auth.arc],
    ] as const) {
      if (result === null) continue;
      c.add({
        kind: 'auth_result',
        code: safeCode(`${name}:${result}`),
        severity: authSeverity(result),
        link: authLink,
      });
    }
    if (facts.auth.dmarcPolicy)
      c.add({
        kind: 'auth_result',
        code: safeCode(`dmarc_policy:${facts.auth.dmarcPolicy}`),
        severity: 'info',
        link: authLink,
      });
  }
  for (const action of facts.policyActions)
    c.add({
      kind: 'policy_action',
      code: safeCode(action),
      severity: 'info',
      link: { ...scans, anchor: 'policy' },
    });
  if (facts.risk?.signals.some((s) => s.signal === 'campaign_member'))
    c.add({ kind: 'campaign_membership', code: 'campaign_member', severity: 'medium', link: risk });
  const metaLink = { ...message, anchor: 'overview' };
  c.meta('subject', facts.metadata.subject, SUBJECT_MAX, metaLink);
  c.meta('from_display_name', facts.metadata.fromDisplayName, METADATA_MAX, metaLink);
  c.meta('from_address', facts.metadata.fromAddress, METADATA_MAX, metaLink);
  c.meta('from_domain', facts.metadata.fromDomain, METADATA_MAX, metaLink);
  return {
    direction: safeCode(facts.direction),
    status: safeCode(facts.status),
    final_verdict: safeCode(facts.finalVerdict),
    final_action: safeCode(facts.finalAction),
    atp_score: facts.atp?.score ?? null,
    atp_severity: facts.atp?.severity ?? null,
    risk_level: safeCode(facts.risk?.level),
    recommended_action: safeCode(facts.risk?.recommendedAction),
    bec_verdict: safeCode(facts.bec?.verdict),
    bec_score: facts.bec?.score ?? null,
    held: facts.held,
    recipients: facts.counts.recipients,
    attachments: facts.counts.attachments,
    urls: facts.counts.urls,
  };
}

function incidentCandidates(
  facts: IncidentFacts,
  c: Collector,
): Record<string, string | number | boolean | null> {
  const link = facts.link;
  c.add({
    kind: 'incident_state',
    code: safeCode(`severity:${facts.severity}`),
    severity: facts.severity,
    link,
  });
  c.add({
    kind: 'incident_state',
    code: safeCode(`status:${facts.status}`),
    severity: 'info',
    link,
  });
  c.add({
    kind: 'incident_state',
    code: safeCode(`category:${facts.category}`),
    severity: 'info',
    link,
  });
  if (facts.titleCode)
    c.add({
      kind: 'incident_state',
      code: safeCode(facts.titleCode),
      severity: facts.severity,
      link,
    });
  for (const reason of facts.reasonCodes)
    c.add({ kind: 'incident_state', code: safeCode(reason), severity: 'medium', link });
  if (facts.resolutionCode)
    c.add({
      kind: 'incident_state',
      code: safeCode(`resolution:${facts.resolutionCode}`),
      severity: 'info',
      link,
    });
  for (const [key, count] of Object.entries(facts.evidence))
    c.add({
      kind: 'incident_state',
      code: safeCode(`evidence:${key}`),
      count,
      severity: 'info',
      link,
    });
  for (const message of facts.messages.slice(0, LISTED_MEMBERS)) {
    c.add({
      kind: 'incident_message',
      code: safeCode(`verdict:${message.verdict ?? 'unknown'}`),
      severity: message.riskLevel
        ? severityOfLevel(lower(message.riskLevel))
        : severityOfVerdict(lower(message.verdict)),
      link: message.link,
    });
  }
  for (const [code, count] of counted(facts.messages.flatMap((m) => m.findingCodes)))
    c.add({ kind: 'risk_signal', code: safeCode(code), count, severity: 'medium', link });
  const timelineLink = { ...link, anchor: 'timeline' };
  for (const [code, count] of counted(facts.timeline.map((t) => t.type)))
    c.add({
      kind: 'timeline_event',
      code: safeCode(code),
      count,
      severity: 'info',
      link: timelineLink,
    });
  return {
    category: safeCode(facts.category),
    status: safeCode(facts.status),
    severity: facts.severity,
    evidence_count: facts.evidenceCount,
    messages: facts.messages.length,
    resolution: safeCode(facts.resolutionCode),
  };
}

function campaignCandidates(
  facts: CampaignFacts,
  c: Collector,
): Record<string, string | number | boolean | null> {
  const link = facts.link;
  c.add({
    kind: 'campaign_state',
    code: safeCode(`severity:${facts.severity}`),
    severity: facts.severity,
    link,
  });
  c.add({
    kind: 'campaign_state',
    code: safeCode(`status:${facts.status}`),
    severity: 'info',
    link,
  });
  c.add({
    kind: 'campaign_state',
    code: safeCode(`seed:${facts.seedKind}`),
    severity: 'info',
    link,
  });
  c.add({
    kind: 'campaign_state',
    code: 'members',
    count: facts.memberCount,
    severity: 'info',
    link,
  });
  if (facts.threatMemberCount > 0)
    c.add({
      kind: 'campaign_state',
      code: 'threat_members',
      count: facts.threatMemberCount,
      severity: 'medium',
      link,
    });
  if (facts.maliciousMemberCount > 0)
    c.add({
      kind: 'campaign_state',
      code: 'malicious_members',
      count: facts.maliciousMemberCount,
      severity: 'high',
      link,
    });
  c.add({
    kind: 'campaign_state',
    code: 'recipients',
    count: facts.recipientTotal,
    severity: 'info',
    link,
  });
  const indicatorLink = { ...link, anchor: 'indicators' };
  for (const [kind, count] of Object.entries(facts.indicatorCounts))
    if (count > 0)
      c.add({
        kind: 'campaign_indicator',
        code: safeCode(`indicators:${kind}`),
        count,
        severity: 'info',
        link: indicatorLink,
      });
  for (const indicator of facts.indicators) {
    if (indicator.verdict !== 'malicious' && indicator.verdict !== 'suspicious') continue;
    const value = c.untrusted(indicator.domain, METADATA_MAX);
    c.add({
      kind: 'campaign_indicator',
      code: safeCode(`${indicator.kind}:${indicator.verdict}`),
      count: indicator.messageCount,
      severity: severityOfVerdict(indicator.verdict),
      ...(value ? { value } : {}),
      link: indicatorLink,
    });
  }
  for (const domain of facts.topDomains) {
    const value = c.untrusted(domain.domain, METADATA_MAX);
    if (value)
      c.add({
        kind: 'campaign_indicator',
        code: safeCode(`top_${domain.kind}`),
        count: domain.messageCount,
        severity: 'info',
        value,
        link: indicatorLink,
      });
  }
  if (facts.members) {
    for (const member of facts.members.slice(0, LISTED_MEMBERS)) {
      c.add({
        kind: 'campaign_member',
        code: safeCode(`member:${member.finalVerdict ?? 'unknown'}`),
        severity: member.atpSeverity ?? (member.isThreat ? 'medium' : 'info'),
        link: member.link,
      });
    }
  }
  const timelineLink = { ...link, anchor: 'timeline' };
  for (const [code, count] of counted(facts.events.map((e) => e.type)))
    c.add({
      kind: 'timeline_event',
      code: safeCode(code),
      count,
      severity: 'info',
      link: timelineLink,
    });
  if (facts.incident)
    c.add({
      kind: 'incident_state',
      code: safeCode(`incident:${facts.incident.status}`),
      severity: 'info',
      link: facts.incident.link,
    });
  return {
    status: safeCode(facts.status),
    severity: facts.severity,
    seed_kind: safeCode(facts.seedKind),
    members: facts.memberCount,
    threat_members: facts.threatMemberCount,
    malicious_members: facts.maliciousMemberCount,
    recipients: facts.recipientTotal,
    indicators: facts.indicatorCount,
    members_listed: facts.members !== null,
  };
}

const CLOSED_INCIDENT_STATUSES: ReadonlySet<string> = new Set([
  'resolved',
  'closed',
  'false_positive',
]);

function contextOf(facts: AnalysisFacts): AnalysisContext {
  switch (facts.targetType) {
    case 'message':
      return {
        targetType: 'message',
        severity: facts.atp?.severity ?? null,
        verdict: lower(facts.finalVerdict),
        held: facts.held,
        incidentOpen: false,
        campaignRelated: facts.risk?.signals.some((s) => s.signal === 'campaign_member') ?? false,
      };
    case 'incident':
      return {
        targetType: 'incident',
        severity: facts.severity,
        verdict: null,
        held: false,
        incidentOpen: !CLOSED_INCIDENT_STATUSES.has(facts.status),
        campaignRelated: false,
      };
    case 'campaign':
      return {
        targetType: 'campaign',
        severity: facts.severity,
        verdict: facts.maliciousMemberCount > 0 ? 'malicious' : null,
        held: false,
        incidentOpen:
          facts.incident !== null && !CLOSED_INCIDENT_STATUSES.has(facts.incident.status),
        campaignRelated: true,
      };
  }
}

const sevRank = (severity: EvidenceSeverity | undefined): number =>
  SEVERITY_RANK[severity ?? 'info'];

/** Builds the evidence and the model input of one target (A5, A6). */
export function buildAnalysisInput(
  facts: AnalysisFacts,
  options: BuildOptions,
): BuiltAnalysisInput {
  if (!options.categories.includes('security_facts'))
    throw new Error('security_facts is mandatory in every analysis input');
  const collector = new Collector(options.categories.includes('message_metadata'));
  const summary =
    facts.targetType === 'message'
      ? messageCandidates(facts, collector)
      : facts.targetType === 'incident'
        ? incidentCandidates(facts, collector)
        : campaignCandidates(facts, collector);
  const ordered = collector.items
    .map((item, index) => ({ item, index }))
    .sort(
      (a, b) =>
        sevRank(b.item.severity) - sevRank(a.item.severity) ||
        (a.item.kind < b.item.kind ? -1 : a.item.kind > b.item.kind ? 1 : 0) ||
        (a.item.code < b.item.code ? -1 : a.item.code > b.item.code ? 1 : 0) ||
        a.index - b.index,
    )
    .slice(0, Math.max(0, options.maxEvidence))
    .map(({ item }) => item);
  const evidence: EvidenceItem[] = ordered.map((item, i) => ({
    id: `E${i + 1}`,
    kind: item.kind,
    code: item.code,
    ...(item.severity !== undefined && { severity: item.severity }),
    ...(item.confidence !== undefined && { confidence: item.confidence }),
    ...(item.count !== undefined && { count: item.count }),
    ...(item.value !== undefined && { value: item.value }),
    label: evidenceLabel(item.kind, item.code),
    link: item.link,
  }));
  const modelInput: AnalysisModelInput = {
    version: ANALYSIS_INPUT_VERSION,
    target: { type: facts.targetType },
    facts: summary,
    evidence: evidence.map((item) => ({
      id: item.id,
      kind: item.kind,
      code: item.code,
      ...(item.severity !== undefined && { severity: item.severity }),
      ...(item.confidence !== undefined && { confidence: item.confidence }),
      ...(item.count !== undefined && { count: item.count }),
      ...(item.value !== undefined && { value: item.value }),
    })),
  };
  const serialized = JSON.stringify(modelInput);
  return {
    evidence,
    modelInput,
    serialized,
    inputSha256: analysisSha256(serialized),
    context: contextOf(facts),
    droppedCodes: collector.dropped,
  };
}

export function analysisSha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** The ATP severity of an evidence severity (null for `info`). */
export function atpSeverityOf(severity: EvidenceSeverity | undefined): AtpSeverityLevel | null {
  return severity === undefined || severity === 'info' ? null : severity;
}
