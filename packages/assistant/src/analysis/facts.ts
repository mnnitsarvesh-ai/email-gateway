import type { AtpSeverityLevel, Confidence, EvidenceLink } from './types';

/**
 * Package-level fact shapes of the analysis targets (step ATP-8 A5). The api collectors fill
 * them field by field from the existing read services; codes and enums are plain strings here
 * and are checked against `CODE_PATTERN` by the input builder (anything else is dropped).
 * Metadata strings (attacker-controlled) are kept apart in `metadata` and only reach the model
 * when the grant contains `message_metadata`, wrapped as `untrusted_text`.
 *
 * Nothing here carries a body, attachment content, document text, URL path or query, header
 * value other than the listed ones, recipient address, note text, analyst id or public id of a
 * record other than the server-side `link` (never serialized into the model input).
 */

export interface RiskSignalFact {
  signal: string;
  group: string;
  /** Points applied after group rules (0 = matched but capped). */
  applied: number;
  confidence: Confidence | null;
  codes: readonly string[];
}

export interface UrlFact {
  verdict: string;
  reasonCodes: readonly string[];
  /** Registrable domain (metadata; never path or query). */
  domain: string | null;
  /** Threat-intelligence categories of listed reputation answers. */
  listedCategories: readonly string[];
  lookalikeRules: readonly string[];
}

export interface AttachmentFact {
  verdict: string;
  reasonCodes: readonly string[];
  typeFamily: string | null;
  typeMismatch: boolean;
  /** Sanitized display file name (metadata). */
  fileName: string | null;
}

export interface QrFact {
  status: string;
  payloadKind: string | null;
}

export interface BecRuleFact {
  code: string;
  category: string;
  severity: string;
  suppressed: boolean;
}

export interface AuthFact {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
  dmarcPolicy: string | null;
  arc: string | null;
}

/** Attacker-controlled metadata of a message (A5; sent only with `message_metadata`). */
export interface MessageMetadataFact {
  subject?: string | null;
  fromDisplayName?: string | null;
  fromAddress?: string | null;
  fromDomain?: string | null;
}

export interface MessageFacts {
  targetType: 'message';
  /** Links of the evidence (server-side only). */
  links: { message: EvidenceLink; scans: EvidenceLink };
  direction: string | null;
  status: string | null;
  finalVerdict: string | null;
  finalAction: string | null;
  atp: { score: number; severity: AtpSeverityLevel | null; confidence: Confidence | null } | null;
  risk: {
    level: string;
    verdict: string;
    recommendedAction: string;
    hardBlocks: readonly string[];
    signals: readonly RiskSignalFact[];
  } | null;
  auth: AuthFact | null;
  bec: { verdict: string; score: number; rules: readonly BecRuleFact[] } | null;
  urls: readonly UrlFact[];
  attachments: readonly AttachmentFact[];
  qr: readonly QrFact[];
  policyActions: readonly string[];
  counts: { recipients: number; attachments: number; urls: number };
  /** Held for review (quarantine / approval), from the final action or status. */
  held: boolean;
  metadata: MessageMetadataFact;
}

export interface IncidentMessageFact {
  link: EvidenceLink | null;
  verdict: string | null;
  action: string | null;
  riskLevel: string | null;
  findingCodes: readonly string[];
}

export interface IncidentTimelineFact {
  type: string;
  fromStatus: string | null;
  toStatus: string | null;
  fromSeverity: string | null;
  toSeverity: string | null;
}

export interface IncidentFacts {
  targetType: 'incident';
  link: EvidenceLink;
  category: string;
  status: string;
  severity: AtpSeverityLevel;
  titleCode: string | null;
  reasonCodes: readonly string[];
  evidenceCount: number;
  evidence: Readonly<Record<string, number>>;
  resolutionCode: string | null;
  messages: readonly IncidentMessageFact[];
  timeline: readonly IncidentTimelineFact[];
}

export interface CampaignIndicatorFact {
  kind: string;
  verdict: string | null;
  messageCount: number;
  /** A domain display value (metadata; URLs and hashes are never sent). */
  domain: string | null;
}

export interface CampaignMemberFact {
  link: EvidenceLink | null;
  isThreat: boolean;
  atpSeverity: AtpSeverityLevel | null;
  matchedKind: string;
  finalVerdict: string | null;
}

export interface CampaignFacts {
  targetType: 'campaign';
  link: EvidenceLink;
  status: string;
  severity: AtpSeverityLevel;
  seedKind: string;
  memberCount: number;
  threatMemberCount: number;
  maliciousMemberCount: number;
  recipientTotal: number;
  indicatorCount: number;
  indicatorCounts: Readonly<Record<string, number>>;
  topDomains: readonly { kind: string; domain: string; messageCount: number }[];
  indicators: readonly CampaignIndicatorFact[];
  events: readonly { type: string }[];
  /** Null when the caller does not hold `message:read` (counts only). */
  members: readonly CampaignMemberFact[] | null;
  incident: { link: EvidenceLink | null; status: string } | null;
}

export type AnalysisFacts = MessageFacts | IncidentFacts | CampaignFacts;
