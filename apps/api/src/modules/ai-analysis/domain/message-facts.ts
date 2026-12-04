import { Injectable } from '@nestjs/common';
import type {
  AnalysisFactsSource,
  AtpSeverityLevel,
  Confidence,
  MessageFacts,
} from '@email-gateway/assistant';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import type { MessageDetail } from '../../messages/dto/message-data.schemas';
import type { ScanRoundView } from '../../messages/dto/message-scans.schemas';
import { MessageDataService } from '../../messages/services/message-data.service';
import { MessageScansReadService } from '../../messages/services/message-scans-read.service';

/** Who asks: the existing read services check permissions and tenancy with it. */
export interface AnalysisCaller {
  principal: Principal;
  scope: TenantScope;
}

const SEVERITIES: ReadonlySet<string> = new Set(['low', 'medium', 'high', 'critical']);
const CONFIDENCES: ReadonlySet<string> = new Set(['low', 'medium', 'high']);
const HELD_ACTIONS: ReadonlySet<string> = new Set(['quarantine', 'require_approval']);
const HELD_STATUSES: ReadonlySet<string> = new Set(['quarantined', 'pending_approval', 'held']);

export const severityOrNull = (value: string | null | undefined): AtpSeverityLevel | null =>
  value != null && SEVERITIES.has(value) ? (value as AtpSeverityLevel) : null;
const confidenceOrNull = (value: string | null | undefined): Confidence | null =>
  value != null && CONFIDENCES.has(value) ? (value as Confidence) : null;

/** `Name <address>` or a bare address → its parts (the address column holds the address). */
export function splitFrom(value: string | null): { name: string | null; address: string | null } {
  if (value === null) return { name: null, address: null };
  const match = /^\s*"?([^"<]*?)"?\s*<([^<>\s]+)>\s*$/.exec(value);
  if (match) return { name: match[1]!.trim() || null, address: match[2]! };
  return { name: null, address: value.trim() || null };
}

export const domainOf = (address: string | null): string | null => {
  if (address === null) return null;
  const at = address.lastIndexOf('@');
  return at >= 0 && at < address.length - 1 ? address.slice(at + 1).toLowerCase() : null;
};

/**
 * The message facts (step ATP-8 A5) from the message detail and its newest scan round, mapped
 * field by field: codes, verdicts, scores, levels and counts; the From address and domains,
 * the URL registrable domains and the attachment display names as metadata (sent only with
 * `message_metadata`). Never the subject (withheld since step 7.2 behind the audited reveal),
 * a URL itself, path or query, a body, a recipient or a public id other than the link.
 */
export function messageFactsFromViews(
  detail: MessageDetail,
  round: ScanRoundView | null,
): MessageFacts {
  const engine = (name: string) => round?.engines.find((e) => e.engine === name) ?? null;
  const risk =
    round && round.risk.length > 0
      ? round.risk.reduce((a, b) => (b.revision > a.revision ? b : a))
      : null;
  const urlEngine = engine('url');
  const becEngine = engine('bec');
  const attachmentEngine = engine('attachment');
  const from = splitFrom(detail.headerFrom ?? detail.envelopeFrom);
  const urls = urlEngine?.urls ?? [];
  return {
    targetType: 'message',
    links: {
      message: { type: 'message', id: detail.id },
      scans: { type: 'message_scans', id: detail.id },
    },
    direction: detail.direction,
    status: detail.status,
    finalVerdict: detail.finalVerdict,
    finalAction: detail.finalAction,
    atp: detail.atp
      ? {
          score: detail.atp.score,
          severity: severityOrNull(detail.atp.severity),
          confidence: confidenceOrNull(risk?.atp.confidence ?? null),
        }
      : null,
    risk: risk
      ? {
          level: risk.level,
          verdict: risk.verdict,
          recommendedAction: risk.recommendedAction,
          hardBlocks: risk.hardBlocks.map((b) => b.id),
          signals: risk.contributions.map((c) => ({
            signal: c.signal,
            group: c.group,
            applied: c.applied,
            confidence: confidenceOrNull(c.confidence ?? null),
            codes: [],
          })),
        }
      : null,
    auth: round?.auth
      ? {
          spf: round.auth.spf,
          dkim: round.auth.dkim,
          dmarc: round.auth.dmarc,
          dmarcPolicy: round.auth.dmarcPolicy,
          arc: round.auth.arc,
        }
      : null,
    bec: becEngine?.bec
      ? {
          verdict: becEngine.bec.verdict,
          score: becEngine.bec.score,
          rules: becEngine.bec.rules.map((r) => ({
            code: r.code,
            category: r.category,
            severity: r.severity,
            suppressed: r.suppressed !== null,
          })),
        }
      : null,
    urls: urls.map((u) => ({
      verdict: u.verdict,
      reasonCodes: [...u.reasonCodes],
      domain: u.registrableDomain,
      listedCategories: u.reputation.flatMap((r) =>
        r.status === 'listed' && r.category !== null ? [r.category] : [],
      ),
      lookalikeRules: u.lookalike.map((l) => l.rule.toLowerCase()),
    })),
    attachments: (attachmentEngine?.attachments ?? []).map((a) => ({
      verdict: a.verdict,
      reasonCodes: [...a.reasonCodes],
      typeFamily: a.typeFamily,
      typeMismatch: a.typeMismatch,
      fileName: a.filename,
    })),
    qr: (urlEngine?.qr?.findings ?? []).map((q) => ({
      status: q.status,
      payloadKind: q.payloadKind,
    })),
    policyActions: round?.policy ? [round.policy.finalAction] : [],
    counts: {
      recipients: detail.recipientCount,
      attachments: detail.attachmentCount,
      urls: urls.length,
    },
    held:
      (detail.finalAction !== null && HELD_ACTIONS.has(detail.finalAction)) ||
      HELD_STATUSES.has(detail.status),
    metadata: {
      subject: null,
      fromDisplayName: from.name,
      fromAddress: from.address,
      fromDomain: domainOf(from.address),
    },
  };
}

/**
 * Message facts source (A14): `MessageDataService.detail` and the newest round of
 * `MessageScansReadService.list` with the caller's scope (another organization's message is
 * their `404 message_not_found`).
 */
@Injectable()
export class MessageFactsSource implements AnalysisFactsSource<MessageFacts, AnalysisCaller> {
  readonly targetType = 'message' as const;

  constructor(
    private readonly messages: MessageDataService,
    private readonly scans: MessageScansReadService,
  ) {}

  async collect(caller: AnalysisCaller, messageId: string): Promise<MessageFacts> {
    const detail = await this.messages.detail(caller.scope, messageId);
    const page = await this.scans.list(caller.principal, caller.scope, messageId, { limit: 1 });
    return messageFactsFromViews(detail, page.data[0] ?? null);
  }
}
