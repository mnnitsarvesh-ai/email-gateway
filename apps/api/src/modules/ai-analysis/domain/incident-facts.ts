import { Injectable } from '@nestjs/common';
import type { AnalysisFactsSource, IncidentFacts } from '@email-gateway/assistant';
import {
  type IncidentDetailView,
  type IncidentMessageView,
  MessagesQuerySchema,
  type TimelineEntryView,
  TimelineQuerySchema,
} from '../../incidents/dto/incidents.schemas';
import { IncidentsService } from '../../incidents/services/incidents.service';
import { aiAnalysisTargetNotSupported } from '../ai-analysis.errors';
import { type AnalysisCaller, severityOrNull } from './message-facts';

/** The only incident category analysed in this step (ATO incidents: ATP-8F). */
export const ANALYSED_INCIDENT_CATEGORY = 'email_threat';
/** Pages read per incident (newest messages, oldest timeline entries first). */
const PAGE = '100';

/**
 * The incident facts (step ATP-8 A5) mapped field by field: category, status, severity, title
 * and reason codes, evidence counts, resolution code, the linked messages' verdicts, risk levels
 * and finding codes, and the timeline entry types with status/severity transitions. Never a note
 * (timeline notes, resolution notes), an actor, an assignee or the subject display.
 */
export function incidentFactsFromViews(
  detail: IncidentDetailView,
  messages: readonly IncidentMessageView[],
  timeline: readonly TimelineEntryView[],
): IncidentFacts {
  return {
    targetType: 'incident',
    link: { type: 'incident', id: detail.id },
    category: detail.category,
    status: detail.status,
    severity: severityOrNull(detail.severity) ?? 'low',
    titleCode: detail.titleCode,
    reasonCodes: [...detail.reasonCodes],
    evidenceCount: detail.evidenceCount,
    evidence: { ...detail.evidence },
    resolutionCode: detail.resolutionCode,
    messages: messages.map((m) => ({
      link: m.id === null ? null : { type: 'message', id: m.id },
      verdict: m.finalVerdict,
      action: m.finalAction,
      riskLevel: m.riskLevel,
      findingCodes: [...m.findingCodes],
    })),
    timeline: timeline.map((t) => ({
      type: t.type,
      fromStatus: t.fromStatus,
      toStatus: t.toStatus,
      fromSeverity: t.fromSeverity,
      toSeverity: t.toSeverity,
    })),
  };
}

/**
 * Incident facts source (A14): `IncidentsService.get/messages/timeline` with the caller's
 * principal (the readable-category check and `404 incident_not_found` stay theirs); a category
 * other than `email_threat` is `422 ai_analysis_target_not_supported`.
 */
@Injectable()
export class IncidentFactsSource implements AnalysisFactsSource<IncidentFacts, AnalysisCaller> {
  readonly targetType = 'incident' as const;

  constructor(private readonly incidents: IncidentsService) {}

  async collect(caller: AnalysisCaller, incidentId: string): Promise<IncidentFacts> {
    const { principal, scope } = caller;
    const detail = await this.incidents.get(principal, scope, incidentId);
    if (detail.category !== ANALYSED_INCIDENT_CATEGORY) throw aiAnalysisTargetNotSupported();
    const [messages, timeline] = await Promise.all([
      this.incidents.messages(
        principal,
        scope,
        incidentId,
        MessagesQuerySchema.parse({ limit: PAGE }),
      ),
      this.incidents.timeline(
        principal,
        scope,
        incidentId,
        TimelineQuerySchema.parse({ limit: PAGE }),
      ),
    ]);
    return incidentFactsFromViews(detail, messages.data, timeline.data);
  }
}
