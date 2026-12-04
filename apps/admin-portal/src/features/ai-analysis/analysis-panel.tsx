'use client';

import { FileTextIcon, SparklesIcon } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { ToneBadge } from '@/components/domain/tone-badge';
import { Button } from '@/components/ui/button';
import { callOperation } from '@/lib/api/call';
import { ApiError } from '@/lib/api/errors';
import { useApiQuery } from '@/lib/api/hooks';
import { useCan } from '@/lib/auth/me';
import { emitSessionEvent } from '@/lib/session/events';
import { Section } from '@/features/messages/controls';
import {
  ACTION_LABELS,
  type AnalysisEvidence,
  type AnalysisSentence,
  type AnalysisTargetType,
  type AnalysisView,
  analysisErrorText,
  evidenceHref,
  FALLBACK_REASON_TEXT,
  FEATURE_OF,
} from './model';

type Mode = 'auto' | 'template';

/** One analysis call by target type (the answer is never cached or put in a URL). */
function requestAnalysis(type: AnalysisTargetType, id: string, mode: Mode): Promise<AnalysisView> {
  const body = { mode };
  switch (type) {
    case 'message':
      return callOperation('AiAnalysisController_message_v1', { path: { messageId: id }, body });
    case 'incident':
      return callOperation('AiAnalysisController_incident_v1', { path: { incidentId: id }, body });
    case 'campaign':
      return callOperation('AiAnalysisController_campaign_v1', { path: { campaignId: id }, body });
  }
}

function errorText(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403 && error.code === 'mfa_required')
      emitSessionEvent({ type: 'mfa-required' });
    return (
      analysisErrorText(error.code, error.retryAfterSeconds) ?? `${error.message} (${error.code})`
    );
  }
  return 'The request failed. Try again.';
}

/**
 * The "AI analysis" panel (step ATP-8 A13) of Email Details, the incident page and the campaign
 * page: "Summarize" (the deterministic template; the page's read permission suffices) and
 * "Generate AI analysis" (shown with `ai_analysis:use` when the status says AI is available for
 * the feature). The result carries a persistent badge, the fixed advisory label, the fallback
 * reason, plain-text sentences (never HTML or Markdown) with citation chips that link to the
 * evidence, and recommendations marked as manual (nothing was executed).
 */
export function AnalysisPanel({
  targetType,
  targetId,
  headingLevel = 2,
}: {
  targetType: AnalysisTargetType;
  targetId: string;
  headingLevel?: 2 | 3;
}) {
  const canUse = useCan('AiAnalysisController_status_v1');
  const status = useApiQuery('AiAnalysisController_status_v1', {}, { enabled: canUse });
  const feature = FEATURE_OF[targetType];
  const featureStatus = status.data?.features.find((f) => f.feature === feature);
  const aiAvailable = canUse && featureStatus?.aiAvailable === true;
  const [view, setView] = useState<AnalysisView | null>(null);
  const [pending, setPending] = useState<Mode | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (mode: Mode) => {
    setPending(mode);
    setError(null);
    try {
      setView(await requestAnalysis(targetType, targetId, mode));
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setPending(null);
    }
  };

  const unavailable =
    canUse && featureStatus && !featureStatus.aiAvailable && featureStatus.reason
      ? FALLBACK_REASON_TEXT[featureStatus.reason]
      : null;

  return (
    <Section
      title="AI analysis"
      headingLevel={headingLevel}
      description="An advisory summary of the evidence. Verify it against the cited evidence; nothing is executed."
      actions={
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={pending !== null}
            onClick={() => void run('template')}
          >
            <FileTextIcon aria-hidden />
            {pending === 'template' ? 'Summarizing…' : 'Summarize'}
          </Button>
          {aiAvailable ? (
            <Button size="sm" disabled={pending !== null} onClick={() => void run('auto')}>
              <SparklesIcon aria-hidden />
              {pending === 'auto' ? 'Generating…' : 'Generate AI analysis'}
            </Button>
          ) : null}
        </div>
      }
    >
      {unavailable && !view ? (
        <p className="text-sm text-muted-foreground" data-testid="ai-analysis-unavailable">
          AI analysis is not available: {unavailable}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      ) : null}
      {view ? <AnalysisResult view={view} /> : null}
    </Section>
  );
}

/** One analysis answer (plain text only). */
export function AnalysisResult({ view }: { view: AnalysisView }) {
  const evidence = new Map(view.evidence.map((item) => [item.id, item]));
  const ai = view.generatedBy === 'ai';
  return (
    <div className="grid gap-4" data-testid="ai-analysis-result">
      <div className="flex flex-wrap items-center gap-2">
        <ToneBadge tone={ai ? 'info' : 'neutral'}>
          {ai ? 'AI-generated · advisory' : 'Template (no AI)'}
        </ToneBadge>
        {view.ai ? (
          <span className="text-xs text-muted-foreground">
            {view.ai.provider} · {view.ai.model} · {view.ai.promptVersion}
          </span>
        ) : null}
      </div>
      <p className="text-sm text-muted-foreground">{view.label}</p>
      {view.fallbackReason && view.fallbackReason !== 'template_requested' ? (
        <p className="text-sm" data-testid="ai-analysis-fallback">
          {FALLBACK_REASON_TEXT[view.fallbackReason] ?? view.fallbackReason}
        </p>
      ) : null}
      <SentenceList title="Summary" sentences={view.summary} evidence={evidence} />
      {view.assessment.length > 0 ? (
        <SentenceList title="Assessment" sentences={view.assessment} evidence={evidence} />
      ) : null}
      {view.recommendations.length > 0 ? (
        <div className="grid gap-2">
          <h4 className="text-sm font-semibold">Recommendations</h4>
          <ul className="grid gap-2">
            {view.recommendations.map((r, i) => (
              <li key={`${r.action}-${i}`} className="grid gap-1 rounded-md border p-3 text-sm">
                <span className="font-medium">{ACTION_LABELS[r.action] ?? r.action}</span>
                <span className="whitespace-pre-wrap break-words">{r.text}</span>
                <Citations ids={r.citations} evidence={evidence} />
                <span className="text-xs text-muted-foreground">
                  Manual action — nothing was executed.
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {view.ai && (view.ai.droppedSentences > 0 || view.ai.droppedRecommendations > 0) ? (
        <p className="text-xs text-muted-foreground">
          Validation removed {view.ai.droppedSentences} sentence(s) and{' '}
          {view.ai.droppedRecommendations} recommendation(s) that did not cite the evidence or
          contradicted it.
        </p>
      ) : null}
      <div className="grid gap-2">
        <h4 className="text-sm font-semibold">Evidence</h4>
        <ul className="grid gap-1 text-sm">
          {view.evidence.map((item) => (
            <li key={item.id} id={`evidence-${item.id}`} className="flex flex-wrap gap-2">
              <span className="font-mono text-xs">{item.id}</span>
              <EvidenceLabel item={item} />
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function SentenceList({
  title,
  sentences,
  evidence,
}: {
  title: string;
  sentences: readonly AnalysisSentence[];
  evidence: ReadonlyMap<string, AnalysisEvidence>;
}) {
  return (
    <div className="grid gap-2">
      <h4 className="text-sm font-semibold">{title}</h4>
      <ul className="grid gap-2 text-sm">
        {sentences.map((s, i) => (
          <li key={i} className="grid gap-1">
            <span className="whitespace-pre-wrap break-words">{s.text}</span>
            <Citations ids={s.citations} evidence={evidence} />
          </li>
        ))}
      </ul>
    </div>
  );
}

function Citations({
  ids,
  evidence,
}: {
  ids: readonly string[];
  evidence: ReadonlyMap<string, AnalysisEvidence>;
}) {
  return (
    <span className="flex flex-wrap gap-1" aria-label="Cited evidence">
      {ids.map((id) => {
        const item = evidence.get(id);
        const href = item ? evidenceHref(item.link) : null;
        const chip = (
          <span className="rounded border px-1.5 py-0.5 font-mono text-xs">
            {id}
            {item ? ` · ${item.label}` : ''}
          </span>
        );
        return href ? (
          <Link key={id} href={href} className="hover:underline" title={item?.label}>
            {chip}
          </Link>
        ) : (
          <span key={id}>{chip}</span>
        );
      })}
    </span>
  );
}

function EvidenceLabel({ item }: { item: AnalysisEvidence }) {
  const href = evidenceHref(item.link);
  const text = `${item.label}${item.severity ? ` (${item.severity})` : ''}`;
  return href ? (
    <Link href={href} className="underline-offset-2 hover:underline">
      {text}
    </Link>
  ) : (
    <span>{text}</span>
  );
}
