import { ToneBadge } from '@/components/domain/tone-badge';
import type { Tone } from '@/lib/design/tokens';

/**
 * The ATP view of the risk score in the portal (step ATP-4 A1, A7, A11; ADR-0115): the score on
 * the 0–100 scale (`floor(risk score / 10)`), the severity under the organization's risk profile
 * bands (`low` / `medium` / `high` / `critical`) and, for `risk-signals/2` rows, the confidence of
 * a contribution. The api derives every value; the portal only renders them.
 */

export const ATP_SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type AtpSeverity = (typeof ATP_SEVERITIES)[number];

export const ATP_SEVERITY_LABELS: Readonly<Record<AtpSeverity, string>> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
};

export const ATP_SEVERITY_TONE: Readonly<Record<AtpSeverity, Tone>> = {
  low: 'info',
  medium: 'warning',
  high: 'orange',
  critical: 'danger',
};

export const RISK_CONFIDENCE_LABELS: Readonly<Record<string, string>> = {
  high: 'High confidence',
  medium: 'Medium confidence',
  low: 'Low confidence',
};

const CONFIDENCE_TONE: Readonly<Record<string, Tone>> = {
  high: 'success',
  medium: 'info',
  low: 'neutral',
};

export function isAtpSeverity(value: unknown): value is AtpSeverity {
  return typeof value === 'string' && (ATP_SEVERITIES as readonly string[]).includes(value);
}

/** `floor(score / 10)`: an internal 0–1000 risk value on the 0–100 ATP scale. */
export function atpScoreOf(score: number): number {
  return Math.floor(score / 10);
}

/** The ATP severity badge ("High"); "—" when the message has none (e.g. before ATP-4). */
export function AtpSeverityBadge({ severity }: { severity: string | null | undefined }) {
  if (!isAtpSeverity(severity)) {
    return (
      <span className="text-muted-foreground" aria-label="No ATP severity">
        —
      </span>
    );
  }
  return <ToneBadge tone={ATP_SEVERITY_TONE[severity]}>{ATP_SEVERITY_LABELS[severity]}</ToneBadge>;
}

/** "82 / 100" with the severity badge. */
export function AtpScore({
  atp,
}: {
  atp: { score: number; severity: string | null } | null | undefined;
}) {
  if (!atp) return <span className="text-muted-foreground">—</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <span className="font-medium tabular-nums">{atp.score} / 100</span>
      <AtpSeverityBadge severity={atp.severity} />
    </span>
  );
}

/** A contribution's confidence; nothing for `risk-signals/1` rows (no confidence recorded). */
export function ConfidenceBadge({ confidence }: { confidence: string | null | undefined }) {
  if (!confidence || !(confidence in RISK_CONFIDENCE_LABELS)) return null;
  return (
    <ToneBadge tone={CONFIDENCE_TONE[confidence] ?? 'neutral'}>
      {RISK_CONFIDENCE_LABELS[confidence]}
    </ToneBadge>
  );
}
