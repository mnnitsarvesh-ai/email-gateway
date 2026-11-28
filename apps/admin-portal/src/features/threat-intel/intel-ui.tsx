'use client';

import type { ReactNode } from 'react';
import { ToneBadge } from '@/components/domain/tone-badge';
import type { Tone } from '@/lib/design/tokens';
import { humanize } from '@/lib/format';

/**
 * Small presentational pieces of page 15 (step ATP-1, design TI5/TI13): the gate, trust tier,
 * indicator status, sync-run status and source health badges, plus their labels. Unknown values
 * render neutral with the raw value (design system rule for security values).
 */

export const GATE_LABEL: Record<string, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  informational: 'Informational',
};
const GATE_TONE: Record<string, Tone> = {
  malicious: 'danger',
  suspicious: 'warning',
  informational: 'neutral',
};

export function GateBadge({ gate }: { gate: string | null | undefined }) {
  if (!gate) return <span className="text-muted-foreground">No match</span>;
  return (
    <ToneBadge tone={GATE_TONE[gate] ?? 'neutral'} title="Result of the confidence and trust gate">
      {GATE_LABEL[gate] ?? gate}
    </ToneBadge>
  );
}

export const TRUST_LABEL: Record<string, string> = {
  authoritative: 'Authoritative (analyst)',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};
const TRUST_TONE: Record<string, Tone> = {
  authoritative: 'purple',
  high: 'info',
  medium: 'neutral',
  low: 'neutral',
};

export function TrustBadge({ trust }: { trust: string | null | undefined }) {
  if (!trust) return <span className="text-muted-foreground">—</span>;
  return <ToneBadge tone={TRUST_TONE[trust] ?? 'neutral'}>{TRUST_LABEL[trust] ?? trust}</ToneBadge>;
}

export function IndicatorStatusBadge({ status }: { status: string | null | undefined }) {
  if (status === 'suppressed') return <ToneBadge tone="orange">Suppressed</ToneBadge>;
  return <ToneBadge tone="success">Active</ToneBadge>;
}

const RUN_TONE: Record<string, Tone> = {
  running: 'info',
  succeeded: 'success',
  partial: 'warning',
  failed: 'danger',
  cancelled: 'neutral',
};

export function RunStatusBadge({ status }: { status: string }) {
  return <ToneBadge tone={RUN_TONE[status] ?? 'neutral'}>{humanize(status)}</ToneBadge>;
}

export const SOURCE_KIND_LABEL: Record<string, string> = {
  analyst: 'Platform analyst',
  sandbox: 'Sandbox',
  feed: 'Threat feed',
  tenant: 'Your organization',
};

export const FORMAT_LABEL: Record<string, string> = {
  plain_list: 'Plain list',
  csv: 'CSV',
  json: 'JSON API',
  stix_taxii: 'STIX 2.1 / TAXII 2.1',
  misp_feed: 'MISP feed',
};

export const TYPE_LABEL: Record<string, string> = {
  url: 'URL',
  domain: 'Domain',
  ip: 'IP address',
  cidr: 'Network (CIDR)',
  email: 'E-mail address',
  sha256: 'SHA-256 hash',
  file_sha256: 'SHA-256 hash',
};

export function typeLabel(type: string): string {
  return TYPE_LABEL[type] ?? humanize(type);
}

/** Enabled/disabled, stale and failure state of a source (health column). */
export function SourceHealth({
  source,
}: {
  source: {
    enabled: boolean;
    status: string;
    stale: boolean;
    consecutiveFailures: number;
    lastErrorCode: string | null;
  };
}) {
  const parts: ReactNode[] = [];
  if (source.status === 'deleting')
    parts.push(
      <ToneBadge key="d" tone="neutral">
        Deleting
      </ToneBadge>,
    );
  else if (source.enabled)
    parts.push(
      <ToneBadge key="e" tone="success">
        Enabled
      </ToneBadge>,
    );
  else
    parts.push(
      <ToneBadge key="e" tone="neutral">
        Disabled
      </ToneBadge>,
    );
  if (source.enabled && source.stale)
    parts.push(
      <ToneBadge key="s" tone="warning">
        Stale
      </ToneBadge>,
    );
  if (source.consecutiveFailures > 0)
    parts.push(
      <ToneBadge key="f" tone="danger" title={source.lastErrorCode ?? undefined}>
        {source.consecutiveFailures} failed {source.consecutiveFailures === 1 ? 'run' : 'runs'}
      </ToneBadge>,
    );
  return <span className="flex flex-wrap items-center gap-1">{parts}</span>;
}

/** `confidence → effective` with the trust ceiling explained in a title. */
export function Confidence({
  confidence,
  effective,
}: {
  confidence: number | null | undefined;
  effective: number | null | undefined;
}) {
  if (confidence === null || confidence === undefined) return <span>—</span>;
  if (effective === null || effective === undefined || effective === confidence)
    return <span className="tabular-nums">{confidence}</span>;
  return (
    <span className="tabular-nums" title="Stated confidence, capped by the source's trust tier">
      {confidence} → {effective}
    </span>
  );
}

export function TagList({ tags }: { tags: readonly string[] | null | undefined }) {
  if (!tags || tags.length === 0) return <span className="text-muted-foreground">None</span>;
  return (
    <ul className="flex flex-wrap gap-1" aria-label="Tags">
      {tags.map((tag) => (
        <li key={tag} className="rounded-sm bg-muted px-1.5 py-0.5 font-mono text-xs">
          {tag}
        </li>
      ))}
    </ul>
  );
}
