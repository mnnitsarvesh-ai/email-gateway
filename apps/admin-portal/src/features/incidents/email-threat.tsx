'use client';

import Link from 'next/link';
import { useId, useState } from 'react';
import { DateTime } from '@/components/domain';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useApiQuery } from '@/lib/api/hooks';
import { humanize } from '@/lib/format';
import { DetailList, EnumBadge, Section } from '@/features/messages/controls';
import { AtpScore, AtpSeverityBadge, ConfidenceBadge } from '@/features/messages/atp';
import { campaignHref, detailSectionHref, messageHref } from '@/features/messages/links';
import type { IncidentCategoryUi, IncidentDetail, IncidentReport } from './model';

/**
 * The advanced threat protection incident category `email_threat` (step ATP-4 A6, A11; ADR-0116):
 * an incident about one message, opened by a policy `ESCALATE` action or manually from a message
 * public id. The panels show the ATP score and severity, the risk summary with the top
 * contributions and their confidence, the reason codes and a link to the message's Email
 * Details. Content-free like the api: never a subject line, an address or an attachment name.
 */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface ThreatMessage {
  messageId: string | null;
  available: boolean;
  receivedAt: string | null;
  direction: string | null;
  finalVerdict: string | null;
  finalAction: string | null;
  riskScore: number | null;
  atpSeverity: string | null;
}

interface ThreatContribution {
  signal: string;
  group: string;
  applied: number;
  confidence: string | null;
}

interface ThreatRisk {
  status: string;
  score: number;
  level: string;
  verdict: string;
  recommendedAction: string;
  signalMap: string;
  revision: number;
  atp: { score: number; severity: string; confidence: string | null } | null;
  hardBlocks: string[];
  contributions: ThreatContribution[];
}

export interface EmailThreatDetail {
  messageId: string;
  atp: { score: number; severity: string | null; confidence?: string | null } | null;
  message: ThreatMessage | null;
  risk: ThreatRisk | null;
}

const obj = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const strOrNull = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const numOrNull = (v: unknown): number | null => (typeof v === 'number' ? v : null);

/** The `email_threat` detail of an incident, read leniently (the api documents it as a record). */
export function emailThreatDetailOf(incident: IncidentDetail): EmailThreatDetail {
  const d = incident.detail as Record<string, unknown>;
  const m = obj(d.message);
  const r = obj(d.risk);
  const atp = obj(d.atp);
  return {
    messageId: strOrNull(d.messageId) ?? incident.subject.id,
    atp:
      atp && typeof atp.score === 'number'
        ? {
            score: atp.score,
            severity: strOrNull(atp.severity),
            confidence: strOrNull(atp.confidence),
          }
        : null,
    message: m
      ? {
          messageId: strOrNull(m.messageId),
          available: m.available === true,
          receivedAt: strOrNull(m.receivedAt),
          direction: strOrNull(m.direction),
          finalVerdict: strOrNull(m.finalVerdict),
          finalAction: strOrNull(m.finalAction),
          riskScore: numOrNull(m.riskScore),
          atpSeverity: strOrNull(m.atpSeverity),
        }
      : null,
    risk: r
      ? {
          status: strOrNull(r.status) ?? '',
          score: Number(r.score ?? 0),
          level: strOrNull(r.level) ?? '',
          verdict: strOrNull(r.verdict) ?? '',
          recommendedAction: strOrNull(r.recommendedAction) ?? '',
          signalMap: strOrNull(r.signalMap) ?? '',
          revision: Number(r.revision ?? 0),
          atp: (obj(r.atp) as ThreatRisk['atp']) ?? null,
          hardBlocks: Array.isArray(r.hardBlocks)
            ? r.hardBlocks.filter((x): x is string => typeof x === 'string')
            : [],
          contributions: Array.isArray(r.contributions)
            ? (r.contributions as unknown[]).flatMap((c) => {
                const x = obj(c);
                return x && typeof x.signal === 'string'
                  ? [
                      {
                        signal: x.signal,
                        group: strOrNull(x.group) ?? '',
                        applied: Number(x.applied ?? 0),
                        confidence: strOrNull(x.confidence),
                      },
                    ]
                  : [];
              })
            : [],
        }
      : null,
  };
}

function MessagePanel({
  incident,
  detail,
}: {
  incident: IncidentDetail;
  detail: EmailThreatDetail;
}) {
  const m = detail.message;
  return (
    <Section
      title="Message and ATP score"
      description="The message this incident is about. Open the Email Details for the full analysis."
      actions={
        m?.available ? (
          <Button asChild variant="outline" size="sm">
            <Link href={messageHref(detail.messageId)}>Open Email Details</Link>
          </Button>
        ) : null
      }
      headingLevel={2}
    >
      {m && m.available ? (
        <DetailList
          items={[
            { label: 'ATP score', value: <AtpScore atp={detail.atp} /> },
            {
              label: 'Received',
              value: m.receivedAt ? <DateTime value={m.receivedAt} /> : '—',
            },
            { label: 'Direction', value: m.direction ? humanize(m.direction) : '—' },
            { label: 'Final verdict', value: <EnumBadge value={m.finalVerdict} /> },
            { label: 'Final action', value: <EnumBadge value={m.finalAction} /> },
            { label: 'Risk score (0–1000)', value: m.riskScore ?? '—' },
            {
              label: 'Reason codes',
              value:
                incident.reasonCodes.length > 0 ? (
                  <ul className="flex flex-wrap gap-1" aria-label="Reason codes">
                    {incident.reasonCodes.map((code) => (
                      <li key={code}>
                        <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{code}</code>
                      </li>
                    ))}
                  </ul>
                ) : (
                  'None'
                ),
            },
          ]}
        />
      ) : (
        <p className="text-sm text-muted-foreground">
          The message is no longer available (removed by retention). The incident keeps its codes
          and timeline.
        </p>
      )}
    </Section>
  );
}

function RiskPanel({ detail }: { detail: EmailThreatDetail }) {
  const r = detail.risk;
  return (
    <Section
      title="Top risk contributions"
      description="The signals that raised the risk score of the latest scoring, with the confidence of each (scorings before step ATP-4 record no confidence)."
      actions={
        r ? (
          <Button asChild variant="link" size="sm">
            <Link href={detailSectionHref(detail.messageId, 'risk')}>Full risk explanation</Link>
          </Button>
        ) : null
      }
      headingLevel={2}
    >
      {r ? (
        <div className="grid gap-3">
          <DetailList
            items={[
              { label: 'Risk level', value: <EnumBadge value={r.level} /> },
              { label: 'Risk verdict', value: <EnumBadge value={r.verdict} /> },
              {
                label: 'ATP severity',
                value: <AtpSeverityBadge severity={r.atp?.severity ?? detail.atp?.severity} />,
              },
              {
                label: 'Hard blocks',
                value: r.hardBlocks.length ? r.hardBlocks.map(humanize).join(', ') : 'None',
              },
            ]}
          />
          {r.contributions.length > 0 ? (
            <table className="w-full text-sm">
              <caption className="sr-only">Top risk contributions</caption>
              <thead>
                <tr className="text-left text-muted-foreground">
                  <th scope="col" className="py-1 pr-3 font-medium">
                    Signal
                  </th>
                  <th scope="col" className="py-1 pr-3 font-medium">
                    Group
                  </th>
                  <th scope="col" className="py-1 pr-3 text-right font-medium">
                    Points
                  </th>
                  <th scope="col" className="py-1 font-medium">
                    Confidence
                  </th>
                </tr>
              </thead>
              <tbody>
                {r.contributions.map((c) => (
                  <tr key={c.signal} className="border-t">
                    <td className="py-1 pr-3">
                      <code className="text-xs">{c.signal}</code>
                    </td>
                    <td className="py-1 pr-3">{humanize(c.group)}</td>
                    <td className="py-1 pr-3 text-right tabular-nums">+{c.applied}</td>
                    <td className="py-1">
                      {c.confidence ? (
                        <ConfidenceBadge confidence={c.confidence} />
                      ) : (
                        <span className="text-muted-foreground">Not recorded</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="text-sm text-muted-foreground">No signal added points.</p>
          )}
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">No stored risk score for this message.</p>
      )}
    </Section>
  );
}

/** Step ATP-5 C7/C12: the campaign subject of an `email_threat` incident (counts only). */
function CampaignPanel({ incident }: { incident: IncidentDetail }) {
  const c = obj((incident.detail as Record<string, unknown>).campaign);
  const counts = obj(c?.indicatorCounts);
  return (
    <Section
      title="Threat campaign"
      description="The campaign this incident is about: related messages correlated by template, link or attachment. Its messages are linked to the incident."
      actions={
        c?.available ? (
          <Button asChild variant="outline" size="sm">
            <Link href={campaignHref(incident.subject.id)}>Open the campaign</Link>
          </Button>
        ) : null
      }
      headingLevel={2}
    >
      {c && c.available ? (
        <DetailList
          items={[
            { label: 'Severity', value: <EnumBadge value={strOrNull(c.severity)} /> },
            { label: 'Status', value: <EnumBadge value={strOrNull(c.status)} /> },
            { label: 'Seeded by', value: humanize(strOrNull(c.seedKind) ?? '') || '—' },
            { label: 'Messages', value: numOrNull(c.memberCount) ?? '—' },
            { label: 'Threat messages', value: numOrNull(c.threatMemberCount) ?? '—' },
            { label: 'Recipients', value: numOrNull(c.recipientTotal) ?? '—' },
            {
              label: 'First seen',
              value: strOrNull(c.firstSeenAt) ? <DateTime value={strOrNull(c.firstSeenAt)} /> : '—',
            },
            {
              label: 'Last seen',
              value: strOrNull(c.lastSeenAt) ? <DateTime value={strOrNull(c.lastSeenAt)} /> : '—',
            },
            {
              label: 'Indicators',
              value: counts
                ? Object.entries(counts)
                    .filter(([, n]) => typeof n === 'number' && n > 0)
                    .map(([k, n]) => `${humanize(k)} ${String(n)}`)
                    .join(' · ') || 'None'
                : '—',
            },
          ]}
        />
      ) : (
        <p className="text-sm text-muted-foreground">
          The campaign is no longer available (removed by retention). The incident keeps its codes
          and timeline.
        </p>
      )}
    </Section>
  );
}

function EmailThreatPanels({ incident }: { incident: IncidentDetail }) {
  if (incident.subject.type === 'campaign') return <CampaignPanel incident={incident} />;
  const detail = emailThreatDetailOf(incident);
  return (
    <>
      <MessagePanel incident={incident} detail={detail} />
      <RiskPanel detail={detail} />
    </>
  );
}

/** The subject of a manual `email_threat` incident: a message public id (from Email Details). */
function MessageSubjectPicker({
  value,
  onChange,
}: {
  value: { id: string; label: string } | null;
  onChange: (value: { id: string; label: string } | null) => void;
}) {
  const id = useId();
  const hint = useId();
  const [text, setText] = useState(value?.id ?? '');
  const candidate = text.trim().toLowerCase();
  const valid = UUID.test(candidate);
  const message = useApiQuery(
    'MessagesController_detail_v1',
    { path: { messageId: candidate } },
    { enabled: valid && value?.id !== candidate },
  );
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>Message id</Label>
      <Input
        id={id}
        value={text}
        aria-describedby={hint}
        onChange={(e) => {
          setText(e.target.value);
          if (value) onChange(null);
        }}
        placeholder="the message’s id from Email Details"
        autoComplete="off"
        spellCheck={false}
      />
      <p id={hint} className="text-xs text-muted-foreground">
        Copy the id from the Email Details page of the message.
      </p>
      {value ? (
        <p className="text-sm">
          Selected: <span className="font-medium">{value.label}</span>
        </p>
      ) : text.trim().length === 0 ? null : !valid ? (
        <p className="text-xs text-destructive">Enter a message id (a UUID).</p>
      ) : message.isLoading ? (
        <p className="text-xs text-muted-foreground">Looking up the message …</p>
      ) : message.data ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="justify-self-start"
          onClick={() =>
            onChange({
              id: message.data.id,
              label: `Message received ${new Date(message.data.receivedAt).toISOString()}`,
            })
          }
        >
          Use the message received {new Date(message.data.receivedAt).toLocaleString()}
        </Button>
      ) : (
        <p className="text-xs text-muted-foreground">
          No message with this id in your organization.
        </p>
      )}
    </div>
  );
}

/** The report sections `atp.message` and `atp.risk`. */
function EmailThreatReportSection({ section }: { section: IncidentReport['sections'][number] }) {
  const data = obj(section.data);
  if (section.id === 'atp.message') {
    return (
      <DetailList
        items={[
          { label: 'Message id', value: strOrNull(data?.messageId) ?? '—' },
          { label: 'Received', value: strOrNull(data?.receivedAt) ?? '—' },
          { label: 'Direction', value: strOrNull(data?.direction) ?? '—' },
          { label: 'Final verdict', value: strOrNull(data?.finalVerdict) ?? '—' },
          { label: 'Final action', value: strOrNull(data?.finalAction) ?? '—' },
          { label: 'Risk score (0–1000)', value: numOrNull(data?.riskScore) ?? '—' },
          { label: 'ATP severity', value: strOrNull(data?.atpSeverity) ?? '—' },
        ]}
      />
    );
  }
  if (section.id === 'atp.campaign') {
    return (
      <DetailList
        items={[
          { label: 'Campaign id', value: strOrNull(data?.campaignId) ?? '—' },
          { label: 'Severity', value: strOrNull(data?.severity) ?? '—' },
          { label: 'Status', value: strOrNull(data?.status) ?? '—' },
          { label: 'Messages', value: numOrNull(data?.memberCount) ?? '—' },
          { label: 'Recipients', value: numOrNull(data?.recipientTotal) ?? '—' },
          { label: 'First seen', value: strOrNull(data?.firstSeenAt) ?? '—' },
          { label: 'Last seen', value: strOrNull(data?.lastSeenAt) ?? '—' },
        ]}
      />
    );
  }
  if (section.id === 'atp.risk') {
    if (!data) return <p className="text-sm">No stored risk score.</p>;
    const atp = obj(data.atp);
    const contributions = Array.isArray(data.contributions) ? data.contributions : [];
    return (
      <div className="grid gap-2">
        <DetailList
          items={[
            {
              label: 'ATP score',
              value: atp && typeof atp.score === 'number' ? `${atp.score} / 100` : '—',
            },
            { label: 'ATP severity', value: strOrNull(atp?.severity) ?? '—' },
            { label: 'Risk level', value: strOrNull(data.level) ?? '—' },
            { label: 'Signal map', value: strOrNull(data.signalMap) ?? '—' },
          ]}
        />
        <ul className="list-disc pl-5 text-sm">
          {contributions.map((c, i) => {
            const x = obj(c);
            return (
              <li key={i}>
                {strOrNull(x?.signal) ?? ''} +{Number(x?.applied ?? 0)}
                {strOrNull(x?.confidence) ? ` (${strOrNull(x?.confidence)} confidence)` : ''}
              </li>
            );
          })}
        </ul>
      </div>
    );
  }
  return null;
}

export const EMAIL_THREAT_INCIDENT_CATEGORY: IncidentCategoryUi = {
  id: 'email_threat',
  label: 'Email threat',
  readPermission: 'threat_incidents:read',
  managePermission: 'threat_incidents:manage',
  subjectType: 'message',
  subjectLabel: 'Message',
  subjectHref: (subjectId, subjectType) =>
    subjectType === 'campaign' ? campaignHref(subjectId) : messageHref(subjectId),
  SubjectPicker: MessageSubjectPicker,
  DetailPanels: EmailThreatPanels,
  ReportSection: EmailThreatReportSection,
};
