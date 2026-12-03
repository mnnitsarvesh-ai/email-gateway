import { ToneBadge } from '@/components/domain/tone-badge';
import type { ListItem } from '@/lib/api/types';
import type { Tone } from '@/lib/design/tokens';
import { formatBytes, formatNumber, humanize } from '@/lib/format';
import { CodeList, DetailList } from './controls';

/**
 * Step ATP-3 display helpers of Email Details (design SA14): the in-round static analysis
 * findings of an attachment (code, confidence, scope), "First seen in your organization", the
 * "Document" source badge of a URL found in a PDF/Office attachment, the "Download" block of a
 * URL whose final response was hashed and scanned, and the round's documents / downloads /
 * HTML-structure summaries. Codes, counts and hashes only: no content is ever shown.
 */

type AttachmentItem = ListItem<'AttachmentsController_ofMessage_v1'>;
export type StaticAnalysis = NonNullable<
  NonNullable<AttachmentItem['latestScan']>['staticAnalysis']
>;
export type StaticFinding = StaticAnalysis['findings'][number];
type UrlItem = ListItem<'UrlProtectionController_ofMessage_v1'>;
export type UrlDownload = NonNullable<NonNullable<UrlItem['latest']>['download']>;
type ScanEngine = ListItem<'MessageScansController_scansOf_v1'>['engines'][number];
export type DocumentsSummary = NonNullable<ScanEngine['documents']>;
export type DownloadsSummary = NonNullable<ScanEngine['downloads']>;
export type HtmlSummary = NonNullable<ScanEngine['html']>;

const CONFIDENCE: Readonly<Record<string, { label: string; tone: Tone }>> = {
  high: { label: 'High', tone: 'danger' },
  medium: { label: 'Medium', tone: 'warning' },
  low: { label: 'Low', tone: 'neutral' },
};

/** "High" / "Medium" / "Low" confidence badge of a static finding (text, never colour only). */
export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const known = CONFIDENCE[confidence] ?? { label: humanize(confidence), tone: 'neutral' as Tone };
  return (
    <ToneBadge tone={known.tone} title={`${known.label} confidence`}>
      {known.label}
    </ToneBadge>
  );
}

/** Where a static finding was found: "Attachment" or "Entry 2/0" (index path, never a name). */
export function staticScopeLabel(scope: string): string {
  return scope === 'attachment' ? 'Attachment' : `Entry ${scope}`;
}

const confidenceRank = (confidence: string): number =>
  confidence === 'high' ? 0 : confidence === 'medium' ? 1 : 2;

/** Static findings, strongest first (high → low), then by code and scope. */
export function sortedStaticFindings(findings: readonly StaticFinding[]): StaticFinding[] {
  return [...findings].sort(
    (a, b) =>
      confidenceRank(a.confidence) - confidenceRank(b.confidence) ||
      a.code.localeCompare(b.code) ||
      a.scope.localeCompare(b.scope),
  );
}

/** The static analysis of one attachment (null: rounds before ATP-3 → nothing shown). */
export function StaticFindings({ analysis }: { analysis: StaticAnalysis | null | undefined }) {
  if (!analysis) return null;
  const findings = sortedStaticFindings(analysis.findings);
  return (
    <div className="grid gap-1" data-testid="static-findings">
      <span className="font-medium">
        Static analysis
        {analysis.partial ? ' (partial: a size, entry or time budget was reached)' : ''}
      </span>
      {findings.length === 0 ? (
        <span className="text-muted-foreground">No static findings</span>
      ) : (
        <ul className="grid gap-1" aria-label="Static analysis findings">
          {findings.map((finding) => (
            <li
              key={`${finding.code}-${finding.scope}`}
              className="flex flex-wrap items-center gap-1.5"
            >
              <span className="font-mono">{finding.code}</span>
              <ConfidenceBadge confidence={finding.confidence} />
              <span className="text-muted-foreground">
                {staticScopeLabel(finding.scope)}
                {finding.count > 1 ? ` · ${formatNumber(finding.count)}×` : ''}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Whether the reason codes say the file's hash was never seen in the organization before. */
export function isFirstSeen(reasonCodes: readonly string[] | null | undefined): boolean {
  return (reasonCodes ?? []).includes('hash.first_seen');
}

/** The "First seen in your organization" note of `hash.first_seen` (informational). */
export function FirstSeenNote() {
  return (
    <span>
      <ToneBadge
        tone="info"
        title="No earlier message of your organization in the look-back window had this file"
      >
        First seen in your organization
      </ToneBadge>
    </span>
  );
}

/** Whether a URL view's `sources` include a PDF/Office attachment (`sources.document`). */
export function hasDocumentSource(sources: Readonly<Record<string, number>> | undefined): boolean {
  return (sources?.document ?? 0) > 0;
}

/** "Document" badge of a URL found in a PDF or Office attachment (never rewritten). */
export function DocumentSourceBadge() {
  return (
    <ToneBadge tone="purple" title="This URL was found inside a PDF or Office attachment">
      Document
    </ToneBadge>
  );
}

/** The scanned download of a URL's final response (step ATP-3 SA10). */
export function DownloadBlock({ download }: { download: UrlDownload | null | undefined }) {
  if (!download) return null;
  const result = [
    download.clamavSignature ? `ClamAV ${download.clamavSignature}` : null,
    download.yaraRules.length > 0 ? `YARA ${download.yaraRules.join(', ')}` : null,
    download.knownHash
      ? `Known hash (${download.knownHash.gate}, ${download.knownHash.severity})`
      : null,
  ].filter((part): part is string => part !== null);
  return (
    <div className="grid gap-1 rounded-md border p-2 text-xs" data-testid="url-download">
      <span className="font-medium">Download</span>
      <DetailList
        items={[
          {
            label: 'Type',
            value: (
              <span className="font-mono">
                {download.detectedType ?? 'unknown'}
                {download.contentType ? ` (${download.contentType})` : ''}
              </span>
            ),
          },
          {
            label: 'Size',
            value: `${formatBytes(download.sizeBytes)}${download.truncated ? ' (truncated: only the first part was scanned)' : ''}`,
          },
          {
            label: 'SHA-256',
            value: download.sha256 ? (
              <span className="font-mono" title={download.sha256}>
                {download.sha256.slice(0, 12)}…
              </span>
            ) : (
              <span className="text-muted-foreground">Not hashed</span>
            ),
          },
          {
            label: 'Scan result',
            value:
              result.length > 0 ? (
                <span className="font-mono">{result.join(' · ')}</span>
              ) : (
                <span className="text-muted-foreground">No signature, rule or known hash</span>
              ),
          },
          { label: 'Static codes', value: <CodeList codes={download.staticCodes} /> },
          { label: 'Download verdict', value: humanize(download.verdict) },
        ]}
      />
    </div>
  );
}

/** The documents / downloads / HTML-structure summaries of a url round (null parts hidden). */
export function urlDepthItems(engine: {
  documents?: DocumentsSummary | null;
  downloads?: DownloadsSummary | null;
  html?: HtmlSummary | null;
}): { label: string; value: string }[] {
  const items: { label: string; value: string }[] = [];
  const { documents, downloads, html } = engine;
  if (documents) {
    items.push({
      label: 'URLs from documents',
      value: documents.enabled
        ? `${formatNumber(documents.extracted)} of ${formatNumber(documents.attachments)} documents read` +
          `${documents.incomplete > 0 ? `, ${formatNumber(documents.incomplete)} incomplete` : ''}` +
          `, ${formatNumber(documents.urls)} URLs`
        : 'Disabled',
    });
  }
  if (downloads) {
    items.push({
      label: 'Downloads scanned',
      value: downloads.enabled
        ? `${formatNumber(downloads.scanned)} scanned` +
          `${downloads.malicious > 0 ? `, ${formatNumber(downloads.malicious)} malicious` : ''}` +
          `${downloads.suspicious > 0 ? `, ${formatNumber(downloads.suspicious)} suspicious` : ''}` +
          `${downloads.notScanned > 0 ? `, ${formatNumber(downloads.notScanned)} not scanned` : ''}` +
          `${downloads.skipped > 0 ? `, ${formatNumber(downloads.skipped)} skipped` : ''}`
        : 'Disabled',
    });
  }
  if (html) {
    items.push({
      label: 'HTML body',
      value:
        `${formatNumber(html.forms)} forms (${formatNumber(html.passwordInputs)} password inputs, ` +
        `${formatNumber(html.externalForms)} external), ${formatNumber(html.hiddenTextBlocks)} hidden ` +
        `text blocks, ${formatNumber(html.scripts)} scripts, ${formatNumber(html.remoteImages)} ` +
        `remote images, ${formatNumber(html.textChars)} visible characters`,
    });
  }
  return items;
}
