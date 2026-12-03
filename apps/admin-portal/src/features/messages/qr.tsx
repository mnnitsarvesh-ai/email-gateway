import { ToneBadge } from '@/components/domain/tone-badge';
import type { ListItem } from '@/lib/api/types';
import type { Tone } from '@/lib/design/tokens';
import { formatNumber, humanize } from '@/lib/format';

/**
 * QR-code display helpers of Email Details (step ATP-2 QR14): the "QR code" source badge of a
 * URL and the labels of the round's QR findings. Metadata only: no image is ever shown.
 */

type ScanEngine = ListItem<'MessageScansController_scansOf_v1'>['engines'][number];
export type QrScan = NonNullable<ScanEngine['qr']>;
export type QrFinding = QrScan['findings'][number];

/** Whether a URL view's `sources` include a QR code (`sources.qr`). */
export function hasQrSource(sources: Readonly<Record<string, number>> | undefined): boolean {
  return (sources?.qr ?? 0) > 0;
}

/** "QR code" badge of a URL decoded from a QR-code image (text, never colour only). */
export function QrSourceBadge() {
  return (
    <ToneBadge tone="purple" title="This URL was decoded from a QR code in an image">
      QR code
    </ToneBadge>
  );
}

const LIMIT_LABEL: Readonly<Record<string, string>> = {
  'limit.bytes': 'image size',
  'limit.pixels': 'image dimensions',
  'limit.frames': 'frame count',
  'limit.cpu_time': 'CPU time',
  'limit.memory': 'memory',
  'limit.time': 'decode time',
  'limit.symbols': 'QR codes per image',
  'limit.payload': 'payload length',
  'limit.images': 'images per message',
  'limit.message_bytes': 'total image size',
  'limit.message_time': 'message decode time',
};

/** Human name of a QR limit code (`limit.pixels` → "image dimensions"). */
export function qrLimitLabel(code: string): string {
  return LIMIT_LABEL[code] ?? humanize(code.replace(/^limit\./, '')).toLowerCase();
}

/** Decode status of the round: Disabled / Complete / Incomplete (with the limits). */
export function qrDecodeStatus(qr: QrScan): { label: string; tone: Tone } {
  if (!qr.enabled) return { label: 'Disabled', tone: 'neutral' };
  if (qr.incomplete > 0 || qr.limits.length > 0) {
    const limits = qr.limits.map(qrLimitLabel).join(', ');
    return { label: limits ? `Incomplete (${limits})` : 'Incomplete', tone: 'warning' };
  }
  return { label: 'Complete', tone: 'success' };
}

/** Where the image of a finding came from. */
export function qrOriginLabel(finding: QrFinding): string {
  const part = finding.partIndex === null ? '' : ` part ${finding.partIndex}`;
  switch (finding.origin) {
    case 'inline_image':
      return `Inline image${part}`;
    case 'attachment_image':
      return `Attachment${part}`;
    case 'html_data_image':
      return 'Image embedded in HTML';
    default:
      return humanize(String(finding.origin));
  }
}

/** Status of one finding: Decoded / Decode incomplete (limit) / Decoder error. */
export function qrFindingStatus(finding: QrFinding): { label: string; tone: Tone } {
  switch (finding.status) {
    case 'decoded':
      return { label: 'Decoded', tone: 'info' };
    case 'limit':
      return {
        label: finding.limit
          ? `Decode incomplete (${qrLimitLabel(finding.limit)})`
          : 'Decode incomplete',
        tone: 'warning',
      };
    case 'error':
      return { label: 'Decoder error', tone: 'danger' };
    default:
      return { label: humanize(String(finding.status)), tone: 'neutral' };
  }
}

const PAYLOAD_LABEL: Readonly<Record<string, string>> = {
  url: 'URL',
  text: 'Text',
  wifi: 'Wi-Fi network',
  tel: 'Phone number',
  sms: 'SMS',
  email: 'Email',
  contact: 'Contact card',
  geo: 'Location',
  other: 'Other',
};

/** The kind of content a QR code held (never the text), or null for image-level rows. */
export function qrContentLabel(finding: QrFinding): string | null {
  if (!finding.payloadKind) return null;
  const kind = PAYLOAD_LABEL[finding.payloadKind] ?? humanize(finding.payloadKind);
  return finding.payloadTruncated ? `${kind} (truncated)` : kind;
}

/** Image size `width × height` with the frame count when animated, or null when unknown. */
export function qrSizeLabel(finding: QrFinding): string | null {
  if (finding.width === null || finding.height === null) return null;
  const size = `${formatNumber(finding.width)} × ${formatNumber(finding.height)}`;
  return finding.frames !== null && finding.frames > 1
    ? `${size}, ${formatNumber(finding.frames)} frames`
    : size;
}

/** The QR status badge of a finding. */
export function QrFindingStatusBadge({ finding }: { finding: QrFinding }) {
  const status = qrFindingStatus(finding);
  return <ToneBadge tone={status.tone}>{status.label}</ToneBadge>;
}
