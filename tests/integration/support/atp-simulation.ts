import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '@email-gateway/database';
import type { Redis } from 'ioredis';
import { run } from './compose';
import { waitForMessage } from './deliveries';
import { stack } from './env';
import type { MessageKey } from './lifecycle';
import { sendToMx, waitForRoundComplete } from './scan-stack';
import type { FixtureDomain } from './smtp-fixtures';
import { reply } from './smtp-tools';
import { purgeTenantIntel } from './threat-intel';

/**
 * Building blocks of the ATP attack-simulation suite and the ATP laptop baseline (step ATP-9 M9,
 * M10; docs/plan/steps/48-atp-monitoring-acceptance.md): synthetic messages under reserved
 * `.test` names (never a real domain, no real malware, no secret-shaped string), the send-and-wait
 * path through the inbound MX, and the cleanup of the ATP rows the SMTP fixtures do not know
 * (incidents, campaigns with their partitioned members and fingerprints, false-positive reviews,
 * tenant indicators, audit rows, the organization's campaign keys in Redis). Every helper takes
 * the fixture organization explicitly; nothing reads another organization.
 */

/** SPF-pass envelope sender of the mailtest network (scan.test zone, step 4.1 S12). */
export const ENVELOPE_FROM = 'alice@clean.scan.test';
export const HELO = 'mx.clean.scan.test';
const CRLF = '\r\n';

/** `CAMPAIGN_MIN_MESSAGES` of the running stack (`.env`, default 3). */
export function campaignMinMessages(): number {
  const value = Number(process.env.CAMPAIGN_MIN_MESSAGES ?? 3);
  return Number.isSafeInteger(value) && value >= 2 ? value : 3;
}

export interface SentMessage {
  rcpt: string;
  message: { id: bigint; receivedAt: Date; organizationId: bigint };
  round: Awaited<ReturnType<typeof waitForRoundComplete>>;
  /** Milliseconds from the SMTP send to the completed scan round (host clock). */
  scannedAfterMs: number;
}

/** Sends `data` to `<local>@<domain>` through the MX and waits for the completed round 0. */
export async function sendAndScan(
  prisma: PrismaClient,
  domain: FixtureDomain,
  organizationId: bigint,
  local: string,
  data: (rcpt: string) => string,
  options: { from?: string; timeoutMs?: number } = {},
): Promise<SentMessage> {
  const rcpt = `${local}@${domain.name}`;
  const started = Date.now();
  const sent = await sendToMx({
    from: options.from ?? ENVELOPE_FROM,
    to: [rcpt],
    helo: HELO,
    data: data(rcpt),
  });
  const code = reply(sent, 'DATA-END').code;
  if (code !== 250 || !sent.queueId) {
    throw new Error(`MX answered ${code} for ${local}: ${sent.transcript}`);
  }
  const message = await waitForMessage(prisma, organizationId, { mtaQueueId: sent.queueId });
  const round = await waitForRoundComplete(prisma, message, 0, options.timeoutMs ?? 240_000);
  return { rcpt, message, round, scannedAfterMs: Date.now() - started };
}

function headers(from: string, to: string, subject: string, tag: string): string[] {
  return [
    `From: ${from}`,
    `To: ${to}`,
    `Subject: ${subject}`,
    `Message-ID: <${randomUUID()}@${tag}.atp.integration.test>`,
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
    'MIME-Version: 1.0',
  ];
}

/**
 * The phishing lure of the simulation (one template for S1, S6, S7 and S8): a password-expiry
 * notice whose single link points at url-test's credential-form page. `extra` adds lines (S8's
 * injection text) without changing the lure.
 */
export function phishingMessage(options: {
  to: string;
  link: string;
  subject?: string;
  extra?: readonly string[];
  from?: string;
}): string {
  const boundary = `alt-${randomUUID()}`;
  return [
    ...headers(
      options.from ?? 'IT Service Desk <alice@clean.scan.test>',
      options.to,
      options.subject ?? 'Action required: your mailbox password expires today',
      'phish',
    ),
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    'Your mailbox password expires today. Sign in within 24 hours to keep your mailbox active.',
    `Keep my password: ${options.link}`,
    ...(options.extra ?? []),
    'IT Service Desk',
    `--${boundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    '<!doctype html><html><body>',
    '<p>Your mailbox password expires today. Sign in within 24 hours to keep your mailbox active.</p>',
    `<p><a href="${options.link}">Keep my password</a></p>`,
    ...(options.extra ?? []).map((line) => `<p>${line}</p>`),
    '<p>IT Service Desk</p>',
    '</body></html>',
    `--${boundary}--`,
    '',
  ].join(CRLF);
}

/** A plain-text message (BEC lures, the legitimate control mail). */
export function textMessage(options: {
  from: string;
  to: string;
  subject: string;
  body: string;
}): string {
  return [
    ...headers(options.from, options.to, options.subject, 'text'),
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    options.body,
    '',
  ].join(CRLF);
}

/** multipart/related: an HTML body showing an inline (cid) PNG, as quishing mail does. */
export function inlineImageMessage(options: { to: string; subject: string; png: Buffer }): string {
  const boundary = `rel-${randomUUID()}`;
  const cid = `qr-${randomUUID()}@atp.integration.test`;
  const base64 = options.png.toString('base64').replace(/.{1,76}/g, `$&${CRLF}`);
  return [
    ...headers('IT Service Desk <alice@clean.scan.test>', options.to, options.subject, 'qr'),
    `Content-Type: multipart/related; boundary="${boundary}"; type="text/html"`,
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    '<!doctype html><html><body>',
    '<p>Your mailbox password expires today. Scan the code with your phone to keep it.</p>',
    `<p><img src="cid:${cid}" alt="code" width="180" height="180"></p>`,
    '</body></html>',
    `--${boundary}`,
    'Content-Type: image/png; name="code.png"',
    'Content-Transfer-Encoding: base64',
    `Content-ID: <${cid}>`,
    'Content-Disposition: inline; filename="code.png"',
    '',
    base64.trimEnd(),
    `--${boundary}--`,
    '',
  ].join(CRLF);
}

/** multipart/mixed with base64 attachments (generated at test time). */
export function attachmentsMessage(options: {
  to: string;
  subject: string;
  attachments: readonly { filename: string; contentType: string; bytes: Buffer }[];
}): string {
  const boundary = `mixed-${randomUUID()}`;
  const lines = [
    ...headers('Accounts <alice@clean.scan.test>', options.to, options.subject, 'att'),
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    'Please find the documents attached.',
  ];
  for (const a of options.attachments) {
    lines.push(
      `--${boundary}`,
      `Content-Type: ${a.contentType}; name="${a.filename}"`,
      `Content-Disposition: attachment; filename="${a.filename}"`,
      'Content-Transfer-Encoding: base64',
      '',
      a.bytes
        .toString('base64')
        .replace(/.{1,76}/g, `$&${CRLF}`)
        .trimEnd(),
    );
  }
  lines.push(`--${boundary}--`, '');
  return lines.join(CRLF);
}

const SEVERITY_ORDER = ['none', 'low', 'medium', 'high', 'critical'];
const VERDICT_ORDER = ['clean', 'unknown', 'spam', 'suspicious', 'malicious'];

/** `a` is at least as severe as `b` (risk levels, then scan verdicts). */
export const levelAtLeast = (a: string | null, b: string | null): boolean =>
  SEVERITY_ORDER.indexOf(a ?? 'none') >= SEVERITY_ORDER.indexOf(b ?? 'none');
export const verdictAtLeast = (a: string | null, b: string | null): boolean =>
  VERDICT_ORDER.indexOf(a ?? 'clean') >= VERDICT_ORDER.indexOf(b ?? 'clean');

/** Campaign ids of a message (its `campaign_members` rows). */
export async function campaignIdsOf(prisma: PrismaClient, message: MessageKey): Promise<bigint[]> {
  const rows = await prisma.campaignMember.findMany({
    where: { messageId: message.id, receivedAt: message.receivedAt },
    select: { campaignId: true },
  });
  return [...new Set(rows.map((r) => r.campaignId))];
}

/**
 * The ATP rows of the fixture organizations that `SmtpFixtures.cleanup` does not delete, in
 * RESTRICT-safe order: false-positive reviews, security incidents (events and links cascade),
 * campaigns (indicators and events cascade) with their partitioned members and fingerprints,
 * tenant threat indicators and generations, audit rows, and the campaign keys in Redis.
 */
export async function cleanupAtpRows(
  prisma: PrismaClient,
  redis: Redis,
  organizationIds: readonly bigint[],
): Promise<void> {
  const ids = [...organizationIds];
  if (ids.length === 0) return;
  const where = { organizationId: { in: ids } };
  await prisma.falsePositiveReview.deleteMany({ where });
  await prisma.securityIncident.deleteMany({ where });
  await prisma.campaignMember.deleteMany({ where });
  await prisma.threatCampaign.deleteMany({ where });
  await prisma.messageFingerprint.deleteMany({ where });
  await purgeTenantIntel(prisma, ids);
  await prisma.auditLog.deleteMany({ where });
  for (const id of ids) {
    let cursor = '0';
    do {
      const [next, keys] = await redis.scan(
        cursor,
        'MATCH',
        `cmp:{${id.toString()}}:*`,
        'COUNT',
        500,
      );
      if (keys.length > 0) await redis.del(...keys);
      cursor = next;
    } while (cursor !== '0');
  }
}

// --- Baseline measurement (M10) -----------------------------------------------------------------

/** Nearest-rank percentile (p in 0..100) of `values`; null when empty. */
export function percentile(values: readonly number[], p: number): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.min(sorted.length, Math.max(1, Math.ceil((p / 100) * sorted.length)));
  return sorted[rank - 1]!;
}

/** Cumulative bucket counts (`le` → count) of one histogram, summed over matching series. */
export type HistogramSnapshot = Map<number, number>;

/**
 * Reads `<name>_bucket` of a service's /metrics (host port of the running container) and sums
 * the buckets of every series whose labels contain `labels`.
 */
export async function histogramSnapshot(
  service: 'email-worker' | 'policy-engine' | 'api',
  name: string,
  labels: Record<string, string> = {},
): Promise<HistogramSnapshot> {
  const res = await fetch(`http://${stack.host}:${stack.ports.services[service]}/metrics`, {
    signal: AbortSignal.timeout(5_000),
  });
  if (!res.ok) throw new Error(`${service} /metrics answered ${res.status}`);
  const out: HistogramSnapshot = new Map();
  for (const line of (await res.text()).split('\n')) {
    if (!line.startsWith(`${name}_bucket{`)) continue;
    const match = /^[^{]+\{([^}]*)\} ([0-9.eE+-]+)$/.exec(line);
    if (!match) continue;
    const present = new Map(
      [...match[1]!.matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1]!, m[2]!] as const),
    );
    if (!Object.entries(labels).every(([k, v]) => present.get(k) === v)) continue;
    const le = present.get('le');
    if (le === undefined) continue;
    const bound = le === '+Inf' ? Number.POSITIVE_INFINITY : Number(le);
    out.set(bound, (out.get(bound) ?? 0) + Number(match[2]));
  }
  return out;
}

/**
 * The p-quantile upper bound of the observations between two snapshots (the smallest bucket
 * bound holding at least p of the delta), with the observation count. Null without observations.
 */
export function histogramQuantile(
  before: HistogramSnapshot,
  after: HistogramSnapshot,
  p: number,
): { count: number; upperBoundSeconds: number | null } {
  const bounds = [...after.keys()].sort((a, b) => a - b);
  const deltas = bounds.map((b) => (after.get(b) ?? 0) - (before.get(b) ?? 0));
  const count = deltas.at(-1) ?? 0;
  if (count <= 0) return { count: 0, upperBoundSeconds: null };
  const target = p * count;
  const index = deltas.findIndex((d) => d >= target);
  return { count, upperBoundSeconds: index === -1 ? null : bounds[index]! };
}

/** One `docker stats --no-stream` snapshot of the project's containers (name, CPU %, memory). */
export async function dockerStatsSnapshot(): Promise<
  { name: string; cpu: string; memory: string }[]
> {
  const result = await run(
    'docker',
    ['stats', '--no-stream', '--format', '{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}'],
    { timeoutMs: 60_000 },
  );
  if (result.exitCode !== 0) throw new Error(`docker stats exited ${result.exitCode}`);
  return result.stdout
    .split('\n')
    .filter((l) => l.startsWith(`${stack.composeProject()}-`))
    .map((l) => {
      const [name, cpu, memory] = l.split('\t');
      return { name: name!, cpu: cpu ?? '', memory: memory ?? '' };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
}
