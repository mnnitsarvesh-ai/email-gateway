import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { htmlSmuggling } from '@email-gateway/attachment-corpus';
import QRCode from 'qrcode';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { apiSession, type ApiSession } from './support/api-client';
import {
  attachmentsMessage,
  cleanupAtpRows,
  dockerStatsSnapshot,
  ENVELOPE_FROM,
  HELO,
  histogramQuantile,
  histogramSnapshot,
  type HistogramSnapshot,
  inlineImageMessage,
  percentile,
  phishingMessage,
  textMessage,
} from './support/atp-simulation';
import { purgeDormantQueues } from './support/broker';
import { run } from './support/compose';
import { clearSinkDomain } from './support/mail-sink';
import { MAIL_SINK_HOST, organizationRef } from './support/routing';
import { scanStackGate, sendToMx } from './support/scan-stack';
import { SmtpFixtures, type FixtureDomain } from './support/smtp-fixtures';
import { assertStackReady } from './support/smtp-stack';
import { reply } from './support/smtp-tools';
import { urlTestReady } from './support/url-stack';

/**
 * Step ATP-9 M10 (docs/plan/steps/48-atp-monitoring-acceptance.md): the laptop performance
 * baseline of the ATP path. Skipped unless `ATP_BASELINE=1` (never part of the normal chain):
 *
 *   ATP_BASELINE=1 [ATP_BASELINE_OUT=<file.json>] pnpm --filter @email-gateway/integration-tests \
 *     exec vitest run integration/atp-baseline.test.ts
 *
 * A mixed corpus of 200 synthetic messages (118 clean, 20 phishing URL, 12 QR, 12 attachments
 * with a static-analysis marker, 13 BEC, 5 campaign bursts of 5) is sent through the inbound MX at
 * concurrency 8. Measured: sustained messages per minute; p50/p95/p99 accept → round complete →
 * policy evaluated from DB timestamps (`email_messages.received_at`, `email_scans.completed_at`,
 * `policy_execution_logs.evaluated_at`); per-engine durations of the final engine rows;
 * histogram p95 deltas of `scan_qr_decode_duration_seconds`, `campaign_correlation_duration_seconds`
 * and `scan_attachment_stage_duration_seconds{stage="total"}`; `GET /reports/atp` latency
 * (10 calls over distinct windows, uncached); one `docker stats --no-stream` snapshot during
 * processing. The results are printed as JSON (and written to ATP_BASELINE_OUT) for
 * docs/performance/atp-baselines.md. Synthetic `.test` content only; cleaned up afterwards.
 */
const enabled = process.env.ATP_BASELINE === '1';
const gate = enabled ? { ...(await scanStackGate()) } : { skip: true, problem: undefined };
if (enabled && !gate.skip && !(await urlTestReady())) {
  gate.problem = [gate.problem, 'url-test (smtp-test profile) is not running']
    .filter(Boolean)
    .join('\n');
}
const run8 = randomBytes(4).toString('hex');
const CONCURRENCY = 8;
const MIX = { clean: 118, phish: 20, qr: 12, attachment: 12, bec: 13, campaignBursts: 5 };
const BURST_SIZE = 5;
const EXECUTIVE = 'Ravi Menon';

type Kind = 'clean' | 'phish' | 'qr' | 'attachment' | 'bec' | 'campaign';
interface Planned {
  kind: Kind;
  local: string;
  data: (rcpt: string) => string;
}

let fx: SmtpFixtures | undefined;
let org = 0n;
let domain: FixtureDomain;
let analyst: ApiSession | undefined;

const words = ['inventory', 'roster', 'budget', 'meeting', 'shipment', 'invoice', 'review', 'plan'];
const pick = (i: number) => words[i % words.length]!;

async function corpus(): Promise<Planned[]> {
  const out: Planned[] = [];
  for (let i = 0; i < MIX.clean; i += 1) {
    out.push({
      kind: 'clean',
      local: `clean-${i}`,
      data: (to) =>
        textMessage({
          from: 'Alice Martin <alice@clean.scan.test>',
          to,
          subject: `Team update ${i}: ${pick(i)} and ${pick(i + 3)}`,
          body:
            `Hi team, notes on the ${pick(i)} for week ${i % 52}: item ${i} is on track, the ` +
            `${pick(i + 1)} follows on ${['Monday', 'Tuesday', 'Thursday'][i % 3]}. Thanks, Alice`,
        }),
    });
  }
  // userinfo: a scan-time fetch candidate (step 4.3 S7) of url-test's credential-form page.
  const link = (label: string) =>
    `http://probe@phish-login.test/account/verify?run=${run8}&m=${label}`;
  for (let i = 0; i < MIX.phish; i += 1) {
    out.push({
      kind: 'phish',
      local: `phish-${i}`,
      data: (to) => phishingMessage({ to, link: link(`p${i}`) }),
    });
  }
  for (let i = 0; i < MIX.qr; i += 1) {
    const png = await QRCode.toBuffer(link(`q${i}`), {
      type: 'png',
      errorCorrectionLevel: 'M',
      margin: 4,
      scale: 4,
    });
    out.push({
      kind: 'qr',
      local: `qr-${i}`,
      data: (to) => inlineImageMessage({ to, subject: `Scan to keep your mailbox ${i}`, png }),
    });
  }
  for (let i = 0; i < MIX.attachment; i += 1) {
    out.push({
      kind: 'attachment',
      local: `att-${i}`,
      data: (to) =>
        attachmentsMessage({
          to,
          subject: `Invoice ${i}`,
          attachments: [
            { filename: `invoice-${i}.html`, contentType: 'text/html', bytes: htmlSmuggling() },
          ],
        }),
    });
  }
  for (let i = 0; i < MIX.bec; i += 1) {
    out.push({
      kind: 'bec',
      local: `bec-${i}`,
      data: (to) =>
        textMessage({
          from: `"${EXECUTIVE}" <ravi.menon.desk${i}@gmail.com>`,
          to,
          subject: 'Quick favour',
          body:
            'Hi, I need you to buy gift cards for a client today. Keep this confidential, I am ' +
            'in a meeting. It is urgent, send me the codes as soon as possible.',
        }),
    });
  }
  for (let b = 0; b < MIX.campaignBursts; b += 1) {
    for (let i = 0; i < BURST_SIZE; i += 1) {
      out.push({
        kind: 'campaign',
        local: `cmp-${b}-${i}`,
        data: (to) =>
          phishingMessage({
            to,
            link: link(`c${b}-${i}`),
            subject: `Payroll notice ${b}: confirm your bank details`,
            extra: [`Reference batch ${b}: payroll portal update for the ${pick(b)} department.`],
          }),
      });
    }
  }
  // Deterministic interleaving (bursts stay recognisable but are mixed with other traffic).
  return out
    .map((p, i) => ({ p, key: (i * 7919) % out.length }))
    .sort((a, b) => a.key - b.key)
    .map((x) => x.p);
}

async function sendAll(planned: readonly Planned[]): Promise<{ kind: Kind; queueId: string }[]> {
  const queue = [...planned];
  const sent: { kind: Kind; queueId: string }[] = [];
  const worker = async () => {
    for (let next = queue.shift(); next; next = queue.shift()) {
      const rcpt = `${next.local}@${domain.name}`;
      const result = await sendToMx({
        from: ENVELOPE_FROM,
        to: [rcpt],
        helo: HELO,
        data: next.data(rcpt),
      });
      if (reply(result, 'DATA-END').code !== 250 || !result.queueId) {
        throw new Error(`MX refused ${next.local}: ${result.transcript}`);
      }
      sent.push({ kind: next.kind, queueId: result.queueId });
    }
  };
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  return sent;
}

const ms = (a: Date, b: Date) => b.getTime() - a.getTime();
const stats = (values: number[]) => ({
  n: values.length,
  p50: percentile(values, 50),
  p95: percentile(values, 95),
  p99: percentile(values, 99),
  max: values.length ? Math.max(...values) : null,
});

describe.skipIf(!enabled || gate.skip)('ATP laptop baseline (M10)', { timeout: 3_600_000 }, () => {
  beforeAll(async () => {
    assertStackReady(gate as Parameters<typeof assertStackReady>[0]);
    fx = new SmtpFixtures();
    org = await fx.organization('atp-baseline');
    domain = await fx.domain(org, 'atp-baseline');
    await fx.destinations(domain, [{ host: MAIL_SINK_HOST, tlsMode: 'opportunistic' }]);
    analyst = await apiSession(fx.prisma, await organizationRef(fx, org), 'security_analyst');
    const executive = await analyst.post('/bec/executives', {
      displayName: EXECUTIVE,
      aliases: [],
      knownAddresses: [`ravi.menon@${domain.name}`],
      title: 'Chief Financial Officer',
      enabled: true,
    });
    expect(executive.status, JSON.stringify(executive.body)).toBe(201);
  }, 300_000);

  afterAll(async () => {
    if (!fx) return;
    await analyst?.remove();
    if (domain) await clearSinkDomain(domain.name, 'all').catch(() => undefined);
    await cleanupAtpRows(fx.prisma, fx.redis, fx.organizationIds);
    await fx.cleanup();
    await purgeDormantQueues();
  }, 900_000);

  it('measures the ATP path on a mixed corpus of 200 messages at concurrency 8', async () => {
    const prisma = fx!.prisma;
    const planned = await corpus();
    expect(planned).toHaveLength(200);
    const histograms: Record<string, [() => Promise<HistogramSnapshot>, HistogramSnapshot?]> = {
      qr_decode: [() => histogramSnapshot('email-worker', 'scan_qr_decode_duration_seconds')],
      campaign_correlation: [
        () => histogramSnapshot('policy-engine', 'campaign_correlation_duration_seconds'),
      ],
      attachment_total: [
        () =>
          histogramSnapshot('email-worker', 'scan_attachment_stage_duration_seconds', {
            stage: 'total',
          }),
      ],
    };
    for (const entry of Object.values(histograms)) entry[1] = await entry[0]();

    const sendStarted = new Date();
    const sent = await sendAll(planned);
    const sendFinished = new Date();
    const dockerStats = await dockerStatsSnapshot();

    // Every message accepted, scanned (round 0 completed) and evaluated by the policy engine.
    const deadline = Date.now() + 40 * 60_000;
    let evaluated = 0;
    while (Date.now() < deadline) {
      evaluated = await prisma.policyExecutionLog.count({
        where: { organizationId: org, evaluationSeq: 0 },
      });
      if (evaluated >= sent.length) break;
      await new Promise((r) => setTimeout(r, 5_000));
    }
    expect(evaluated).toBe(sent.length);

    const messages = await prisma.emailMessage.findMany({
      where: { organizationId: org },
      select: { id: true, receivedAt: true, mtaQueueId: true },
    });
    const scans = await prisma.emailScan.findMany({
      where: { organizationId: org, lifecycleRound: 0 },
      select: { messageId: true, completedAt: true, status: true },
    });
    const logs = await prisma.policyExecutionLog.findMany({
      where: { organizationId: org, evaluationSeq: 0 },
      select: { messageId: true, evaluatedAt: true },
    });
    const kindOf = new Map(sent.map((s) => [s.queueId, s.kind]));
    const scanOf = new Map(scans.map((s) => [s.messageId, s]));
    const logOf = new Map(logs.map((l) => [l.messageId, l]));
    const toScan: number[] = [];
    const toPolicy: number[] = [];
    const byKind = new Map<string, number[]>();
    for (const m of messages) {
      const scan = scanOf.get(m.id);
      const log = logOf.get(m.id);
      if (scan?.completedAt) toScan.push(ms(m.receivedAt, scan.completedAt));
      if (log) {
        const total = ms(m.receivedAt, log.evaluatedAt);
        toPolicy.push(total);
        const kind = kindOf.get(m.mtaQueueId ?? '') ?? 'unknown';
        byKind.set(kind, [...(byKind.get(kind) ?? []), total]);
      }
    }
    const firstAccept = Math.min(...messages.map((m) => m.receivedAt.getTime()));
    const lastEvaluated = Math.max(...logs.map((l) => l.evaluatedAt.getTime()));
    const engines = await prisma.scanEngineResult.findMany({
      where: { organizationId: org, isFinal: true },
      select: { engine: true, durationMs: true },
    });
    const engineDurations: Record<string, ReturnType<typeof stats>> = {};
    for (const engine of [...new Set(engines.map((e) => e.engine))].sort()) {
      engineDurations[engine] = stats(
        engines.filter((e) => e.engine === engine).map((e) => e.durationMs),
      );
    }
    const histogramP95: Record<string, ReturnType<typeof histogramQuantile>> = {};
    for (const [name, [read, before]] of Object.entries(histograms)) {
      histogramP95[name] = histogramQuantile(before!, await read(), 0.95);
    }
    const verdicts: Record<string, number> = {};
    for (const s of scans) verdicts[s.status] = (verdicts[s.status] ?? 0) + 1;

    // GET /reports/atp: 10 uncached computations (distinct whole-hour windows).
    const reportMs: number[] = [];
    const hour = 3_600_000;
    const end = Math.ceil(Date.now() / hour) * hour;
    for (let i = 0; i < 10; i += 1) {
      const from = new Date(end - (24 + i) * hour).toISOString();
      const to = new Date(end).toISOString();
      const started = performance.now();
      const res = await analyst!.get(`/reports/atp?from=${from}&to=${to}`);
      reportMs.push(Math.round(performance.now() - started));
      expect(res.status, JSON.stringify(res.body)).toBe(200);
    }
    const campaigns = await prisma.threatCampaign.count({ where: { organizationId: org } });

    const dockerInfo = await run('docker', ['info', '--format', '{{.NCPU}} {{.MemTotal}}']);
    const result = {
      run: run8,
      startedAt: sendStarted.toISOString(),
      machine: {
        hostCpus: cpus().length,
        hostCpuModel: cpus()[0]?.model,
        hostMemGiB: Math.round(totalmem() / 2 ** 30),
      },
      dockerVm: dockerInfo.stdout.trim(),
      corpus: { total: planned.length, ...MIX, burstSize: BURST_SIZE, concurrency: CONCURRENCY },
      send: { seconds: ms(sendStarted, sendFinished) / 1000 },
      throughput: {
        messages: logs.length,
        acceptToLastEvaluatedSeconds: (lastEvaluated - firstAccept) / 1000,
        messagesPerMinute:
          Math.round((logs.length / ((lastEvaluated - firstAccept) / 60_000)) * 10) / 10,
      },
      latencyMs: {
        acceptToRoundComplete: stats(toScan),
        acceptToPolicyEvaluated: stats(toPolicy),
        acceptToPolicyEvaluatedByKind: Object.fromEntries(
          [...byKind.entries()].sort().map(([k, v]) => [k, stats(v)]),
        ),
      },
      engineDurationsMs: engineDurations,
      histogramP95,
      scanStatuses: verdicts,
      campaigns,
      reportsAtpMs: { calls: reportMs, ...stats(reportMs) },
      dockerStats,
    };
    process.stdout.write(`ATP_BASELINE_RESULT ${JSON.stringify(result)}\n`);
    if (process.env.ATP_BASELINE_OUT) {
      writeFileSync(process.env.ATP_BASELINE_OUT, `${JSON.stringify(result, null, 2)}\n`);
    }
    expect(toPolicy.length).toBe(sent.length);
  });
});
