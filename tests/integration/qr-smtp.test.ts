import { randomBytes, randomUUID } from 'node:crypto';
import QRCode from 'qrcode';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { waitForMessage } from './support/deliveries';
import { purgeDormantQueues } from './support/broker';
import { record } from './support/messaging-stack';
import { waitForRiskRow, signalsOf } from './support/risk';
import { MAIL_SINK_HOST } from './support/routing';
import {
  engineResultsOf,
  REQUIRED_ENGINES,
  scanStackGate,
  sendToMx,
  waitForRoundComplete,
} from './support/scan-stack';
import { SmtpFixtures, type FixtureDomain } from './support/smtp-fixtures';
import { assertStackReady } from './support/smtp-stack';
import { reply } from './support/smtp-tools';
import {
  forgetChains,
  messageUrlsOf,
  qrFindingsOf,
  urlResultsOf,
  urlTestReady,
} from './support/url-stack';
import { clearSinkDomain } from './support/mail-sink';

/**
 * Step ATP-2 QR-code phishing protection end to end through the inbound Postfix
 * (docs/plan/steps/42-atp-qr-code-phishing.md QR1, QR7–QR10, §7 wave 2 "stack"):
 * smtp-tools → postfix:25 → smtp-adapter (EML in MinIO) → email-worker MIME role (the inline PNG
 * part stored in MinIO, an `email_attachments` row with disposition `inline`) → `scan.url` (the
 * url engine reads the image part, decodes it in the `qr-decoder` child pool, extracts the
 * decoded URL with source `qr`, fetches it through the guard against url-test's credential-form
 * page) → round completion with the risk score.
 *
 * The QR PNG is generated at test time (`qrcode`, TEST-ONLY payload under the reserved `.test`
 * corpus); no image or payload text is stored in MySQL: `message_urls` holds the URL (as for any
 * URL), `qr_code_findings` metadata only.
 *
 * Needs the apps profile with an email-worker image built from step ATP-2 (QR decoding on) and
 * url-test (smtp-test profile); skipped cleanly otherwise.
 */
const gate = { ...(await scanStackGate()) };
if (!gate.skip && !(await urlTestReady())) {
  gate.problem = [gate.problem, 'url-test (smtp-test profile) is not running']
    .filter(Boolean)
    .join('\n');
}
const fx = new SmtpFixtures();
const run = randomBytes(4).toString('hex');
/** url-test serves a credential form (password field, cross-origin action) on any path. */
const QR_URL = `http://phish-login.test/account/verify?run=${run}`;
let org = 0n;
let domain: FixtureDomain;

beforeAll(async () => {
  assertStackReady(gate);
  org = await fx.organization('qr-smtp');
  domain = await fx.domain(org, 'qr-smtp');
  await fx.destinations(domain, [{ host: MAIL_SINK_HOST, tlsMode: 'opportunistic' }]);
}, 180_000);

afterAll(async () => {
  if (gate.skip) return;
  if (domain) await clearSinkDomain(domain.name, 'all').catch(() => undefined);
  await fx.cleanup();
  await purgeDormantQueues();
}, 180_000);

/** multipart/related: an HTML body showing an inline (cid) QR PNG, as quishing mail does. */
function qrMessage(options: { from: string; to: string; subject: string; png: Buffer }): string {
  const boundary = `rel-${randomUUID()}`;
  const cid = `qr-${run}@qr.integration.test`;
  const base64 = options.png.toString('base64').replace(/.{1,76}/g, '$&\r\n');
  return [
    `From: ${options.from}`,
    `To: ${options.to}`,
    `Subject: ${options.subject}`,
    `Message-ID: <${randomUUID()}@qr.integration.test>`,
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
    'MIME-Version: 1.0',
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
  ].join('\r\n');
}

const codes = (value: unknown): string[] => (Array.isArray(value) ? (value as string[]) : []);

describe.skipIf(gate.skip)('qr stack: QR code in an inline image', { timeout: 300_000 }, () => {
  it('decodes the inline QR, scans its URL (credential form), stores the finding and scores qr_url_threat', async () => {
    const png = await QRCode.toBuffer(QR_URL, {
      type: 'png',
      errorCorrectionLevel: 'M',
      margin: 4,
      scale: 4,
    });
    await forgetChains([QR_URL]);
    const rcpt = `scan@${domain.name}`;
    const started = Date.now();
    const sent = await sendToMx({
      from: 'it-desk@clean.scan.test',
      to: [rcpt],
      helo: 'mx.clean.scan.test',
      data: qrMessage({
        from: 'it-desk@clean.scan.test',
        to: rcpt,
        subject: 'QR stack: password expiry',
        png,
      }),
    });
    expect(reply(sent, 'DATA-END').code, sent.transcript).toBe(250);
    const message = await waitForMessage(fx.prisma, org, { mtaQueueId: sent.queueId! });
    const round = await waitForRoundComplete(fx.prisma, message, 0, 180_000);
    expect(round).toMatchObject({ status: 'completed', requiredEngines: [...REQUIRED_ENGINES] });
    const urlFinal = (await engineResultsOf(fx.prisma, message)).find(
      (r) => r.isFinal && r.engine === 'url',
    );
    expect(urlFinal, 'url engine final').toBeDefined();
    expect(urlFinal!.errorCode).toBeNull();
    expect(codes(urlFinal!.reasonCodes)).toContain('qr.url_threat');
    expect(codes(urlFinal!.reasonCodes)).not.toContain('qr.decode_incomplete');
    expect((urlFinal!.evidence as { qr?: unknown }).qr).toMatchObject({
      v: 1,
      enabled: true,
      images: 1,
      decoded: 1,
      incomplete: 0,
      symbols: 1,
      limits: [],
    });

    // message_urls: the decoded URL with source qr and the per-URL flag; never in the body.
    const urls = await messageUrlsOf(fx.prisma, message);
    const row = urls.find((u) => u.url === QR_URL);
    expect(row, JSON.stringify(urls.map((u) => u.url))).toBeDefined();
    expect(row).toMatchObject({ organizationId: org, sources: { qr: 1 } });
    expect(codes(row!.flags)).toContain('url.from_qr');
    // url_scan_results: fetched at scan time (QR URLs are prioritized), credential form found.
    const result = (await urlResultsOf(fx.prisma, message)).find((r) => r.urlSeq === row!.urlSeq);
    expect(result).toMatchObject({ fetchStatus: 'completed', rewritten: false });
    expect(['suspicious', 'malicious']).toContain(result!.verdict);
    expect(codes(result!.reasonCodes)).toEqual(
      expect.arrayContaining(['url.credential_form', 'url.from_qr']),
    );

    // qr_code_findings: one decoded inline image naming the URL's seq (metadata only).
    const findings = await qrFindingsOf(fx.prisma, message);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      organizationId: org,
      scanId: round.id,
      imageIndex: 0,
      symbolIndex: 0,
      imageOrigin: 'inline_image',
      imageType: 'png',
      status: 'decoded',
      symbology: 'qr',
      payloadKind: 'url',
      payloadLength: QR_URL.length,
      payloadTruncated: false,
      urlSeq: row!.urlSeq,
      limitCode: null,
      errorCode: null,
    });
    expect(findings[0]!.partIndex).not.toBeNull();

    // Risk (risk-signals/1): the QR URL threat contributes `qr_url_threat` (phishing_content).
    const risk = await waitForRiskRow(fx.prisma, message, round.id);
    expect(signalsOf(risk)).toContain('qr_url_threat');
    record('qr-smtp', {
      round_verdict: round.scanVerdict,
      url_outcome: urlFinal!.outcome,
      url_verdict: result!.verdict,
      risk_score: risk.score,
      smtp_to_scanned_ms: Date.now() - started,
    });
  });
});
