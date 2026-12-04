import { becSenderIntelEvidenceSchema } from '@email-gateway/security-contracts';
import { normalizeFeedEntry } from '@email-gateway/threat-intel';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { IntelLookup } from '../src/scanning/intel/intel-lookup';
import { BecFixtures, type BecEnvelope, BecPipeline, type BecState, plainEml } from './support/bec';
import { IntelFixtures } from './support/intel';
import { ScanFixtures, type ScanMessage } from './support/scan';
import { requireUrlTest, testCaFile, UrlFixtures } from './support/urls';

/**
 * Sender threat intelligence of the bec engine against the real stack (step ATP-4 A3,
 * docs/plan/steps/44-atp-score-response-incidents.md §9): the production lookup (writer, shared
 * Redis cache, `TI_CACHE_HMAC_KEY`, consumer `bec`) over synthetic platform rows of each trust
 * tier and tenant indicators, keyed by the client IP, the envelope/header-From addresses and
 * their registrable domains. A tenant indicator of one organization never affects another; a
 * lookup outage is `bec.sender.ti_unavailable` and the BEC attempt still succeeds; the
 * deterministic BEC verdict is the same with and without a hit. Sender domains are unique per
 * run (`ti-<suffix>-*.test`); no internet, no secret-shaped values.
 */

const fx = new ScanFixtures();
const ufx = new UrlFixtures(fx);
const bfx = new BecFixtures(fx);
const intel = new IntelFixtures(fx.prisma, `bec-${fx.suffix}`);
let ca: ReturnType<typeof testCaFile>;
let pipeline: BecPipeline;

const senderDomain = (label: string): string => `ti-${fx.suffix}-${label}.test`;

beforeAll(async () => {
  ca = testCaFile();
  await requireUrlTest();
  pipeline = BecPipeline.start(fx, ca.path);
});

afterAll(async () => {
  await pipeline?.close();
  await intel.cleanup();
  await bfx.cleanup();
  await ufx.cleanup();
  await fx.cleanup();
  ca?.cleanup();
});

/** The stored `value_sha256` of an indicator, as the intel-worker normalizes feed entries. */
function normalized(type: 'ip' | 'email' | 'domain', raw: string) {
  const outcome = normalizeFeedEntry(
    { value: raw, typeHint: type },
    {
      protectedDomains: [],
      now: new Date(),
      defaults: { severity: 'medium', confidence: 0, category: null, ttlDays: null },
    },
  );
  if (!outcome.ok) throw new Error(`fixture indicator does not normalize (${type})`);
  return { value: outcome.indicator.value, valueSha256: outcome.indicator.valueSha256 };
}

async function indicator(
  type: 'ip' | 'email' | 'domain',
  raw: string,
  options: {
    severity?: 'low' | 'medium' | 'high' | 'critical';
    trust?: 'analyst' | 'high' | 'medium' | 'low';
    confidence?: number;
    organizationId?: bigint;
  } = {},
): Promise<bigint> {
  return intel.indicator({ type, ...normalized(type, raw), category: 'phishing', ...options });
}

/** A tenant with its own active domain (its recipients are `bob@<domain>`). */
async function tenant(label: string): Promise<{ org: bigint; rcpt: string }> {
  const org = await fx.organization(label);
  const domain = `it-becti-${fx.suffix}-${label}.test`;
  await bfx.domain(org, domain);
  return { org, rcpt: `bob@${domain}` };
}

interface SenderRound {
  state: BecState;
  codes: string[];
  senderIntel: unknown;
  verdict: string | null;
}

/** One rspamd → url → bec round of a plain inbound message from `from`. */
async function scanFrom(
  p: BecPipeline,
  to: { org: bigint; rcpt: string },
  from: string,
  envelope: BecEnvelope = {},
): Promise<SenderRound> {
  const eml = plainEml(
    { From: `Accounts <${from}>`, To: to.rcpt, Subject: 'Invoice update' },
    'Please find the updated invoice details attached to the portal.',
  );
  const message: ScanMessage = await bfx.message(to.org, eml, {
    ip: '203.0.113.7',
    helo: 'mail.sender.test',
    from,
    rcpt: [to.rcpt],
    ...envelope,
  });
  const trigger = fx.parsed(message);
  expect(await p.deliver('rspamd', trigger)).toBe('handled');
  expect(await p.deliver('url', trigger)).toBe('handled');
  const [event] = await bfx.stageEvents(message);
  if (!event) throw new Error('no stage trigger written');
  expect(await p.deliver('bec', event)).toBe('handled');
  const state = await bfx.state(message);
  const final = state.finals.find((f) => f.engine === 'bec');
  return {
    state,
    codes: (final?.reasonCodes as string[] | undefined) ?? [],
    senderIntel: (final?.evidence as { senderIntel?: unknown } | null)?.senderIntel ?? null,
    verdict: state.bec[0]?.verdict ?? null,
  };
}

async function counter(p: BecPipeline, pattern: RegExp): Promise<number> {
  const text = await p.text();
  let total = 0;
  for (const line of text.split('\n')) {
    if (pattern.test(line)) total += Number(line.slice(line.lastIndexOf(' ') + 1));
  }
  return total;
}

const SENDER_CODES = [
  'bec.sender.ti_malicious',
  'bec.sender.ti_suspicious',
  'bec.sender.ti_low_confidence',
  'bec.sender.ti_unavailable',
  'bec.sender.ti_tenant_indicator',
];
const senderCodes = (codes: string[]) => codes.filter((c) => SENDER_CODES.includes(c));

describe('bec sender threat intelligence: platform rows through the gate (A3)', () => {
  it('a high-trust listed sender domain is malicious; the deterministic verdict is unchanged', async () => {
    const to = await tenant('platform');
    const listed = senderDomain('listed');
    await indicator('domain', listed, { trust: 'high', severity: 'high' });
    const hit = await scanFrom(pipeline, to, `billing@${listed}`);
    expect(senderCodes(hit.codes)).toEqual(['bec.sender.ti_malicious']);
    expect(becSenderIntelEvidenceSchema.parse(hit.senderIntel)).toEqual({
      v: 1,
      status: 'checked',
      // Client IP, the (de-duplicated) sender address and its registrable domain.
      keys: 3,
      hits: [{ keyKind: 'domain', gate: 'malicious', scope: 'platform' }],
    });
    // No indicator value, hash or source name in the stored evidence.
    expect(JSON.stringify(hit.senderIntel)).not.toContain(listed);
    expect(JSON.stringify(hit.senderIntel)).not.toContain('it-ti-');
    const clean = await scanFrom(pipeline, to, `billing@${senderDomain('clean')}`);
    expect(senderCodes(clean.codes)).toEqual([]);
    expect(clean.senderIntel).toMatchObject({ status: 'checked', hits: [] });
    // Engine-level codes only: the deterministic BEC verdict is the same.
    expect(hit.verdict).toBe(clean.verdict);
    expect(hit.state.bec[0]!.rulesVersion).toBe('bec-map/3');
    expect(
      await counter(
        pipeline,
        /^ti_gate_total\{.*consumer="bec".*gate="malicious".*scope="platform"/,
      ),
    ).toBeGreaterThanOrEqual(1);
    expect(
      await counter(pipeline, /^scan_bec_sender_intel_total\{.*status="checked"/),
    ).toBeGreaterThanOrEqual(2);
  });

  it('a medium-trust client IP is suspicious; a weak address row is informational only', async () => {
    const to = await tenant('tiers');
    await indicator('ip', '198.51.100.44', {
      trust: 'medium',
      severity: 'critical',
      confidence: 100,
    });
    const ip = await scanFrom(pipeline, to, `ops@${senderDomain('ip')}`, { ip: '198.51.100.44' });
    expect(senderCodes(ip.codes)).toEqual(['bec.sender.ti_suspicious']);
    expect(ip.senderIntel).toMatchObject({
      hits: [{ keyKind: 'ip', gate: 'suspicious', scope: 'platform' }],
    });
    const weakAddress = `payroll@${senderDomain('weak')}`;
    await indicator('email', weakAddress, { trust: 'low', severity: 'critical', confidence: 20 });
    const weak = await scanFrom(pipeline, to, weakAddress);
    expect(senderCodes(weak.codes)).toEqual(['bec.sender.ti_low_confidence']);
    expect(weak.senderIntel).toMatchObject({
      hits: [{ keyKind: 'email', gate: 'informational', scope: 'platform' }],
    });
  });
});

describe('bec sender threat intelligence: tenant indicators (A3, TI-I3)', () => {
  it("an organization's own indicator applies to it only (high → malicious, low → suspicious)", async () => {
    const a = await tenant('tenant-a');
    const b = await tenant('tenant-b');
    const address = `ceo@${senderDomain('tenant')}`;
    await indicator('email', address, { organizationId: a.org, severity: 'high' });
    const own = await scanFrom(pipeline, a, address);
    expect(senderCodes(own.codes).sort()).toEqual(
      ['bec.sender.ti_malicious', 'bec.sender.ti_tenant_indicator'].sort(),
    );
    expect(own.senderIntel).toMatchObject({
      hits: [{ keyKind: 'email', gate: 'malicious', scope: 'tenant' }],
    });
    const other = await scanFrom(pipeline, b, address);
    expect(senderCodes(other.codes)).toEqual([]);
    const lowDomain = senderDomain('tenant-low');
    await indicator('domain', lowDomain, { organizationId: b.org, severity: 'low' });
    const low = await scanFrom(pipeline, b, `ap@${lowDomain}`);
    expect(senderCodes(low.codes).sort()).toEqual(
      ['bec.sender.ti_suspicious', 'bec.sender.ti_tenant_indicator'].sort(),
    );
    expect(senderCodes((await scanFrom(pipeline, a, `ap@${lowDomain}`)).codes)).toEqual([]);
  });
});

describe('bec sender threat intelligence: outage and direction (A3)', () => {
  it('a lookup outage is ti_unavailable and the BEC attempt still succeeds', async () => {
    const failing: IntelLookup = {
      query: {
        lookupIndicators: () => Promise.reject(new Error('synthetic intel outage')),
      },
      thresholds: { maliciousMin: 80, suspiciousMin: 40 },
      metrics: { gate: () => undefined },
    } as unknown as IntelLookup;
    const broken = BecPipeline.start(fx, ca.path, { bec: { intel: failing } });
    try {
      const to = await tenant('outage');
      const round = await scanFrom(broken, to, `billing@${senderDomain('outage')}`);
      expect(senderCodes(round.codes)).toEqual(['bec.sender.ti_unavailable']);
      expect(round.senderIntel).toEqual({ v: 1, status: 'unavailable', keys: 3, hits: [] });
      expect(round.state.finals.find((f) => f.engine === 'bec')!.outcome).not.toBe('failed');
      expect(round.state.bec).toHaveLength(1);
      expect(await counter(broken, /^scan_bec_sender_intel_total\{.*status="unavailable"/)).toBe(1);
    } finally {
      await broken.close();
    }
  });

  it('outbound mail is never looked up (BEC skips outbound)', async () => {
    const to = await tenant('outbound');
    const listed = senderDomain('outbound-listed');
    await indicator('domain', listed, { trust: 'high', severity: 'critical' });
    const round = await scanFrom(pipeline, to, `sales@${listed}`, { direction: 'outbound' });
    expect(senderCodes(round.codes)).toEqual([]);
    expect(round.senderIntel).toBeNull();
  });
});
