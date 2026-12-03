import { parseEnvelopeAddress, parseMailboxList } from '@email-gateway/bec';
import { becSenderIntelEvidenceSchema } from '@email-gateway/security-contracts';
import { sha256Hex } from '@email-gateway/url-security';
import { describe, expect, it } from 'vitest';
import {
  intelValueSha256,
  SenderIntel,
  senderIntelKeys,
  type SenderIdentities,
  type SenderIntelQuery,
} from './sender-intel';

/** Step ATP-4 A3: the bec engine's sender threat-intelligence check (synthetic values only). */
const ORG = 41n;
const THRESHOLDS = { maliciousMin: 80, suspiciousMin: 40 };
const header = (value: string) => parseMailboxList(value).mailboxes[0] ?? null;
const identities = (overrides: Partial<SenderIdentities> = {}): SenderIdentities => ({
  clientIp: '198.51.100.23',
  envelopeFrom: parseEnvelopeAddress('bounce@Mailer.Sender-Example.test'),
  headerFrom: header('Billing <billing@pay.sender-example.test>'),
  ...overrides,
});

type Row = Awaited<ReturnType<SenderIntelQuery>>[number];
const platform = (valueSha256: string, severity: string, confidence: number): Row => ({
  scope: 'platform',
  severity,
  confidence,
  trust: 'high',
  valueSha256,
});
const tenant = (valueSha256: string, severity: string): Row => ({
  scope: 'tenant',
  severity,
  confidence: 100,
  trust: null,
  valueSha256,
});

function intel(rows: (kind: string, hashes: readonly string[]) => Row[], timeoutMs = 1_000) {
  const gates: string[] = [];
  const calls: Array<{ kind: string; hashes: readonly string[]; org: bigint }> = [];
  const check = new SenderIntel({
    query: (kind, hashes, organizationId) => {
      calls.push({ kind, hashes, org: organizationId });
      return Promise.resolve(rows(kind, hashes));
    },
    thresholds: THRESHOLDS,
    metrics: { gate: (gate, scope) => gates.push(`${gate}/${scope}`) },
    timeoutMs,
  });
  return { check, gates, calls };
}

const signal = () => AbortSignal.timeout(5_000);

describe('senderIntelKeys (ATP-4 A3)', () => {
  it('builds at most five keys: IP (+ CIDRs), two addresses, two registrable domains', () => {
    const keys = senderIntelKeys(identities());
    expect(keys.map((k) => k.keyKind)).toEqual(['ip', 'email', 'email', 'domain']);
    expect(keys.length).toBeLessThanOrEqual(5);
    // The IP key also asks for its CIDR candidates.
    expect(keys[0]!.lookups.some((l) => l.kind === 'cidr')).toBe(true);
    // Addresses and domains hashed exactly as the threat-intel package stores them.
    expect(keys[1]!.lookups[0]!.sha256).toBe(sha256Hex('bounce@mailer.sender-example.test'));
    // Both senders share one registrable domain: one domain key.
    expect(keys[3]!.lookups[0]!.sha256).toBe(sha256Hex('sender-example.test'));
    expect(intelValueSha256('email', 'Bounce@MAILER.Sender-Example.test')).toBe(
      keys[1]!.lookups[0]!.sha256,
    );
  });

  it('skips missing or unparseable identities and de-duplicates', () => {
    const same = header('X <bounce@mailer.sender-example.test>');
    const keys = senderIntelKeys(identities({ clientIp: null, headerFrom: same }));
    expect(keys.map((k) => k.keyKind)).toEqual(['email', 'domain']);
    expect(
      senderIntelKeys({ clientIp: 'not-an-ip', envelopeFrom: null, headerFrom: null }),
    ).toEqual([]);
  });
});

describe('SenderIntel.check (ATP-4 A3)', () => {
  it('maps the gate of platform rows: malicious, suspicious, informational', async () => {
    const domain = sha256Hex('sender-example.test');
    const cases: Array<[Row, string]> = [
      [platform(domain, 'high', 95), 'bec.sender.ti_malicious'],
      [platform(domain, 'high', 60), 'bec.sender.ti_suspicious'],
      [platform(domain, 'medium', 10), 'bec.sender.ti_low_confidence'],
    ];
    for (const [row, code] of cases) {
      const { check, gates } = intel((kind) => (kind === 'domain' ? [row] : []));
      const out = await check.check(ORG, identities(), signal());
      expect(out.codes).toEqual([code]);
      expect(gates).toHaveLength(1);
      expect(becSenderIntelEvidenceSchema.parse(out.evidence)).toEqual(out.evidence);
    }
  });

  it("maps the organization's own indicators: high/critical malicious, low/medium suspicious", async () => {
    const ip = sha256Hex('198.51.100.23');
    const high = intel((kind) => (kind === 'ip' ? [tenant(ip, 'critical')] : []));
    expect((await high.check.check(ORG, identities(), signal())).codes).toEqual([
      'bec.sender.ti_malicious',
      'bec.sender.ti_tenant_indicator',
    ]);
    const low = intel((kind) => (kind === 'ip' ? [tenant(ip, 'low')] : []));
    const out = await low.check.check(ORG, identities(), signal());
    expect(out.codes).toEqual(['bec.sender.ti_suspicious', 'bec.sender.ti_tenant_indicator']);
    expect(out.evidence.hits).toEqual([{ keyKind: 'ip', gate: 'suspicious', scope: 'tenant' }]);
    // The lookup is asked for the calling organization only.
    expect(new Set(low.calls.map((c) => c.org))).toEqual(new Set([ORG]));
  });

  it('the strongest hit decides; evidence lists each (kind, gate, scope) once, no values', async () => {
    const domain = sha256Hex('sender-example.test');
    const email = sha256Hex('billing@pay.sender-example.test');
    const { check } = intel((kind) =>
      kind === 'domain'
        ? [platform(domain, 'medium', 50), platform(domain, 'medium', 55)]
        : kind === 'email'
          ? [platform(email, 'critical', 99)]
          : [],
    );
    const out = await check.check(ORG, identities(), signal());
    expect(out.codes).toEqual(['bec.sender.ti_malicious']);
    expect(out.evidence).toEqual({
      v: 1,
      status: 'checked',
      keys: 4,
      hits: [
        { keyKind: 'email', gate: 'malicious', scope: 'platform' },
        { keyKind: 'domain', gate: 'suspicious', scope: 'platform' },
      ],
    });
    expect(JSON.stringify(out)).not.toMatch(/sender-example|198\.51|[0-9a-f]{64}/);
  });

  it('matches a CIDR indicator through the IP key', async () => {
    const { check } = intel((kind, hashes) =>
      kind === 'cidr' && hashes.includes(sha256Hex('198.51.100.0/24'))
        ? [tenant(sha256Hex('198.51.100.0/24'), 'high')]
        : [],
    );
    const out = await check.check(ORG, identities(), signal());
    expect(out.codes[0]).toBe('bec.sender.ti_malicious');
    expect(out.evidence.hits).toEqual([{ keyKind: 'cidr', gate: 'malicious', scope: 'tenant' }]);
  });

  it('no hit: no code; no key: status no_keys', async () => {
    const none = intel(() => []);
    expect(await none.check.check(ORG, identities(), signal())).toEqual({
      codes: [],
      evidence: { v: 1, status: 'checked', keys: 4, hits: [] },
    });
    expect(
      await none.check.check(
        ORG,
        { clientIp: null, envelopeFrom: null, headerFrom: null },
        signal(),
      ),
    ).toEqual({ codes: [], evidence: { v: 1, status: 'no_keys', keys: 0, hits: [] } });
  });

  it('an error or a timeout is bec.sender.ti_unavailable, never a throw', async () => {
    const failing = new SenderIntel({
      query: () => Promise.reject(new Error('lookup failed')),
      thresholds: THRESHOLDS,
      metrics: { gate: () => undefined },
      timeoutMs: 1_000,
    });
    expect((await failing.check(ORG, identities(), signal())).codes).toEqual([
      'bec.sender.ti_unavailable',
    ]);
    const slow = new SenderIntel({
      query: (_kind, _hashes, _org, s) =>
        new Promise((_, reject) => s.addEventListener('abort', () => reject(new Error('aborted')))),
      thresholds: THRESHOLDS,
      metrics: { gate: () => undefined },
      timeoutMs: 20,
    });
    const out = await slow.check(ORG, identities(), signal());
    expect(out).toEqual({
      codes: ['bec.sender.ti_unavailable'],
      evidence: { v: 1, status: 'unavailable', keys: 4, hits: [] },
    });
  });
});
