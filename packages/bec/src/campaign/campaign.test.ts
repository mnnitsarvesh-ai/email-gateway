import { describe, expect, it } from 'vitest';
import { BecTextTimeoutError, Deadline } from '../text/deadline';
import {
  campaignFingerprints,
  type CampaignFingerprintInput,
  fingerprintValueHash,
  hammingDistance,
  impersonationTargets,
  isTenantDomain,
  MASK_RECIPIENT,
  recipientTokens,
  simhashBands,
  simhashHex,
  TEMPLATE_FINGERPRINT_VERSION,
  templateSimhash,
  templateTokens,
} from './index';

/** Synthetic lure (example.* domains, no real person or organization). */
const lure = (name: string, n: string, url: string) =>
  `Dear ${name},\n\nYour mailbox storage is almost full. Invoice ${n} is overdue. To avoid ` +
  `suspension of your account please verify your password within 24 hours at ${url} .\n\n` +
  `IT Service Desk\nRef ${n}`;
const alice = {
  subject: 'Action required: mailbox quota 98%',
  textBody: lure('Alice Smith', '4411-2290', 'https://login.example.com/a?x=1'),
  recipients: [{ address: 'alice.smith@example.org', displayName: 'Alice Smith' }],
};
const bob = {
  subject: 'Action required: mailbox quota 97%',
  textBody: lure('Bob Jones', '7781-0001', 'https://evil.example.net/zz'),
  recipients: [{ address: 'bjones@example.org', displayName: 'Bob Jones' }],
};
const lunch = {
  subject: 'Lunch on Friday?',
  textBody:
    'Hi team, shall we meet for lunch on Friday at the new place near the office? Let me know ' +
    'who is coming so I can book a table for everyone.',
  recipients: [],
};

describe('templateSimhash (tpl-simhash/1, C2)', () => {
  it('has golden vectors', () => {
    expect(TEMPLATE_FINGERPRINT_VERSION).toBe('tpl-simhash/1');
    const a = templateSimhash(alice)!;
    expect(simhashHex(a.simhash)).toBe('3def54dcc3bf5b87');
    expect(a.shingles).toBe(37);
    expect(simhashHex(templateSimhash(lunch)!.simhash)).toBe('60cc94c236ae8070');
  });

  it('is deterministic', () => {
    const runs = Array.from({ length: 5 }, () => templateSimhash(alice)!.simhash);
    expect(new Set(runs).size).toBe(1);
  });

  it('masks recipients, numbers, URLs, addresses and hash-like tokens (equal hashes)', () => {
    expect(templateSimhash(bob)!.simhash).toBe(templateSimhash(alice)!.simhash);
    const withAddress = templateSimhash({
      ...alice,
      textBody: alice.textBody.replace('IT Service Desk', 'IT Service Desk helpdesk@example.com'),
    })!;
    const otherAddress = templateSimhash({
      ...alice,
      textBody: alice.textBody.replace('IT Service Desk', 'IT Service Desk support@example.net'),
    })!;
    expect(withAddress.simhash).toBe(otherAddress.simhash);
    const token = (t: string) =>
      templateSimhash({ ...alice, textBody: `${alice.textBody} token ${t}` })!.simhash;
    expect(token('a1b2c3d4e5f6a7b8c9d0')).toBe(token('ffee00112233445566778899'));
  });

  it('keeps different templates far apart (Hamming distance > 3)', () => {
    const a = templateSimhash(alice)!.simhash;
    const c = templateSimhash(lunch)!.simhash;
    expect(hammingDistance(a, c)).toBeGreaterThan(3);
  });

  it('returns null for short text (fewer than 8 shingles)', () => {
    expect(templateSimhash({ subject: 'Hi', textBody: 'see you', recipients: [] })).toBeNull();
    expect(templateSimhash({ subject: null, textBody: null, recipients: [] })).toBeNull();
  });

  it('reads HTML when there is no derived text and prefers htmlText', () => {
    const html = `<html><body><p>${lunch.textBody}</p></body></html>`;
    const fromHtml = templateSimhash({ ...lunch, textBody: null, htmlBody: html })!;
    expect(fromHtml.simhash).toBe(templateSimhash(lunch)!.simhash);
    const derived = templateSimhash({ ...lunch, textBody: 'x', htmlText: lunch.textBody })!;
    expect(derived.simhash).toBe(fromHtml.simhash);
  });

  it('respects the deadline', () => {
    let now = 0;
    const deadline = new Deadline(10, () => now);
    now = 11;
    // The deadline reads the clock every 256 checks: a long body crosses that many tokens.
    const long = Array.from({ length: 600 }, (_, i) => `word${String.fromCharCode(97 + (i % 26))}`);
    expect(() =>
      templateSimhash({ subject: 's', textBody: long.join(' '), recipients: [] }, { deadline }),
    ).toThrow(BecTextTimeoutError);
  });

  it('tokenizes with masks and recipient tokens', () => {
    const recipients = recipientTokens([
      { address: 'j.doe7@example.org', displayName: 'Jane Doe' },
    ]);
    expect([...recipients].sort()).toEqual(['doe', 'doe7', 'jane']);
    expect(
      templateTokens(
        'Hi Jane, call 555-0100 or see www.example.com',
        recipients,
        100,
        Deadline.none(),
      ),
    ).toEqual(['hi', MASK_RECIPIENT, 'call', '‹n›', 'or', 'see', '‹u›']);
  });

  it('computes bands and distances', () => {
    expect(simhashBands('3def54dcc3bf5b87')).toEqual(['0:3def', '1:54dc', '2:c3bf', '3:5b87']);
    expect(() => simhashBands('XYZ')).toThrow(RangeError);
    expect(hammingDistance(0n, 0b1011n)).toBe(3);
    const a = 0x3def54dcc3bf5b87n;
    const b = a ^ (1n << 3n) ^ (1n << 20n) ^ (1n << 40n);
    const shared = simhashBands(simhashHex(a)).filter((k) =>
      simhashBands(simhashHex(b)).includes(k),
    );
    expect(hammingDistance(a, b)).toBe(3);
    expect(shared.length).toBeGreaterThanOrEqual(1);
  });
});

describe('campaignFingerprints (fp/1, C2)', () => {
  const base: CampaignFingerprintInput = {
    template: alice,
    clientIp: '192.0.2.77',
    envelopeFromDomain: 'bounce.mailer.example.com',
    fromDomain: 'example.net',
    replyToDomains: ['reply.example.net', 'collect.example.test'],
    dkimAlignedDomain: 'example.net',
    tenantDomains: ['example.org'],
    firedRules: [
      {
        suppressed: null,
        evidence: [
          {
            lookalike: { rule: 'l1', targetKind: 'tenant', targetDomain: 'example.org', score: 90 },
          },
          { profile: { kind: 'executive', id: 'exec-1', match: 'exact' } },
        ],
      },
      {
        suppressed: 'trust',
        evidence: [{ profile: { kind: 'vendor', id: 'v-9', match: 'exact' } }],
      },
    ],
  };

  it('emits every kind in order with value hashes and no template display value', () => {
    const rows = campaignFingerprints(base);
    expect(rows.map((r) => [r.kind, r.displayValue])).toEqual([
      ['template', null],
      ['sender_network', '192.0.2.0/24'],
      ['sender_domain', 'example.com'],
      ['from_domain', 'example.net'],
      ['reply_to_domain', 'example.test'],
      ['dkim_domain', 'example.net'],
      ['impersonation_target', 'domain:example.org'],
      ['impersonation_target', 'executive:exec-1'],
    ]);
    expect(rows[0]!.simhash).toBe(0x3def54dcc3bf5b87n);
    expect(rows[0]!.valueHash).toBe(fingerprintValueHash('template', '3def54dcc3bf5b87'));
    expect(rows[1]!.valueHash).toMatch(/^[0-9a-f]{64}$/);
    expect(rows[1]!.simhash).toBeNull();
  });

  it('never emits a tenant domain as sender or From domain and caps at 8 rows', () => {
    const rows = campaignFingerprints({
      ...base,
      envelopeFromDomain: 'mail.example.org',
      fromDomain: 'example.org',
      replyToDomains: ['a.example', 'b.example', 'c.example'],
    });
    expect(rows.some((r) => r.kind === 'sender_domain' || r.kind === 'from_domain')).toBe(false);
    expect(rows.filter((r) => r.kind === 'reply_to_domain')).toHaveLength(2);
    expect(rows.length).toBeLessThanOrEqual(8);
    expect(isTenantDomain('example.org', ['mail.example.org'])).toBe(true);
    expect(isTenantDomain('example.com', ['example.org'])).toBe(false);
  });

  it('omits From equal to the envelope domain and impersonation without evidence', () => {
    const rows = campaignFingerprints({
      ...base,
      fromDomain: 'news.example.com',
      firedRules: [],
      template: lunch,
    });
    expect(rows.map((r) => r.kind)).not.toContain('from_domain');
    expect(rows.map((r) => r.kind)).not.toContain('impersonation_target');
    expect(impersonationTargets(base.firedRules)).toEqual([
      'domain:example.org',
      'executive:exec-1',
    ]);
  });

  it('keeps IPv6 /48 networks and skips a missing client IP', () => {
    const v6 = campaignFingerprints({ ...base, clientIp: '2001:db8:1:2::5' });
    expect(v6.find((r) => r.kind === 'sender_network')?.displayValue).toBe('2001:db8:1::/48');
    expect(campaignFingerprints({ ...base, clientIp: null }).map((r) => r.kind)).not.toContain(
      'sender_network',
    );
  });
});
