import { describe, expect, it } from 'vitest';
import { templateBands } from '@email-gateway/security-contracts';
import {
  CAMPAIGN_TEMPLATE_MAX_DISTANCE,
  campaignKeyHash,
  hammingDistance64,
  indicatorKeys,
  isMalicious,
  isThreat,
  memberAtpSeverity,
  type MessageFacts,
  sameTemplate,
  strongKeys,
  templateSimhash,
  worseVerdict,
} from './keys';

const h = (c: string) => c.repeat(64);
const facts = (over: Partial<MessageFacts> = {}): MessageFacts => ({
  organizationId: 1n,
  messageId: 10n,
  receivedAt: new Date('2026-11-01T10:00:00.000Z'),
  scanId: 20n,
  lifecycleRound: 0,
  recipientCount: 2,
  scanVerdict: 'clean',
  risk: { level: 'low', score: 120, hardBlocks: 0 },
  fingerprints: [
    { kind: 'template', valueHash: h('1'), simhash: 0x3def54dcc3bf5b87n, displayValue: null },
    { kind: 'sender_domain', valueHash: h('2'), simhash: null, displayValue: 'example.com' },
  ],
  urls: [
    {
      urlSha256: h('a'),
      registrableDomain: 'example.net',
      url: 'https://login.example.net/x',
      verdict: 'malicious',
    },
    {
      urlSha256: h('b'),
      registrableDomain: 'example.org',
      url: 'https://www.example.org/',
      verdict: 'suspicious',
    },
    {
      urlSha256: h('c'),
      registrableDomain: 'example.info',
      url: 'https://example.info',
      verdict: 'clean',
    },
  ],
  attachments: [
    { sha256: h('d'), typeFamily: 'image', verdict: 'clean' },
    { sha256: h('e'), typeFamily: 'image', verdict: 'suspicious' },
    { sha256: h('f'), typeFamily: 'document', verdict: 'clean' },
  ],
  ...over,
});

/** Step ATP-5 C3: strong and weak keys of one message. */
describe('campaign keys', () => {
  it('derives template bands, the template, flagged URLs and domains, flagged attachments', () => {
    const keys = strongKeys(facts(), ['example.org']);
    expect(keys.map((k) => k.kind)).toEqual([
      'template_band',
      'template_band',
      'template_band',
      'template_band',
      'template',
      'url',
      'url_domain',
      'attachment_sha256',
    ]);
    // Only the flagged URL of a foreign domain: the tenant's own (suspicious) URL and the clean
    // one never seed or join.
    expect(keys.find((k) => k.kind === 'url')?.hash).toBe(h('a'));
    expect(keys.filter((k) => k.kind === 'template_band').map((k) => k.hash)).toEqual(
      templateBands('3def54dcc3bf5b87').map((b) => campaignKeyHash('template_band', b)),
    );
    // example.org is a tenant domain; example.info is clean: only example.net.
    expect(keys.find((k) => k.kind === 'url_domain')?.hash).toBe(
      campaignKeyHash('url_domain', 'example.net'),
    );
    // Clean attachments (an image, a document) are no keys; the flagged image is.
    expect(keys.filter((k) => k.kind === 'attachment_sha256').map((k) => k.hash)).toEqual([h('e')]);
  });

  it('never makes keys of clean or unscanned URLs and attachments', () => {
    const keys = strongKeys(
      facts({
        fingerprints: [],
        urls: [
          { urlSha256: h('a'), registrableDomain: 'example.net', url: 'https://x', verdict: null },
          {
            urlSha256: h('b'),
            registrableDomain: 'example.net',
            url: 'https://y',
            verdict: 'unknown',
          },
          {
            urlSha256: h('c'),
            registrableDomain: 'example.net',
            url: 'https://z',
            verdict: 'clean',
          },
        ],
        attachments: [{ sha256: h('f'), typeFamily: 'document', verdict: 'unknown' }],
      }),
      [],
    );
    expect(keys).toEqual([]);
  });

  it('measures template distance on the full 64-bit SimHash', () => {
    const a = 0xbdef54dcc3bf5b87n;
    expect(hammingDistance64(a, a)).toBe(0);
    expect(hammingDistance64(a, a ^ 0b1011n)).toBe(3);
    expect(hammingDistance64(0n, (1n << 64n) - 1n)).toBe(64);
    expect(sameTemplate(a, a ^ (1n << 63n) ^ (1n << 1n) ^ 1n)).toBe(true);
    expect(CAMPAIGN_TEMPLATE_MAX_DISTANCE).toBe(3);
    // One shared band (top 16 bits), the rest inverted: a chance band collision, not a template.
    const collision = (a & 0xffff_0000_0000_0000n) | (~a & 0xffff_ffff_ffffn);
    expect(templateBands(collision.toString(16).padStart(16, '0'))[0]).toBe(
      templateBands(a.toString(16))[0],
    );
    expect(sameTemplate(a, collision)).toBe(false);
    expect(templateSimhash(facts())).toBe(0x3def54dcc3bf5b87n);
    expect(templateSimhash(facts({ fingerprints: [] }))).toBeNull();
  });

  it('has no template keys without a template fingerprint', () => {
    const keys = strongKeys(facts({ fingerprints: [] }), []);
    expect(keys.some((k) => k.kind.startsWith('template'))).toBe(false);
  });

  it('builds indicators without template bands, with display values and verdicts', () => {
    const rows = indicatorKeys(facts(), ['example.org']);
    expect(rows.map((r) => r.kind).sort()).toEqual(
      [
        'attachment_sha256',
        'attachment_sha256',
        'sender_domain',
        'template',
        'url',
        'url',
        'url_domain',
      ].sort(),
    );
    // The tenant's own URL is no indicator either; the clean foreign one is (with its verdict).
    expect(rows.find((r) => r.kind === 'url' && r.hash === h('b'))).toBeUndefined();
    expect(rows.find((r) => r.kind === 'url' && r.hash === h('c'))?.verdict).toBe('clean');
    expect(rows.find((r) => r.kind === 'template')?.displayValue).toBe('3def54dcc3bf5b87');
    expect(rows.find((r) => r.kind === 'url_domain')).toMatchObject({
      displayValue: 'example.net',
      verdict: 'malicious',
    });
  });

  it('classifies threats and malicious members (C3, C5)', () => {
    expect(isThreat(facts())).toBe(false);
    expect(isThreat(facts({ risk: { level: 'medium', score: 320, hardBlocks: 0 } }))).toBe(true);
    expect(isThreat(facts({ scanVerdict: 'suspicious' }))).toBe(true);
    expect(isThreat(facts({ risk: null, scanVerdict: 'spam' }))).toBe(false);
    expect(isMalicious(facts({ scanVerdict: 'malicious' }))).toBe(true);
    expect(isMalicious(facts({ risk: { level: 'critical', score: 900, hardBlocks: 1 } }))).toBe(
      true,
    );
    expect(memberAtpSeverity(facts({ risk: { level: 'none', score: 0, hardBlocks: 0 } }))).toBe(
      'low',
    );
    expect(memberAtpSeverity(facts({ risk: null }))).toBeNull();
  });

  it('keeps the worse indicator verdict', () => {
    expect(worseVerdict(null, 'clean')).toBe('clean');
    expect(worseVerdict('clean', 'unknown')).toBe('unknown');
    expect(worseVerdict('malicious', 'suspicious')).toBe('malicious');
  });
});
