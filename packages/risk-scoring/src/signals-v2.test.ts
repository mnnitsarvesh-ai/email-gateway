import { RISK_CONFIDENCES } from '@email-gateway/security-contracts';
import { describe, expect, it } from 'vitest';
import {
  canonicalJson,
  contributionConfidence,
  isInformationalAssertion,
  levelRank,
  platformProfile,
  RISK_ASSERTION_CONFIDENCE,
  RISK_RESERVED_SIGNAL_IDS,
  RISK_SIGNAL_CONFIDENCE,
  RISK_SIGNAL_IDS,
  RISK_SIGNAL_MAP_VERSION,
  RISK_SIGNAL_MAP_VERSIONS,
  RISK_SIGNALS,
  riskResultConsistencyIssues,
  riskResultStrictSchema,
  scoreRisk,
  signalForAssertion,
} from './index';
import { build, cleanRows, withBec, withCodes } from './rows.test-support';

/** Step ATP-4 A2 (ADR-0115): `risk-signals/2`. */
const PROFILE = platformProfile('rsk-default/1');
const signal = (id: string) => RISK_SIGNALS.find((s) => s.id === id)!;

describe('risk-signals/2: versions, new signals and reserved ids', () => {
  it('scores with /2 and accepts both stored versions', () => {
    expect(RISK_SIGNAL_MAP_VERSION).toBe('risk-signals/2');
    expect([...RISK_SIGNAL_MAP_VERSIONS]).toEqual(['risk-signals/1', 'risk-signals/2']);
    expect(scoreRisk(build(cleanRows()), PROFILE).versions.signalMap).toBe('risk-signals/2');
  });

  it('adds qr_url_present, sender_ti_malicious and sender_ti_suspicious as designed', () => {
    expect(signal('qr_url_present')).toMatchObject({
      group: 'url_structure',
      codes: ['url:url.from_qr'],
      weight: 40,
      trustReducible: true,
    });
    expect(signal('sender_ti_malicious')).toMatchObject({
      group: 'url_threat',
      codes: ['bec:bec.sender.ti_malicious'],
      weight: 600,
      trustReducible: false,
    });
    expect(signal('sender_ti_suspicious')).toMatchObject({
      group: 'reputation_domain',
      codes: ['bec:bec.sender.ti_suspicious'],
      weight: 200,
      trustReducible: false,
    });
    for (const id of ['qr_url_present', 'sender_ti_malicious', 'sender_ti_suspicious']) {
      expect([...signal(id).directions].sort(), id).toEqual(['inbound', 'internal']);
    }
    for (const code of [
      'bec.sender.ti_low_confidence',
      'bec.sender.ti_unavailable',
      'bec.sender.ti_tenant_indicator',
    ]) {
      expect(signalForAssertion(`bec:${code}`), code).toBeUndefined();
      expect(isInformationalAssertion('bec', code), code).toBe(true);
    }
  });

  it('maps campaign_member since step ATP-5 C9 and reserves nothing', () => {
    expect([...RISK_RESERVED_SIGNAL_IDS]).toEqual([]);
    expect(RISK_SIGNAL_IDS).toContain('campaign_member');
    for (const id of RISK_RESERVED_SIGNAL_IDS) expect(RISK_SIGNAL_IDS).not.toContain(id);
  });
});

describe('risk-signals/2: confidence (A2.1)', () => {
  it('has a default confidence for every signal and nothing else', () => {
    expect(Object.keys(RISK_SIGNAL_CONFIDENCE).sort()).toEqual([...RISK_SIGNAL_IDS].sort());
    for (const c of Object.values(RISK_SIGNAL_CONFIDENCE)) expect(RISK_CONFIDENCES).toContain(c);
  });

  it('refines only assertions of the map', () => {
    for (const [assertion, c] of Object.entries(RISK_ASSERTION_CONFIDENCE)) {
      expect(signalForAssertion(assertion), assertion).toBeDefined();
      expect(RISK_CONFIDENCES).toContain(c);
    }
  });

  it('follows the TI gate: feed malicious and tenant indicators high, suspicious medium', () => {
    const conf = (assertion: string) =>
      contributionConfidence(signalForAssertion(assertion)!, [assertion]);
    expect(conf('url:url.feed_malicious')).toBe('high');
    expect(conf('url:url.tenant_indicator_malicious')).toBe('high');
    expect(conf('url:url.tenant_indicator_suspicious')).toBe('high');
    expect(conf('url:url.feed_suspicious')).toBe('medium');
    expect(conf('attachment:malware.known_hash')).toBe('high');
    expect(conf('attachment:hash.known_suspicious')).toBe('medium');
    expect(conf('bec:bec.sender.ti_malicious')).toBe('high');
    expect(conf('bec:bec.sender.ti_suspicious')).toBe('medium');
    expect(conf('attachment:static.pdf_launch')).toBe('high');
    expect(conf('url:url.from_qr')).toBe('medium');
    expect(conf('url:url.content_incomplete')).toBe('low');
    expect(conf('rspamd:status.failed')).toBe('low');
    // Highest among the assertions of one contribution.
    const feed = signalForAssertion('url:url.feed_suspicious')!;
    expect(
      contributionConfidence(feed, [
        'url:url.feed_suspicious',
        'url:url.tenant_indicator_suspicious',
      ]),
    ).toBe('high');
  });

  it('gives every /2 contribution a confidence and never changes points', () => {
    const rows = withCodes(cleanRows(), 'url', 'suspicious', [
      'url.feed_suspicious',
      'url.new_domain',
      'url.text_mismatch',
      'url.from_qr',
    ]);
    const r = scoreRisk(build(rows), PROFILE);
    expect(riskResultStrictSchema.safeParse(r).success).toBe(true);
    expect(riskResultConsistencyIssues(r)).toEqual([]);
    for (const c of r.contributions) {
      expect(c.confidence, c.signal).toBeDefined();
      // Points: weight × multiplier (platform 1000 ‰) — confidence plays no part.
      expect(c.applied).toBe(Math.floor((c.weight * 1000) / 1000));
    }
    expect(r.contributions.find((c) => c.signal === 'domain_feed_suspicious')?.confidence).toBe(
      'medium',
    );
    expect(r.contributions.find((c) => c.signal === 'qr_url_present')?.confidence).toBe('medium');
  });

  it('is deterministic: the same input gives a byte-identical result incl. confidence', () => {
    const rows = withBec(
      withCodes(cleanRows(), 'url', 'malicious', ['url.feed_malicious', 'url.from_qr']),
      'suspicious',
      ['bec.content.urgency'],
      { finalCodes: ['bec.content.urgency', 'bec.sender.ti_malicious'] },
    );
    const a = scoreRisk(build(rows), PROFILE);
    const b = scoreRisk(build(structuredClone(rows)), PROFILE);
    expect(canonicalJson(b)).toBe(canonicalJson(a));
    expect(a.contributions.every((c) => c.confidence !== undefined)).toBe(true);
  });
});

describe('risk-signals/2: de-duplication and QR weight', () => {
  it('a sender TI hit and a URL feed hit of the same listed domain count once (url_threat max)', () => {
    const urlOnly = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'malicious', ['url.feed_malicious'])),
      PROFILE,
    );
    const both = scoreRisk(
      build(
        withBec(withCodes(cleanRows(), 'url', 'malicious', ['url.feed_malicious']), 'clean', [], {
          finalCodes: ['clean.below_threshold', 'bec.sender.ti_malicious'],
        }),
      ),
      PROFILE,
    );
    const group = (r: typeof both) => r.groups.find((g) => g.group === 'url_threat')!;
    expect(group(both).total).toBe(group(urlOnly).total);
    expect(both.contributions.map((c) => c.signal)).toContain('sender_ti_malicious');
    expect(both.score).toBe(urlOnly.score);
  });

  it('a suspicious sender hit and a suspicious domain feed hit share reputation_domain', () => {
    const domainOnly = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['url.feed_suspicious'])),
      PROFILE,
    );
    const both = scoreRisk(
      build(
        withBec(withCodes(cleanRows(), 'url', 'suspicious', ['url.feed_suspicious']), 'clean', [], {
          finalCodes: ['clean.below_threshold', 'bec.sender.ti_suspicious'],
        }),
      ),
      PROFILE,
    );
    expect(both.score).toBe(domainOnly.score);
  });

  it('a sender TI malicious hit alone raises the message to high without a hard block', () => {
    const r = scoreRisk(
      build(
        withBec(cleanRows(), 'clean', [], {
          finalCodes: ['clean.below_threshold', 'bec.sender.ti_malicious'],
        }),
      ),
      PROFILE,
    );
    expect(r.score).toBe(600);
    expect(r.level).toBe('high');
    expect(r.hardBlocks).toEqual([]);
    expect(r.contributions[0]).toMatchObject({ signal: 'sender_ti_malicious', confidence: 'high' });
  });

  it('qr_url_present alone stays below low; it adds to other URL-structure evidence', () => {
    const qr = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'clean', ['clean.no_findings', 'url.from_qr'])),
      PROFILE,
    );
    expect(qr.score).toBe(40);
    expect(levelRank(qr.level)).toBeLessThan(levelRank('low'));
    const mismatch = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['url.text_mismatch'])),
      PROFILE,
    );
    const both = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['url.text_mismatch', 'url.from_qr'])),
      PROFILE,
    );
    expect(both.score).toBe(mismatch.score + 40);
  });

  it('the sender TI outage and low-confidence codes contribute nothing and are not unmapped', () => {
    const r = scoreRisk(
      build(
        withBec(cleanRows(), 'clean', [], {
          finalCodes: [
            'clean.below_threshold',
            'bec.sender.ti_unavailable',
            'bec.sender.ti_low_confidence',
            'bec.sender.ti_tenant_indicator',
          ],
        }),
      ),
      PROFILE,
    );
    expect(r.score).toBe(0);
    expect(r.evidence.unmappedCodes).toEqual([]);
  });
});
