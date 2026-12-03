import {
  ATTACHMENT_REASON_CODES,
  BEC_REASON_CODES,
  DLP_REASON_CODES,
  REASON_CODE_MAX_LENGTH,
  REASON_CODE_PATTERN,
  RSPAMD_REASON_CODES,
  SANDBOX_REASON_CODES,
  URL_REASON_CODES,
} from '@email-gateway/security-contracts';
import { describe, expect, it } from 'vitest';
import {
  isInformationalAssertion,
  platformProfile,
  RISK_GROUP_DEFINITIONS,
  RISK_INFORMATIONAL_CODES,
  RISK_REASON_CODES,
  RISK_SIGNAL_GROUPS,
  RISK_SIGNALS,
  type RiskSignalDefinition,
  scoreRisk,
  signalForAssertion,
} from './index';
import { build, cleanRows, withBec, withCodes } from './rows.test-support';
import type { RoundRows } from './input';

const PROFILE = platformProfile('rsk-default/1');

/** Rows in which `engine:code` is asserted (bec codes as active rules). */
function rowsAsserting(assertion: string, direction: RoundRows['message']['direction']): RoundRows {
  const [engine, code] = assertion.split(':') as [string, string];
  let rows: RoundRows = { ...cleanRows(), message: { ...cleanRows().message, direction } };
  if (engine === 'bec') rows = withBec(rows, 'suspicious', [code]);
  else rows = withCodes(rows, engine, 'suspicious', [code]);
  return rows;
}

const codeSignals = RISK_SIGNALS.filter((s) => s.source === 'code');

describe('signal map risk-signals/1 (R3)', () => {
  it('every group of the catalog has signals and a consistent rule', () => {
    for (const g of RISK_SIGNAL_GROUPS) {
      expect(RISK_SIGNALS.some((s) => s.group === g)).toBe(true);
      const def = RISK_GROUP_DEFINITIONS[g];
      expect(def.rule === 'max' ? def.cap === null : def.cap !== null).toBe(true);
    }
    expect(RISK_GROUP_DEFINITIONS.engine_failure.capFromProfile).toBe(true);
  });

  it('signal ids are unique and every assertion maps to exactly one signal', () => {
    expect(new Set(RISK_SIGNALS.map((s) => s.id)).size).toBe(RISK_SIGNALS.length);
    for (const s of RISK_SIGNALS) {
      for (const code of s.codes) expect(signalForAssertion(code)?.id).toBe(s.id);
    }
  });

  it('weights are integer points on 0-1000', () => {
    for (const s of RISK_SIGNALS) {
      expect(Number.isInteger(s.weight)).toBe(true);
      expect(s.weight).toBeGreaterThanOrEqual(0);
      expect(s.weight).toBeLessThanOrEqual(1000);
    }
  });

  const rows: [string, RiskSignalDefinition][] = codeSignals.flatMap((s) =>
    s.codes
      .filter((c) => !c.includes(':risk.input.'))
      .map((c) => [c, s] as [string, RiskSignalDefinition]),
  );

  it.each(rows)('%s fires its signal in its directions only', (assertion, signal) => {
    for (const direction of ['inbound', 'outbound', 'internal'] as const) {
      const result = scoreRisk(build(rowsAsserting(assertion, direction)), PROFILE);
      const contribution = result.contributions.find((c) => c.signal === signal.id);
      if (signal.directions.includes(direction)) {
        expect(contribution, `${assertion} ${direction}`).toBeDefined();
        expect(contribution!.codes).toContain(assertion);
        expect(contribution!.group).toBe(signal.group);
        expect(contribution!.weight).toBe(signal.weight);
      } else {
        expect(contribution, `${assertion} ${direction}`).toBeUndefined();
      }
    }
  });

  it('a signal fires once however many codes assert it', () => {
    const r = scoreRisk(
      build(
        withCodes(cleanRows(), 'url', 'suspicious', [
          'url.ip_obfuscated',
          'url.obfuscated_host',
          'url.userinfo',
        ]),
      ),
      PROFILE,
    );
    const c = r.contributions.filter((x) => x.signal === 'url_obfuscation');
    expect(c).toHaveLength(1);
    expect(c[0]!.codes).toEqual([
      'url:url.ip_obfuscated',
      'url:url.obfuscated_host',
      'url:url.userinfo',
    ]);
    expect(r.groups.find((g) => g.group === 'url_structure')?.total).toBe(150);
  });
});

describe('exhaustiveness: every engine code is mapped or informational (R3)', () => {
  // Rule: a code is either asserted by a signal of the map, or informational. Informational by
  // construction: every `engine.*` attempt/size code (its effect is the engine status, R6), every
  // DLP code (DLP enters through its result row: action, severity, coverage) and every sandbox
  // code (the sandbox enters through its outcome). The remaining informational codes are listed
  // explicitly in RISK_INFORMATIONAL_CODES.
  const lists: [string, readonly string[]][] = [
    ['rspamd', RSPAMD_REASON_CODES],
    ['attachment', ATTACHMENT_REASON_CODES],
    ['url', URL_REASON_CODES],
    ['bec', BEC_REASON_CODES],
    ['dlp', DLP_REASON_CODES],
    ['sandbox', SANDBOX_REASON_CODES],
  ];
  it.each(lists)('%s', (engine, codes) => {
    const neither = codes.filter(
      (code) => !signalForAssertion(`${engine}:${code}`) && !isInformationalAssertion(engine, code),
    );
    expect(neither).toEqual([]);
  });

  it('no code is both mapped and listed informational', () => {
    for (const assertion of RISK_INFORMATIONAL_CODES) {
      expect(signalForAssertion(assertion), assertion).toBeUndefined();
    }
  });

  it('every code-asserting entry of the map is a real engine code', () => {
    const known = new Map(lists.map(([e, c]) => [e, new Set(c)]));
    for (const s of codeSignals) {
      for (const assertion of s.codes) {
        const [engine, code] = assertion.split(':') as [string, string];
        if (code.startsWith('risk.input.')) continue;
        expect(known.get(engine)?.has(code), assertion).toBe(true);
      }
    }
  });

  it('an unmapped code contributes 0 and is recorded', () => {
    const r = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['url.brand_new_rule'])),
      PROFILE,
    );
    expect(r.score).toBe(0);
    expect(r.evidence.unmappedCodes).toEqual(['url:url.brand_new_rule']);
    expect(r.reasonCodes).toContain('risk.signal.unmapped_code');
    expect(r.verdict).toBe('unknown');
  });
});

describe('RISK_REASON_CODES', () => {
  it('match the pattern, are at most 64 characters and unique', () => {
    expect(new Set(RISK_REASON_CODES).size).toBe(RISK_REASON_CODES.length);
    for (const code of RISK_REASON_CODES) {
      expect(code).toMatch(REASON_CODE_PATTERN);
      expect(code.length).toBeLessThanOrEqual(REASON_CODE_MAX_LENGTH);
      expect(code.startsWith('risk.')).toBe(true);
    }
  });

  it('cover every signal, hard block, engine status and profile code', () => {
    for (const s of RISK_SIGNALS) expect(RISK_REASON_CODES).toContain(`risk.signal.${s.id}`);
    for (const c of [
      'risk.hard_block.malware_attachment',
      'risk.hard_block.dmarc_reject',
      'risk.engine.sandbox.timeout',
      'risk.engine.rspamd.missing',
      'risk.input.auth_row_missing',
      'risk.trust.denied_auth_failure',
      'risk.floor.engine_unknown',
      'risk.ai.raise_only',
      'risk.profile.foreign_fallback',
      'risk.sandbox.included',
      'risk.scoring_error',
      'risk.level.critical',
    ]) {
      expect(RISK_REASON_CODES).toContain(c);
    }
  });
});

describe('step ATP-1 additive placements (TI8)', () => {
  it('keeps the map version and places the new codes additively', () => {
    expect(signalForAssertion('url:url.tenant_indicator_malicious')?.id).toBe('url_tenant_blocked');
    expect(signalForAssertion('url:url.tenant_blocked')?.id).toBe('url_tenant_blocked');
    expect(signalForAssertion('url:url.tenant_indicator_suspicious')?.id).toBe(
      'domain_feed_suspicious',
    );
    expect(signalForAssertion('url:url.feed_suspicious')?.id).toBe('domain_feed_suspicious');
    expect(signalForAssertion('url:url.intel_low_confidence')).toBeUndefined();
    expect(signalForAssertion('attachment:hash.intel_low_confidence')).toBeUndefined();
    expect(isInformationalAssertion('url', 'url.intel_low_confidence')).toBe(true);
    expect(isInformationalAssertion('attachment', 'hash.intel_low_confidence')).toBe(true);
    // Unchanged existing placements (group, weight) of the signals that gained a code.
    const blocked = RISK_SIGNALS.find((s) => s.id === 'url_tenant_blocked')!;
    expect([blocked.group, blocked.weight]).toEqual(['url_threat', 700]);
    const feed = RISK_SIGNALS.find((s) => s.id === 'domain_feed_suspicious')!;
    expect([feed.group, feed.weight]).toEqual(['reputation_domain', 200]);
    expect(signalForAssertion('url:url.feed_malicious')?.id).toBe('url_known_phishing');
    expect(signalForAssertion('attachment:malware.known_hash')?.id).toBe('attachment_malware');
    expect(signalForAssertion('attachment:hash.known_suspicious')).toBeDefined();
  });

  it('a tenant indicator (M6) fires the tenant hard block like the block list', () => {
    const indicator = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'malicious', ['url.tenant_indicator_malicious'])),
      PROFILE,
    );
    const blockList = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'malicious', ['url.tenant_blocked'])),
      PROFILE,
    );
    expect(indicator.hardBlocks.map((h) => h.id)).toContain('hb.url_tenant_blocked');
    expect(indicator.score).toBe(blockList.score);
    expect(indicator.level).toBe(blockList.level);
    const both = scoreRisk(
      build(
        withCodes(cleanRows(), 'url', 'malicious', [
          'url.tenant_blocked',
          'url.tenant_indicator_malicious',
        ]),
      ),
      PROFILE,
    );
    // Same signal, one contribution (max group): never double counted.
    expect(both.contributions.filter((c) => c.signal === 'url_tenant_blocked')).toHaveLength(1);
    expect(both.score).toBe(blockList.score);
  });

  it('a tenant suspicious indicator (S10) scores like a suspicious feed hit', () => {
    const s10 = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['url.tenant_indicator_suspicious'])),
      PROFILE,
    );
    const s6 = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['url.feed_suspicious'])),
      PROFILE,
    );
    expect(s10.score).toBe(s6.score);
    expect(s10.contributions.map((c) => c.signal)).toEqual(s6.contributions.map((c) => c.signal));
  });

  it('low-confidence intelligence contributes 0 and is not an unmapped code', () => {
    const url = scoreRisk(
      build(
        withCodes(cleanRows(), 'url', 'clean', ['url.intel_low_confidence', 'clean.no_findings']),
      ),
      PROFILE,
    );
    expect(url.score).toBe(0);
    expect(url.evidence.unmappedCodes).toEqual([]);
    const attachment = scoreRisk(
      build(
        withCodes(cleanRows(), 'attachment', 'clean', [
          'hash.intel_low_confidence',
          'clean.no_findings',
        ]),
      ),
      PROFILE,
    );
    expect(attachment.score).toBe(0);
    expect(attachment.evidence.unmappedCodes).toEqual([]);
  });
});

describe('step ATP-2 additive placements (QR9)', () => {
  it('places the QR codes without changing existing signals', () => {
    const qr = RISK_SIGNALS.find((s) => s.id === 'qr_url_threat')!;
    expect(qr).toMatchObject({
      group: 'phishing_content',
      weight: 250,
      trustReducible: false,
      codes: ['url:qr.url_threat'],
    });
    expect([...qr.directions].sort()).toEqual(['inbound', 'internal']);
    expect(signalForAssertion('url:qr.url_threat')?.id).toBe('qr_url_threat');
    expect(signalForAssertion('url:qr.decode_incomplete')?.id).toBe('coverage_limits');
    // risk-signals/2 (ATP-4 A2.2): the per-URL QR marker became the signal qr_url_present.
    expect(signalForAssertion('url:url.from_qr')?.id).toBe('qr_url_present');
    expect(isInformationalAssertion('url', 'url.from_qr')).toBe(false);
    const coverage = RISK_SIGNALS.find((s) => s.id === 'coverage_limits')!;
    expect([coverage.group, coverage.weight]).toEqual(['coverage', 60]);
  });

  it('a QR URL threat adds the quishing signal on top of the URL group (max groups)', () => {
    const urlOnly = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['url.credential_form', 'url.from_qr'])),
      PROFILE,
    );
    const withQr = scoreRisk(
      build(
        withCodes(cleanRows(), 'url', 'suspicious', [
          'url.credential_form',
          'url.from_qr',
          'qr.url_threat',
        ]),
      ),
      PROFILE,
    );
    expect(urlOnly.evidence.unmappedCodes).toEqual([]);
    expect(withQr.evidence.unmappedCodes).toEqual([]);
    expect(withQr.contributions.map((c) => c.signal)).toContain('qr_url_threat');
    expect(urlOnly.contributions.map((c) => c.signal)).not.toContain('qr_url_threat');
    expect(withQr.score).toBeGreaterThan(urlOnly.score);
  });

  it('an incomplete decode is a coverage limit and never scores like a threat', () => {
    const result = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'unknown', ['qr.decode_incomplete'])),
      PROFILE,
    );
    expect(result.evidence.unmappedCodes).toEqual([]);
    expect(result.contributions.map((c) => c.signal).sort()).toEqual([
      'coverage_limits',
      'engine_unknown_url',
    ]);
    expect(result.contributions.map((c) => c.signal)).not.toContain('qr_url_threat');
  });
});

describe('step ATP-3 additive placements (SA12)', () => {
  it('places every new code exactly as the SA12 table', () => {
    const expected: Array<[string, string, number, boolean, string[]]> = [
      [
        'attachment_static_high',
        'attachment_risky',
        450,
        false,
        ['inbound', 'internal', 'outbound'],
      ],
      [
        'attachment_static_medium',
        'attachment_risky',
        200,
        false,
        ['inbound', 'internal', 'outbound'],
      ],
      ['url_suspicious_tld', 'url_structure', 100, true, ['inbound', 'internal', 'outbound']],
      ['url_heuristics_combined', 'url_structure', 120, true, ['inbound', 'internal', 'outbound']],
      ['url_executable_path', 'url_structure', 150, false, ['inbound', 'internal', 'outbound']],
      ['html_body_password_form', 'credential', 300, false, ['inbound', 'internal']],
      [
        'url_download_malware',
        'attachment_malware',
        1000,
        false,
        ['inbound', 'internal', 'outbound'],
      ],
      [
        'url_download_suspicious',
        'attachment_risky',
        350,
        false,
        ['inbound', 'internal', 'outbound'],
      ],
    ];
    for (const [id, group, weight, trust, directions] of expected) {
      const signal = RISK_SIGNALS.find((s) => s.id === id)!;
      expect(signal, id).toMatchObject({ group, weight, trustReducible: trust });
      expect([...signal.directions].sort(), id).toEqual(directions);
    }
    expect(signalForAssertion('attachment:static.office_dde')?.id).toBe('attachment_static_high');
    expect(signalForAssertion('attachment:static.pdf_javascript')?.id).toBe(
      'attachment_static_medium',
    );
    expect(signalForAssertion('url:url.download_executable')?.id).toBe('url_download_suspicious');
    expect(signalForAssertion('attachment:static.analysis_partial')?.id).toBe('coverage_limits');
    expect(signalForAssertion('url:url.document_incomplete')?.id).toBe('coverage_limits');
    expect(signalForAssertion('url:url.download_not_scanned')?.id).toBe(
      'coverage_reputation_unavailable',
    );
    for (const [engine, code] of [
      ['attachment', 'static.embedded_urls'],
      ['attachment', 'static.eicar_test'],
      ['attachment', 'hash.first_seen'],
      ['url', 'url.tld_elevated_risk'],
      ['url', 'url.query_recipient_address'],
      ['url', 'url.from_document'],
      ['url', 'url.download_incomplete'],
      ['url', 'html.script'],
    ] as const) {
      expect(isInformationalAssertion(engine, code), code).toBe(true);
      expect(signalForAssertion(`${engine}:${code}`), code).toBeUndefined();
    }
  });

  it('scores a high static finding, a malicious download and a body password form', () => {
    const office = scoreRisk(
      build(
        withCodes(cleanRows(), 'attachment', 'suspicious', [
          'static.office_dde',
          'hash.first_seen',
        ]),
      ),
      PROFILE,
    );
    expect(office.evidence.unmappedCodes).toEqual([]);
    expect(office.contributions.map((c) => c.signal)).toEqual(['attachment_static_high']);
    const download = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'malicious', ['url.download_malicious'])),
      PROFILE,
    );
    expect(download.contributions.map((c) => c.signal)).toContain('url_download_malware');
    const form = scoreRisk(
      build(withCodes(cleanRows(), 'url', 'suspicious', ['html.password_form', 'html.script'])),
      PROFILE,
    );
    expect(form.evidence.unmappedCodes).toEqual([]);
    expect(form.contributions.map((c) => c.signal)).toEqual(['html_body_password_form']);
  });
});
