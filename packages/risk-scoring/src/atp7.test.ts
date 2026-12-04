import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256Hex } from './canonical';
import { RISK_SIGNAL_CONFIDENCE } from './confidence';
import {
  accountInputRiskLevel,
  buildScoringInput,
  RiskInputError,
  type RoundRows,
  scoringInputSchema,
} from './input';
import { platformProfile, scoreRisk } from './index';
import { build, cleanRows, final, setFinal } from './rows.test-support';
import { isInformationalAssertion, riskSignal, signalForAssertion } from './signals';

/** Step ATP-7 (ADR-0118): risk-input/2 with the ATO account fact, and the bec-map/3 signals. */

const snapshot = (riskLevel: string, extra: Record<string, unknown> = {}) => ({
  version: 'bec-account-risk/1',
  accountKnown: true,
  riskScore: riskLevel === 'critical' ? 90 : riskLevel === 'high' ? 70 : 20,
  riskLevel,
  incidentActive: false,
  ...extra,
});

function outboundRows(accountRisk: unknown, becOutcome: 'skipped' | 'suspicious' = 'skipped') {
  const rows = cleanRows();
  const codes =
    becOutcome === 'skipped'
      ? ['bec.not_inbound']
      : ['bec.outbound.account_at_risk', 'bec.outbound.compromised_financial_request'];
  return setFinal(
    {
      ...rows,
      message: { ...rows.message, direction: 'outbound' },
      bec: {
        deterministicVerdict: becOutcome,
        verdict: becOutcome,
        rules:
          becOutcome === 'skipped'
            ? []
            : [
                { code: 'bec.outbound.account_at_risk', suppressed: null },
                { code: 'bec.outbound.compromised_financial_request', suppressed: null },
              ],
        accountRisk,
      },
    } satisfies RoundRows,
    final('bec', becOutcome, codes),
  );
}

describe('risk-input/2 (G7)', () => {
  it('leaves every input without the account fact (and its hash) unchanged', () => {
    const rows = cleanRows();
    const plain = build(rows);
    expect(plain.version).toBe('risk-input/1');
    const hash = sha256Hex(canonicalJson(plain));
    // An inbound round never carries the fact, whatever the column holds.
    const inbound = buildScoringInput(
      { ...rows, bec: { ...rows.bec!, accountRisk: snapshot('critical') } },
      0,
    );
    expect(sha256Hex(canonicalJson(inbound))).toBe(hash);
    for (const accountRisk of [undefined, null, snapshot('low'), snapshot('medium')]) {
      const input = buildScoringInput(outboundRows(accountRisk), 0);
      expect(input.version).toBe('risk-input/1');
      expect('account' in input).toBe(false);
    }
    const withoutColumn = buildScoringInput(outboundRows(undefined), 0);
    const withNull = buildScoringInput(outboundRows(null), 0);
    expect(canonicalJson(withNull)).toBe(canonicalJson(withoutColumn));
  });

  it('is risk-input/2 exactly with an outbound/internal high or critical snapshot', () => {
    for (const level of ['high', 'critical'] as const) {
      const input = buildScoringInput(outboundRows(snapshot(level)), 0);
      expect(input.version).toBe('risk-input/2');
      expect(input.account).toEqual({ riskLevel: level });
    }
    const internal = outboundRows(snapshot('high'));
    const input = buildScoringInput(
      { ...internal, message: { ...internal.message, direction: 'internal' } },
      0,
    );
    expect(input.account).toEqual({ riskLevel: 'high' });
    // The schema ties the version to the field.
    const v1 = build(cleanRows());
    expect(scoringInputSchema.safeParse({ ...v1, version: 'risk-input/2' }).success).toBe(false);
    expect(scoringInputSchema.safeParse({ ...input, version: 'risk-input/1' }).success).toBe(false);
    expect(scoringInputSchema.safeParse({ ...v1, account: { riskLevel: 'high' } }).success).toBe(
      false,
    );
    expect(
      scoringInputSchema.safeParse({ ...input, account: { riskLevel: 'medium' } }).success,
    ).toBe(false);
  });

  it('refuses a malformed snapshot (R13 error row, never a partial input)', () => {
    expect(() => buildScoringInput(outboundRows({ riskLevel: 'high' }), 0)).toThrow(RiskInputError);
    expect(() => buildScoringInput(outboundRows(snapshot('severe')), 0)).toThrow(RiskInputError);
    expect(() =>
      buildScoringInput(outboundRows(snapshot('high', { address: 'x@y.test' })), 0),
    ).toThrow(RiskInputError);
    expect(accountInputRiskLevel(outboundRows(null))).toBeNull();
  });

  it('scores ato_account_risk (max group; outbound/internal) and records the input version', () => {
    const resolved = platformProfile('rsk-default/1');
    const critical = scoreRisk(buildScoringInput(outboundRows(snapshot('critical')), 0), resolved);
    expect(critical.versions.input).toBe('risk-input/2');
    expect(
      critical.contributions.find((c) => c.signal === 'ato_account_risk_critical'),
    ).toMatchObject({ codes: ['account:risk.critical'], confidence: 'high' });
    expect(critical.score).toBeGreaterThanOrEqual(500);
    const high = scoreRisk(buildScoringInput(outboundRows(snapshot('high')), 0), resolved);
    expect(high.contributions.map((c) => c.signal)).toContain('ato_account_risk_high');
    expect(high.score).toBeGreaterThanOrEqual(300);
    const none = scoreRisk(buildScoringInput(outboundRows(snapshot('medium')), 0), resolved);
    expect(none.versions.input).toBe('risk-input/1');
    expect(none.contributions.map((c) => c.signal)).not.toContain('ato_account_risk_high');
    // Evaluate mode: O2 adds the outbound intent signal; O1 is informational (the input carries it).
    const evaluated = scoreRisk(
      buildScoringInput(outboundRows(snapshot('critical'), 'suspicious'), 0),
      resolved,
    );
    expect(evaluated.contributions.map((c) => c.signal)).toEqual(
      expect.arrayContaining(['ato_account_risk_critical', 'bec_outbound_compromised_request']),
    );
    expect(evaluated.evidence.unmappedCodes).toEqual([]);
  });
});

describe('bec-map/3 signals (G8)', () => {
  it('maps the new codes additively', () => {
    expect(riskSignal('sender_new_domain')).toMatchObject({
      group: 'reputation_domain',
      weight: 150,
      trustReducible: true,
      directions: ['inbound'],
      codes: ['bec:bec.sender.new_domain'],
    });
    expect(riskSignal('bec_sender_domain_changed')).toMatchObject({
      group: 'bec_history',
      weight: 150,
      directions: ['inbound'],
    });
    expect(riskSignal('bec_forged_reply')).toMatchObject({
      group: 'bec_history',
      weight: 100,
      directions: ['inbound'],
    });
    expect(riskSignal('bec_outbound_compromised_request')).toMatchObject({
      group: 'bec_intent',
      weight: 350,
      trustReducible: false,
      directions: ['outbound', 'internal'],
    });
    for (const id of ['ato_account_risk_high', 'ato_account_risk_critical']) {
      expect(riskSignal(id)).toMatchObject({
        group: 'bec_impersonation',
        trustReducible: false,
        directions: ['outbound', 'internal'],
        source: 'input',
      });
      expect(RISK_SIGNAL_CONFIDENCE[id]).toBe('high');
    }
    expect(riskSignal('ato_account_risk_high')!.weight).toBe(300);
    expect(riskSignal('ato_account_risk_critical')!.weight).toBe(500);
    expect(signalForAssertion('bec:bec.trusted_relationship_unauthenticated')?.id).toBe(
      'trusted_sender_unauthenticated',
    );
    for (const code of [
      'bec.trusted_relationship',
      'bec.outbound.account_at_risk',
      'bec.outbound.phishing_link',
      'bec.sender.domain_age_unavailable',
    ]) {
      expect(isInformationalAssertion('bec', code), code).toBe(true);
    }
  });

  it('treats T3 as an authenticated and T4 as an unauthenticated trusted sender', () => {
    const rows = cleanRows();
    const withCode = (code: string) =>
      buildScoringInput(
        setFinal(
          { ...rows, bec: { ...rows.bec!, rules: [{ code, suppressed: null }] } },
          final('bec', 'clean', [code, 'clean.below_threshold']),
        ),
        0,
      ).bec!.trustedSender;
    expect(withCode('bec.trusted_relationship')).toBe('authenticated');
    expect(withCode('bec.trusted_relationship_unauthenticated')).toBe('unauthenticated');
    expect(withCode('bec.trusted_sender')).toBe('authenticated');
  });
});
