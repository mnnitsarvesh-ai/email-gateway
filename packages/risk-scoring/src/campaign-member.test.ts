import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256Hex } from './canonical';
import {
  buildScoringInput,
  campaignInputSeverity,
  campaignMembershipForRound,
  scoringInputSchema,
} from './input';
import { build, cleanRows } from './rows.test-support';
import { platformProfile, scoreRisk } from './index';
import { riskSignal } from './signals';
import { RISK_SIGNAL_CONFIDENCE } from './confidence';

/** Step ATP-5 C9 (ADR-0117 §5): the `campaign_member` signal and the optional input fact. */
describe('campaign_member (C9)', () => {
  it('is a trust-reducible inbound input signal of phishing_content worth 300, confidence medium', () => {
    expect(riskSignal('campaign_member')).toMatchObject({
      group: 'phishing_content',
      weight: 300,
      trustReducible: true,
      directions: ['inbound'],
      source: 'input',
      codes: ['campaign:member.medium', 'campaign:member.high', 'campaign:member.critical'],
    });
    expect(RISK_SIGNAL_CONFIDENCE.campaign_member).toBe('medium');
  });

  it('leaves the input and its hash unchanged without membership', () => {
    const rows = cleanRows();
    const plain = build(rows);
    expect('campaign' in plain).toBe(false);
    const hash = sha256Hex(canonicalJson(plain));
    for (const campaign of [
      undefined,
      null,
      { severities: [] },
      { severities: ['low' as const] },
    ]) {
      const input = buildScoringInput({ ...rows, campaign }, 0);
      expect('campaign' in input).toBe(false);
      expect(sha256Hex(canonicalJson(input))).toBe(hash);
    }
    // A stored risk-input/1 without the field still parses.
    expect(scoringInputSchema.safeParse(JSON.parse(canonicalJson(plain))).success).toBe(true);
  });

  it('takes the highest severity ≥ medium and scores it for inbound mail only', () => {
    const rows = { ...cleanRows(), campaign: { severities: ['low', 'high', 'medium'] as const } };
    const input = buildScoringInput(
      { ...rows, campaign: { severities: [...rows.campaign.severities] } },
      0,
    );
    expect(input.campaign).toEqual({ severity: 'high' });
    const resolved = platformProfile('rsk-default/1');
    const result = scoreRisk(input, resolved);
    const contribution = result.contributions.find((c) => c.signal === 'campaign_member');
    expect(contribution).toMatchObject({ codes: ['campaign:member.high'], confidence: 'medium' });
    expect(result.score).toBeGreaterThanOrEqual(300);
    const outbound = buildScoringInput(
      {
        ...rows,
        message: { ...rows.message, direction: 'outbound' },
        campaign: { severities: ['critical'] },
      },
      0,
    );
    expect(scoreRisk(outbound, resolved).contributions.map((c) => c.signal)).not.toContain(
      'campaign_member',
    );
    expect(scoringInputSchema.safeParse({ ...input, campaign: { severity: 'low' } }).success).toBe(
      false,
    );
  });

  it('counts only memberships created before the round started (the shared read rule)', () => {
    const started = new Date('2026-11-01T10:00:00.000Z');
    expect(
      campaignMembershipForRound(
        [
          { campaignSeverity: 'medium', joinedAt: new Date('2026-11-01T09:59:59.999Z') },
          { campaignSeverity: 'critical', joinedAt: started },
          { campaignSeverity: 'high', joinedAt: new Date('2026-11-01T10:00:00.001Z') },
        ],
        started,
      ),
    ).toEqual({ severities: ['medium'] });
    expect(campaignMembershipForRound([], started)).toBeUndefined();
    expect(campaignInputSeverity({ severities: ['low'] })).toBeNull();
    expect(campaignInputSeverity(undefined)).toBeNull();
  });
});
