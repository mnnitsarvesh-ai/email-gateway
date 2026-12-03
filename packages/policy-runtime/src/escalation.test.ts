import { describe, expect, it } from 'vitest';
import type { PolicyEvaluationResult } from '@email-gateway/policy-dsl';
import { detectActionStatus } from './copy-round';
import {
  atpSeverityOfInput,
  decidingRiskRevision,
  escalateMessage,
  escalationRequestOf,
  ruleRefParts,
} from './escalation';

/** Step ATP-4 A5, A7: the shared ESCALATE execution pieces. */
const REF = '0190a6f2-7b3c-7def-8abc-0123456789ab#3/escalate-high';
const rev = (level: 'none' | 'low' | 'medium' | 'high' | 'critical') =>
  ({ level, verdict: 'phishing', reasonCodes: ['risk.level.high'] }) as never;
const action = (severity: string | null, refs = [REF]) =>
  ({
    type: 'ESCALATE',
    params: { severity },
    origin: 'tenant_rule',
    ruleRefs: refs,
    applicability: 'applies',
  }) as PolicyEvaluationResult['actions'][number];
const result = (actions: PolicyEvaluationResult['actions']) =>
  ({ actions }) as PolicyEvaluationResult;

describe('ATP severity of the deciding revision (A7)', () => {
  it('folds the deciding level; revision 1 only when strictly higher; null without risk', () => {
    expect(atpSeverityOfInput({ risk: { rev0: rev('none'), rev1: null } })).toBe('low');
    expect(atpSeverityOfInput({ risk: { rev0: rev('medium'), rev1: rev('critical') } })).toBe(
      'critical',
    );
    const r0 = rev('high');
    expect(decidingRiskRevision({ risk: { rev0: r0, rev1: rev('high') } })).toBe(r0);
    expect(atpSeverityOfInput({ risk: { rev0: null, rev1: null } })).toBeNull();
  });
});

describe('the ESCALATE request (A5)', () => {
  it('merges the message and recipient results: highest explicit severity, else null', () => {
    expect(escalationRequestOf({ message: result([]), recipients: null })).toBeNull();
    expect(
      escalationRequestOf({
        message: result([action(null)]),
        recipients: [{ result: result([action('high')]) }] as never,
      }),
    ).toEqual({ severity: 'high', ruleRefs: [REF] });
    expect(
      escalationRequestOf({ message: result([action(null)]), recipients: null })?.severity,
    ).toBeNull();
  });

  it('parses a rule ref into public ids', () => {
    expect(ruleRefParts(REF)).toEqual({
      policyId: '0190a6f2-7b3c-7def-8abc-0123456789ab',
      ruleId: 'escalate-high',
    });
    expect(ruleRefParts('nope')).toBeNull();
    expect(ruleRefParts(undefined)).toBeNull();
  });

  it('is none without ESCALATE and not applicable without the message row (no store call)', async () => {
    const store = {} as never;
    const tx = {
      emailMessage: { findFirst: () => Promise.resolve(null) },
      messageIdentity: { findUnique: () => Promise.resolve(null) },
    } as never;
    const base = {
      organizationId: 1n,
      messageId: 2n,
      receivedAt: new Date(),
      input: { risk: { rev0: null, rev1: null } },
      evaluationSeq: 0,
      now: new Date(),
    };
    expect(
      await escalateMessage(store, tx, {
        ...base,
        evaluation: { message: result([]), recipients: null },
      }),
    ).toBe('none');
    expect(
      await escalateMessage(store, tx, {
        ...base,
        evaluation: { message: result([action(null)]), recipients: null },
      }),
    ).toBe('not_applicable');
  });

  it('records ESCALATE of a detect evaluation as requested only when executed', () => {
    expect(detectActionStatus(action(null), 'inbound')).toBe('not_applicable');
    expect(detectActionStatus(action(null), 'inbound', 'executed')).toBe('requested');
    expect(detectActionStatus(action(null), 'outbound', 'executed')).toBe('requested');
  });
});
