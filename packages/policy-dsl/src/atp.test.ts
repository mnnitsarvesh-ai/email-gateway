import { describe, expect, it } from 'vitest';
import { buildFacts } from './conditions';
import { validatePolicyDefinition } from './definition';
import { POLICY_FIELDS, TI_MATCH_LEVELS } from './fields';
import { policy, rule, run } from './fixtures.test-support';
import { evaluatePolicyPerRecipient, mergeEscalations } from './per-recipient';
import { intendedActionStatuses } from './result';
import { buildSyntheticInput, type SyntheticFacts } from './synthetic';
import {
  POLICY_ACTION_TYPES,
  POLICY_DSL_VERSION,
  POLICY_INPUT_VERSION,
  POLICY_LIMITS,
  POLICY_NON_TERMINAL_ACTIONS,
} from './vocabulary';
import { snapshotOf } from './fixtures.test-support';

/** Step ATP-4 A4/A5 (ADR-0115, ADR-0116): ATP fields and the ESCALATE action. */

const facts = (f: SyntheticFacts) => buildFacts(buildSyntheticInput(f)).message;
const attachmentFacts = (f: SyntheticFacts) =>
  buildFacts(buildSyntheticInput(f)).lists.attachments.items;
const risk = (score: number, level: 'none' | 'low' | 'medium' | 'high' | 'critical') => ({
  rev0: { score, level, verdict: 'phishing' as const, recommendedAction: 'tag' as const },
});
const scanned = (reasonCodes: string[]): SyntheticFacts['scan'] => ({ reasonCodes });

describe('versions stay unchanged', () => {
  it('keeps policy-dsl/1 and policy-input/1 and adds ESCALATE as a non-terminal action', () => {
    expect(POLICY_DSL_VERSION).toBe('policy-dsl/1');
    expect(POLICY_INPUT_VERSION).toBe('policy-input/1');
    expect(POLICY_ACTION_TYPES.at(-1)).toBe('ESCALATE');
    expect(POLICY_NON_TERMINAL_ACTIONS).toContain('ESCALATE');
    expect(POLICY_LIMITS.actions).toBe(10);
    for (const name of [
      'atp.score',
      'atp.severity',
      'qr.present',
      'qr.url_threat',
      'qr.decode_incomplete',
      'ti.match',
      'ti.sender_match',
      'ti.tenant_indicator',
      'attachment.static_codes',
    ] as const) {
      expect(POLICY_FIELDS[name].aiDerived, name).toBe(false);
      expect(POLICY_FIELDS[name].strictOnly, name).toBe(false);
    }
    expect([...TI_MATCH_LEVELS]).toEqual(['none', 'informational', 'suspicious', 'malicious']);
  });
});

describe('ATP facts (A4)', () => {
  it('atp.score and atp.severity are the view of the risk block; unknown without risk', () => {
    expect(facts({ risk: risk(620, 'high') })).toMatchObject({
      'atp.score': 62,
      'atp.severity': 'high',
    });
    expect(facts({ risk: risk(150, 'low') })['atp.severity']).toBe('low');
    expect(facts({ risk: risk(0, 'none') })['atp.severity']).toBe('low');
    const none = facts({ risk: null });
    expect(none['atp.score']).toBeNull();
    expect(none['atp.severity']).toBeNull();
    // Maximum over revisions (as risk.score / risk.level).
    const both = facts({
      risk: {
        rev0: { score: 320, level: 'medium', verdict: 'spam', recommendedAction: 'tag' },
        rev1: {
          score: 810,
          level: 'critical',
          verdict: 'malware',
          recommendedAction: 'quarantine',
        },
      },
    });
    expect([both['atp.score'], both['atp.severity']]).toEqual([81, 'critical']);
  });

  it('qr.* facts: link marker and round codes, unknown when incomplete', () => {
    const f = facts({
      urls: [{ host: 'qr.example.test', reasonCodes: ['url.from_qr'] }],
      scan: scanned(['qr.url_threat']),
    });
    expect(f['qr.present']).toBe(true);
    expect(f['qr.url_threat']).toBe(true);
    expect(f['qr.decode_incomplete']).toBe(false);
    const missing = facts({ urls: [{ host: 'a.example.test', reasonCodes: null }] });
    expect(missing['qr.present']).toBeNull();
    const notScanned = facts({ trigger: 'parse_failed' });
    expect(notScanned['qr.url_threat']).toBeNull();
  });

  it('ti.match: strongest over links, attachments and the sender; unknown when a hit could hide', () => {
    expect(
      facts({
        urls: [{ host: 'a.example.test', reasonCodes: ['url.feed_suspicious'] }],
        bec: { deterministicVerdict: 'clean' },
        scan: scanned([]),
      })['ti.match'],
    ).toBe('suspicious');
    expect(
      facts({
        attachments: [{ reasonCodes: ['malware.known_hash'] }],
        bec: { deterministicVerdict: 'clean' },
      })['ti.match'],
    ).toBe('malicious');
    expect(
      facts({
        bec: { deterministicVerdict: 'clean' },
        scan: scanned(['bec.sender.ti_malicious']),
      })['ti.match'],
    ).toBe('malicious');
    expect(facts({ bec: { deterministicVerdict: 'clean' }, scan: scanned([]) })['ti.match']).toBe(
      'none',
    );
    // A link without a result could hide a stronger hit: a weaker value is unknown…
    expect(
      facts({
        urls: [
          { host: 'a.example.test', reasonCodes: ['url.intel_low_confidence'] },
          { host: 'b.example.test', reasonCodes: null },
        ],
        bec: { deterministicVerdict: 'clean' },
      })['ti.match'],
    ).toBeNull();
    // …malicious stays definite.
    expect(
      facts({
        urls: [
          { host: 'a.example.test', reasonCodes: ['url.feed_malicious'] },
          { host: 'b.example.test', reasonCodes: null },
        ],
      })['ti.match'],
    ).toBe('malicious');
    // Inbound without a BEC row: the sender is unknown.
    expect(facts({ scan: scanned([]) })['ti.match']).toBeNull();
    expect(facts({ direction: 'outbound', scan: scanned([]) })['ti.match']).toBe('none');
  });

  it('ti.sender_match: unknown without a BEC row; none for outbound', () => {
    expect(facts({ scan: scanned(['bec.sender.ti_suspicious']) })['ti.sender_match']).toBeNull();
    expect(
      facts({
        bec: { deterministicVerdict: 'clean' },
        scan: scanned(['bec.sender.ti_suspicious']),
      })['ti.sender_match'],
    ).toBe('suspicious');
    expect(
      facts({
        direction: 'outbound',
        bec: { deterministicVerdict: 'skipped' },
        scan: scanned(['bec.not_inbound']),
      })['ti.sender_match'],
    ).toBe('none');
  });

  it('ti.tenant_indicator: tenant link codes or the sender tenant marker', () => {
    const bec = { deterministicVerdict: 'clean' as const };
    expect(
      facts({
        urls: [{ host: 'a.example.test', reasonCodes: ['url.tenant_indicator_suspicious'] }],
        bec,
        scan: scanned([]),
      })['ti.tenant_indicator'],
    ).toBe(true);
    expect(
      facts({
        bec,
        scan: scanned(['bec.sender.ti_malicious', 'bec.sender.ti_tenant_indicator']),
      })['ti.tenant_indicator'],
    ).toBe(true);
    expect(facts({ bec, scan: scanned([]) })['ti.tenant_indicator']).toBe(false);
  });

  it('attachment.static_codes: the static codes among the attachment codes', () => {
    const [a, b] = attachmentFacts({
      attachments: [{ reasonCodes: ['static.pdf_launch', 'office.macros'] }, { reasonCodes: null }],
    });
    expect(a!['attachment.static_codes']).toEqual(['static.pdf_launch']);
    expect(b!['attachment.static_codes']).toBeNull();
  });

  it('evaluates the recommended rule atp.severity gte high', () => {
    const def = policy([
      rule(10, { field: 'atp.severity', op: 'gte', value: 'high' }, [{ type: 'ESCALATE' }]),
    ]);
    expect(run({ risk: risk(620, 'high') }, [def]).actions.map((a) => a.type)).toContain(
      'ESCALATE',
    );
    expect(run({ risk: risk(320, 'medium') }, [def]).actions.map((a) => a.type)).not.toContain(
      'ESCALATE',
    );
    // Unknown (no risk row) never matches.
    expect(run({ risk: null }, [def]).actions.map((a) => a.type)).not.toContain('ESCALATE');
  });
});

describe('ESCALATE (A5)', () => {
  it('validates an optional ATP severity (strict params)', () => {
    const doc = (action: Record<string, unknown>) =>
      validatePolicyDefinition(
        policy([rule(10, { field: 'risk.present', op: 'is', value: true }, [action])]),
      );
    expect(doc({ type: 'ESCALATE' }).ok).toBe(true);
    expect(doc({ type: 'ESCALATE', severity: 'critical' }).ok).toBe(true);
    const bad = doc({ type: 'ESCALATE', severity: 'warning' });
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.violations.map((v) => [v.path, v.code])).toEqual([
        ['rules[0].actions[0].severity', 'value_invalid'],
      ]);
    }
    const extra = doc({ type: 'ESCALATE', notify: true });
    expect(extra.ok).toBe(false);
    const twice = doc({ type: 'ESCALATE' });
    expect(twice.ok).toBe(true);
    const dup = validatePolicyDefinition(
      policy([
        rule(10, { field: 'risk.present', op: 'is', value: true }, [
          { type: 'ESCALATE' },
          { type: 'ESCALATE' },
        ]),
      ]),
    );
    expect(dup.ok).toBe(false);
  });

  it('merges to one request with the highest explicit severity, else null; requested', () => {
    const when = { field: 'risk.present', op: 'is', value: true };
    const result = run({ risk: risk(320, 'medium') }, [
      policy([
        rule(10, when, [{ type: 'ESCALATE', severity: 'medium' }]),
        rule(20, when, [{ type: 'ESCALATE', severity: 'critical' }]),
        rule(30, when, [{ type: 'ESCALATE' }]),
      ]),
    ]);
    const escalations = result.actions.filter((a) => a.type === 'ESCALATE');
    expect(escalations).toHaveLength(1);
    expect(escalations[0]).toMatchObject({
      params: { severity: 'critical' },
      origin: 'tenant_rule',
      applicability: 'applies',
    });
    expect(escalations[0]!.ruleRefs).toHaveLength(3);
    const statuses = intendedActionStatuses(result);
    expect(statuses[result.actions.indexOf(escalations[0]!)]).toBe('requested');
    const implicit = run({ risk: risk(320, 'medium') }, [
      policy([rule(10, when, [{ type: 'ESCALATE' }])]),
    ]);
    expect(implicit.actions.find((a) => a.type === 'ESCALATE')?.params).toEqual({
      severity: null,
    });
  });

  it('never relaxes: the disposition is the one without ESCALATE', () => {
    const when = { field: 'risk.present', op: 'is', value: true };
    const f: SyntheticFacts = { risk: risk(900, 'critical') };
    const plain = run(f, [policy([rule(10, when, [{ type: 'TAG', label: 'x' }])])]);
    const escalated = run(f, [
      policy([rule(10, when, [{ type: 'TAG', label: 'x' }, { type: 'ESCALATE' }])]),
    ]);
    expect(escalated.disposition).toBe(plain.disposition);
  });

  it('is merged over recipients (per-recipient evaluation) and by mergeEscalations', () => {
    const def = policy([
      rule(10, { field: 'recipient.address', op: 'equals', value: 'ceo@example.net' }, [
        { type: 'ESCALATE', severity: 'high' },
      ]),
      rule(20, { field: 'risk.present', op: 'is', value: true }, [{ type: 'ESCALATE' }]),
    ]);
    const input = buildSyntheticInput({
      recipients: [{ address: 'ceo@example.net' }, { address: 'staff@example.net' }],
    });
    const evaluation = evaluatePolicyPerRecipient(input, snapshotOf([def]));
    const results = evaluation.recipients?.map((r) => r.result) ?? [evaluation.message];
    expect(mergeEscalations(results)).toMatchObject({ severity: 'high' });
    expect(mergeEscalations([{ actions: [] }])).toBeNull();
  });
});
