import { canonicalJson, sha256Hex } from '@email-gateway/risk-scoring';
import { describe, expect, it } from 'vitest';
import { POLICY_FIELDS } from './fields';
import { policy, rule, run } from './fixtures.test-support';
import { rowCorpus } from './golden-corpus.test-support';
import golden from './golden-input-sha256.json';
import { brandPolicyKey, buildPolicyInput, type PolicyRoundRows } from './input';
import { POLICY_FIELD_PRESENTATION } from './presentation';
import { POLICY_INPUT_VERSION } from './vocabulary';

/** Step ATP-7 G1/G2 (ADR-0118): the `brand.targets` field and the T3/T4 trust codes. */

const TENANT_ID = '01890a5d-ac96-774b-bcce-b302099a8057';
const hash = (value: unknown) => sha256Hex(canonicalJson(value));
const inbound = (): PolicyRoundRows => rowCorpus().find(([n]) => n === 'inbound-scanned')![1];

const withRules = (rules: unknown[], codes: string[] = []): PolicyRoundRows => {
  const rows = inbound();
  return {
    ...rows,
    bec: { deterministicVerdict: 'suspicious', verdict: 'suspicious', rules },
    finals: rows.finals.map((f) =>
      f.engine === 'bec' ? { ...f, outcome: 'suspicious', reasonCodes: codes } : f,
    ),
  };
};

const d2 = (brand: unknown, suppressed: string | null = null) => ({
  id: 'D2',
  code: 'bec.display_name.brand_mismatch',
  suppressed,
  evidence: [{ header: 'From', brand }],
});

describe('brand.targets (G1)', () => {
  it('is an inbound codes field labelled "Targeted brands" in the BEC group', () => {
    expect(POLICY_FIELDS['brand.targets']).toMatchObject({
      type: 'codes',
      ops: ['contains_any', 'contains_all', 'exists'],
      directions: ['inbound'],
      aiDerived: false,
      values: null,
    });
    expect(POLICY_FIELD_PRESENTATION['brand.targets']).toMatchObject({
      label: 'Targeted brands',
      group: 'bec',
    });
  });

  it('builds keys from platform ids and tenant public ids', () => {
    expect(brandPolicyKey('platform', 'paypal')).toBe('platform.paypal');
    expect(brandPolicyKey('platform', 'bank-of-x')).toBe('platform.bank_of_x');
    expect(brandPolicyKey('tenant', TENANT_ID)).toBe('tenant.01890a5dac96774bbcceb302099a8057');
    expect(brandPolicyKey('platform', 'x'.repeat(60))).toBeNull();
    expect(brandPolicyKey('platform', 'Bad Id')).toBeNull();
  });

  it('derives sorted unique keys from unsuppressed rule evidence only', () => {
    const input = buildPolicyInput(
      withRules([
        d2({ source: 'tenant', id: TENANT_ID }),
        {
          id: 'L3',
          code: 'bec.lookalike.sender_brand',
          suppressed: null,
          evidence: [
            { brand: { source: 'platform', id: 'paypal' } },
            { brand: { source: 'tenant', id: TENANT_ID } },
          ],
        },
        {
          id: 'K3',
          code: 'bec.link.lookalike',
          suppressed: 'trust',
          evidence: [{ urls: [1], brand: { source: 'platform', id: 'chase' } }],
        },
        // Malformed or foreign shapes are ignored.
        { id: 'R3', code: 'bec.reply_to.lookalike', suppressed: null, evidence: [{ brand: 7 }] },
      ]),
    );
    expect(input.version).toBe(POLICY_INPUT_VERSION);
    expect(input.bec?.brandTargets).toEqual([
      'platform.paypal',
      `tenant.${TENANT_ID.replace(/-/g, '')}`,
    ]);
  });

  it('omits the key without brands: every stored input hash is unchanged', () => {
    const rows = inbound();
    const plain = buildPolicyInput(rows);
    expect(plain.bec).not.toBeNull();
    expect('brandTargets' in plain.bec!).toBe(false);
    expect(hash(plain)).toBe((golden as Record<string, string>)['rows:inbound-scanned']);
    const noBrand = buildPolicyInput(withRules([{ ...d2(undefined), evidence: [{}] }]));
    expect('brandTargets' in noBrand.bec!).toBe(false);
  });

  it('evaluates: matches keys, [] with a BEC row, unknown without one', () => {
    const p = policy([
      rule(1, { field: 'brand.targets', op: 'contains_any', value: ['platform.paypal'] }, [
        { type: 'TAG', label: 'brand' },
      ]),
    ]);
    const exists = policy([
      rule(1, { field: 'brand.targets', op: 'exists' }, [{ type: 'TAG', label: 'brand' }]),
    ]);
    const matched = (r: ReturnType<typeof run>) => r.matchedRules.map((m) => m.ruleId);
    const bec = { deterministicVerdict: 'suspicious' as const };
    expect(matched(run({ bec: { ...bec, brandTargets: ['platform.paypal'] } }, [p]))).toEqual([
      'r1',
    ]);
    expect(matched(run({ bec: { ...bec, brandTargets: ['platform.chase'] } }, [p]))).toEqual([]);
    expect(matched(run({ bec }, [exists]))).toEqual([]);
    expect(matched(run({ bec: { ...bec, brandTargets: ['tenant.abc'] } }, [exists]))).toEqual([
      'r1',
    ]);
    expect(matched(run({}, [p]))).toEqual([]);
  });

  it('treats T3 as authenticated and T4 as unauthenticated trust', () => {
    const code = (c: string) =>
      buildPolicyInput(withRules([{ id: 'T3', code: c, suppressed: null, evidence: [] }], [c])).bec!
        .trustedCode;
    expect(code('bec.trusted_relationship')).toBe('authenticated');
    expect(code('bec.trusted_relationship_unauthenticated')).toBe('unauthenticated');
  });
});
