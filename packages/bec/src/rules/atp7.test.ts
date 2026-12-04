import { describe, expect, it } from 'vitest';
import {
  buildHistoryUpdates,
  canonicalHistoryName,
  contextKeyHash,
  historyReadKeys,
  nameDomainFingerprint,
} from '../history/keys';
import type { AuthResultRow } from '../identity/alignment';
import { loadBecStaticData } from '../static-data';
import {
  AI_FEATURE_NAMES,
  AI_RULE_FEATURE_IDS,
  BEC_RULE_BY_ID,
  BEC_SUPPRESSIBLE_RULE_IDS,
  BEC_TRUST_NEUTRALIZED_RULE_IDS,
  type BecRuleId,
} from './codes';
import { BEC_DEFAULT_RULE_SETTINGS } from './defaults';
import { senderDomainAgeTarget } from './domain-age';
import { evaluateBecRules, hasReplyPrefix, tenantBrandEntries } from './evaluate';
import {
  unavailableOutboundObservations,
  type OutboundObservations,
} from './outbound-observations';
import { evaluateOutboundBecRules, type OutboundAccountRisk } from './outbound-rules';
import { findTrustedRelationship } from './trust';
import type {
  BecEvaluationInput,
  BecTenantData,
  HistoryRow,
  HistorySnapshot,
  SenderDomainAge,
  TenantProtectedBrand,
  TrustedRelationship,
} from './types';

/** Step ATP-7 (bec-map/3): tenant brands, relationships, N1, M1, Y1 and the outbound O-rules. */

const data = loadBecStaticData();
const NOW = new Date('2026-12-04T00:00:00Z');
const RECEIVED = new Date('2026-12-03T09:15:00.000Z');
const LATER = new Date('2027-03-01T00:00:00Z');
const EARLIER = new Date('2026-11-01T00:00:00Z');
const BRAND_ID = '01890a5d-ac96-774b-bcce-b302099a8057';
const REL_ID = '01890a5d-ac96-774b-bcce-b302099a8058';
const REL_ID_2 = '01890a5d-ac96-774b-bcce-b302099a8059';

const pass = (d: string): AuthResultRow => ({
  spf: 'pass',
  spfDomain: d,
  dkim: 'pass',
  dkimSignatures: [{ domain: d, result: 'pass', selector: 's1' }],
  dmarc: 'pass',
  dmarcPolicy: 'reject',
  dmarcDomain: d,
  arc: null,
});
const noAuth = (d: string): AuthResultRow => ({
  spf: 'none',
  spfDomain: null,
  dkim: 'none',
  dkimSignatures: [],
  dmarc: 'none',
  dmarcPolicy: null,
  dmarcDomain: d,
  arc: null,
});

const brand = (over: Partial<TenantProtectedBrand> = {}): TenantProtectedBrand => ({
  publicId: BRAND_ID,
  name: 'Contoso Pay',
  aliases: ['ContosoPayments'],
  domains: ['contosopay.test'],
  ...over,
});

const relationship = (over: Partial<TrustedRelationship> = {}): TrustedRelationship => ({
  publicId: REL_ID,
  senderKind: 'domain',
  senderValue: 'partnerco.test',
  recipientAddress: 'finance@acmecorp.test',
  expiresAt: LATER,
  ...over,
});

const tenant = (over: Partial<BecTenantData> = {}): BecTenantData => ({
  tenantDomains: ['acmecorp.test'],
  executives: [],
  vendors: [
    {
      publicId: 'vendor-1',
      name: 'Globex Supplies',
      aliases: [],
      domains: ['globexsupplies.test'],
      knownSenders: [],
      paymentChangeSensitive: false,
    },
  ],
  trustedSenders: [],
  suppressions: [],
  freemailExtraDomains: [],
  extraProtectedDomains: [],
  ...over,
});

interface Over {
  from?: string;
  headers?: Record<string, string[]>;
  auth?: AuthResultRow | null;
  envelopeFrom?: string;
  recipients?: string[];
  subject?: string | null;
  text?: string;
  tenant?: Partial<BecTenantData>;
  history?: BecEvaluationInput['history'];
  url?: BecEvaluationInput['url'];
  senderDomainAge?: SenderDomainAge;
}

function input(over: Over = {}): BecEvaluationInput {
  const from = over.from ?? 'John Miller <john.miller@partnerco.test>';
  const auth = over.auth === undefined ? pass('partnerco.test') : over.auth;
  return {
    headers: { From: [from], ...over.headers },
    envelope: {
      direction: 'inbound',
      envelopeFrom: over.envelopeFrom ?? 'john.miller@partnerco.test',
      recipients: over.recipients ?? ['finance@acmecorp.test'],
      clientIp: '198.51.100.23',
      receivedAt: RECEIVED,
    },
    auth: auth === null ? { state: 'missing' } : { state: 'available', row: auth },
    url: over.url ?? { state: 'available', rows: [] },
    text: {
      subject: over.subject === undefined ? 'Hello' : over.subject,
      textBody: { content: over.text ?? 'See you at the meeting on Thursday.', truncated: false },
      htmlBody: null,
      parseIncomplete: false,
    },
    tenant: tenant(over.tenant),
    history: over.history ?? 'disabled',
    ...(over.senderDomainAge !== undefined ? { senderDomainAge: over.senderDomainAge } : {}),
  };
}

const run = (over: Over = {}) =>
  evaluateBecRules(input(over), BEC_DEFAULT_RULE_SETTINGS, data, { now: NOW });
const active = (r: ReturnType<typeof run>) =>
  r.firedRules.filter((x) => x.suppressed === null).map((x) => x.id);
const fires = (id: BecRuleId, over: Over) =>
  expect(active(run(over)), `${id} should fire`).toContain(id);
const silent = (id: BecRuleId, over: Over) =>
  expect(active(run(over)), `${id} should not fire`).not.toContain(id);
const rule = (r: ReturnType<typeof run>, id: BecRuleId) => r.firedRules.find((x) => x.id === id);

const row = (count: number, over: Partial<HistoryRow> = {}): HistoryRow => ({
  messageCount: count,
  firstSeenAt: EARLIER,
  lastSeenAt: EARLIER,
  infra: [],
  ...over,
});
const snapshot = (over: Partial<HistorySnapshot> = {}): HistorySnapshot => ({
  sender: null,
  pairs: [null],
  fingerprintHash: null,
  ...over,
});

describe('bec-map/3 table (G9)', () => {
  it('weights, severities and lists of the appended rules', () => {
    const expected: Array<[BecRuleId, string, string, number]> = [
      ['N1', 'identity', 'medium', 15],
      ['M1', 'history', 'medium', 20],
      ['Y1', 'history', 'medium', 15],
      ['T3', 'engine', 'info', 0],
      ['T4', 'engine', 'medium', 15],
      ['O1', 'identity', 'high', 40],
      ['O2', 'intent', 'critical', 45],
      ['O3', 'link', 'high', 40],
    ];
    for (const [id, category, severity, weight] of expected) {
      expect(BEC_RULE_BY_ID.get(id), id).toMatchObject({ category, severity, weight });
    }
    for (const id of ['N1', 'M1', 'Y1'] as const) {
      expect(BEC_TRUST_NEUTRALIZED_RULE_IDS.has(id)).toBe(true);
      expect(BEC_SUPPRESSIBLE_RULE_IDS).toContain(id);
    }
    for (const id of ['T3', 'T4', 'O1', 'O2', 'O3'] as const) {
      expect(BEC_TRUST_NEUTRALIZED_RULE_IDS.has(id)).toBe(false);
      expect(BEC_SUPPRESSIBLE_RULE_IDS).not.toContain(id);
    }
    // The AI feature vector keeps the bec-map/1 rules only.
    expect(AI_RULE_FEATURE_IDS).toHaveLength(49);
    expect(AI_RULE_FEATURE_IDS.at(-1)).toBe('T2');
    expect(AI_FEATURE_NAMES).toHaveLength(70);
  });
});

describe('G1 tenant brands: D2', () => {
  const brands = { protectedBrands: [brand()] };
  it('fires on the name or an alias as a contiguous token sequence, with brand evidence', () => {
    const r = run({ from: 'Contoso Pay Billing <billing@contoso-billing.test>', tenant: brands });
    expect(active(r)).toContain('D2');
    expect(rule(r, 'D2')!.evidence[0]!.brand).toEqual({ source: 'tenant', id: BRAND_ID });
    fires('D2', { from: 'ContosoPayments <x@other.test>', tenant: brands });
    // Confusable letters (Cyrillic о) through the skeleton tokens.
    fires('D2', { from: 'Cоntoso Pay <x@other.test>', tenant: brands });
  });
  it('false positives: order, partial words, brand and tenant domains, short single tokens', () => {
    silent('D2', { from: 'Pay Contoso <x@other.test>', tenant: brands });
    silent('D2', { from: 'Contosopay Team <x@other.test>', tenant: brands });
    silent('D2', { from: 'Contoso Payroll <x@other.test>', tenant: brands });
    silent('D2', { from: 'Contoso Pay <billing@contosopay.test>', tenant: brands });
    silent('D2', {
      from: 'Contoso Pay <billing@acmecorp.test>',
      auth: pass('acmecorp.test'),
      envelopeFrom: 'billing@acmecorp.test',
      tenant: brands,
    });
    const short = { protectedBrands: [brand({ name: 'Zed', aliases: [], domains: [] })] };
    silent('D2', { from: 'Zed <x@other.test>', tenant: short });
    const four = { protectedBrands: [brand({ name: 'Zeta', aliases: [], domains: [] })] };
    fires('D2', { from: 'Zeta <x@other.test>', tenant: four });
    // Another organization's brand list (absent here) never matches.
    silent('D2', { from: 'Contoso Pay <x@other.test>' });
  });
  it('platform brands win and carry their platform id', () => {
    const r = run({ from: 'PayPal Contoso Pay <x@other.test>', tenant: brands });
    expect(rule(r, 'D2')!.evidence[0]!.brand).toEqual({ source: 'platform', id: 'paypal' });
  });
});

describe('G1 tenant brands: L3 / R3 / K3', () => {
  const brands = { protectedBrands: [brand()] };
  it('L3 on a lookalike of a tenant brand domain, with the brand public id', () => {
    const r = run({
      from: 'Billing <billing@contosopay-secure.test>',
      auth: pass('contosopay-secure.test'),
      envelopeFrom: 'billing@contosopay-secure.test',
      tenant: brands,
    });
    expect(active(r)).toContain('L3');
    expect(rule(r, 'L3')!.evidence[0]).toMatchObject({
      lookalike: { targetKind: 'brand', targetDomain: 'contosopay.test' },
      brand: { source: 'tenant', id: BRAND_ID },
    });
  });
  it('R3 on a Reply-To lookalike of a tenant brand domain', () => {
    const r = run({ headers: { 'Reply-To': ['pay@c0ntosopay.test'] }, tenant: brands });
    expect(active(r)).toContain('R3');
    expect(rule(r, 'R3')!.evidence[0]!.brand).toEqual({ source: 'tenant', id: BRAND_ID });
  });
  it('a brand without domains is no lookalike target; entries use tenant-<id>', () => {
    expect(tenantBrandEntries([brand({ domains: [] })])).toEqual([]);
    expect(tenantBrandEntries([brand()])).toEqual([
      {
        id: `tenant-${BRAND_ID}`,
        label: 'contosopay',
        officialDomains: ['contosopay.test'],
        source: 'tenant',
      },
    ]);
  });
  it('K3 carries the first brand of the lookalike URLs', () => {
    const r = run({
      url: {
        state: 'available',
        rows: [
          { urlSeq: 0, verdict: 'clean', reasonCodes: [] },
          {
            urlSeq: 3,
            verdict: 'suspicious',
            reasonCodes: ['url.lookalike_combosquat'],
            brands: [{ source: 'tenant', id: BRAND_ID }],
          },
        ],
      },
    });
    expect(rule(r, 'K3')!.evidence[0]).toEqual({
      urls: [3],
      brand: { source: 'tenant', id: BRAND_ID },
    });
    const plain = run({
      url: {
        state: 'available',
        rows: [{ urlSeq: 1, verdict: 'suspicious', reasonCodes: ['url.lookalike_combosquat'] }],
      },
    });
    expect(rule(plain, 'K3')!.evidence[0]).toEqual({ urls: [1] });
  });
});

describe('G2 trusted relationships: T3 / T4', () => {
  const urgent = 'Please process the wire transfer today, it is urgent.';
  it('T3: every recipient covered and authenticated → neutralizes the B7 rules', () => {
    const r = run({ text: urgent, tenant: { trustedRelationships: [relationship()] } });
    expect(active(r)).toContain('T3');
    expect(rule(r, 'T3')!.evidence[0]!.relationship).toEqual({ id: REL_ID, recipients: 1 });
    expect(rule(r, 'C4')!.suppressed).toBe('trust');
    expect(r.anyRuleFired).toBe(false);
  });
  it('matches the exact From address too', () => {
    fires('T3', {
      tenant: {
        trustedRelationships: [
          relationship({ senderKind: 'address', senderValue: 'John.Miller@partnerco.test' }),
        ],
      },
    });
    silent('T3', {
      tenant: {
        trustedRelationships: [
          relationship({ senderKind: 'address', senderValue: 'other@partnerco.test' }),
        ],
      },
    });
  });
  it('one recipient not covered, expired, or another sender → nothing', () => {
    const rels = { trustedRelationships: [relationship()] };
    silent('T3', { recipients: ['finance@acmecorp.test', 'ceo@acmecorp.test'], tenant: rels });
    silent('T4', { recipients: ['finance@acmecorp.test', 'ceo@acmecorp.test'], tenant: rels });
    fires('T3', {
      recipients: ['finance@acmecorp.test', 'ceo@acmecorp.test'],
      tenant: {
        trustedRelationships: [
          relationship(),
          relationship({ publicId: REL_ID_2, recipientAddress: 'CEO@acmecorp.test' }),
        ],
      },
    });
    silent('T3', { tenant: { trustedRelationships: [relationship({ expiresAt: EARLIER })] } });
    silent('T3', { tenant: { trustedRelationships: [relationship({ senderValue: 'x.test' })] } });
  });
  it('T4 without authentication: nothing neutralized', () => {
    const r = run({
      text: urgent,
      auth: noAuth('partnerco.test'),
      tenant: { trustedRelationships: [relationship()] },
    });
    expect(active(r)).toContain('T4');
    expect(active(r)).not.toContain('T3');
    expect(rule(r, 'C4')!.suppressed).toBeNull();
  });
  it('T1 takes precedence (no relationship rule)', () => {
    const r = run({
      tenant: {
        trustedSenders: [
          { publicId: 't-1', kind: 'domain', value: 'partnerco.test', expiresAt: null },
        ],
        trustedRelationships: [relationship()],
      },
    });
    expect(active(r)).toContain('T1');
    expect(active(r)).not.toContain('T3');
  });
  it('more recipients than the bound never match', () => {
    const recipients = Array.from({ length: 51 }, (_, i) => `u${i}@acmecorp.test`);
    expect(
      findTrustedRelationship(
        recipients.map((r) => relationship({ recipientAddress: r })),
        recipients,
        { fromAddress: 'john.miller@partnerco.test', fromReg: 'partnerco.test', now: NOW },
      ),
    ).toBeNull();
  });
});

describe('G3 sender-domain age: N1', () => {
  it('fires on new only, with domainAge evidence; trust-neutralized', () => {
    const r = run({ senderDomainAge: 'new' });
    expect(active(r)).toContain('N1');
    expect(rule(r, 'N1')!.evidence[0]!.domainAge).toEqual({ status: 'new' });
    for (const age of ['established', 'not_found', 'not_checked'] as const) {
      silent('N1', { senderDomainAge: age });
    }
    silent('N1', {});
    const trusted = run({
      senderDomainAge: 'new',
      tenant: {
        trustedSenders: [
          { publicId: 't-1', kind: 'domain', value: 'partnerco.test', expiresAt: null },
        ],
      },
    });
    expect(rule(trusted, 'N1')!.suppressed).toBe('trust');
  });
  it('guards tenant, vendor and free-mail domains', () => {
    silent('N1', {
      senderDomainAge: 'new',
      from: 'A <a@acmecorp.test>',
      envelopeFrom: 'a@acmecorp.test',
      auth: pass('acmecorp.test'),
    });
    silent('N1', {
      senderDomainAge: 'new',
      from: 'A <a@globexsupplies.test>',
      envelopeFrom: 'a@globexsupplies.test',
      auth: pass('globexsupplies.test'),
    });
    silent('N1', {
      senderDomainAge: 'new',
      from: 'A <a@gmail.com>',
      envelopeFrom: 'a@gmail.com',
      auth: pass('gmail.com'),
    });
  });
  it('unavailable adds the informational engine code and never changes the verdict', () => {
    const clean = run();
    const r = run({ senderDomainAge: 'unavailable' });
    expect(clean.verdict).toBe('clean');
    expect(r.verdict).toBe('clean');
    expect(r.engineCodes).toEqual(['bec.sender.domain_age_unavailable']);
    expect(r.codes).toEqual(['bec.sender.domain_age_unavailable', 'clean.below_threshold']);
  });
  it('eligibility: tenant, vendor, free-mail, platform brand, T1/T3 skipped', () => {
    const target = (over: Over) => senderDomainAgeTarget(input(over), data, NOW);
    expect(target({})).toBe('partnerco.test');
    expect(target({ from: 'A <a@acmecorp.test>', envelopeFrom: 'a@acmecorp.test' })).toBeNull();
    expect(target({ from: 'A <a@globexsupplies.test>' })).toBeNull();
    expect(target({ from: 'A <a@gmail.com>' })).toBeNull();
    expect(target({ from: 'A <a@paypal.com>' })).toBeNull();
    expect(
      target({
        tenant: {
          trustedSenders: [
            { publicId: 't-1', kind: 'domain', value: 'partnerco.test', expiresAt: null },
          ],
        },
      }),
    ).toBeNull();
    expect(target({ tenant: { trustedRelationships: [relationship()] } })).toBeNull();
    // Unauthenticated: trust does not apply, the domain is still looked up.
    expect(
      target({
        auth: noAuth('partnerco.test'),
        tenant: { trustedRelationships: [relationship()] },
      }),
    ).toBe('partnerco.test');
    const outbound = input({});
    expect(
      senderDomainAgeTarget(
        { ...outbound, envelope: { ...outbound.envelope, direction: 'outbound' } },
        data,
        NOW,
      ),
    ).toBeNull();
  });
});

describe('G4 name-scope history: M1', () => {
  const KEY = 'test-history-key-0123456789abcdef';
  const fpOf = (domain: string) => nameDomainFingerprint(KEY, 7n, domain);
  const known = (over: Partial<HistorySnapshot> = {}) =>
    snapshot({
      name: row(5, { infra: [{ fp: fpOf('partnerco-old.test'), count: 5, lastSeenAt: EARLIER }] }),
      nameDomainFp: fpOf('partnerco.test'),
      ...over,
    });
  it('fires for a known name from a new domain on first contact', () => {
    const r = run({ history: known() });
    expect(active(r)).toContain('M1');
    expect(rule(r, 'M1')!.evidence[0]).toMatchObject({
      displayName: 'John Miller',
      domain: 'partnerco.test',
      history: { firstContact: true, priorMessages: '3-9' },
    });
  });
  it('does not fire below the minimum, for a seen domain, a known sender, or a tenant domain', () => {
    silent('M1', { history: known({ name: row(2) }) });
    silent('M1', {
      history: known({
        name: row(5, { infra: [{ fp: fpOf('partnerco.test'), count: 3, lastSeenAt: EARLIER }] }),
      }),
    });
    silent('M1', { history: known({ sender: row(4) }) });
    silent('M1', {
      from: 'John Miller <john@acmecorp.test>',
      envelopeFrom: 'john@acmecorp.test',
      auth: pass('acmecorp.test'),
      history: known(),
    });
    silent('M1', { history: known({ name: null }) });
    silent('M1', { history: 'disabled' });
  });
  it('name keys: ≥ 2 tokens and ≥ 6 letters, inbound only', () => {
    expect(canonicalHistoryName('John Miller')).toBe('john miller');
    expect(canonicalHistoryName('Billing')).toBeNull();
    expect(canonicalHistoryName('Al Bo')).toBeNull();
    expect(canonicalHistoryName('Ann Bell')).toBe('ann bell');
    const base = {
      organizationId: 7n,
      direction: 'inbound' as const,
      headers: { From: ['John Miller <john.miller@partnerco.test>'] },
      envelopeFrom: 'john.miller@partnerco.test',
      recipients: ['finance@acmecorp.test'],
      receivedAt: RECEIVED,
      tenantDomains: ['acmecorp.test'],
      maxRecipients: 50,
      fingerprint: null,
    };
    const keys = historyReadKeys(KEY, base);
    expect(keys.name).toBe(contextKeyHash(KEY, 7n, 'name', 'john miller'));
    expect(keys.nameDomainFp).toBe(fpOf('partnerco.test'));
    expect(keys.nameDomainFp).toMatch(/^[0-9a-f]{16}$/);
    expect(historyReadKeys(KEY, { ...base, headers: { From: ['Bob <b@x.test>'] } }).name).toBe(
      null,
    );
    expect(historyReadKeys(KEY, { ...base, direction: 'outbound' }).name).toBeNull();
    const updates = buildHistoryUpdates(KEY, { ...base, inboundEligible: true });
    const name = updates.find((u) => u.scope === 'name');
    expect(name).toMatchObject({ keyHash: keys.name, fingerprintHash: keys.nameDomainFp });
    expect(updates.map((u) => u.scope)).toEqual(['name', 'pair', 'sender']);
    expect(buildHistoryUpdates(KEY, { ...base, inboundEligible: false })).toEqual([]);
    // Another organization gets other keys.
    expect(historyReadKeys(KEY, { ...base, organizationId: 8n }).name).not.toBe(keys.name);
  });
});

describe('G5 forged reply subject: Y1', () => {
  const payment = 'Please pay the attached invoice by wire transfer today.';
  it('prefix variants', () => {
    for (const subject of [
      'RE: invoice',
      'Re[2]: invoice',
      'FW: x',
      'Fwd: x',
      'AW: x',
      'WG: x',
      'SV: x',
      'VS: x',
      'RV: x',
      'TR: x',
      'Antw: x',
      're: re: fwd: x',
      'ＲＥ： x',
      '  Re :x',
    ]) {
      expect(hasReplyPrefix(subject), subject).toBe(true);
    }
    for (const subject of ['Regarding invoice', 'Fwd invoice', 'Reply needed', 'x RE: y', null]) {
      expect(hasReplyPrefix(subject), String(subject)).toBe(false);
    }
  });
  it('fires with intent evidence or first contact (history enabled)', () => {
    fires('Y1', { subject: 'RE: invoice', text: payment });
    fires('Y1', { subject: 'RE: hello', history: snapshot() });
    silent('Y1', { subject: 'RE: hello' });
    silent('Y1', { subject: 'RE: hello', history: snapshot({ sender: row(5) }) });
  });
  it('a sender row created by this message is still first contact (rescan rounds agree)', () => {
    const own = row(1, { firstSeenAt: RECEIVED, lastSeenAt: RECEIVED });
    const r = run({ subject: 'RE: hello', history: snapshot({ sender: own }) });
    expect(rule(r, 'Y1')?.evidence).toMatchObject([
      { history: { firstContact: true, priorMessages: '0' } },
    ]);
    expect(rule(r, 'H1')).toBeDefined();
  });
  it('not with thread headers, not from a tenant domain, not without a prefix', () => {
    silent('Y1', {
      subject: 'RE: invoice',
      text: payment,
      headers: { 'In-Reply-To': ['<a@b.test>'] },
    });
    silent('Y1', {
      subject: 'RE: invoice',
      text: payment,
      headers: { References: ['<a@b.test>'] },
    });
    silent('Y1', {
      subject: 'RE: invoice',
      text: payment,
      from: 'A <a@acmecorp.test>',
      envelopeFrom: 'a@acmecorp.test',
      auth: pass('acmecorp.test'),
    });
    silent('Y1', { subject: 'Invoice', text: payment });
  });
});

describe('G6 outbound rules', () => {
  const observations = (over: Partial<OutboundObservations> = {}): OutboundObservations => ({
    version: 'bec-outbound-obs/1',
    status: 'complete',
    reason: null,
    categories: {
      payment_request: 0,
      bank_change: 0,
      gift_card: 0,
      wire_transfer: 0,
      invoice_change: 0,
      payroll_change: 0,
      urgency: 0,
      secrecy: 0,
      credential_request: 0,
    },
    financialIdentifiers: { iban: 0, swift: 0, ifsc_account: 0, amount: 0 },
    links: {
      credentialHarvesting: false,
      credentialForm: false,
      lookalike: false,
      malicious: false,
    },
    ...over,
  });
  const account = (level: OutboundAccountRisk['riskLevel'], score = 50): OutboundAccountRisk => ({
    accountKnown: true,
    riskScore: score,
    riskLevel: level,
    incidentActive: false,
  });
  const settings = { suspiciousScore: 40, maliciousScore: 80 };
  const ids = (r: ReturnType<typeof evaluateOutboundBecRules>) => r.firedRules.map((x) => x.id);
  const giftCard = observations({
    categories: { ...observations().categories, gift_card: 2, urgency: 1 },
  });

  it('nothing fired: clean when complete, unknown when incomplete or unavailable', () => {
    expect(evaluateOutboundBecRules(observations(), null, settings)).toMatchObject({
      verdict: 'clean',
      score: 0,
      codes: ['clean.below_threshold'],
      firedRules: [],
      rulesVersion: 'bec-map/3',
    });
    expect(
      evaluateOutboundBecRules(
        observations({ status: 'incomplete', reason: 'url_unavailable' }),
        account('low'),
        settings,
      ),
    ).toMatchObject({ verdict: 'unknown', codes: ['bec.content_incomplete'] });
    expect(
      evaluateOutboundBecRules(unavailableOutboundObservations('timeout'), null, settings),
    ).toMatchObject({ verdict: 'unknown', codes: ['bec.content_incomplete'] });
  });
  it('O1 on high/critical accounts only', () => {
    expect(ids(evaluateOutboundBecRules(observations(), account('high', 70), settings))).toEqual([
      'O1',
    ]);
    expect(ids(evaluateOutboundBecRules(observations(), account('critical'), settings))).toEqual([
      'O1',
    ]);
    expect(ids(evaluateOutboundBecRules(observations(), account('medium'), settings))).toEqual([]);
    const r = evaluateOutboundBecRules(observations(), account('high', 70), settings);
    expect(r).toMatchObject({ verdict: 'suspicious', score: 40 });
    expect(r.firedRules[0]!.evidence).toEqual([{ account: { riskLevel: 'high', riskScore: 70 } }]);
  });
  it('O2: account ≥ medium with a financial or credential category', () => {
    const r = evaluateOutboundBecRules(giftCard, account('medium', 45), settings);
    expect(ids(r)).toEqual(['O2']);
    expect(r.firedRules[0]!.evidence).toEqual([
      {
        account: { riskLevel: 'medium', riskScore: 45 },
        observations: { categories: ['gift_card'] },
      },
    ]);
    expect(r).toMatchObject({ verdict: 'suspicious', score: 45 });
    expect(ids(evaluateOutboundBecRules(giftCard, account('low'), settings))).toEqual([]);
    expect(ids(evaluateOutboundBecRules(giftCard, null, settings))).toEqual([]);
    const urgencyOnly = observations({
      categories: { ...observations().categories, urgency: 3, secrecy: 1 },
    });
    expect(ids(evaluateOutboundBecRules(urgencyOnly, account('critical'), settings))).toEqual([
      'O1',
    ]);
  });
  it('O1 + O2 is malicious (score sum, tenant thresholds)', () => {
    const r = evaluateOutboundBecRules(giftCard, account('critical', 90), settings);
    expect(ids(r)).toEqual(['O1', 'O2']);
    expect(r).toMatchObject({ verdict: 'malicious', score: 85 });
    expect(r.codes).toEqual([
      'bec.outbound.compromised_financial_request',
      'bec.outbound.account_at_risk',
    ]);
    expect(
      evaluateOutboundBecRules(giftCard, account('critical', 90), {
        suspiciousScore: 40,
        maliciousScore: 90,
      }).verdict,
    ).toBe('suspicious');
  });
  it('O3 on a credential-harvesting or malicious link (no account needed)', () => {
    for (const links of [
      { credentialHarvesting: true, credentialForm: true, lookalike: true, malicious: false },
      { credentialHarvesting: false, credentialForm: false, lookalike: false, malicious: true },
    ]) {
      const r = evaluateOutboundBecRules(observations({ links }), null, settings);
      expect(ids(r)).toEqual(['O3']);
      expect(r.verdict).toBe('suspicious');
    }
    const formOnly = observations({
      links: {
        credentialHarvesting: false,
        credentialForm: true,
        lookalike: true,
        malicious: false,
      },
    });
    expect(ids(evaluateOutboundBecRules(formOnly, null, settings))).toEqual([]);
  });
  it('below the threshold: clean only for complete observations', () => {
    const high = { suspiciousScore: 60, maliciousScore: 90 };
    expect(evaluateOutboundBecRules(observations(), account('high'), high)).toMatchObject({
      verdict: 'clean',
      codes: ['bec.outbound.account_at_risk', 'clean.below_threshold'],
    });
    expect(
      evaluateOutboundBecRules(
        observations({ status: 'incomplete', reason: 'text_max_chars' }),
        account('high'),
        high,
      ),
    ).toMatchObject({
      verdict: 'unknown',
      codes: ['bec.outbound.account_at_risk', 'bec.content_incomplete'],
    });
  });
  it('observe mode stays the E0 result of evaluateBecRules', () => {
    const outbound = input({});
    const r = evaluateBecRules(
      { ...outbound, envelope: { ...outbound.envelope, direction: 'outbound' } },
      BEC_DEFAULT_RULE_SETTINGS,
      data,
      { now: NOW },
    );
    expect(r).toMatchObject({
      verdict: 'skipped',
      codes: ['bec.not_inbound'],
      firedRules: [],
      score: 0,
    });
  });
});
