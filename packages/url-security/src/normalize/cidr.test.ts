import { describe, expect, it } from 'vitest';
import { CIDR_IPV4_PREFIXES, CIDR_IPV6_PREFIXES, cidrCandidates, normalizeCidr } from './cidr';
import { sha256Hex } from './url';

describe('normalizeCidr (step ATP-1 TI2)', () => {
  it('zeroes host bits and returns the canonical network/len with its hash', () => {
    expect(normalizeCidr('198.51.100.77/24')).toEqual({
      ok: true,
      type: 'cidr',
      value: '198.51.100.0/24',
      valueSha256: sha256Hex('198.51.100.0/24'),
    });
    expect(normalizeCidr(' 203.0.113.255/31 ')).toMatchObject({ value: '203.0.113.254/31' });
    expect(normalizeCidr('192.0.2.1/16')).toMatchObject({ value: '192.0.0.0/16' });
    expect(normalizeCidr('2001:DB8:0:0:1::7/64')).toMatchObject({
      type: 'cidr',
      value: '2001:db8::/64',
    });
    expect(normalizeCidr('2001:db8:aaaa:bbbb::/40')).toMatchObject({ value: '2001:db8:aa00::/40' });
    expect(normalizeCidr('2001:db8::1/120')).toMatchObject({ value: '2001:db8::/120' });
  });

  it('stores /32 and /128 (and bare addresses) as ip indicators', () => {
    expect(normalizeCidr('192.0.2.10/32')).toEqual({
      ok: true,
      type: 'ip',
      value: '192.0.2.10',
      valueSha256: sha256Hex('192.0.2.10'),
    });
    expect(normalizeCidr('2001:db8::0001/128')).toMatchObject({ type: 'ip', value: '2001:db8::1' });
    expect(normalizeCidr('192.0.2.10')).toMatchObject({ type: 'ip', value: '192.0.2.10' });
  });

  it('refuses prefixes outside the allowed set (no /8, no /33 on IPv6)', () => {
    for (const text of [
      '10.0.0.0/8',
      '192.0.2.0/15',
      '0.0.0.0/0',
      '2001:db8::/31',
      '2001:db8::/33',
      '2001:db8::/124',
      '::/0',
    ]) {
      expect(normalizeCidr(text), text).toEqual({ ok: false, code: 'unsupported_prefix' });
    }
    for (const prefix of CIDR_IPV4_PREFIXES) {
      expect(normalizeCidr(`198.51.100.0/${prefix}`).ok, String(prefix)).toBe(true);
    }
    for (const prefix of CIDR_IPV6_PREFIXES) {
      expect(normalizeCidr(`2001:db8::/${prefix}`).ok, String(prefix)).toBe(true);
    }
  });

  it('refuses garbage', () => {
    for (const text of [
      '',
      'x/24',
      '192.0.2.0/',
      '192.0.2.0/24/1',
      '192.0.2.0/33',
      '192.0.2.0/024',
      '192.0.2.0/-1',
      '192.0.2.0/2a',
      '2001:db8::/129',
      'evil.test/24',
      '300.0.0.0/24',
    ]) {
      expect(normalizeCidr(text), text).toEqual({ ok: false, code: 'invalid' });
    }
  });
});

describe('cidrCandidates', () => {
  it('lists the 16 IPv4 covering prefixes, most specific first', () => {
    const list = cidrCandidates('198.51.100.77');
    expect(list).toHaveLength(16);
    expect(list[0]).toBe('198.51.100.76/31');
    expect(list).toContain('198.51.100.64/26');
    expect(list).toContain('198.51.100.0/24');
    expect(list.at(-1)).toBe('198.51.0.0/16');
    // Every candidate is its own canonical form.
    for (const c of list)
      expect(normalizeCidr(c)).toMatchObject({ ok: true, type: 'cidr', value: c });
  });

  it('lists the 12 IPv6 covering prefixes', () => {
    const list = cidrCandidates('2001:db8:1:2:3:4:5:6');
    expect(list).toHaveLength(12);
    expect(list[0]).toBe('2001:db8:1:2:3:4:5:0/120');
    expect(list.at(-1)).toBe('2001:db8::/32');
    for (const c of list) expect(normalizeCidr(c)).toMatchObject({ ok: true, value: c });
  });

  it('matches what a stored CIDR normalizes to', () => {
    const stored = normalizeCidr('203.0.113.200/25');
    expect(stored.ok && cidrCandidates('203.0.113.130').includes(stored.value)).toBe(true);
    expect(stored.ok && cidrCandidates('203.0.113.12').includes(stored.value)).toBe(false);
  });

  it('is empty for non-IPs', () => {
    expect(cidrCandidates('evil.test')).toEqual([]);
    expect(cidrCandidates('')).toEqual([]);
  });
});
