import { describe, expect, it } from 'vitest';
import { expectRequestMatchesContract } from '@/test';
import { bulkResultLabel, detectType, parseBulkText, splitCsvLine } from './bulk-parse';

const DEFAULTS = { severity: 'high' as const, confidence: 100, category: '' as const, reason: '' };

describe('bulk paste parsing (step ATP-1, client side)', () => {
  it('detects the type of bare values', () => {
    expect(detectType('https://phish.example.test/login')).toBe('url');
    expect(detectType('198.51.100.0/24')).toBe('cidr');
    expect(detectType('192.0.2.7')).toBe('ip');
    expect(detectType('2001:db8::7')).toBe('ip');
    expect(detectType('bad.example.test')).toBe('domain');
  });

  it('parses one value per line, skips comments and blank lines, refuses invalid rows', () => {
    const rows = parseBulkText(
      [
        '# synthetic list',
        'bad.example.test',
        '',
        'https://phish.example.test/a',
        '192.0.2.7',
        '198.51.100.0/24',
        '10.0.0.0/8',
        'not a value!',
      ].join('\n'),
      DEFAULTS,
    );
    expect(rows.map((r) => r.line)).toEqual([2, 4, 5, 6, 7, 8]);
    expect(rows.filter((r) => r.entry).map((r) => r.entry!.type)).toEqual([
      'domain',
      'url',
      'ip',
      'cidr',
    ]);
    expect(rows[4]!.problem).toMatch(/IPv4 prefixes/);
    expect(rows[5]!.problem).toMatch(/domain name/);
    const entries = rows.flatMap((r) => (r.entry ? [r.entry] : []));
    expectRequestMatchesContract('ThreatIntelIndicatorsController_bulkAdd_v1', { entries });
  });

  it('reads a CSV with a header row (quotes, tags, expiry, per-row severity and confidence)', () => {
    const rows = parseBulkText(
      [
        'type,value,severity,confidence,category,reason,tags,expires',
        'domain,"bad.example.test",critical,90,phishing,"kit, seen twice",tlp:green family:kit,2099-01-31',
        'url,https://x.example.test/p,,,,,,',
        'email,a@example.test,high,,,,,',
        'domain,ok.example.test,extreme,,,,,',
      ].join('\n'),
      DEFAULTS,
    );
    expect(rows).toHaveLength(4);
    expect(rows[0]!.entry).toEqual({
      type: 'domain',
      value: 'bad.example.test',
      severity: 'critical',
      confidence: 90,
      category: 'phishing',
      reason: 'kit, seen twice',
      tags: ['tlp:green', 'family:kit'],
      expiresAt: '2099-01-31T23:59:59.000Z',
    });
    expect(rows[1]!.entry).toEqual({
      type: 'url',
      value: 'https://x.example.test/p',
      severity: 'high',
      confidence: 100,
    });
    expect(rows[2]!.problem).toMatch(/not allowed/);
    expect(rows[3]!.problem).toMatch(/Severity/);
    expectRequestMatchesContract('ThreatIntelIndicatorsController_bulkAdd_v1', {
      entries: [rows[0]!.entry, rows[1]!.entry],
    });
  });

  it('splits CSV lines with doubled quotes and other delimiters', () => {
    expect(splitCsvLine('a,"b ""c"", d",e', ',')).toEqual(['a', 'b "c", d', 'e']);
    expect(splitCsvLine('a;b;c', ';')).toEqual(['a', 'b', 'c']);
  });

  it('labels the per-entry results of the bulk route', () => {
    expect(bulkResultLabel('created')).toBe('Added');
    expect(bulkResultLabel('exists')).toBe('Already listed');
    expect(bulkResultLabel('invalid:public_suffix')).toMatch(/public suffix/);
    expect(bulkResultLabel('invalid:something_new')).toBe('Refused: something_new');
  });
});
