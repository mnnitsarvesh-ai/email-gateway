import { effectiveSuspiciousTlds } from '@email-gateway/security-contracts';
import { describe, expect, it } from 'vitest';
import { normalizeUrl } from '../normalize/url';
import {
  icannSuffixesOf,
  tldTierOf,
  URL_TLD_LIST,
  URL_TLD_ELEVATED,
  URL_TLD_HIGH,
} from '../tld/list';
import {
  credentialKeywordsOf,
  EXECUTABLE_PATH_EXTENSIONS,
  urlHeuristicFlags,
  type HeuristicContext,
} from './heuristics';

const tlds = effectiveSuspiciousTlds(URL_TLD_LIST);
const context: HeuristicContext = { tlds, recipients: ['Alice@Example.test'] };

const flags = (input: string, ctx: HeuristicContext = context): string[] => {
  const result = normalizeUrl(input);
  if (!result.ok) throw new Error(`not a URL: ${input}`);
  return urlHeuristicFlags(result.url, ctx);
};

describe('suspicious TLD list url-tld/1 (ATP-3 SA7)', () => {
  it('holds exactly the SA7 tiers', () => {
    expect(URL_TLD_LIST.version).toBe('url-tld/1');
    expect([...URL_TLD_HIGH]).toEqual(['zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq']);
    expect(URL_TLD_ELEVATED).toHaveLength(34);
    expect(URL_TLD_ELEVATED).toEqual(expect.arrayContaining(['top', 'xyz', 'cricket', 'faith']));
    expect(URL_TLD_HIGH.filter((t) => URL_TLD_ELEVATED.includes(t))).toEqual([]);
  });

  it('matches the ICANN public suffix and its parents, never private suffixes or IPs', () => {
    expect(icannSuffixesOf('login.evil.zip')).toEqual(['zip']);
    expect(icannSuffixesOf('a.b.co.uk')).toEqual(['co.uk', 'uk']);
    expect(icannSuffixesOf('someone.github.io')).toEqual(['io']);
    expect(icannSuffixesOf('192.0.2.1')).toEqual([]);
    expect(tldTierOf('files.mov', tlds)).toBe('high');
    expect(tldTierOf('shop.top', tlds)).toBe('elevated');
    expect(tldTierOf('example.com', tlds)).toBeNull();
    expect(tldTierOf('a.co.uk', { high: ['uk'], elevated: [] })).toBe('high');
  });

  it('applies tenant add/remove overrides', () => {
    const custom = effectiveSuspiciousTlds(URL_TLD_LIST, { add: ['top', 'test'], remove: ['zip'] });
    expect(tldTierOf('a.zip', custom)).toBeNull();
    expect(tldTierOf('a.top', custom)).toBe('high');
    expect(flags('https://evil.zip/x', { ...context, tlds: custom })).toEqual([]);
    expect(flags('https://phish.test/', { ...context, tlds: custom })).toEqual([
      'url.tld_high_risk',
    ]);
  });
});

describe('urlHeuristicFlags (ATP-3 SA7, SA8)', () => {
  const cases: [string, string[]][] = [
    // TLD tiers
    ['https://invoice.zip/', ['url.tld_high_risk']],
    ['https://free.tk/a', ['url.tld_high_risk']],
    ['https://shop.xyz/', ['url.tld_elevated_risk']],
    ['https://example.com/', []],
    ['http://203.0.113.9/', []],
    // executable paths
    ['https://cdn.example.com/files/setup.exe', ['url.path_executable_file']],
    ['https://cdn.example.com/a/Run.PS1?x=1', ['url.path_executable_file']],
    ['https://cdn.example.com/a/disk.iso', ['url.path_executable_file']],
    ['https://cdn.example.com/a/app.hta#x', ['url.path_executable_file']],
    ['https://cdn.example.com/a/report%2Eexe', ['url.path_executable_file']],
    ['https://cdn.example.com/setup.exe/readme.pdf', []],
    ['https://cdn.example.com/exe', []],
    ['https://cdn.example.com/a/.exe', []],
    ['https://cdn.example.com/a/report.pdf', []],
    // credential keywords (≥ 2 distinct)
    ['https://example.com/secure-login/verify.php', ['url.path_credential_keywords']],
    ['https://example.com/Account/Update', ['url.path_credential_keywords']],
    ['https://example.com/login', []],
    ['https://example.com/blogin/accounts', []],
    ['https://example.com/login/login', []],
    // redirect parameters to another registrable domain
    ['https://example.com/r?url=https%3A%2F%2Fevil.test%2Fx', ['url.query_redirect_param']],
    ['https://example.com/r?next=//evil.test/x', ['url.query_redirect_param']],
    ['https://example.com/r?url=https://www.example.com/x', []],
    ['https://example.com/r?q=https://evil.test/x', []],
    ['https://example.com/r?url=/local/path', []],
    // recipient address in the query or fragment
    ['https://example.com/p?e=alice@example.test', ['url.query_recipient_address']],
    ['https://example.com/p?e=ALICE%40EXAMPLE.TEST', ['url.query_recipient_address']],
    ['https://example.com/p#alice@example.test', ['url.query_recipient_address']],
    [
      `https://example.com/p?d=${Buffer.from('alice@example.test').toString('base64').replace(/=+$/, '')}`,
      ['url.query_recipient_address'],
    ],
    ['https://example.com/alice@example.test', []],
    ['https://example.com/p?e=bob@example.test', []],
    // encoded payloads
    [`https://example.com/t/${'QUJD'.repeat(60)}`, ['url.encoded_payload']],
    [`https://example.com/t?d=${'ab12'.repeat(60)}`, ['url.encoded_payload']],
    ['https://example.com/t?d=%2541', ['url.encoded_payload']],
    [`https://example.com/t/${'QUJD'.repeat(40)}`, []],
    [`https://example.com/t?d=${'hello world '.repeat(30)}`, []],
    // combinations (≥ 2 distinct combinable codes)
    [
      'https://shop.xyz/secure/login?e=alice@example.test',
      [
        'url.heuristics_combined',
        'url.path_credential_keywords',
        'url.query_recipient_address',
        'url.tld_elevated_risk',
      ],
    ],
    [
      'https://example.com/account/verify?redirect=https://evil.test/',
      ['url.heuristics_combined', 'url.path_credential_keywords', 'url.query_redirect_param'],
    ],
    // a high TLD and an executable path never combine (both raise on their own)
    ['https://dl.zip/setup.exe', ['url.path_executable_file', 'url.tld_high_risk']],
  ];

  it.each(cases)('%s → %j', (input, expected) => {
    expect(flags(input)).toEqual(expected);
  });

  it('bounds its inputs (recipients, parameters, length)', () => {
    const many = Array.from({ length: 60 }, (_, i) => `user${String(i)}@example.test`);
    // The 51st recipient is beyond the bound.
    expect(
      flags('https://example.com/p?e=user50@example.test', { tlds, recipients: many }),
    ).toEqual([]);
    expect(
      flags('https://example.com/p?e=user49@example.test', { tlds, recipients: many }),
    ).toEqual(['url.query_recipient_address']);
    const params = Array.from({ length: 70 }, (_, i) => `p${String(i)}=1`).join('&');
    expect(flags(`https://example.com/x?${params}&url=https://evil.test/`)).toEqual([]);
    expect(flags('https://example.com/p?e=alice@example.test', { tlds, recipients: [] })).toEqual(
      [],
    );
  });

  it('derives the executable extensions from FILE_TYPES and tokenizes keywords', () => {
    for (const ext of ['exe', 'msi', 'lnk', 'js', 'vbs', 'ps1', 'bat', 'sh', 'hta', 'iso', 'vhd'])
      expect(EXECUTABLE_PATH_EXTENSIONS.has(ext), ext).toBe(true);
    for (const ext of ['pdf', 'docx', 'zip', 'html', 'png']) {
      expect(EXECUTABLE_PATH_EXTENSIONS.has(ext), ext).toBe(false);
    }
    expect(credentialKeywordsOf('/Sign-In/Secure_Update')).toEqual(['secure', 'sign-in', 'update']);
  });
});
