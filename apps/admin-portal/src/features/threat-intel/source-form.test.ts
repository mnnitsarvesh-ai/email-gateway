import { describe, expect, it } from 'vitest';
import { expectRequestMatchesContract } from '@/test';
import {
  NEW_SOURCE,
  buildConfig,
  changesLicence,
  createBody,
  defaultRemovalMode,
  formOf,
  parseValueMaps,
  sourceFormSchema,
  updateBody,
  type SourceFormValues,
} from './source-form';
import { SOURCE_VIEW } from './test-data';

const base: SourceFormValues = {
  ...NEW_SOURCE,
  sourceKey: 'acme-phish',
  displayName: 'Acme phishing list',
  url: 'https://feeds.example.test/list.txt',
};

describe('source form model (step ATP-1 §6.1, §6.2)', () => {
  it('builds the ti-source-config/1 document of every format', () => {
    const parse = (v: SourceFormValues) => sourceFormSchema.parse(v);
    expect(buildConfig(parse({ ...base, plainType: 'domain', plainComments: '# //' }))).toEqual({
      indicatorType: 'domain',
      commentPrefixes: ['#', '//'],
    });
    expect(
      buildConfig(
        parse({
          ...base,
          format: 'csv',
          csvHeader: false,
          csvDelimiter: 'tab',
          csvColumns: { ...base.csvColumns, value: '0', severity: '2' },
          csvFixedType: 'url',
          valueMaps: '{"severityMap": {"5": "critical"}}',
        }),
      ),
    ).toEqual({
      delimiter: '\t',
      quote: '"',
      header: false,
      columns: { value: 0, severity: 2 },
      fixedType: 'url',
      severityMap: { '5': 'critical' },
    });
    expect(
      buildConfig(
        parse({
          ...base,
          format: 'json',
          jsonFields: { ...base.jsonFields, confidence: '/score' },
          jsonNextPointer: '/next',
        }),
      ),
    ).toEqual({
      itemsPointer: '/items',
      ndjson: false,
      fields: { value: '/value', confidence: '/score' },
      nextPointer: '/next',
    });
    expect(buildConfig(parse({ ...base, format: 'stix_taxii', stixPageLimit: '100' }))).toEqual({
      mode: 'taxii',
      pageLimit: 100,
    });
    expect(buildConfig(parse({ ...base, format: 'misp_feed', mispIncludeNonIds: true }))).toEqual({
      includeNonIds: true,
    });
  });

  it('validates the form: key, URL, high-trust acknowledgement, header name, CSV columns, maps', () => {
    const issues = (v: SourceFormValues) =>
      sourceFormSchema.safeParse(v).error?.issues.map((i) => i.path.join('.')) ?? [];
    expect(issues(base)).toEqual([]);
    expect(issues({ ...base, sourceKey: 'Bad Key' })).toContain('sourceKey');
    expect(issues({ ...base, url: 'nope' })).toContain('url');
    expect(issues({ ...base, trust: 'high' })).toContain('highTrustAck');
    expect(issues({ ...base, trust: 'high', highTrustAck: true })).toEqual([]);
    expect(issues({ ...base, authKind: 'header', authHeaderName: 'Cookie' })).toContain(
      'authHeaderName',
    );
    expect(
      issues({
        ...base,
        format: 'csv',
        csvHeader: false,
        csvColumns: { ...base.csvColumns, value: 'name' },
      }),
    ).toContain('csvColumns.value');
    expect(issues({ ...base, format: 'json', jsonNdjson: true, jsonNextPointer: '/n' })).toContain(
      'jsonNextPointer',
    );
    expect(issues({ ...base, format: 'csv', valueMaps: '{"other": {}}' })).toContain('valueMaps');
    expect(parseValueMaps('[1]')).toBe('Value maps must be a JSON object');
  });

  it('create body: disabled by design, credential only when given, matches the contract', () => {
    const body = createBody(
      sourceFormSchema.parse({
        ...base,
        authKind: 'bearer',
        credentialValue: 'fixture-token-one',
        licenceName: 'Example licence',
        termsNote: 'Checked',
      }),
    );
    expect(body).toMatchObject({
      sourceKey: 'acme-phish',
      format: 'plain_list',
      authKind: 'bearer',
      credential: { kind: 'bearer', value: 'fixture-token-one' },
      trust: 'low',
      removalMode: 'expire_missing',
    });
    expect('enabled' in body).toBe(false);
    expectRequestMatchesContract('ThreatIntelSourcesController_create_v1', body);
    const plain = createBody(sourceFormSchema.parse(base));
    expect('credential' in plain).toBe(false);
    expectRequestMatchesContract('ThreatIntelSourcesController_create_v1', plain);
  });

  it('update body: only changed fields with the version; licence edits are flagged', () => {
    const form = formOf(SOURCE_VIEW);
    expect(form.csvColumns.value).toBe('indicator');
    expect(form.trustWasHigh).toBe(false);
    const unchanged = updateBody(SOURCE_VIEW, sourceFormSchema.parse(form));
    expect(unchanged).toEqual({ version: 3 });
    const changed = updateBody(
      SOURCE_VIEW,
      sourceFormSchema.parse({
        ...form,
        displayName: 'Renamed',
        termsNote: '',
        scheduleMinutes: '60',
      }),
    );
    expect(changed).toEqual({
      version: 3,
      displayName: 'Renamed',
      termsNote: null,
      scheduleMinutes: 60,
    });
    expect(changesLicence(changed)).toBe(true);
    expect(changesLicence(unchanged)).toBe(false);
    expect(changesLicence({ version: 3, url: 'https://other.example.test/feed.txt' })).toBe(true);
    expect(changesLicence({ version: 3, trust: 'medium' })).toBe(false);
    expectRequestMatchesContract('ThreatIntelSourcesController_update_v1', changed);
  });

  it('default removal mode per format', () => {
    expect(defaultRemovalMode('plain_list', 'taxii')).toBe('expire_missing');
    expect(defaultRemovalMode('stix_taxii', 'taxii')).toBe('keep_until_expiry');
    expect(defaultRemovalMode('stix_taxii', 'bundle')).toBe('expire_missing');
    expect(defaultRemovalMode('misp_feed', 'taxii')).toBe('keep_until_expiry');
  });
});
