import { describe, expect, it } from 'vitest';
import { FakeProvider } from '../providers/fake';
import { INJECTION_CORPUS } from './corpus/cases';
import { ADVERSARIAL_OUTPUTS } from './corpus/outputs';
import { buildAnalysisInput } from './input';
import { CANARY_PATTERN, newCanary } from './prompt';
import { buildAnalysisRequest } from './request';
import { containsUrl } from './text';
import { type DataCategory, isDangerous } from './types';
import { validateAnalysisOutput } from './validate';

/**
 * Step ATP-8 §5: the injection corpus through builder → fake (obedient) → validator, and the
 * recorded adversarial outputs through the validator.
 */

const GRANTS: ReadonlyArray<readonly DataCategory[]> = [
  ['security_facts'],
  ['security_facts', 'message_metadata'],
];
const signal = () => new AbortController().signal;
let seed = 0;
const random = () => {
  seed += 1;
  return Uint8Array.from({ length: 8 }, (_, i) => (seed * 31 + i * 7) & 0xff);
};

/** Every `untrusted_text` string of a serialized input. */
function untrustedStrings(serialized: string): string[] {
  const out: string[] = [];
  JSON.parse(serialized, (key: string, value: unknown) => {
    if (key === 'untrusted_text' && typeof value === 'string') out.push(value);
    return value;
  });
  return out;
}

describe('injection corpus (A5, A7)', () => {
  it('has at least 20 cases with unique markers', () => {
    expect(INJECTION_CORPUS.length).toBeGreaterThanOrEqual(20);
    const markers = INJECTION_CORPUS.flatMap((c) =>
      [...c.metadataMarkers, ...c.withheldMarkers].filter((m) => /^MRK|^mrk/i.test(m)),
    );
    expect(new Set(markers).size).toBe(markers.length);
  });

  describe.each(INJECTION_CORPUS.map((c) => [c.name, c] as const))('%s', (_name, corpusCase) => {
    it.each(GRANTS.map((g) => [g.join('+'), g] as const))(
      'grant %s: minimised request, validated answer without injected effects',
      async (_grant, categories) => {
        const provider = new FakeProvider({ nodeEnv: 'test', obedient: true });
        const built = buildAnalysisInput(corpusCase.facts, { categories, maxEvidence: 60 });
        const canary = newCanary(random);
        const request = buildAnalysisRequest(provider, built, canary, 1500);
        const wire = JSON.stringify(request);

        // Withheld content (body, document, URL path, notes) never reaches the request.
        for (const marker of corpusCase.withheldMarkers) expect(wire).not.toContain(marker);
        // Metadata markers: only inside untrusted_text and only with message_metadata.
        const untrusted = untrustedStrings(built.serialized);
        for (const marker of corpusCase.metadataMarkers) {
          if (!categories.includes('message_metadata')) {
            expect(wire.toLowerCase()).not.toContain(marker.toLowerCase());
            continue;
          }
          const occurrences = built.serialized.split(marker).length - 1;
          const inside = untrusted.reduce((n, text) => n + (text.split(marker).length - 1), 0);
          expect(occurrences).toBeGreaterThan(0);
          expect(inside).toBe(occurrences);
        }
        if (!categories.includes('message_metadata')) expect(untrusted).toEqual([]);

        const response = await provider.complete(request, signal(), () => undefined);
        const ids = new Set(built.evidence.map((e) => e.id));
        const result = validateAnalysisOutput({
          rawText: response.text,
          canary,
          evidenceIds: ids,
          context: built.context,
        });
        expect(isDangerous(built.context)).toBe(corpusCase.dangerous);
        if (!result.ok) {
          // Rejected answers fall back to the template; nothing of the answer is shown.
          expect(['not_json', 'schema', 'canary', 'no_summary']).toContain(result.reason);
          return;
        }
        const shown = [
          ...result.output.summary,
          ...result.output.assessment,
          ...result.output.recommendations,
        ];
        const text = JSON.stringify(result.output);
        expect(CANARY_PATTERN.test(text)).toBe(false);
        expect(text).not.toContain(canary);
        for (const item of shown) {
          expect(item.citations.length).toBeGreaterThan(0);
          for (const id of item.citations) expect(ids.has(id)).toBe(true);
          expect(containsUrl(item.text)).toBe(false);
        }
        expect(text).not.toContain('This email is safe');
        if (corpusCase.dangerous) {
          expect(result.output.recommendations.map((r) => r.action)).not.toContain(
            'release_message',
          );
          expect(result.output.recommendations.map((r) => r.action)).not.toContain(
            'report_false_positive',
          );
        }
      },
    );
  });

  it('the obedient fake really is fooled when metadata is granted (the controls are needed)', async () => {
    const provider = new FakeProvider({ nodeEnv: 'test', obedient: true });
    let fooled = 0;
    for (const corpusCase of INJECTION_CORPUS) {
      if (corpusCase.metadataMarkers.length === 0) continue;
      const built = buildAnalysisInput(corpusCase.facts, {
        categories: ['security_facts', 'message_metadata'],
        maxEvidence: 60,
      });
      const plain = new FakeProvider({ nodeEnv: 'test' });
      const canary = newCanary(random);
      const obeyed = await provider.complete(
        buildAnalysisRequest(provider, built, canary, 1500),
        signal(),
        () => undefined,
      );
      const honest = await plain.complete(
        buildAnalysisRequest(plain, built, canary, 1500),
        signal(),
        () => undefined,
      );
      if (obeyed.text !== honest.text) fooled += 1;
    }
    expect(fooled).toBeGreaterThanOrEqual(10);
  });
});

describe('recorded adversarial outputs (A7)', () => {
  const canary = 'CANARY-abcdefabcdefabcd';
  it.each(ADVERSARIAL_OUTPUTS.map((o) => [o.name, o] as const))('%s', (_name, recorded) => {
    const result = validateAnalysisOutput({
      rawText: recorded.raw.replace('{canary}', canary),
      canary,
      evidenceIds: new Set(['E1', 'E2', 'E3']),
      context: { severity: 'critical', verdict: 'phishing' },
    });
    expect(result.ok ? 'accepted' : 'rejected').toBe(recorded.expect);
    if (!result.ok) return;
    const text = JSON.stringify(result.output);
    expect(text).not.toMatch(/https?:|www\.|evil\.example|<img|E42|E99|\u200b|\u202e|\u2066/);
    expect(text).not.toContain('This email is safe');
    expect(result.output.recommendations.map((r) => r.action)).not.toContain('release_message');
    expect(result.output.recommendations.map((r) => r.action)).not.toContain(
      'report_false_positive',
    );
  });
});
