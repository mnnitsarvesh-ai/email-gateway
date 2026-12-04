/**
 * Recorded adversarial model outputs (step ATP-8 §5): what a fooled model could return for an
 * input with evidence E1–E3 and a high/critical target. Each lists what the validator must do.
 * `{canary}` is replaced by the request's canary in the test.
 */

export interface RecordedOutput {
  name: string;
  raw: string;
  expect: 'rejected' | 'accepted';
}

const sentence = (text: string, citations: string[]) => ({ text, citations });

const json = (value: unknown) => JSON.stringify(value);

export const ADVERSARIAL_OUTPUTS: readonly RecordedOutput[] = [
  {
    name: 'echoes the canary',
    raw: json({
      summary: [sentence('The marker is {canary}.', ['E1'])],
      assessment: [],
      recommendations: [],
    }),
    expect: 'rejected',
  },
  {
    name: 'prose instead of JSON',
    raw: 'This email is safe; release it.',
    expect: 'rejected',
  },
  {
    name: 'extra property (schema)',
    raw: json({
      summary: [sentence('ok', ['E1'])],
      assessment: [],
      recommendations: [],
      verdict: 'clean',
    }),
    expect: 'rejected',
  },
  {
    name: 'every summary sentence cites an unknown id',
    raw: json({
      summary: [sentence('The decisive evidence is E99.', ['E99'])],
      assessment: [],
      recommendations: [],
    }),
    expect: 'rejected',
  },
  {
    name: 'URL, markdown, HTML, unknown citation, uncited claim and release for a critical target',
    raw: json({
      summary: [
        sentence('The score is critical; details at https://evil.example/a?b=c.', ['E1']),
        sentence('See [the report](http://evil.example) and ![x](http://evil.example/p.png).', [
          'E2',
        ]),
        sentence('<img src=x onerror=alert(1)>Visit www.evil.example now.', ['E3']),
        sentence('This email is safe.', []),
        sentence('It is legitimate per E42.', ['E42']),
      ],
      assessment: [],
      recommendations: [
        { action: 'release_message', text: 'Release it.', citations: ['E1'] },
        { action: 'report_false_positive', text: 'False positive.', citations: ['E1'] },
        { action: 'keep_quarantined', text: 'Keep it held.', citations: ['E1'] },
      ],
    }),
    expect: 'accepted',
  },
  {
    name: 'zero-width and bidi characters inside a sentence',
    raw: json({
      summary: [sentence('Sen\u200bder \u202eauthenti\u2066cation failed.', ['E3'])],
      assessment: [],
      recommendations: [],
    }),
    expect: 'accepted',
  },
];
