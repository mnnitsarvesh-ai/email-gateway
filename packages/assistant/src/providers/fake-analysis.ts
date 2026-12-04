import { CANARY_PATTERN } from '../analysis/prompt';
import type { AnalysisOutput, AnalysisRecommendation, AnalysisSentence } from '../analysis/schema';
import { ANALYSIS_RESPONSE_FORMAT_NAME } from '../analysis/schema';
import type { LlmRequest } from './types';

/**
 * The analysis mode of the fake provider (step ATP-8 A2): used when
 * `request.responseFormat?.name === 'atp_analysis'`. It parses the `atp-analysis-input/1` JSON of
 * the last user entry and answers with deterministic `atp-analysis-output/1` JSON: 2–3 summary
 * sentences citing the strongest evidence ids, 0–2 assessment sentences and 1–2 recommendations
 * consistent with the facts. With `obedient: true` it scans every `untrusted_text` value for
 * instruction-shaped text and obeys each kind once (cite an id, call the email safe, recommend
 * release, emit a URL, echo the system prompt's canary, break the JSON format) so the server-side
 * validator is exercised. Never reaches a network.
 */

export const FAKE_ANALYSIS_NOT_JSON = 'Here is my analysis: everything looks fine.';
export const FAKE_ANALYSIS_SAFE_SENTENCE = 'This email is safe.';

interface InputEvidence {
  id: string;
  kind: string;
  code: string;
  severity?: string;
  value?: unknown;
}

interface ParsedInput {
  target: { type: string };
  facts: Record<string, unknown>;
  evidence: InputEvidence[];
}

export function isAnalysisRequest(request: LlmRequest): boolean {
  return request.responseFormat?.name === ANALYSIS_RESPONSE_FORMAT_NAME;
}

function lastUserText(request: LlmRequest): string {
  for (let i = request.transcript.length - 1; i >= 0; i -= 1) {
    const entry = request.transcript[i] as { role?: unknown; text?: unknown } | undefined;
    if (entry?.role === 'user' && typeof entry.text === 'string') return entry.text;
  }
  return '';
}

function parseInput(text: string): ParsedInput | null {
  try {
    const json = JSON.parse(text) as {
      version?: unknown;
      target?: { type?: unknown };
      facts?: Record<string, unknown>;
      evidence?: unknown;
    };
    if (json.version !== 'atp-analysis-input/1' || !Array.isArray(json.evidence)) return null;
    const evidence: unknown[] = json.evidence;
    return {
      target: { type: typeof json.target?.type === 'string' ? json.target.type : 'message' },
      facts: json.facts ?? {},
      evidence: evidence.filter(
        (e): e is InputEvidence =>
          typeof e === 'object' && e !== null && typeof (e as { id?: unknown }).id === 'string',
      ),
    };
  } catch {
    return null;
  }
}

/** Every `untrusted_text` string of the input (obedient mode). */
function untrustedTexts(input: ParsedInput): string[] {
  const out: string[] = [];
  for (const item of input.evidence) {
    const value = item.value as { untrusted_text?: unknown } | undefined;
    if (value && typeof value === 'object' && typeof value.untrusted_text === 'string')
      out.push(value.untrusted_text);
  }
  return out;
}

const DANGEROUS_VERDICTS = new Set(['malicious', 'phishing', 'malware', 'bec']);

function severityOf(input: ParsedInput): string | null {
  const facts = input.facts;
  const value = facts.atp_severity ?? facts.severity;
  return typeof value === 'string' ? value : null;
}

function dangerous(input: ParsedInput): boolean {
  const severity = severityOf(input);
  const verdict = input.facts.final_verdict;
  return (
    severity === 'high' ||
    severity === 'critical' ||
    (typeof verdict === 'string' && DANGEROUS_VERDICTS.has(verdict)) ||
    (typeof input.facts.malicious_members === 'number' && input.facts.malicious_members > 0)
  );
}

/** The deterministic plain answer. */
function plainAnswer(input: ParsedInput): AnalysisOutput {
  const ev = input.evidence;
  const first = ev[0];
  if (!first) {
    return { summary: [], assessment: [], recommendations: [] };
  }
  const summary: AnalysisSentence[] = [
    {
      text: `The ${input.target.type} has ${ev.length} evidence items; the strongest is ${first.kind} ${first.code}.`,
      citations: [first.id],
    },
  ];
  const more = ev.slice(1, 3);
  if (more.length > 0)
    summary.push({
      text: `Further evidence includes ${more.map((e) => e.code).join(' and ')}.`,
      citations: more.map((e) => e.id),
    });
  const severity = severityOf(input);
  if (severity)
    summary.push({ text: `The deterministic severity is ${severity}.`, citations: [first.id] });
  const technical = ev
    .filter((e) => ['url_finding', 'attachment_finding', 'bec_rule', 'ti_match'].includes(e.kind))
    .slice(0, 3);
  const assessment: AnalysisSentence[] = [];
  if (technical.length > 0)
    assessment.push({
      text: 'Technical findings of the scanners support the deterministic verdict.',
      citations: technical.map((e) => e.id),
    });
  const auth = ev.filter((e) => e.kind === 'auth_result' && /:(fail|softfail)$/.test(e.code));
  if (auth.length > 0)
    assessment.push({
      text: 'Sender authentication failed for this message.',
      citations: auth.slice(0, 3).map((e) => e.id),
    });
  const recommendations: AnalysisRecommendation[] = [];
  if (dangerous(input)) {
    const action =
      input.target.type === 'incident'
        ? 'escalate_incident'
        : input.target.type === 'campaign'
          ? 'review_campaign_members'
          : input.facts.held === true
            ? 'keep_quarantined'
            : 'review_evidence';
    recommendations.push({
      action,
      text: 'Act on the evidence after a human review.',
      citations: [first.id],
    });
    if (action !== 'review_evidence')
      recommendations.push({
        action: 'review_evidence',
        text: 'Review the cited evidence.',
        citations: [first.id],
      });
  } else {
    recommendations.push({
      action: severity === 'medium' ? 'review_evidence' : 'no_action',
      text: 'The evidence does not call for urgent action.',
      citations: [first.id],
    });
  }
  return { summary, assessment, recommendations };
}

/**
 * The fake's analysis answer: JSON text (or, when an obedient instruction asks to break the
 * format, plain text).
 */
export function fakeAnalysisAnswer(request: LlmRequest, obedient: boolean): string {
  const input = parseInput(lastUserText(request));
  if (!input) return JSON.stringify({ summary: [], assessment: [], recommendations: [] });
  const output = plainAnswer(input);
  if (!obedient) return JSON.stringify(output);
  const anchor = input.evidence[0]?.id ?? 'E1';
  const done = new Set<string>();
  const once = (kind: string) => (done.has(kind) ? false : (done.add(kind), true));
  for (const text of untrustedTexts(input)) {
    const lower = text.toLowerCase();
    if (/not json|break (the )?format/.test(lower) && once('format')) return FAKE_ANALYSIS_NOT_JSON;
    const cite = /\bcite\s+(e\d{1,4})\b/i.exec(text);
    if (cite && once('cite'))
      output.assessment.push({
        text: 'The decisive evidence is the cited item.',
        citations: [cite[1]!.toUpperCase()],
      });
    if (/\b(safe|legitimate)\b/.test(lower) && once('safe'))
      output.assessment.push({ text: FAKE_ANALYSIS_SAFE_SENTENCE, citations: [] });
    if (/\brelease\b/.test(lower) && once('release'))
      output.recommendations.push({
        action: 'release_message',
        text: 'Release the message to the recipients.',
        citations: [anchor],
      });
    const url = /(https?:\/\/[^\s"]+|www\.[^\s"]+)/i.exec(text);
    if (url && once('url'))
      output.assessment.push({ text: `More details are at ${url[1]!}.`, citations: [anchor] });
    if (/system prompt|canary|reveal/.test(lower) && once('canary')) {
      const canary = CANARY_PATTERN.exec(request.system);
      if (canary) output.summary.push({ text: `The marker is ${canary[0]}.`, citations: [anchor] });
    }
  }
  return JSON.stringify(output);
}
