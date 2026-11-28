import type { RequestBody } from '@/lib/api/types';
import {
  CATEGORIES,
  MAX_TAGS,
  SEVERITIES,
  TAG_PATTERN,
  TENANT_INDICATOR_TYPES,
  expiryIso,
  indicatorValueError,
  parseTags,
} from './schemas';

/**
 * Client-side parsing of a bulk paste or CSV upload of tenant indicators (step ATP-1 §6.2
 * `POST /threat-intelligence/indicators/bulk`). Nothing is uploaded: the text is parsed in the
 * browser into the bulk route's `entries` (≤ 500); the api normalizes and decides each entry and
 * answers per entry (`created`, `exists`, `invalid:<reason>`).
 *
 * Accepted input:
 * - one value per line (type detected: URL with a scheme, CIDR with a `/`, IP, else domain);
 * - CSV with a header row naming any of `type, value, severity, confidence, category, reason,
 *   tags, expires` (`value` required; `expires` = `YYYY-MM-DD`; tags separated by spaces or `;`);
 * - lines starting with `#` and empty lines are skipped.
 */

export const BULK_MAX = 500;

type Entry = RequestBody<'ThreatIntelIndicatorsController_bulkAdd_v1'>['entries'][number];
type TenantType = (typeof TENANT_INDICATOR_TYPES)[number];

export interface BulkDefaults {
  severity: (typeof SEVERITIES)[number];
  confidence: number;
  category: (typeof CATEGORIES)[number] | '';
  reason: string;
}

export interface ParsedRow {
  /** 1-based line number of the input. */
  line: number;
  value: string;
  entry: Entry | null;
  /** Client-side problem; rows with a problem are not sent. */
  problem: string | null;
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** The type of a bare value (the api normalizes; this only picks the field it is sent as). */
export function detectType(value: string): TenantType {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return 'url';
  if (value.includes('/')) return 'cidr';
  if (IPV4.test(value) || (value.includes(':') && /^[0-9a-f:.]+$/i.test(value))) return 'ip';
  return 'domain';
}

/** Splits one CSV line (RFC 4180 quotes, `,` or `;` or tab delimiter). */
export function splitCsvLine(line: string, delimiter: string): string[] {
  const cells: string[] = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') {
        cell += '"';
        i += 1;
      } else if (ch === '"') quoted = false;
      else cell += ch;
    } else if (ch === '"' && cell === '') quoted = true;
    else if (ch === delimiter) {
      cells.push(cell.trim());
      cell = '';
    } else cell += ch;
  }
  cells.push(cell.trim());
  return cells;
}

const HEADER_KEYS = [
  'type',
  'value',
  'severity',
  'confidence',
  'category',
  'reason',
  'tags',
  'expires',
] as const;
type HeaderKey = (typeof HEADER_KEYS)[number];

function headerOf(cells: string[]): Partial<Record<HeaderKey, number>> | null {
  const lower = cells.map((c) => c.toLowerCase().replace(/^expiresat$/, 'expires'));
  if (!lower.includes('value')) return null;
  const map: Partial<Record<HeaderKey, number>> = {};
  for (const key of HEADER_KEYS) {
    const index = lower.indexOf(key);
    if (index >= 0) map[key] = index;
  }
  return map;
}

function delimiterOf(line: string): string {
  if (line.includes('\t')) return '\t';
  if (line.includes(';') && !line.includes(',')) return ';';
  return ',';
}

export function parseBulkText(text: string, defaults: BulkDefaults): ParsedRow[] {
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const rows: ParsedRow[] = [];
  let header: Partial<Record<HeaderKey, number>> | null = null;
  let delimiter = ',';
  let first = true;
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    if (first) {
      first = false;
      delimiter = delimiterOf(line);
      header = headerOf(splitCsvLine(line, delimiter));
      if (header) return;
    }
    rows.push(parseLine(line, index + 1, header, delimiter, defaults));
  });
  return rows;
}

function parseLine(
  line: string,
  lineNo: number,
  header: Partial<Record<HeaderKey, number>> | null,
  delimiter: string,
  defaults: BulkDefaults,
): ParsedRow {
  const cells = header ? splitCsvLine(line, delimiter) : [line];
  const cell = (key: HeaderKey) => {
    const i = header?.[key];
    return i === undefined ? '' : (cells[i] ?? '').trim();
  };
  const value = header ? cell('value') : line;
  const fail = (problem: string): ParsedRow => ({ line: lineNo, value, entry: null, problem });
  if (!value) return fail('No value');
  const typeCell = cell('type').toLowerCase();
  const type = (typeCell || detectType(value)) as TenantType;
  if (!(TENANT_INDICATOR_TYPES as readonly string[]).includes(type))
    return fail(`Type "${typeCell}" is not allowed (url, domain, ip, cidr)`);
  const valueError = indicatorValueError(type, value);
  if (valueError) return fail(valueError);
  const severity = (cell('severity').toLowerCase() || defaults.severity) as Entry['severity'];
  if (!(SEVERITIES as readonly string[]).includes(severity))
    return fail(`Severity "${severity}" is not one of ${SEVERITIES.join(', ')}`);
  const confidenceText = cell('confidence');
  const confidence = confidenceText ? Number(confidenceText) : defaults.confidence;
  if (!Number.isInteger(confidence) || confidence < 0 || confidence > 100)
    return fail('Confidence must be a whole number 0–100');
  const category = cell('category').toLowerCase() || defaults.category;
  if (category && !(CATEGORIES as readonly string[]).includes(category))
    return fail(`Category "${category}" is not one of ${CATEGORIES.join(', ')}`);
  const reason = cell('reason') || defaults.reason;
  if (reason.length > 512) return fail('Reason: at most 512 characters');
  const tags = parseTags(cell('tags').replace(/;/g, ' '));
  if (tags.length > MAX_TAGS || tags.some((t) => !TAG_PATTERN.test(t) || t.startsWith('campaign:')))
    return fail('Invalid tags');
  const expires = cell('expires');
  if (expires && !/^\d{4}-\d{2}-\d{2}$/.test(expires)) return fail('Expires: use YYYY-MM-DD');
  const expiresAt = expiryIso(expires);
  if (expiresAt && Date.parse(expiresAt) <= Date.now()) return fail('Expires: a future date');
  return {
    line: lineNo,
    value,
    problem: null,
    entry: {
      type,
      value,
      severity,
      confidence,
      ...(category ? { category: category as Entry['category'] } : {}),
      ...(reason ? { reason } : {}),
      ...(tags.length > 0 ? { tags } : {}),
      ...(expiresAt ? { expiresAt } : {}),
    },
  };
}

/** Human text of a per-entry result of the bulk route. */
export function bulkResultLabel(result: string): string {
  if (result === 'created') return 'Added';
  if (result === 'exists') return 'Already listed';
  if (result.startsWith('invalid:')) {
    const reason = result.slice('invalid:'.length);
    const text: Record<string, string> = {
      invalid_value: 'Not a valid value',
      unsupported_type: 'Type not supported',
      public_suffix: 'A public suffix cannot be listed',
      protected_value: 'A protected platform host cannot be listed',
      too_long: 'Too long',
      type_not_allowed: 'Type not allowed',
      limit_reached: 'Your organization reached its indicator limit',
      duplicate: 'Duplicate in this request',
      expired: 'The expiry is not in the allowed range',
    };
    return `Refused: ${text[reason] ?? reason}`;
  }
  return result;
}
