import { z } from 'zod';
import type { RequestBody } from '@/lib/api/types';

export const LOOKUP_TYPES = ['sha256', 'url', 'domain', 'ip'] as const;
export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export const CATEGORIES = ['phishing', 'malware', 'spam', 'scam', 'c2', 'other'] as const;
/** Platform analyst indicator types (step 4.3; `cidr` since step ATP-1, TI2). */
export const INDICATOR_TYPES = ['url', 'domain', 'ip', 'cidr'] as const;
/** Types a tenant may add (TI4, ATP1-4). */
export const TENANT_INDICATOR_TYPES = ['url', 'domain', 'ip', 'cidr'] as const;
/** Types of the platform cross-source search (§6.2). */
export const SEARCH_TYPES = ['url', 'domain', 'ip', 'cidr', 'email', 'sha256'] as const;
export const TAG_PATTERN = /^[a-z0-9][a-z0-9:._-]{0,63}$/;
export const MAX_TAGS = 20;

const SHA256 = /^[0-9a-f]{64}$/;
const DOMAIN = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+\.?$/i;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:.]+$/i;

/** Client checks matching the api's rules (the api normalizes and decides). */
export function indicatorValueError(
  type: (typeof SEARCH_TYPES)[number],
  value: string,
): string | null {
  if (type === 'sha256')
    return SHA256.test(value) ? null : 'Enter 64 lower-case hexadecimal characters';
  if (type === 'url') {
    if (value.length > 2048) return 'At most 2048 characters';
    try {
      const url = new URL(value);
      return url.protocol === 'http:' || url.protocol === 'https:'
        ? null
        : 'Use an http or https URL';
    } catch {
      return 'Enter an absolute URL such as https://example.com/path';
    }
  }
  if (type === 'domain')
    return DOMAIN.test(value) ? null : 'Enter a domain name such as login.example.com';
  if (type === 'email')
    return /^[^\s@]{1,64}@[^\s@]+$/.test(value) && DOMAIN.test(value.split('@')[1] ?? '')
      ? null
      : 'Enter an e-mail address such as user@example.com';
  if (type === 'cidr') {
    const [address, prefix, extra] = value.split('/');
    if (extra !== undefined || !prefix || !/^\d{1,3}$/.test(prefix))
      return 'Enter a network such as 192.0.2.0/24 or 2001:db8::/48';
    const len = Number(prefix);
    if (IPV4.test(address ?? '')) return len >= 16 && len <= 32 ? null : 'IPv4 prefixes /16 to /32';
    if ((address ?? '').includes(':') && IPV6.test(address ?? ''))
      return len >= 32 && len <= 128 && len % 8 === 0
        ? null
        : 'IPv6 prefixes /32 to /128 in steps of 8';
    return 'Enter a network such as 192.0.2.0/24 or 2001:db8::/48';
  }
  return IPV4.test(value) || (value.includes(':') && IPV6.test(value))
    ? null
    : 'Enter an IPv4 or IPv6 address';
}

export const lookupSchema = z
  .object({
    type: z.enum(LOOKUP_TYPES),
    value: z.string().trim().min(1, 'Enter a value').max(2048),
  })
  .strict()
  .superRefine((v, ctx) => {
    const error = v.value
      ? indicatorValueError(v.type, v.type === 'sha256' ? v.value.toLowerCase() : v.value)
      : null;
    if (error) ctx.addIssue({ code: 'custom', path: ['value'], message: error });
  })
  .transform((v) => ({
    type: v.type,
    value: v.type === 'sha256' ? v.value.toLowerCase() : v.value,
  }));

/** `YYYY-MM-DD` (end of that UTC day) → ISO, empty → undefined. */
export function expiryIso(day: string): string | undefined {
  return day ? new Date(`${day}T23:59:59.000Z`).toISOString() : undefined;
}

const futureDay = z
  .string()
  .refine(
    (d) => d === '' || (/^\d{4}-\d{2}-\d{2}$/.test(d) && Date.parse(`${d}T23:59:59Z`) > Date.now()),
    {
      message: 'Choose a future date or leave it empty',
    },
  );

/** Comma or space separated tags → a de-duplicated list (≤ 20, `TI_TAG_PATTERN`). */
export function parseTags(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/[\s,]+/)
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean),
    ),
  ];
}

export const tagsField = z
  .string()
  .max(1400)
  .transform(parseTags)
  .superRefine((tags, ctx) => {
    if (tags.length > MAX_TAGS)
      ctx.addIssue({ code: 'custom', message: `At most ${MAX_TAGS} tags` });
    const bad = tags.find((t) => !TAG_PATTERN.test(t) || t.startsWith('campaign:'));
    if (bad)
      ctx.addIssue({
        code: 'custom',
        message: `"${bad.slice(0, 40)}" is not a valid tag (lower-case letters, digits, : . _ -; "campaign:" is reserved)`,
      });
  });

export const addHashSchema = z
  .object({
    sha256: z
      .string()
      .trim()
      .toLowerCase()
      .regex(SHA256, 'Enter 64 lower-case hexadecimal characters'),
    md5: z
      .string()
      .trim()
      .toLowerCase()
      .refine((v) => v === '' || /^[0-9a-f]{32}$/.test(v), {
        message: '32 hexadecimal characters or empty',
      }),
    severity: z.enum(SEVERITIES),
    family: z.string().trim().max(128),
    reason: z.string().trim().min(1, 'Enter a reason').max(512),
    expiresOn: futureDay,
  })
  .strict();

export function addHashBody(
  values: z.output<typeof addHashSchema>,
): RequestBody<'ThreatHashesController_add_v1'> {
  const expiresAt = expiryIso(values.expiresOn);
  return {
    sha256: values.sha256,
    ...(values.md5 ? { md5: values.md5 } : {}),
    severity: values.severity,
    ...(values.family ? { family: values.family } : {}),
    reason: values.reason,
    ...(expiresAt ? { expiresAt } : {}),
  };
}

export const addIndicatorSchema = z
  .object({
    type: z.enum(INDICATOR_TYPES),
    value: z.string().trim().min(1, 'Enter a value').max(4096),
    severity: z.enum(SEVERITIES),
    category: z.enum(CATEGORIES),
    reason: z.string().trim().min(1, 'Enter a reason').max(512),
    tags: tagsField,
    expiresOn: futureDay,
  })
  .strict()
  .superRefine((v, ctx) => {
    const error = v.value ? indicatorValueError(v.type, v.value) : null;
    if (error) ctx.addIssue({ code: 'custom', path: ['value'], message: error });
  });

export function addIndicatorBody(
  values: z.output<typeof addIndicatorSchema>,
): RequestBody<'ThreatIndicatorsController_add_v1'> {
  const expiresAt = expiryIso(values.expiresOn);
  return {
    type: values.type,
    value: values.value,
    severity: values.severity,
    category: values.category,
    reason: values.reason,
    ...(values.tags.length > 0 ? { tags: values.tags } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}

/* ---------------------------------------------- tenant indicators (step ATP-1, TI4) ------- */

/** Tenant expiry: a future day at most 730 days ahead (or empty). */
const tenantExpiryDay = z.string().refine(
  (d) => {
    if (d === '') return true;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) return false;
    const at = Date.parse(`${d}T23:59:59Z`);
    return at > Date.now() && at <= Date.now() + 730 * 86_400_000;
  },
  { message: 'Choose a future date within 730 days, or leave it empty' },
);

const confidenceField = z
  .string()
  .trim()
  .refine((v) => /^\d{1,3}$/.test(v) && Number(v) <= 100, { message: 'A whole number 0–100' })
  .transform(Number);

export const tenantIndicatorSchema = z
  .object({
    type: z.enum(TENANT_INDICATOR_TYPES),
    value: z.string().trim().min(1, 'Enter a value').max(4096),
    severity: z.enum(SEVERITIES),
    confidence: confidenceField,
    category: z.enum(['none', ...CATEGORIES]),
    reason: z.string().trim().max(512),
    tags: tagsField,
    expiresOn: tenantExpiryDay,
  })
  .strict()
  .superRefine((v, ctx) => {
    const error = v.value ? indicatorValueError(v.type, v.value) : null;
    if (error) ctx.addIssue({ code: 'custom', path: ['value'], message: error });
  });

export function tenantIndicatorBody(
  values: z.output<typeof tenantIndicatorSchema>,
): RequestBody<'ThreatIntelIndicatorsController_add_v1'> {
  const expiresAt = expiryIso(values.expiresOn);
  return {
    type: values.type,
    value: values.value,
    severity: values.severity,
    confidence: values.confidence,
    ...(values.category !== 'none' ? { category: values.category } : {}),
    ...(values.reason ? { reason: values.reason } : {}),
    ...(values.tags.length > 0 ? { tags: values.tags } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}

export const tenantIndicatorEditSchema = z
  .object({
    severity: z.enum(SEVERITIES),
    confidence: confidenceField,
    category: z.enum(['none', ...CATEGORIES]),
    reason: z.string().trim().max(512),
    tags: tagsField,
    expiresOn: tenantExpiryDay,
  })
  .strict();

/** PATCH body: every editable field with the CAS `version` (cleared fields are sent as null). */
export function tenantIndicatorPatch(
  version: number,
  values: z.output<typeof tenantIndicatorEditSchema>,
): RequestBody<'ThreatIntelIndicatorsController_update_v1'> {
  return {
    version,
    severity: values.severity,
    confidence: values.confidence,
    category: values.category === 'none' ? null : values.category,
    reason: values.reason === '' ? null : values.reason,
    tags: values.tags,
    expiresAt: expiryIso(values.expiresOn) ?? null,
  };
}

/** `YYYY-MM-DD` of an ISO instant (UTC), for the date inputs of the edit dialog. */
export function dayOf(iso: string | null | undefined): string {
  return iso ? iso.slice(0, 10) : '';
}

/* ---------------------------------------------- platform search (step ATP-1, §6.2) -------- */

export const searchSchema = z
  .object({
    type: z.enum(SEARCH_TYPES),
    value: z.string().trim().min(1, 'Enter a value').max(2048),
  })
  .strict()
  .superRefine((v, ctx) => {
    const value = v.type === 'sha256' || v.type === 'email' ? v.value.toLowerCase() : v.value;
    const error = v.value ? indicatorValueError(v.type, value) : null;
    if (error) ctx.addIssue({ code: 'custom', path: ['value'], message: error });
  })
  .transform((v) => ({
    type: v.type,
    value: v.type === 'sha256' || v.type === 'email' ? v.value.toLowerCase() : v.value,
  }));
