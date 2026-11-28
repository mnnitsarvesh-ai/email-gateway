/**
 * Error helpers of the intel-worker. Logs carry class names and codes only: never a message (which
 * could quote a feed URL, a header or feed content), never a stack, never a credential.
 */

const TOKEN = /^[A-Za-z0-9_.:-]{1,64}$/;

/** A row read on the writer did not echo the requested key (retryable). */
export class InconsistentReadError extends Error {
  readonly code = 'inconsistent_read';
  constructor(readonly what: string) {
    super(`inconsistent read: ${what}`);
    this.name = 'InconsistentReadError';
  }
}

/** A bounded code: the error's code (or name), never its message. */
export function errorCode(error: unknown, fallback = 'error'): string {
  const e = error as { code?: unknown; name?: unknown } | null;
  for (const candidate of [e?.code, e?.name]) {
    if (typeof candidate === 'string' && TOKEN.test(candidate)) return candidate.slice(0, 64);
  }
  return fallback;
}

/** Log fields of an error: class name and code only. */
export function errorFields(error: unknown): Record<string, unknown> {
  const e = error as { name?: unknown; code?: unknown } | null;
  const out: Record<string, unknown> = {};
  if (typeof e?.name === 'string' && TOKEN.test(e.name)) out.errName = e.name;
  if (typeof e?.code === 'string' && TOKEN.test(e.code)) out.errCode = e.code;
  return out;
}
