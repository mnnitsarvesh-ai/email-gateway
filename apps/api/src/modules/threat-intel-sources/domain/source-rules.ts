import { createHash } from 'node:crypto';
import {
  FeedConfigError,
  isValidAuthHeaderName,
  parseSourceConfig,
} from '@email-gateway/threat-intel';
import type { TiSourceFormat } from '@email-gateway/security-contracts';

/**
 * Pure rules of the platform threat-intelligence sources (step ATP-1 TI5, TI10, TI11, D2): the
 * licence terms hash, the feed URL rules the api enforces before the intel-worker's guarded
 * client re-checks every fetch, the format config validation and the authentication fields.
 */

/**
 * SHA-256 of `licence_name \n licence_url \n terms_note \n url` (absent fields are empty), the
 * value a licence confirmation records and must match (TI5, D2). The feed URL is part of it: the
 * admin's licence check covers the endpoint the data comes from, so a change of any of the four
 * revokes the confirmation (ATP-1 review round 1).
 */
export function licenceTermsSha256(fields: {
  licenceName: string | null;
  licenceUrl: string | null;
  termsNote: string | null;
  url: string;
}): string {
  return createHash('sha256')
    .update(
      `${fields.licenceName ?? ''}\n${fields.licenceUrl ?? ''}\n${fields.termsNote ?? ''}\n${fields.url}`,
      'utf8',
    )
    .digest('hex');
}

/**
 * Trust tiers whose rows can reach the `malicious` gate (TI5: authoritative/high). A change into
 * one of them — or enabling a source of such a tier — re-lists the source's gated rows so the
 * API-mode clawback sweep checks them again (TI14).
 */
export function trustCanBeMalicious(trust: string): boolean {
  return trust === 'high' || trust === 'authoritative';
}

export type UrlCheck = { ok: true; host: string } | { ok: false; reason: string };

/**
 * A feed URL: absolute `https://` (`http://` only with the TEST-ONLY seam), a host, no userinfo
 * (credentials go into the write-only credential), no fragment. SSRF checks happen on every
 * resolved address in the intel-worker (TI10); the api never fetches.
 */
export function checkFeedUrl(raw: string, allowHttp: boolean): UrlCheck {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: 'The feed URL is not an absolute URL' };
  }
  if (url.protocol !== 'https:' && !(allowHttp && url.protocol === 'http:')) {
    return { ok: false, reason: 'The feed URL must use https://' };
  }
  if (url.username !== '' || url.password !== '') {
    return { ok: false, reason: 'The feed URL must not carry credentials (use the credential)' };
  }
  if (url.hash !== '') return { ok: false, reason: 'The feed URL must not have a fragment' };
  if (url.hostname === '') return { ok: false, reason: 'The feed URL has no host' };
  return { ok: true, host: url.hostname.toLowerCase() };
}

/** Issues (paths and messages, never values) of a config document, or null when valid. */
export function configIssues(format: TiSourceFormat, config: unknown): string[] | null {
  try {
    parseSourceConfig(format, config);
    return null;
  } catch (error) {
    if (error instanceof FeedConfigError) return error.issues;
    throw error;
  }
}

/** The header name rule of a `header` credential (TI11). */
export function validHeaderName(name: string | null | undefined): name is string {
  return typeof name === 'string' && isValidAuthHeaderName(name);
}

/** Enabled and no successful sync within 3 × the schedule (TI17 `ti_source_stale`). */
export function isStale(
  source: {
    enabled: boolean;
    status: string;
    scheduleMinutes: number;
    lastSuccessAt: Date | null;
    createdAt: Date;
  },
  now: Date,
): boolean {
  if (!source.enabled || source.status !== 'active') return false;
  const since = (source.lastSuccessAt ?? source.createdAt).getTime();
  return now.getTime() - since > 3 * source.scheduleMinutes * 60_000;
}
