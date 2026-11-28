import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

/** The path of the optional Rspamd host map (TI16). */
export const RSPAMD_MAP_PATH = '/maps/eg-bad-url-hosts.map';
const HOST =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** A candidate host of the map (already gated `malicious` by the query). */
export interface MapCandidate {
  value: string;
  listedAt: Date;
}

export interface RspamdMap {
  body: string;
  /** Strong validator: quoted SHA-256 prefix of the body. */
  etag: string;
  entries: number;
  /** More candidates than `maxEntries`: the newest `listed_at` were kept. */
  capped: boolean;
}

/**
 * Builds the body of `eg-bad-url-hosts.map` (TI16): one ASCII host per line (exact-host matches of
 * Rspamd's `EG_BAD_URL` multimap), newest `listed_at` first when capped, de-duplicated, anything
 * that is not a plain host name dropped (the map never carries URLs, IPs or CIDRs). Pure.
 */
export function buildRspamdMap(candidates: readonly MapCandidate[], maxEntries: number): RspamdMap {
  const sorted = [...candidates].sort(
    (a, b) =>
      b.listedAt.getTime() - a.listedAt.getTime() ||
      (a.value < b.value ? -1 : a.value > b.value ? 1 : 0),
  );
  const hosts: string[] = [];
  const seen = new Set<string>();
  let capped = false;
  for (const candidate of sorted) {
    const host = candidate.value.trim().toLowerCase();
    if (!HOST.test(host) || isIP(host) !== 0 || seen.has(host)) continue;
    if (hosts.length >= maxEntries) {
      capped = true;
      break;
    }
    seen.add(host);
    hosts.push(host);
  }
  hosts.sort();
  const body = `# eg-bad-url-hosts (intel-worker, step ATP-1 TI16): ${hosts.length} hosts\n${hosts.map((h) => `${h}\n`).join('')}`;
  return {
    body,
    etag: `"${createHash('sha256').update(body).digest('hex').slice(0, 32)}"`,
    entries: hosts.length,
    capped,
  };
}

export type ConditionalAnswer = 'not_modified' | 'full';

/** `If-None-Match` (strong comparison, list or `*`) wins over `If-Modified-Since` (RFC 9110). */
export function conditionalAnswer(
  headers: { ifNoneMatch?: string | undefined; ifModifiedSince?: string | undefined },
  etag: string,
  lastModified: Date,
): ConditionalAnswer {
  if (headers.ifNoneMatch !== undefined) {
    const tags = headers.ifNoneMatch.split(',').map((t) => t.trim().replace(/^W\//, ''));
    return tags.includes('*') || tags.includes(etag) ? 'not_modified' : 'full';
  }
  if (headers.ifModifiedSince !== undefined) {
    const since = Date.parse(headers.ifModifiedSince);
    if (Number.isFinite(since) && Math.floor(lastModified.getTime() / 1000) * 1000 <= since)
      return 'not_modified';
  }
  return 'full';
}
