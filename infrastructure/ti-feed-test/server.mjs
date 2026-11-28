// ti-feed-test (TEST-ONLY, step ATP-1 TI17, docs/plan/steps/39-atp-threat-intelligence.md): the
// local threat-intelligence feed server of the intel-worker suites and the stack suite. Zero
// dependencies (Node 22), deterministic, generated content only: names under `.test`
// (phish.ti-feed.test, bad.ti-feed.test, …), documentation addresses (192.0.2.0/24,
// 198.51.100.0/24) and SHA-256 values of generated strings. Nothing harmful is served or committed.
//
//   HTTPS 443  test-pki leaf `ti-feed-test` (${TI_FEED_TEST_PKI_DIR}/{cert,key}.pem; SANs
//              feeds.ti-feed.test, mirror.ti-feed.test, 203.0.113.30)
//   HTTP  80   the same routes without TLS (TEST-ONLY TI_ALLOW_HTTP_SOURCES runs)
//   admin 8080 published on 127.0.0.1:${TI_FEED_TEST_ADMIN_HOST_PORT:-18094}
//     GET  /health      liveness
//     POST /scenario    { entries?, failure?, failurePaths?, auth?, pageSize?, gzip?,
//                       mispEventSize?, slowMs?, oversizeBytes?, bombBytes? } (absent keys keep
//                       their value; `entries: null` restores the generated default dataset)
//     GET  /scenario    the current scenario without the auth value (`auth: { header }` only)
//     GET  /requests    received feed requests: method, scheme, host, path, query and the header
//                       NAMES (never a header value, so a credential can never leak through it)
//     POST /reset       default scenario, no failure, no auth, requests forgotten
//
// Feed routes (port 80 and 443; the Host header is ignored, so mirror.ti-feed.test answers too):
//   /lists/plain.txt                          plain list (one value per line, ETag / 304)
//   /csv/feed.csv                             CSV with a header row (ETag / 304)
//   /json/items?page=<n>                      JSON pages { items, next } (`pageSize` items each)
//   /json/items.ndjson                        NDJSON, one item per line
//   /stix/bundle.json                         one STIX 2.1 bundle of indicator objects
//   /taxii2/api/collections/<id>/objects/     TAXII 2.1 envelope (added_after, limit, next,
//                                             X-TAXII-Date-Added-First / -Last)
//   /misp/manifest.json, /misp/<uuid>.json    MISP feed layout (events of `mispEventSize` entries)
//
// Failure modes (scenario `failure`, applied to the feed routes whose path starts with one of
// `failurePaths`, default every route): `500`, `401`, `slow` (headers after `slowMs`), `oversized`
// (the real entries, then `oversizeBytes` of comment padding), `gzip_bomb` (`bombBytes` of zeros,
// gzip), `malformed` (broken JSON / CSV / bytes), `redirect_internal` (302 to http://127.0.0.1/),
// `redirect_cross_origin` (302 to the same path on mirror.ti-feed.test), `truncated` (a
// Content-Length longer than the body, then the socket is closed). Auth (scenario `auth`,
// e.g. { header: 'X-Api-Key', value: 'fixture-token-one' } or { header: 'Authorization', value:
// 'Bearer fixture-token-one' }): requests without the exact value get 401. Values are never logged.
//
// Suites can start it in-process: `startTiFeedTest({ host, httpPort, httpsPort, adminPort, tls })`
// (ports 0 = ephemeral) or use `createTiFeedFixture()` handlers with their own servers.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { pathToFileURL } from 'node:url';
import { createGzip } from 'node:zlib';

const MAX_REQUESTS = 1000;
const MAX_ENTRIES = 50_000;
const MAX_BODY = 4 * 1024 * 1024;
const BASE_TIME = Date.parse('2026-11-01T00:00:00.000Z');
const FAILURES = [
  '500',
  '401',
  'slow',
  'oversized',
  'gzip_bomb',
  'malformed',
  'redirect_internal',
  'redirect_cross_origin',
  'truncated',
];
const TYPES = ['domain', 'url', 'ip', 'cidr', 'file_sha256', 'email'];
const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const CATEGORIES = ['phishing', 'malware', 'spam', 'scam', 'c2', 'other'];

const log = (message, fields = {}) =>
  process.stdout.write(
    `${JSON.stringify({ time: new Date().toISOString(), service: 'ti-feed-test', message, ...fields })}\n`,
  );

export const sha256 = (text) => createHash('sha256').update(text).digest('hex');

/** A deterministic RFC 4122-shaped (version 4, variant 8) UUID of a seed. */
export function uuidOf(seed) {
  const h = sha256(`ti-feed-test:${seed}`);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** The generated default dataset (synthetic values only). */
export function defaultEntries() {
  return [
    {
      value: 'phish.ti-feed.test',
      type: 'domain',
      severity: 'high',
      confidence: 90,
      category: 'phishing',
      tags: ['tlp:green'],
    },
    {
      value: 'bad.ti-feed.test',
      type: 'domain',
      severity: 'critical',
      confidence: 85,
      category: 'malware',
    },
    {
      value: 'http://phish.ti-feed.test/login',
      type: 'url',
      severity: 'high',
      confidence: 90,
      category: 'phishing',
    },
    { value: '192.0.2.10', type: 'ip', severity: 'medium', confidence: 70, category: 'c2' },
    {
      value: '198.51.100.0/24',
      type: 'cidr',
      severity: 'medium',
      confidence: 60,
      category: 'spam',
    },
    {
      value: sha256('ti-feed-test-generated-sample-1'),
      type: 'file_sha256',
      severity: 'high',
      confidence: 90,
      category: 'malware',
    },
    {
      value: 'collector@bad.ti-feed.test',
      type: 'email',
      severity: 'high',
      confidence: 80,
      category: 'phishing',
    },
  ];
}

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Validates and normalizes scenario entries (bounded; refuses anything malformed). */
export function parseEntries(list) {
  if (!Array.isArray(list) || list.length > MAX_ENTRIES)
    throw new Error('entries must be an array (≤ 50 000)');
  return list.map((e, i) => {
    if (
      !isObject(e) ||
      typeof e.value !== 'string' ||
      e.value.length === 0 ||
      e.value.length > 2048
    ) {
      throw new Error(`entry ${i}: value must be a string of 1..2048 characters`);
    }
    const out = { value: e.value };
    if (e.type !== undefined) {
      if (!TYPES.includes(e.type)) throw new Error(`entry ${i}: unknown type`);
      out.type = e.type;
    }
    if (e.severity !== undefined) {
      if (!SEVERITIES.includes(e.severity)) throw new Error(`entry ${i}: unknown severity`);
      out.severity = e.severity;
    }
    if (e.confidence !== undefined) {
      if (!Number.isInteger(e.confidence) || e.confidence < 0 || e.confidence > 100)
        throw new Error(`entry ${i}: confidence 0..100`);
      out.confidence = e.confidence;
    }
    if (e.category !== undefined) {
      if (!CATEGORIES.includes(e.category)) throw new Error(`entry ${i}: unknown category`);
      out.category = e.category;
    }
    if (e.expires !== undefined) {
      if (typeof e.expires !== 'string' || !Number.isFinite(Date.parse(e.expires)))
        throw new Error(`entry ${i}: expires must be ISO`);
      out.expires = new Date(e.expires).toISOString();
    }
    if (e.tags !== undefined) {
      if (
        !Array.isArray(e.tags) ||
        e.tags.length > 20 ||
        !e.tags.every((t) => typeof t === 'string' && t.length <= 64)
      ) {
        throw new Error(`entry ${i}: tags must be ≤ 20 strings`);
      }
      out.tags = [...e.tags];
    }
    if (e.revoked !== undefined) out.revoked = e.revoked === true;
    if (e.toIds !== undefined) out.toIds = e.toIds !== false;
    return out;
  });
}

const defaultScenario = () => ({
  version: 1,
  entries: defaultEntries(),
  failure: null,
  failurePaths: null,
  auth: null,
  pageSize: 2,
  gzip: false,
  mispEventSize: 3,
  slowMs: 30_000,
  oversizeBytes: 2 * 1024 * 1024,
  bombBytes: 128 * 1024 * 1024,
});

// --- content ---------------------------------------------------------------------------------

const typeOf = (e) => e.type ?? 'domain';
const externalIdOf = (e) => `ti-${sha256(`${typeOf(e)}:${e.value}`).slice(0, 16)}`;

export function plainList(entries) {
  return [
    '# ti-feed-test plain list (TEST-ONLY, synthetic values)',
    ...entries.map((e) => e.value),
    '',
  ].join('\n');
}

const csvCell = (v) =>
  v === undefined || v === null
    ? ''
    : /[",\n\r;]/.test(String(v))
      ? `"${String(v).replace(/"/g, '""')}"`
      : String(v);

export function csv(entries) {
  const rows = ['value,type,severity,confidence,category,expires,id,tags'];
  for (const e of entries) {
    rows.push(
      [
        e.value,
        typeOf(e),
        e.severity,
        e.confidence,
        e.category,
        e.expires,
        externalIdOf(e),
        (e.tags ?? []).join(' '),
      ]
        .map(csvCell)
        .join(','),
    );
  }
  return `${rows.join('\n')}\n`;
}

const jsonItem = (e) => ({
  value: e.value,
  type: typeOf(e),
  ...(e.severity ? { severity: e.severity } : {}),
  ...(e.confidence !== undefined ? { confidence: e.confidence } : {}),
  ...(e.category ? { category: e.category } : {}),
  ...(e.expires ? { expires: e.expires } : {}),
  id: externalIdOf(e),
  ...(e.tags ? { tags: e.tags } : {}),
});

export function jsonPage(entries, page, pageSize) {
  const start = (page - 1) * pageSize;
  const items = entries.slice(start, start + pageSize).map(jsonItem);
  const next = start + pageSize < entries.length ? `/json/items?page=${page + 1}` : null;
  return { items, next };
}

export function ndjson(entries) {
  return entries.map((e) => JSON.stringify(jsonItem(e))).join('\n') + '\n';
}

const quote = (v) => v.replace(/\\/g, '\\\\').replace(/'/g, "\\'");

function stixPattern(e) {
  switch (typeOf(e)) {
    case 'url':
      return `[url:value = '${quote(e.value)}']`;
    case 'ip':
    case 'cidr':
      return e.value.includes(':')
        ? `[ipv6-addr:value = '${quote(e.value)}']`
        : `[ipv4-addr:value = '${quote(e.value)}']`;
    case 'file_sha256':
      return `[file:hashes.'SHA-256' = '${quote(e.value)}']`;
    case 'email':
      return `[email-addr:value = '${quote(e.value)}']`;
    default:
      return `[domain-name:value = '${quote(e.value)}']`;
  }
}

const STIX_TYPES = {
  phishing: 'phishing',
  malware: 'malicious-activity',
  c2: 'malicious-activity',
  spam: 'anomalous-activity',
  scam: 'anomalous-activity',
  other: 'anomalous-activity',
};

function stixIndicator(e, version) {
  const created = new Date(BASE_TIME).toISOString();
  return {
    type: 'indicator',
    spec_version: '2.1',
    id: `indicator--${uuidOf(`stix:${typeOf(e)}:${e.value}`)}`,
    created,
    modified: new Date(BASE_TIME + version * 1000).toISOString(),
    pattern: stixPattern(e),
    pattern_type: 'stix',
    valid_from: created,
    ...(e.expires ? { valid_until: e.expires } : {}),
    ...(e.confidence !== undefined ? { confidence: e.confidence } : {}),
    ...(e.category ? { indicator_types: [STIX_TYPES[e.category]], labels: [e.category] } : {}),
    ...(e.revoked ? { revoked: true } : {}),
  };
}

export function stixBundle(entries, version) {
  return {
    type: 'bundle',
    id: `bundle--${uuidOf(`bundle:${version}`)}`,
    objects: entries.map((e) => stixIndicator(e, version)),
  };
}

/** `date_added` of entry `index` of scenario `version` (a later scenario adds later objects). */
const dateAdded = (version, index) =>
  new Date(BASE_TIME + (version * 100_000 + index) * 1000).toISOString();

export function taxiiEnvelope(entries, version, query) {
  const all = entries.map((e, i) => ({
    ...stixIndicator(e, version),
    date_added: dateAdded(version, i),
  }));
  const after = query.get('added_after');
  const afterMs = after ? Date.parse(after) : Number.NaN;
  const filtered = Number.isFinite(afterMs)
    ? all.filter((o) => Date.parse(o.date_added) > afterMs)
    : all;
  const limit = Math.min(Math.max(Number(query.get('limit') ?? 2) || 2, 1), 1000);
  const offset = Math.max(Number(query.get('next') ?? 0) || 0, 0);
  const page = filtered.slice(offset, offset + limit);
  const more = offset + limit < filtered.length;
  return {
    envelope: {
      ...(more ? { more: true, next: String(offset + limit) } : { more: false }),
      objects: page,
    },
    first: page[0]?.date_added ?? null,
    last: page.at(-1)?.date_added ?? null,
  };
}

const MISP_TYPES = {
  domain: 'domain',
  url: 'url',
  ip: 'ip-dst',
  cidr: 'ip-dst',
  file_sha256: 'sha256',
  email: 'email-src',
};
const THREAT_LEVEL = { critical: '1', high: '1', medium: '2', low: '3' };

export function mispEvents(entries, version, size) {
  const events = [];
  for (let i = 0; i < entries.length; i += size) {
    const chunk = entries.slice(i, i + size);
    const index = i / size;
    const uuid = uuidOf(`misp-event:${index}`);
    events.push({
      uuid,
      timestamp: Math.floor(BASE_TIME / 1000) + version * 1000 + index,
      document: {
        Event: {
          uuid,
          info: `ti-feed-test synthetic event ${index}`,
          threat_level_id: THREAT_LEVEL[chunk[0]?.severity ?? 'medium'] ?? '2',
          timestamp: String(Math.floor(BASE_TIME / 1000) + version * 1000 + index),
          Tag: [{ name: 'tlp:green' }],
          Attribute: chunk.map((e) => ({
            uuid: uuidOf(`misp-attribute:${typeOf(e)}:${e.value}`),
            type: MISP_TYPES[typeOf(e)] ?? 'domain',
            category: 'Network activity',
            value: e.value,
            to_ids: e.toIds !== false,
            deleted: e.revoked === true,
            ...(e.tags ? { Tag: e.tags.map((name) => ({ name })) } : {}),
          })),
        },
      },
    });
  }
  return events;
}

// --- the fixture -----------------------------------------------------------------------------

const etagOf = (body) => `"${sha256(body).slice(0, 32)}"`;

/** The fixture state and its HTTP handlers (feed: ports 80/443; admin: 8080). */
export function createTiFeedFixture() {
  let scenario = defaultScenario();
  const requests = [];

  const record = (req, scheme, url) => {
    requests.push({
      method: req.method,
      scheme,
      host: String(req.headers.host ?? '').slice(0, 255),
      path: url.pathname,
      query: url.search.slice(0, 1024),
      // Header NAMES only: a credential value is never recorded.
      headerNames: Object.keys(req.headers)
        .map((n) => n.toLowerCase())
        .sort(),
      at: new Date().toISOString(),
    });
    if (requests.length > MAX_REQUESTS) requests.shift();
  };

  const failureApplies = (path) =>
    scenario.failure !== null &&
    (scenario.failurePaths === null || scenario.failurePaths.some((p) => path.startsWith(p)));

  const authorized = (req) => {
    if (scenario.auth === null) return true;
    const value = req.headers[scenario.auth.header.toLowerCase()];
    return typeof value === 'string' && value === scenario.auth.value;
  };

  /** Sends a body: optional gzip, ETag / If-None-Match for the snapshot routes. */
  const send = (req, res, status, contentType, body, { etag = false } = {}) => {
    const headers = { 'content-type': contentType, 'cache-control': 'no-store' };
    if (etag) {
      const tag = etagOf(body);
      headers.etag = tag;
      if (req.headers['if-none-match'] === tag) {
        res.writeHead(304, { etag: tag });
        res.end();
        return;
      }
    }
    if (scenario.gzip) {
      headers['content-encoding'] = 'gzip';
      res.writeHead(status, headers);
      const gzip = createGzip();
      gzip.pipe(res);
      gzip.end(body);
      return;
    }
    res.writeHead(status, headers);
    res.end(body);
  };

  /** The failure modes of TI17; true when the request was answered by one. */
  const failed = async (req, res, scheme, url, kind) => {
    if (!failureApplies(url.pathname)) return false;
    switch (scenario.failure) {
      case '500':
        res.writeHead(500, { 'content-type': 'text/plain' }).end('fixture failure');
        return true;
      case '401':
        res.writeHead(401, { 'content-type': 'text/plain' }).end('unauthorized');
        return true;
      case 'slow':
        await new Promise((resolve) => setTimeout(resolve, scenario.slowMs).unref());
        return false;
      case 'redirect_internal':
        res.writeHead(302, { location: `http://127.0.0.1${url.pathname}${url.search}` }).end();
        return true;
      case 'redirect_cross_origin':
        if (String(req.headers.host ?? '').startsWith('mirror.')) return false;
        res
          .writeHead(302, {
            location: `${scheme}://mirror.ti-feed.test${url.pathname}${url.search}`,
          })
          .end();
        return true;
      case 'malformed': {
        const bodies = {
          plain: Buffer.from([0x00, 0xff, 0xfe, 0x0a, 0x7b, 0x7b, 0x0a]),
          csv: 'value,type\n"unterminated,domain\n',
          json: '{"items": [{"value": "phish.ti-feed.test"',
        };
        res.writeHead(200, { 'content-type': kind === 'json' ? 'application/json' : 'text/plain' });
        res.end(bodies[kind] ?? bodies.json);
        return true;
      }
      case 'truncated': {
        const body = Buffer.from(kind === 'json' ? '{"items": [' : plainList(scenario.entries));
        res.writeHead(200, {
          'content-type': 'text/plain',
          'content-length': String(body.length + 4096),
        });
        res.write(body.subarray(0, Math.max(1, Math.floor(body.length / 2))), () =>
          res.socket?.destroy(),
        );
        return true;
      }
      case 'gzip_bomb': {
        res.writeHead(200, {
          'content-type': kind === 'json' ? 'application/json' : 'text/plain',
          'content-encoding': 'gzip',
        });
        const gzip = createGzip({ level: 9 });
        gzip.pipe(res);
        const zeros = Buffer.alloc(1024 * 1024);
        let left = scenario.bombBytes;
        const pump = () => {
          while (left > 0) {
            if (res.destroyed) return gzip.destroy();
            left -= zeros.length;
            if (!gzip.write(zeros)) return gzip.once('drain', pump);
          }
          gzip.end();
        };
        res.on('close', () => gzip.destroy());
        pump();
        return true;
      }
      case 'oversized': {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.write(plainList(scenario.entries));
        const pad = Buffer.from(`# padding ${'x'.repeat(1000)}\n`);
        let left = scenario.oversizeBytes;
        const pump = () => {
          while (left > 0) {
            if (res.destroyed) return;
            left -= pad.length;
            if (!res.write(pad)) return res.once('drain', pump);
          }
          res.end();
        };
        pump();
        return true;
      }
      default:
        return false;
    }
  };

  /** Feed routes (80 and 443). */
  async function feed(req, res, scheme) {
    const url = new URL(req.url ?? '/', 'http://feeds.ti-feed.test');
    record(req, scheme, url);
    const path = url.pathname;
    const kind = path.endsWith('.txt') ? 'plain' : path.endsWith('.csv') ? 'csv' : 'json';
    try {
      if (req.method !== 'GET') return res.writeHead(405).end();
      if (!authorized(req))
        return res.writeHead(401, { 'content-type': 'text/plain' }).end('unauthorized');
      if (await failed(req, res, scheme, url, kind)) return;
      const { entries, version } = scenario;
      if (path === '/lists/plain.txt')
        return send(req, res, 200, 'text/plain; charset=utf-8', plainList(entries), { etag: true });
      if (path === '/csv/feed.csv')
        return send(req, res, 200, 'text/csv; charset=utf-8', csv(entries), { etag: true });
      if (path === '/json/items') {
        const page = Math.max(1, Number(url.searchParams.get('page') ?? 1) || 1);
        return send(
          req,
          res,
          200,
          'application/json',
          JSON.stringify(jsonPage(entries, page, scenario.pageSize)),
        );
      }
      if (path === '/json/items.ndjson')
        return send(req, res, 200, 'application/x-ndjson', ndjson(entries), { etag: true });
      if (path === '/stix/bundle.json') {
        return send(
          req,
          res,
          200,
          'application/stix+json;version=2.1',
          JSON.stringify(stixBundle(entries, version)),
          { etag: true },
        );
      }
      const taxii = /^\/taxii2\/api\/collections\/[A-Za-z0-9-]{1,64}\/objects\/$/.exec(path);
      if (taxii) {
        const params = new URLSearchParams(url.search);
        if (!params.has('limit')) params.set('limit', String(scenario.pageSize));
        const { envelope, first, last } = taxiiEnvelope(entries, version, params);
        const headers = { 'content-type': 'application/taxii+json;version=2.1' };
        if (first) headers['x-taxii-date-added-first'] = first;
        if (last) headers['x-taxii-date-added-last'] = last;
        res.writeHead(200, headers);
        return res.end(JSON.stringify(envelope));
      }
      const events = mispEvents(entries, version, scenario.mispEventSize);
      if (path === '/misp/manifest.json') {
        const manifest = Object.fromEntries(
          events.map((e) => [
            e.uuid,
            {
              timestamp: e.timestamp,
              info: e.document.Event.info,
              threat_level_id: e.document.Event.threat_level_id,
            },
          ]),
        );
        return send(req, res, 200, 'application/json', JSON.stringify(manifest));
      }
      const misp = /^\/misp\/([0-9a-f-]{36})\.json$/.exec(path);
      if (misp) {
        const event = events.find((e) => e.uuid === misp[1]);
        if (!event) return res.writeHead(404).end();
        return send(req, res, 200, 'application/json', JSON.stringify(event.document));
      }
      return res.writeHead(404, { 'content-type': 'text/plain' }).end('not found');
    } catch {
      if (!res.headersSent) res.writeHead(500).end();
      else res.destroy();
    }
  }

  const readBody = (req) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_BODY) {
          reject(new Error('body too large'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });

  const json = (res, status, value) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(value));
  };

  const publicScenario = () => ({
    ...scenario,
    entries: scenario.entries.length,
    auth: scenario.auth === null ? null : { header: scenario.auth.header },
  });

  /** Applies a scenario document (absent keys keep their current value). */
  function applyScenario(doc) {
    if (!isObject(doc)) throw new Error('scenario must be an object');
    const next = { ...scenario, version: scenario.version + 1 };
    if (doc.entries !== undefined)
      next.entries = doc.entries === null ? defaultEntries() : parseEntries(doc.entries);
    if (doc.failure !== undefined) {
      if (doc.failure !== null && !FAILURES.includes(doc.failure))
        throw new Error('unknown failure mode');
      next.failure = doc.failure;
    }
    if (doc.failurePaths !== undefined) {
      if (
        doc.failurePaths !== null &&
        !(
          Array.isArray(doc.failurePaths) &&
          doc.failurePaths.every((p) => typeof p === 'string' && p.startsWith('/'))
        )
      ) {
        throw new Error('failurePaths must be null or paths');
      }
      next.failurePaths = doc.failurePaths;
    }
    if (doc.auth !== undefined) {
      if (doc.auth !== null) {
        const ok =
          isObject(doc.auth) &&
          typeof doc.auth.header === 'string' &&
          /^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(doc.auth.header) &&
          typeof doc.auth.value === 'string' &&
          doc.auth.value.length > 0 &&
          doc.auth.value.length <= 512;
        if (!ok) throw new Error('auth must be { header, value }');
        next.auth = { header: doc.auth.header, value: doc.auth.value };
      } else next.auth = null;
    }
    const bounded = (key, min, max) => {
      if (doc[key] === undefined) return;
      if (!Number.isInteger(doc[key]) || doc[key] < min || doc[key] > max)
        throw new Error(`${key} out of range`);
      next[key] = doc[key];
    };
    bounded('pageSize', 1, 1000);
    bounded('mispEventSize', 1, 1000);
    bounded('slowMs', 0, 600_000);
    bounded('oversizeBytes', 1024, 512 * 1024 * 1024);
    bounded('bombBytes', 1024 * 1024, 1024 * 1024 * 1024);
    if (doc.gzip !== undefined) next.gzip = doc.gzip === true;
    scenario = next;
  }

  /** Admin API (8080). */
  async function admin(req, res) {
    const url = new URL(req.url ?? '/', 'http://admin');
    const route = url.pathname;
    try {
      if (req.method === 'GET' && route === '/health') return json(res, 200, { status: 'ok' });
      if (req.method === 'GET' && route === '/requests') return json(res, 200, { requests });
      if (req.method === 'GET' && route === '/scenario') return json(res, 200, publicScenario());
      if (req.method === 'POST' && route === '/reset') {
        scenario = defaultScenario();
        requests.length = 0;
        return json(res, 200, { reset: true });
      }
      if (req.method === 'POST' && route === '/scenario') {
        const raw = await readBody(req);
        applyScenario(raw.trim() === '' ? {} : JSON.parse(raw));
        log('scenario applied', {
          version: scenario.version,
          entries: scenario.entries.length,
          failure: scenario.failure,
          auth: scenario.auth !== null,
        });
        return json(res, 200, publicScenario());
      }
      return json(res, 404, { error: 'not found' });
    } catch (error) {
      return json(res, 400, {
        error: error instanceof Error ? error.message.slice(0, 200) : 'invalid request',
      });
    }
  }

  return {
    feed,
    admin,
    applyScenario,
    reset: () => {
      scenario = defaultScenario();
      requests.length = 0;
    },
    get requests() {
      return requests;
    },
    get scenario() {
      return scenario;
    },
  };
}

const listen = (server, port, host) =>
  new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server.address().port));
  });

/**
 * Starts the fixture: HTTP, HTTPS (when `tls` = { cert, key } is given) and the admin API.
 * Returns the bound ports and `close()`.
 */
export async function startTiFeedTest(options = {}) {
  const host = options.host ?? '0.0.0.0';
  const fixture = options.fixture ?? createTiFeedFixture();
  const servers = [];
  const httpServer = http.createServer((req, res) => void fixture.feed(req, res, 'http'));
  servers.push(httpServer);
  const ports = {
    http: await listen(httpServer, options.httpPort ?? 80, host),
    https: null,
    admin: null,
  };
  if (options.tls) {
    const httpsServer = https.createServer(
      options.tls,
      (req, res) => void fixture.feed(req, res, 'https'),
    );
    servers.push(httpsServer);
    ports.https = await listen(httpsServer, options.httpsPort ?? 443, host);
  }
  if (options.adminPort !== null) {
    const adminServer = http.createServer((req, res) => void fixture.admin(req, res));
    servers.push(adminServer);
    ports.admin = await listen(adminServer, options.adminPort ?? 8080, host);
  }
  return {
    ports,
    fixture,
    close: () =>
      Promise.all(
        servers.map(
          (s) =>
            new Promise((resolve) => {
              s.closeAllConnections?.();
              s.close(() => resolve());
            }),
        ),
      ).then(() => undefined),
  };
}

async function main() {
  const pkiDir = process.env.TI_FEED_TEST_PKI_DIR ?? '/pki/ti-feed-test';
  let tls;
  try {
    tls = { cert: readFileSync(`${pkiDir}/cert.pem`), key: readFileSync(`${pkiDir}/key.pem`) };
  } catch {
    log('certificate not found; HTTPS disabled', { pkiDir });
  }
  const running = await startTiFeedTest({
    httpPort: Number(process.env.TI_FEED_TEST_HTTP_PORT ?? 80),
    httpsPort: Number(process.env.TI_FEED_TEST_HTTPS_PORT ?? 443),
    adminPort: Number(process.env.TI_FEED_TEST_ADMIN_PORT ?? 8080),
    tls,
  });
  log('listening', running.ports);
  for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => process.exit(0));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) void main();
