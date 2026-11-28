import http, {
  type IncomingHttpHeaders,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import https from 'node:https';
import net, { type AddressInfo, type Socket } from 'node:net';
import zlib from 'node:zlib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createEgressProxy, type EgressProxy } from './egress-proxy';
import {
  GuardedGetClient,
  GuardedGetError,
  THREAT_INTEL_USER_AGENT,
  type GuardedGetOptions,
  type GuardedGetResponse,
} from './guarded-get';
import { ConcurrencyLimiter } from './limiter';
import {
  dialMap,
  fakeDns,
  generatePki,
  listen,
  testGuard,
  type TestPki,
  type TestServer,
} from './net.test-support';
import { type GuardDecision, SsrfGuard } from './ssrf-guard';

/**
 * Step ATP-1 TI10: the guarded streaming GET client against in-process HTTP/HTTPS servers on
 * 127.0.0.1 only (fake DNS → documentation addresses → TEST-ONLY dial map). Feed content is
 * generated here; nothing reaches the network.
 */

interface Seen {
  host: string;
  path: string;
  headers: IncomingHttpHeaders;
}

const seen: Seen[] = [];
let connections = 0;
const FEED = Array.from({ length: 200 }, (_, i) => `bad-${i}.ti-feed.test`).join('\n');

function routes(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://x');
  const path = url.pathname;
  seen.push({ host: String(req.headers.host ?? ''), path, headers: req.headers });
  if (path === '/feed.txt') {
    res.writeHead(200, { 'content-type': 'text/plain', etag: '"v1"' });
    res.end(FEED);
    return;
  }
  if (path === '/conditional') {
    if (req.headers['if-none-match'] === '"v1"') {
      res.writeHead(304, { etag: '"v1"' });
      res.end();
      return;
    }
    res.writeHead(200, { etag: '"v1"' });
    res.end('fresh');
    return;
  }
  if (path === '/gzip') {
    res.writeHead(200, { 'content-encoding': 'gzip' });
    res.end(zlib.gzipSync(Buffer.from(FEED)));
    return;
  }
  if (path === '/deflate') {
    res.writeHead(200, { 'content-encoding': 'deflate' });
    res.end(zlib.deflateSync(Buffer.from(FEED)));
    return;
  }
  if (path === '/br') {
    res.writeHead(200, { 'content-encoding': 'br' });
    res.end(zlib.brotliCompressSync(Buffer.from(FEED)));
    return;
  }
  if (path === '/gzip-bomb') {
    // 8 MiB of zeros compress to a few KiB: a ratio bomb for a 1 MiB decoded cap.
    res.writeHead(200, { 'content-encoding': 'gzip' });
    res.end(zlib.gzipSync(Buffer.alloc(8 * 1024 * 1024, 0)));
    return;
  }
  if (path === '/corrupt-gzip') {
    res.writeHead(200, { 'content-encoding': 'gzip' });
    res.end(Buffer.from('this is not gzip at all, not even close'));
    return;
  }
  if (path === '/huge') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    const chunk = Buffer.alloc(16_384, 0x61);
    const pump = (): void => {
      while (!res.destroyed && res.write(chunk));
      if (!res.destroyed) res.once('drain', pump);
    };
    pump();
    return;
  }
  if (path === '/truncated') {
    res.writeHead(200, { 'content-length': '1000' });
    res.write('only a part');
    setTimeout(() => res.socket?.destroy(), 20);
    return;
  }
  if (path === '/redirect-same') {
    res.writeHead(302, { location: '/feed.txt' });
    res.end();
    return;
  }
  if (path === '/redirect-cross') {
    res.writeHead(302, { location: 'https://mirror.ti-feed.test/feed.txt' });
    res.end();
    return;
  }
  if (path === '/redirect-internal') {
    res.writeHead(302, { location: 'https://127.0.0.1/feed.txt' });
    res.end();
    return;
  }
  if (path === '/redirect-http') {
    res.writeHead(301, { location: 'http://feeds.ti-feed.test/feed.txt' });
    res.end();
    return;
  }
  if (path === '/loop') {
    res.writeHead(302, { location: `/loop?n=${Number(url.searchParams.get('n') ?? 0) + 1}` });
    res.end();
    return;
  }
  if (path === '/unauthorized') {
    res.writeHead(401);
    res.end();
    return;
  }
  if (path === '/fail') {
    res.writeHead(500);
    res.end('boom');
    return;
  }
  if (path === '/many-headers') {
    const headers: Record<string, string> = {};
    for (let i = 0; i < 150; i += 1) headers[`x-h${i}`] = '1';
    res.writeHead(200, headers);
    res.end('x');
    return;
  }
  if (path === '/big-headers') {
    res.writeHead(200, { 'x-big': 'a'.repeat(32_000) });
    res.end('x');
    return;
  }
  if (path === '/slow-body') {
    res.writeHead(200);
    res.write('first');
    return; // never finishes
  }
  if (path === '/hang') return;
  res.writeHead(404);
  res.end();
}

let pki: TestPki;
let plain: TestServer;
let secure: TestServer;
let map: Map<string, { host: string; port: number }>;

const { resolver, queries } = fakeDns({
  'feeds.ti-feed.test': { v4: ['203.0.113.30'] },
  'mirror.ti-feed.test': { v4: ['203.0.113.31'] },
  'wrong-name.test': { v4: ['203.0.113.30'] },
  'metadata-v4.test': { v4: ['169.254.169.254'] },
  'private.test': { v4: ['10.1.2.3'] },
  'rebind.test': { v4: ['203.0.113.30', '127.0.0.1'] },
  'rebind-v6.test': { v4: ['203.0.113.30'], v6: ['fc00::1'] },
  'nat64.test': { v6: ['64:ff9b::7f00:1'] },
});

function client(extra: Partial<GuardedGetOptions> = {}): GuardedGetClient {
  return new GuardedGetClient({
    guard: testGuard({ allowedPorts: [443, 80] }),
    resolver,
    connectTimeoutMs: 1000,
    totalTimeoutMs: 4000,
    maxBodyBytes: 1024 * 1024,
    dialMap: map,
    ca: pki.ca,
    env: { appEnv: 'ci' },
    ...extra,
  });
}

/** Reads the whole decoded body as text. */
const text = async (response: GuardedGetResponse): Promise<string> => {
  const chunks: Buffer[] = [];
  for await (const chunk of response.body) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
};

beforeAll(async () => {
  pki = generatePki(['feeds.ti-feed.test', 'mirror.ti-feed.test']);
  const plainServer = http.createServer(routes);
  const secureServer = https.createServer({ key: pki.key, cert: pki.cert }, routes);
  for (const server of [plainServer, secureServer]) {
    server.on('connection', () => {
      connections += 1;
    });
  }
  plain = await listen(plainServer);
  secure = await listen(secureServer);
  map = dialMap({
    '203.0.113.30:80': plain.port,
    '203.0.113.30:443': secure.port,
    '203.0.113.31:443': secure.port,
  });
});
afterAll(async () => {
  await plain.close();
  await secure.close();
});
beforeEach(() => {
  seen.length = 0;
});

describe('GuardedGetClient (step ATP-1 TI10)', () => {
  it('streams a feed over TLS with the fixed headers and the caller credentials', async () => {
    const result = await client().fetch(
      {
        url: 'https://feeds.ti-feed.test/feed.txt?page=1#frag',
        headers: { Authorization: 'Bearer fixture-token-one', 'X-Feed-Key': 'fixture-key' },
        accept: 'text/plain',
      },
      text,
    );
    expect(result).toMatchObject({
      outcome: 'succeeded',
      httpStatus: 200,
      value: FEED,
      url: 'https://feeds.ti-feed.test/feed.txt?page=1',
      redirects: 0,
    });
    if (result.outcome !== 'succeeded') throw new Error('unreachable');
    expect(result.headers.etag).toBe('"v1"');
    expect(result.bytes).toBe(Buffer.byteLength(FEED));
    expect(seen).toHaveLength(1);
    const headers = seen[0]!.headers;
    expect(Object.keys(headers).sort()).toEqual([
      'accept',
      'accept-encoding',
      'authorization',
      'connection',
      'host',
      'user-agent',
      'x-feed-key',
    ]);
    expect(headers).toMatchObject({
      host: 'feeds.ti-feed.test',
      'user-agent': THREAT_INTEL_USER_AGENT,
      accept: 'text/plain',
      'accept-encoding': 'gzip, deflate',
      connection: 'close',
      authorization: 'Bearer fixture-token-one',
    });
    expect(headers.traceparent).toBeUndefined();
  });

  it('never lets the caller override fixed headers, send cookies or proxy headers', async () => {
    await client().fetch(
      {
        url: 'https://feeds.ti-feed.test/feed.txt',
        headers: {
          'User-Agent': 'evil',
          Host: 'other.test',
          Cookie: 'a=b',
          'Proxy-Authorization': 'Basic eA==',
          'Accept-Encoding': 'br',
          'Transfer-Encoding': 'chunked',
        },
      },
      text,
    );
    const headers = seen[0]!.headers;
    expect(headers['user-agent']).toBe(THREAT_INTEL_USER_AGENT);
    expect(headers.host).toBe('feeds.ti-feed.test');
    expect(headers.cookie).toBeUndefined();
    expect(headers['proxy-authorization']).toBeUndefined();
    expect(headers['accept-encoding']).toBe('gzip, deflate');
    expect(headers['transfer-encoding']).toBeUndefined();
  });

  it('returns not_modified for a 304 without calling consume', async () => {
    let called = false;
    const result = await client().fetch(
      { url: 'https://feeds.ti-feed.test/conditional', headers: { 'If-None-Match': '"v1"' } },
      () => {
        called = true;
        return Promise.resolve(null);
      },
    );
    expect(result).toMatchObject({ outcome: 'not_modified', httpStatus: 304 });
    expect(called).toBe(false);
  });

  it('decodes gzip and deflate bodies', async () => {
    for (const path of ['/gzip', '/deflate']) {
      const result = await client().fetch({ url: `https://feeds.ti-feed.test${path}` }, text);
      expect(result).toMatchObject({ outcome: 'succeeded', value: FEED });
      if (result.outcome === 'succeeded') expect(result.bytes).toBeLessThan(FEED.length);
    }
  });

  it('refuses a gzip ratio bomb past the decoded cap (too_large)', async () => {
    const result = await client({ maxBodyBytes: 1024 * 1024 }).fetch(
      { url: 'https://feeds.ti-feed.test/gzip-bomb' },
      text,
    );
    expect(result).toMatchObject({ outcome: 'too_large', errorCode: 'decoded_limit' });
    if (result.outcome === 'too_large') expect(result.bytes).toBeLessThan(1024 * 1024);
  });

  it('refuses other encodings and reports corrupt gzip as parse_error', async () => {
    expect(await client().fetch({ url: 'https://feeds.ti-feed.test/br' }, text)).toMatchObject({
      outcome: 'connection_error',
      errorCode: 'unsupported_encoding',
    });
    expect(
      await client().fetch({ url: 'https://feeds.ti-feed.test/corrupt-gzip' }, text),
    ).toMatchObject({ outcome: 'parse_error' });
  });

  it('stops at the raw byte cap (too_large), also with a lower per-call cap', async () => {
    const result = await client({ maxBodyBytes: 100_000 }).fetch(
      { url: 'https://feeds.ti-feed.test/huge' },
      text,
    );
    expect(result).toMatchObject({ outcome: 'too_large', errorCode: 'body_limit' });
    const lower = await client().fetch(
      { url: 'https://feeds.ti-feed.test/feed.txt', maxBodyBytes: 100 },
      text,
    );
    expect(lower).toMatchObject({ outcome: 'too_large', errorCode: 'body_limit' });
  });

  it('lets consume stop early (no error) and reports a truncated body', async () => {
    const early = await client().fetch({ url: 'https://feeds.ti-feed.test/huge' }, async (r) => {
      for await (const chunk of r.body) return chunk.length;
      return 0;
    });
    expect(early.outcome).toBe('succeeded');
    const truncated = await client().fetch({ url: 'https://feeds.ti-feed.test/truncated' }, text);
    expect(truncated).toMatchObject({ outcome: 'connection_error', errorCode: 'truncated' });
  });

  it('re-throws errors of consume unchanged', async () => {
    class ParseFailure extends Error {}
    await expect(
      client().fetch({ url: 'https://feeds.ti-feed.test/feed.txt' }, () =>
        Promise.reject(new ParseFailure('bad line')),
      ),
    ).rejects.toBeInstanceOf(ParseFailure);
  });

  it('maps 401/403 to auth_error and other statuses to http_status', async () => {
    expect(
      await client().fetch({ url: 'https://feeds.ti-feed.test/unauthorized' }, text),
    ).toMatchObject({ outcome: 'auth_error', httpStatus: 401, errorCode: 'http_401' });
    expect(await client().fetch({ url: 'https://feeds.ti-feed.test/fail' }, text)).toMatchObject({
      outcome: 'http_status',
      httpStatus: 500,
      errorCode: 'http_500',
    });
  });

  it('follows same-origin redirects keeping credentials', async () => {
    const result = await client().fetch(
      {
        url: 'https://feeds.ti-feed.test/redirect-same',
        headers: { Authorization: 'Bearer fixture-token-one' },
      },
      text,
    );
    expect(result).toMatchObject({ outcome: 'succeeded', value: FEED, redirects: 1 });
    expect(seen.map((s) => s.path)).toEqual(['/redirect-same', '/feed.txt']);
    expect(seen[1]!.headers.authorization).toBe('Bearer fixture-token-one');
  });

  it('drops every caller header on a cross-origin redirect', async () => {
    const result = await client().fetch(
      {
        url: 'https://feeds.ti-feed.test/redirect-cross',
        headers: { Authorization: 'Bearer fixture-token-one', 'X-Feed-Key': 'fixture-key' },
      },
      text,
    );
    expect(result).toMatchObject({
      outcome: 'succeeded',
      url: 'https://mirror.ti-feed.test/feed.txt',
    });
    expect(seen.map((s) => [s.host, s.path])).toEqual([
      ['feeds.ti-feed.test', '/redirect-cross'],
      ['mirror.ti-feed.test', '/feed.txt'],
    ]);
    expect(seen[0]!.headers.authorization).toBe('Bearer fixture-token-one');
    expect(seen[1]!.headers.authorization).toBeUndefined();
    expect(seen[1]!.headers['x-feed-key']).toBeUndefined();
  });

  it('re-checks every redirect: internal targets and https→http downgrades are blocked', async () => {
    const before = connections;
    const internal = await client().fetch(
      { url: 'https://feeds.ti-feed.test/redirect-internal' },
      text,
    );
    expect(internal).toMatchObject({ outcome: 'blocked', blockedReason: 'loopback' });
    expect(connections).toBe(before + 1);
    const downgrade = await client().fetch(
      { url: 'https://feeds.ti-feed.test/redirect-http' },
      text,
    );
    expect(downgrade).toMatchObject({ outcome: 'blocked', blockedReason: 'scheme' });
  });

  it('follows at most maxRedirects (default 3)', async () => {
    const result = await client().fetch({ url: 'https://feeds.ti-feed.test/loop' }, text);
    expect(result).toMatchObject({ outcome: 'http_status', errorCode: 'redirect_limit' });
    expect(seen).toHaveLength(4);
    const none = await client({ maxRedirects: 0 }).fetch(
      { url: 'https://feeds.ti-feed.test/redirect-same' },
      text,
    );
    expect(none).toMatchObject({ outcome: 'http_status', errorCode: 'redirect_limit' });
  });

  it('enforces the host allow-list on every hop', async () => {
    const allowList = client({ allowedHosts: ['feeds.ti-feed.test'] });
    expect(
      await allowList.fetch({ url: 'https://feeds.ti-feed.test/feed.txt' }, text),
    ).toMatchObject({ outcome: 'succeeded' });
    expect(
      await allowList.fetch({ url: 'https://feeds.ti-feed.test/redirect-cross' }, text),
    ).toMatchObject({ outcome: 'blocked', blockedReason: 'deny_list' });
    expect(
      await client({ allowedHosts: ['ti-feed.test'] }).fetch(
        { url: 'https://mirror.ti-feed.test/feed.txt' },
        text,
      ),
    ).toMatchObject({ outcome: 'succeeded' });
  });

  it('refuses too many or too large response headers (too_large)', async () => {
    expect(
      await client().fetch({ url: 'https://feeds.ti-feed.test/many-headers' }, text),
    ).toMatchObject({ outcome: 'too_large', errorCode: 'header_limit' });
    expect(
      await client().fetch({ url: 'https://feeds.ti-feed.test/big-headers' }, text),
    ).toMatchObject({ outcome: 'too_large', errorCode: 'header_limit' });
  });

  it('times out a hanging endpoint and a slow body within the total timeout', async () => {
    const started = Date.now();
    expect(
      await client({ totalTimeoutMs: 400 }).fetch({ url: 'https://feeds.ti-feed.test/hang' }, text),
    ).toMatchObject({ outcome: 'timeout', httpStatus: null });
    expect(
      await client({ totalTimeoutMs: 400 }).fetch(
        { url: 'https://feeds.ti-feed.test/slow-body' },
        text,
      ),
    ).toMatchObject({ outcome: 'timeout', httpStatus: 200 });
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it('times out the connect phase (TCP accepted, TLS never answered)', async () => {
    const sockets: Socket[] = [];
    const server = net.createServer((socket) => {
      sockets.push(socket);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const result = await client({
        connectTimeoutMs: 300,
        dialMap: dialMap({ '203.0.113.30:443': port }),
      }).fetch({ url: 'https://feeds.ti-feed.test/feed.txt' }, text);
      expect(result).toMatchObject({ outcome: 'timeout', errorCode: 'connect_timeout' });
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('honours an external abort signal', async () => {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 100);
    const result = await client().fetch(
      { url: 'https://feeds.ti-feed.test/hang', signal: controller.signal },
      text,
    );
    expect(result.outcome).toBe('timeout');
  });

  it('fails TLS when the certificate does not name the host or the CA is untrusted', async () => {
    expect(await client().fetch({ url: 'https://wrong-name.test/feed.txt' }, text)).toMatchObject({
      outcome: 'tls_error',
    });
    expect(
      await client({ ca: pki.otherCa }).fetch({ url: 'https://feeds.ti-feed.test/feed.txt' }, text),
    ).toMatchObject({ outcome: 'tls_error' });
    expect(seen).toHaveLength(0);
  });

  it('refuses plain http unless allowHttp (test seam)', async () => {
    expect(await client().fetch({ url: 'http://feeds.ti-feed.test/feed.txt' }, text)).toMatchObject(
      { outcome: 'blocked', blockedReason: 'scheme', errorCode: 'blocked:scheme' },
    );
    expect(
      await client({ allowHttp: true }).fetch({ url: 'http://feeds.ti-feed.test/feed.txt' }, text),
    ).toMatchObject({ outcome: 'succeeded', value: FEED });
  });

  it('refuses ports outside the allow-list, userinfo, other schemes and garbage', async () => {
    const c = client({ guard: testGuard({ allowedPorts: [443] }) });
    const call = (url: string) => c.fetch({ url }, text);
    expect(await call('https://feeds.ti-feed.test:8443/x')).toMatchObject({
      blockedReason: 'port',
    });
    expect(await call('https://user:pw@feeds.ti-feed.test/x')).toMatchObject({
      blockedReason: 'name',
    });
    expect((await call('ftp://feeds.ti-feed.test/')).outcome).toBe('blocked');
    expect(await call('not a url')).toMatchObject({ blockedReason: 'scheme' });
    expect(seen).toHaveLength(0);
  });

  it.each([
    ['https://127.0.0.1/', 'loopback'],
    ['https://[::1]/', 'loopback'],
    ['https://10.0.0.1/', 'private'],
    ['https://192.168.1.1/', 'private'],
    ['https://100.64.0.1/', 'cgnat'],
    ['https://169.254.10.1/', 'link_local'],
    ['https://169.254.169.254/latest/meta-data/', 'metadata'],
    ['https://[fd00:ec2::254]/', 'metadata'],
    ['https://[fc00::1]/', 'ula'],
    ['https://[::ffff:127.0.0.1]/', 'loopback'],
    ['https://[64:ff9b::a00:1]/', 'mapped'],
    ['https://0.0.0.0/', 'unspecified'],
    ['https://localhost/', 'name'],
    ['https://metadata.google.internal/', 'name'],
    ['https://metadata-v4.test/', 'metadata'],
    ['https://private.test/', 'private'],
    ['https://nat64.test/', 'mapped'],
  ])('blocks %s (%s) without connecting', async (url, reason) => {
    const before = connections;
    const blocked: string[] = [];
    const result = await client({ hooks: { onBlocked: (r) => blocked.push(r) } }).fetch(
      { url },
      text,
    );
    expect(result).toMatchObject({
      outcome: 'blocked',
      blockedReason: reason,
      errorCode: `blocked:${reason}`,
    });
    expect(blocked).toEqual([reason]);
    expect(connections).toBe(before);
  });

  it('blocks DNS rebinding (one allowed and one internal answer) and reports NXDOMAIN', async () => {
    const before = connections;
    expect(await client().fetch({ url: 'https://rebind.test/' }, text)).toMatchObject({
      outcome: 'blocked',
      blockedReason: 'loopback',
    });
    expect(await client().fetch({ url: 'https://rebind-v6.test/' }, text)).toMatchObject({
      outcome: 'blocked',
      blockedReason: 'ula',
    });
    expect(connections).toBe(before);
    expect(await client().fetch({ url: 'https://unknown.test/' }, text)).toMatchObject({
      outcome: 'dns_error',
      errorCode: 'dns_nxdomain',
    });
  });

  it('re-checks the connected remote address with the guard', async () => {
    class FlippingGuard extends SsrfGuard {
      calls = 0;
      override checkAddress(_value: string): GuardDecision {
        this.calls += 1;
        return this.calls === 1 ? { allowed: true } : { allowed: false, reason: 'loopback' };
      }
    }
    const guard = new FlippingGuard({ allowedPorts: [plain.port] });
    const result = await client({ guard, allowHttp: true, dialMap: new Map() }).fetch(
      { url: `http://127.0.0.1:${plain.port}/feed.txt` },
      text,
    );
    expect(result).toMatchObject({ outcome: 'blocked', blockedReason: 'loopback' });
    expect(guard.calls).toBe(2);
    expect(seen).toHaveLength(0);
  });

  it('reports a refused connection as connection_error', async () => {
    const closed = await listen(http.createServer());
    const port = closed.port;
    await closed.close();
    const result = await client({ dialMap: dialMap({ '203.0.113.30:443': port }) }).fetch(
      { url: 'https://feeds.ti-feed.test/feed.txt' },
      text,
    );
    expect(result).toMatchObject({ outcome: 'connection_error', errorCode: 'ECONNREFUSED' });
  });

  it('bounds concurrency with the shared limiter and reports every result to the hook', async () => {
    const limiter = new ConcurrencyLimiter(1);
    const outcomes: string[] = [];
    const c = client({ limiter, hooks: { onResult: (r) => outcomes.push(r.outcome) } });
    const results = await Promise.all(
      [1, 2, 3].map(() => c.fetch({ url: 'https://feeds.ti-feed.test/feed.txt' }, text)),
    );
    expect(results.every((r) => r.outcome === 'succeeded')).toBe(true);
    expect(outcomes).toEqual(['succeeded', 'succeeded', 'succeeded']);
    expect(limiter.inFlight).toBe(0);
  });

  it('validates its options and refuses every test seam outside APP_ENV local/ci', () => {
    const base = {
      guard: testGuard(),
      resolver,
      connectTimeoutMs: 1000,
      totalTimeoutMs: 2000,
      maxBodyBytes: 1000,
    };
    for (const env of [{ appEnv: 'production' }, { appEnv: 'staging' }, 'production', undefined]) {
      expect(() => new GuardedGetClient({ ...base, env, allowHttp: true })).toThrow(/allowHttp/);
      expect(() => new GuardedGetClient({ ...base, env, dialMap: map })).toThrow(/dialMap/);
      expect(() => new GuardedGetClient({ ...base, env, ca: 'pem' })).toThrow(/ca/);
    }
    expect(() => new GuardedGetClient({ ...base, env: { appEnv: 'production' } })).not.toThrow();
    expect(() => new GuardedGetClient({ ...base, maxBodyBytes: 0 })).toThrow(/maxBodyBytes/);
    expect(() => new GuardedGetClient({ ...base, maxRedirects: 11 })).toThrow(/maxRedirects/);
    expect(() => new GuardedGetClient({ ...base, totalTimeoutMs: 0 })).toThrow(/timeouts/);
    expect(
      () =>
        new GuardedGetClient({ ...base, proxy: { url: 'https://proxy.test:3128', token: 'x' } }),
    ).toThrow(/http:\/\//);
    expect(
      () => new GuardedGetClient({ ...base, proxy: { url: 'http://proxy.test:3128', token: '' } }),
    ).toThrow(/token/);
    expect(new GuardedGetError('timeout', 'timeout').outcome).toBe('timeout');
  });
});

describe('GuardedGetClient through the egress proxy', () => {
  let proxy: EgressProxy;
  let proxyPort: number;
  const proxyDns = fakeDns({
    'feeds.ti-feed.test': { v4: ['203.0.113.30'] },
    'private.test': { v4: ['10.0.0.5'] },
  });

  beforeAll(async () => {
    proxy = createEgressProxy({
      token: 'proxy-fixture-token',
      guard: testGuard(),
      resolver: proxyDns.resolver,
      maxConnections: 8,
      maxBytesPerConnection: 4_000_000,
      idleTimeoutMs: 2000,
      maxConnectionMs: 5000,
      dialMap: map,
    });
    proxyPort = await proxy.listen(0, '127.0.0.1');
  });
  afterAll(async () => {
    await proxy.close();
  });

  const viaProxy = (token = 'proxy-fixture-token', extra: Partial<GuardedGetOptions> = {}) =>
    client({
      proxy: { url: `http://127.0.0.1:${proxyPort}`, token },
      // The client never resolves the target in proxy mode.
      resolver: fakeDns({}).resolver,
      dialMap: new Map(),
      ...extra,
    });

  it('fetches https (CONNECT, TLS end to end) and TEST-ONLY http without client DNS', async () => {
    const before = queries.length;
    const c = viaProxy();
    expect(c.proxyMode).toBe(true);
    expect(
      await c.fetch(
        {
          url: 'https://feeds.ti-feed.test/feed.txt',
          headers: { Authorization: 'Bearer fixture-token-one' },
        },
        text,
      ),
    ).toMatchObject({ outcome: 'succeeded', value: FEED });
    expect(seen.at(-1)?.headers.authorization).toBe('Bearer fixture-token-one');
    expect(seen.at(-1)?.headers['proxy-authorization']).toBeUndefined();
    expect(
      await viaProxy('proxy-fixture-token', { allowHttp: true }).fetch(
        { url: 'http://feeds.ti-feed.test/feed.txt' },
        text,
      ),
    ).toMatchObject({ outcome: 'succeeded', value: FEED });
    expect(seen.at(-1)?.headers['proxy-authorization']).toBeUndefined();
    expect(queries.length).toBe(before);
  });

  it('reports targets the proxy refused as blocked with its reason', async () => {
    expect(await viaProxy().fetch({ url: 'https://private.test/' }, text)).toMatchObject({
      outcome: 'blocked',
      blockedReason: 'private',
    });
    expect(
      await viaProxy('proxy-fixture-token', { allowHttp: true }).fetch(
        { url: 'http://private.test/' },
        text,
      ),
    ).toMatchObject({ outcome: 'blocked', blockedReason: 'private' });
    // Literal internal addresses are refused by the client guard already.
    expect(await viaProxy().fetch({ url: 'https://127.0.0.1/' }, text)).toMatchObject({
      outcome: 'blocked',
      blockedReason: 'loopback',
    });
  });

  it('fails with a wrong proxy token', async () => {
    expect(
      await viaProxy('wrong-fixture-token').fetch(
        { url: 'https://feeds.ti-feed.test/feed.txt' },
        text,
      ),
    ).toMatchObject({ outcome: 'connection_error', errorCode: 'proxy_407' });
  });
});
