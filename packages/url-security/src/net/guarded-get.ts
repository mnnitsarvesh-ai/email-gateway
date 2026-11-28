import http, { type IncomingMessage, type OutgoingHttpHeaders } from 'node:http';
import net, { type Socket } from 'node:net';
import { pipeline, Transform, type Readable, type TransformCallback } from 'node:stream';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { canonicalIp } from '../normalize/ip';
import { hostMatchesAny } from '../normalize/url';
import {
  classifyError,
  EGRESS_BLOCKED_HEADER,
  proxyAuthorization,
  untraced,
  type DialTarget,
  type ProxyConfig,
} from './fetcher';
import { ConcurrencyLimiter } from './limiter';
import { literalOnlyLookup } from './literal-lookup';
import type { RestrictedResolver } from './resolver';
import {
  BLOCKED_REASONS,
  type BlockedReason,
  type SsrfGuard,
  testSeamsAllowed,
  type TestSeamEnv,
} from './ssrf-guard';

/**
 * The guarded streaming GET client of threat-intelligence feed syncs
 * (docs/plan/steps/39-atp-threat-intelligence.md TI10, ADR-0108; built on the U8 primitives of
 * step 4.3 like `guarded-post.ts`). Used only by the intel-worker (TI-I4).
 *
 * 1. Every hop: `https` only unless the TEST-ONLY `allowHttp`; no userinfo; `guard.checkUrl`
 *    (scheme, port allow-list, names); the optional host allow-list (`TI_EGRESS_ALLOWED_HOSTS`,
 *    the host or a subdomain of a listed name).
 * 2. Direct mode: resolution with the restricted resolver, **every** answer through
 *    `guard.checkAddress` (any blocked answer blocks); an IP-literal host is checked as an
 *    address; the socket dials the validated literal (`lookup` refuses names) and the connected
 *    `remoteAddress` is re-checked. Proxy mode (`TI_EGRESS_PROXY_URL`, the URL engine's egress
 *    proxy): the client never resolves the target; `CONNECT host:port` with the proxy credentials
 *    (the proxy resolves, guards and dials; its `403` with the bounded reason is `blocked`).
 * 3. TLS ≥ 1.2 with `servername` = host and certificate verification against the host name.
 * 4. `GET` with the caller's headers (credentials already applied by the worker) plus fixed
 *    `Host`, `User-Agent: EmailGateway-ThreatIntel/1`, `Accept`, `Accept-Encoding: gzip, deflate`
 *    and `Connection: close` (the fixed ones win; `Cookie`, `Proxy-*`, `Content-Length` and
 *    `Transfer-Encoding` of the caller are dropped).
 * 5. ≤ `maxRedirects` (default 3) redirects, each validated like the first hop; on a cross-origin
 *    redirect (scheme, host or port differ) every caller header is dropped (credentials never
 *    follow a redirect to another origin).
 * 6. Connect timeout (TCP + TLS, proxy CONNECT included) and a total timeout covering the whole
 *    call, consumption of the body included; response headers ≤ 16 KiB and ≤ 100 lines.
 * 7. The body is streamed to the caller's `consume` callback as an async iterable of decoded
 *    chunks, with a raw byte cap and — for `gzip`/`deflate` only — a decoded-bytes cap (a ratio
 *    bomb is `too_large`). Other encodings are refused.
 *
 * Outcomes are the transport subset of `TI_SYNC_ERROR_CODES`; the call never throws for a
 * transport failure. An error thrown by `consume` itself (a parse error of the adapter) is
 * re-thrown unchanged, unless it is the `GuardedGetError` the body iterator raised (then it is
 * the outcome). Requests run with OpenTelemetry tracing suppressed (`untraced`). The TEST-ONLY
 * seams (`allowHttp`, `dialMap`, `ca`) are refused outside APP_ENV `local`/`ci`.
 */

export const THREAT_INTEL_USER_AGENT = 'EmailGateway-ThreatIntel/1';

/** Failure outcomes of a GET (a subset of `TI_SYNC_ERROR_CODES` of security-contracts). */
export const GUARDED_GET_FAILURES = [
  'http_status',
  'auth_error',
  'timeout',
  'dns_error',
  'connection_error',
  'tls_error',
  'blocked',
  'too_large',
  'parse_error',
] as const;
export type GuardedGetFailure = (typeof GUARDED_GET_FAILURES)[number];

/** The response handed to `consume` (2xx only). */
export interface GuardedGetResponse {
  status: number;
  /** Response headers, lower-case names, repeated values joined with `, `. */
  headers: Readonly<Record<string, string>>;
  /** The URL that answered (after redirects). */
  url: string;
  /** Decoded body chunks; iterating past the caps throws a `GuardedGetError` (`too_large`). */
  body: AsyncIterable<Buffer>;
  /** Aborted at the total timeout or by the caller. */
  signal: AbortSignal;
}

export interface GuardedGetRequest {
  url: string;
  /** Caller headers (credentials included); dropped on a cross-origin redirect. */
  headers?: Readonly<Record<string, string>>;
  /** `Accept` (default `*\/*`). */
  accept?: string;
  /** A lower body cap for this call (≤ the client's `maxBodyBytes`). */
  maxBodyBytes?: number;
  signal?: AbortSignal;
}

interface ResultBase {
  /** Response status of the last hop (null when none was received). */
  httpStatus: number | null;
  latencyMs: number;
  /** Raw (on-the-wire) body bytes read. */
  bytes: number;
  /** Redirects followed. */
  redirects: number;
}

export type GuardedGetResult<T> =
  | (ResultBase & {
      outcome: 'succeeded';
      httpStatus: number;
      url: string;
      headers: Readonly<Record<string, string>>;
      value: T;
    })
  | (ResultBase & {
      outcome: 'not_modified';
      httpStatus: 304;
      url: string;
      headers: Readonly<Record<string, string>>;
    })
  | (ResultBase & {
      outcome: GuardedGetFailure;
      blockedReason: BlockedReason | null;
      /** A bounded code (`ECONNREFUSED`, `blocked:loopback`, `http_503`, …), never free text. */
      errorCode: string;
    });

export interface GuardedGetOptions {
  guard: SsrfGuard;
  resolver: RestrictedResolver;
  /** TI_FETCH_CONNECT_TIMEOUT_MS: TCP connect plus TLS handshake (and proxy CONNECT). */
  connectTimeoutMs: number;
  /** TI_FETCH_TIMEOUT_MS: the whole call, consumption of the body included. */
  totalTimeoutMs: number;
  /** TI_MAX_FEED_BYTES: raw body bytes; also the decoded-bytes cap unless `maxDecodedBytes`. */
  maxBodyBytes: number;
  /** Decoded bytes of a gzip/deflate body (default `maxBodyBytes`). */
  maxDecodedBytes?: number;
  /** Redirects followed (default 3, at most 10). */
  maxRedirects?: number;
  /** Response header bytes (default 16 384). */
  maxHeaderBytes?: number;
  /** Response header lines (default 100). */
  maxHeaderCount?: number;
  /** TI_EGRESS_ALLOWED_HOSTS: when non-empty, every hop's host must match one (or a subdomain). */
  allowedHosts?: readonly string[];
  /** TI_EGRESS_PROXY_URL + token: the URL engine's egress proxy mode. */
  proxy?: ProxyConfig | null;
  /** Process-wide concurrency (share one limiter). */
  limiter?: ConcurrencyLimiter;
  /** TEST-ONLY (TI_ALLOW_HTTP_SOURCES): plain `http://` sources. */
  allowHttp?: boolean;
  /** TEST-ONLY (TI_FETCH_TEST_DIAL_MAP): dial `ip:port` at another endpoint after validation. */
  dialMap?: ReadonlyMap<string, DialTarget>;
  /** TEST-ONLY: an extra trusted CA (PEM), added to Node's root store. */
  ca?: string | Buffer | null;
  /** NODE_ENV / APP_ENV deciding whether the test seams are allowed (absent = production). */
  env?: TestSeamEnv;
  hooks?: {
    onBlocked?: (reason: BlockedReason) => void;
    onResult?: (result: GuardedGetResult<unknown>) => void;
  };
}

/** A transport failure of the client; carries the outcome it maps to. */
export class GuardedGetError extends Error {
  override readonly name = 'GuardedGetError';
  constructor(
    readonly outcome: GuardedGetFailure,
    readonly code: string,
    readonly blockedReason: BlockedReason | null = null,
    readonly httpStatus: number | null = null,
  ) {
    super(code);
  }
}

/** Wraps an error thrown by the caller's `consume` (re-thrown unchanged by `fetch`). */
class ConsumerError extends Error {
  constructor(readonly original: unknown) {
    super('consumer failed');
  }
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const DROPPED_CALLER_HEADERS = new Set([
  'host',
  'user-agent',
  'accept',
  'accept-encoding',
  'connection',
  'content-length',
  'transfer-encoding',
  'cookie',
  'te',
  'upgrade',
  'keep-alive',
  'trailer',
]);
const CODE = /^[A-Z][A-Z0-9_]{1,40}$/;

const refusingLookup = (): never => {
  throw new Error('DNS lookup is not allowed on the guarded connector');
};

const dialKey = (ip: string, port: number): string =>
  ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;

const originOf = (url: URL): string => `${url.protocol}//${url.host}`;

/** Maps a socket / TLS / parser / zlib error onto an outcome (the fetcher's classification). */
function failureOf(error: unknown, signal: AbortSignal): GuardedGetError {
  if (error instanceof GuardedGetError) return error;
  if (signal.aborted) return new GuardedGetError('timeout', 'timeout');
  const raw = (error as { code?: unknown } | null)?.code;
  const rawCode = typeof raw === 'string' ? raw : '';
  if (rawCode === 'Z_DATA_ERROR' || rawCode === 'Z_BUF_ERROR' || rawCode.startsWith('ERR_ZLIB')) {
    return new GuardedGetError('parse_error', CODE.test(rawCode) ? rawCode : 'encoding_error');
  }
  const kind = classifyError(error);
  const code = CODE.test(rawCode) ? rawCode : kind;
  switch (kind) {
    case 'timeout':
      return new GuardedGetError('timeout', code);
    case 'tls_error':
      return new GuardedGetError('tls_error', code);
    case 'header_limit':
    case 'too_large':
      return new GuardedGetError('too_large', 'header_limit');
    default:
      return new GuardedGetError('connection_error', code);
  }
}

/** Counts raw body bytes and fails past the cap. */
class RawCap extends Transform {
  bytes = 0;
  constructor(private readonly cap: number) {
    super();
  }
  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    this.bytes += chunk.length;
    if (this.bytes > this.cap) {
      callback(new GuardedGetError('too_large', 'body_limit'));
      return;
    }
    callback(null, chunk);
  }
}

export class GuardedGetClient {
  private readonly ca: Array<string | Buffer> | undefined;
  private readonly limiter: ConcurrencyLimiter;
  private readonly maxDecodedBytes: number;
  private readonly maxRedirects: number;
  private readonly maxHeaderBytes: number;
  private readonly maxHeaderCount: number;
  private readonly allowHttp: boolean;
  private readonly dialMap: ReadonlyMap<string, DialTarget>;
  private readonly allowedHosts: readonly string[];
  private readonly proxy: { host: string; port: number; authorization: string } | null;

  constructor(private readonly options: GuardedGetOptions) {
    const seams: string[] = [];
    if (options.allowHttp) seams.push('allowHttp');
    if (options.dialMap && options.dialMap.size > 0) seams.push('dialMap');
    if (options.ca) seams.push('ca');
    if (seams.length > 0 && !testSeamsAllowed(options.env ?? 'production')) {
      throw new Error(
        `GuardedGetClient test seams (${seams.join(', ')}) are refused outside APP_ENV local/ci`,
      );
    }
    if (!(options.connectTimeoutMs > 0) || !(options.totalTimeoutMs > 0)) {
      throw new Error('GuardedGetClient timeouts must be positive');
    }
    if (!Number.isInteger(options.maxBodyBytes) || options.maxBodyBytes < 1) {
      throw new Error('GuardedGetClient maxBodyBytes must be a positive integer');
    }
    this.maxRedirects = options.maxRedirects ?? 3;
    if (!Number.isInteger(this.maxRedirects) || this.maxRedirects < 0 || this.maxRedirects > 10) {
      throw new Error('GuardedGetClient maxRedirects must be an integer in 0..10');
    }
    this.ca = options.ca ? [...tls.rootCertificates, options.ca] : undefined;
    this.limiter = options.limiter ?? new ConcurrencyLimiter(4);
    this.maxDecodedBytes = options.maxDecodedBytes ?? options.maxBodyBytes;
    this.maxHeaderBytes = options.maxHeaderBytes ?? 16_384;
    this.maxHeaderCount = options.maxHeaderCount ?? 100;
    this.allowHttp = options.allowHttp ?? false;
    this.dialMap = options.dialMap ?? new Map();
    this.allowedHosts = (options.allowedHosts ?? [])
      .map((h) => h.trim().toLowerCase().replace(/\.+$/, ''))
      .filter(Boolean);
    if (options.proxy?.url) {
      const proxyUrl = new URL(options.proxy.url);
      if (proxyUrl.protocol !== 'http:') throw new Error('the egress proxy URL must be http://');
      if (!options.proxy.token) throw new Error('an egress proxy token is required');
      this.proxy = {
        host: proxyUrl.hostname.replace(/^\[|\]$/g, ''),
        port: proxyUrl.port ? Number(proxyUrl.port) : 80,
        authorization: proxyAuthorization(options.proxy.token),
      };
    } else {
      this.proxy = null;
    }
  }

  get proxyMode(): boolean {
    return this.proxy !== null;
  }

  /**
   * One guarded GET (with validated redirects). `consume` runs for a 2xx response and receives
   * the decoded body stream; its return value is the result's `value`. Never throws for a
   * transport failure; re-throws what `consume` throws (other than the body's own errors).
   */
  async fetch<T>(
    request: GuardedGetRequest,
    consume: (response: GuardedGetResponse) => Promise<T>,
  ): Promise<GuardedGetResult<T>> {
    const started = Date.now();
    const total = AbortSignal.timeout(this.options.totalTimeoutMs);
    const signal = request.signal ? AbortSignal.any([request.signal, total]) : total;
    const progress = { bytes: 0, redirects: 0, httpStatus: null as number | null };
    let result: GuardedGetResult<T>;
    try {
      result = await untraced(() =>
        this.limiter.run(() => this.run(request, consume, signal, started, progress), signal),
      );
    } catch (error) {
      if (error instanceof ConsumerError) throw error.original;
      const failure = failureOf(error, signal);
      result = {
        outcome: failure.outcome,
        httpStatus: failure.httpStatus ?? progress.httpStatus,
        latencyMs: Date.now() - started,
        bytes: progress.bytes,
        redirects: progress.redirects,
        blockedReason: failure.blockedReason,
        errorCode: failure.code,
      };
    }
    if ('blockedReason' in result && result.blockedReason !== null) {
      this.options.hooks?.onBlocked?.(result.blockedReason);
    }
    this.options.hooks?.onResult?.(result);
    return result;
  }

  private blocked(reason: BlockedReason): GuardedGetError {
    return new GuardedGetError('blocked', `blocked:${reason}`, reason);
  }

  /** Scheme, userinfo, guard URL checks and allow-list; then the address (direct mode). */
  private async validate(url: URL, signal: AbortSignal): Promise<string | null> {
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && this.allowHttp)) {
      throw this.blocked('scheme');
    }
    if (url.username !== '' || url.password !== '') throw this.blocked('name');
    const decision = this.options.guard.checkUrl(url);
    if (!decision.allowed) throw this.blocked(decision.reason);
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (this.allowedHosts.length > 0 && !hostMatchesAny(host, this.allowedHosts)) {
      throw this.blocked('deny_list');
    }
    const literal = canonicalIp(host);
    if (literal !== null) return literal;
    // Proxy mode: the proxy resolves and guards; the client never resolves the target.
    if (this.proxy) return null;
    const resolved = await this.options.resolver.resolveValidated(
      url.hostname,
      this.options.guard,
      signal,
    );
    if (resolved.ok) return resolved.address;
    if (resolved.blocked) throw this.blocked(resolved.reason);
    if (signal.aborted) throw new GuardedGetError('timeout', 'timeout');
    throw new GuardedGetError('dns_error', `dns_${resolved.error}`);
  }

  private async run<T>(
    request: GuardedGetRequest,
    consume: (response: GuardedGetResponse) => Promise<T>,
    signal: AbortSignal,
    started: number,
    progress: { bytes: number; redirects: number; httpStatus: number | null },
  ): Promise<GuardedGetResult<T>> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      throw this.blocked('scheme');
    }
    url.hash = '';
    const firstOrigin = originOf(url);
    let callerHeaders: Readonly<Record<string, string>> = request.headers ?? {};
    const cap = Math.min(
      request.maxBodyBytes ?? this.options.maxBodyBytes,
      this.options.maxBodyBytes,
    );
    for (;;) {
      const ip = await this.validate(url, signal);
      const res = await this.exchange(url, ip, callerHeaders, request.accept ?? '*/*', signal);
      const status = res.statusCode ?? 0;
      progress.httpStatus = status;
      const headers = flattenHeaders(res);
      if (REDIRECT_STATUSES.has(status)) {
        res.destroy();
        const location = headers.location;
        if (!location) throw new GuardedGetError('http_status', `http_${status}`, null, status);
        if (progress.redirects >= this.maxRedirects) {
          throw new GuardedGetError('http_status', 'redirect_limit', null, status);
        }
        let next: URL;
        try {
          next = new URL(location, url);
        } catch {
          throw new GuardedGetError('http_status', 'redirect_invalid', null, status);
        }
        next.hash = '';
        progress.redirects += 1;
        // Credentials never follow a redirect to another origin (TI10).
        if (originOf(next) !== firstOrigin) callerHeaders = {};
        url = next;
        continue;
      }
      if (status === 304) {
        res.destroy();
        return {
          outcome: 'not_modified',
          httpStatus: 304,
          url: url.href,
          headers,
          latencyMs: Date.now() - started,
          bytes: 0,
          redirects: progress.redirects,
        };
      }
      if (status < 200 || status >= 300) {
        res.destroy();
        const outcome: GuardedGetFailure =
          status === 401 || status === 403 ? 'auth_error' : 'http_status';
        throw new GuardedGetError(outcome, `http_${status}`, null, status);
      }
      const body = this.body(res, headers['content-encoding'] ?? 'identity', cap, signal, progress);
      let value: T;
      try {
        value = await consume({ status, headers, url: url.href, body, signal });
      } catch (error) {
        res.destroy();
        if (error instanceof GuardedGetError) throw error;
        throw new ConsumerError(error);
      } finally {
        res.destroy();
      }
      return {
        outcome: 'succeeded',
        httpStatus: status,
        url: url.href,
        headers,
        value,
        latencyMs: Date.now() - started,
        bytes: progress.bytes,
        redirects: progress.redirects,
      };
    }
  }

  /** Decoded body chunks: raw cap, then (gzip/deflate) the decoded cap. */
  private async *body(
    res: IncomingMessage,
    contentEncoding: string,
    cap: number,
    signal: AbortSignal,
    progress: { bytes: number },
  ): AsyncGenerator<Buffer> {
    const encoding = contentEncoding.trim().toLowerCase();
    let decoder: zlib.Gunzip | zlib.Inflate | null = null;
    if (encoding === 'gzip' || encoding === 'x-gzip') decoder = zlib.createGunzip();
    else if (encoding === 'deflate') decoder = zlib.createInflate();
    else if (encoding !== 'identity' && encoding !== '') {
      res.destroy();
      throw new GuardedGetError('connection_error', 'unsupported_encoding');
    }
    const counter = new RawCap(cap);
    const decodedCap = decoder ? this.maxDecodedBytes : cap;
    const onAbort = (): void => {
      res.destroy(new GuardedGetError('timeout', 'timeout'));
    };
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
    const last: Readable = decoder
      ? pipeline(res, counter, decoder, () => undefined)
      : pipeline(res, counter, () => undefined);
    let decoded = 0;
    try {
      for await (const chunk of last as AsyncIterable<Buffer>) {
        progress.bytes = counter.bytes;
        decoded += chunk.length;
        if (decoded > decodedCap) {
          throw new GuardedGetError('too_large', decoder ? 'decoded_limit' : 'body_limit');
        }
        yield chunk;
      }
      progress.bytes = counter.bytes;
      if (!res.complete) throw new GuardedGetError('connection_error', 'truncated');
    } catch (error) {
      progress.bytes = counter.bytes;
      if (error instanceof GuardedGetError) throw error;
      if (signal.aborted) throw new GuardedGetError('timeout', 'timeout');
      const code = (error as { code?: unknown } | null)?.code;
      if (code === 'ERR_STREAM_PREMATURE_CLOSE' || code === 'ECONNRESET') {
        throw new GuardedGetError('connection_error', 'truncated');
      }
      throw failureOf(error, signal);
    } finally {
      signal.removeEventListener('abort', onAbort);
      res.destroy();
      decoder?.destroy();
    }
  }

  /** Connects (direct or proxy) and sends the GET; resolves with the response head. */
  private async exchange(
    url: URL,
    ip: string | null,
    callerHeaders: Readonly<Record<string, string>>,
    accept: string,
    signal: AbortSignal,
  ): Promise<IncomingMessage> {
    const { socket, absoluteForm } = await this.connect(url, ip, signal);
    const headers = this.headers(url, callerHeaders, accept);
    if (absoluteForm && this.proxy) headers['Proxy-Authorization'] = this.proxy.authorization;
    const path = absoluteForm ? url.href.replace(/#.*$/, '') : `${url.pathname}${url.search}`;
    return new Promise<IncomingMessage>((resolve, reject) => {
      let settled = false;
      const fail = (error: Error): void => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        socket.destroy();
        reject(error);
      };
      const request = http.request({
        method: 'GET',
        path,
        headers,
        // No agent at all (`agent: false` would create a fresh Agent and ignore createConnection).
        agent: undefined,
        setHost: false,
        createConnection: () => socket,
        lookup: refusingLookup,
        maxHeaderSize: this.maxHeaderBytes,
        insecureHTTPParser: false,
      });
      const onAbort = (): void => {
        request.destroy(new GuardedGetError('timeout', 'timeout'));
      };
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
      request.on('error', (error) => fail(error));
      request.once('response', (res: IncomingMessage) => {
        // The body may be discarded early on purpose: never an unhandled 'error' event.
        res.on('error', () => undefined);
        if (res.rawHeaders.length / 2 > this.maxHeaderCount) {
          res.destroy();
          fail(new GuardedGetError('too_large', 'header_limit'));
          return;
        }
        if (absoluteForm && res.statusCode === 403 && res.headers[EGRESS_BLOCKED_HEADER]) {
          res.destroy();
          fail(this.blocked(blockedReasonOf(res.headers[EGRESS_BLOCKED_HEADER])));
          return;
        }
        settled = true;
        signal.removeEventListener('abort', onAbort);
        resolve(res);
      });
      request.end();
    });
  }

  private headers(
    url: URL,
    caller: Readonly<Record<string, string>>,
    accept: string,
  ): OutgoingHttpHeaders {
    const headers: OutgoingHttpHeaders = { Host: url.host };
    for (const [name, value] of Object.entries(caller)) {
      const lower = name.toLowerCase();
      if (DROPPED_CALLER_HEADERS.has(lower) || lower.startsWith('proxy-')) continue;
      headers[name] = value;
    }
    headers['User-Agent'] = THREAT_INTEL_USER_AGENT;
    headers.Accept = accept;
    headers['Accept-Encoding'] = 'gzip, deflate';
    headers.Connection = 'close';
    return headers;
  }

  /** TCP to the validated literal (or the proxy), then TLS for https. */
  private async connect(
    url: URL,
    ip: string | null,
    signal: AbortSignal,
  ): Promise<{ socket: Socket; absoluteForm: boolean }> {
    const isHttps = url.protocol === 'https:';
    const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
    const hostname = url.hostname.replace(/^\[|\]$/g, '');
    const servername = canonicalIp(hostname) === null ? hostname : undefined;
    const deadline = Date.now() + this.options.connectTimeoutMs;

    const settle = <S extends Socket>(
      socket: S,
      event: 'connect' | 'secureConnect',
      check?: () => void,
    ): Promise<S> =>
      new Promise<S>((resolve, reject) => {
        const timer = setTimeout(
          () => {
            socket.destroy();
            reject(new GuardedGetError('timeout', 'connect_timeout'));
          },
          Math.max(1, deadline - Date.now()),
        );
        const onAbort = (): void => {
          clearTimeout(timer);
          socket.destroy();
          reject(new GuardedGetError('timeout', 'timeout'));
        };
        if (signal.aborted) return onAbort();
        signal.addEventListener('abort', onAbort, { once: true });
        socket.once(event, () => {
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          try {
            check?.();
            resolve(socket);
          } catch (error) {
            socket.destroy();
            reject(
              error instanceof Error ? error : new GuardedGetError('connection_error', 'check'),
            );
          }
        });
        // Stays attached: a late socket error never becomes an unhandled 'error' event.
        socket.on('error', (error) => {
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          reject(error);
        });
      });

    const secure = (raw: Socket): Promise<tls.TLSSocket> =>
      settle(
        tls.connect({
          socket: raw,
          servername,
          minVersion: 'TLSv1.2',
          ALPNProtocols: ['http/1.1'],
          rejectUnauthorized: true,
          ...(this.ca ? { ca: this.ca } : {}),
          ...(servername === undefined
            ? {
                checkServerIdentity: (_h: string, cert: tls.PeerCertificate) =>
                  tls.checkServerIdentity(hostname, cert),
              }
            : {}),
        }),
        'secureConnect',
      );

    if (this.proxy === null) {
      const literal = ip as string;
      const dial = this.dialMap.get(dialKey(literal, port)) ?? { host: literal, port };
      const mapped = dial.host !== literal || dial.port !== port;
      const raw = net.connect({ host: dial.host, port: dial.port, lookup: literalOnlyLookup });
      await settle(raw, 'connect', () => {
        const remote = canonicalIp(raw.remoteAddress ?? '') ?? '';
        if (remote !== dial.host) {
          throw new GuardedGetError('connection_error', 'remote_address_mismatch');
        }
        // A dial-map target is the test's loopback port by design; the guard validated `literal`.
        if (!mapped) {
          const decision = this.options.guard.checkAddress(remote);
          if (!decision.allowed) throw this.blocked(decision.reason);
        }
      });
      if (!isHttps) return { socket: raw, absoluteForm: false };
      return { socket: await secure(raw), absoluteForm: false };
    }

    const proxy = this.proxy;
    const raw = net.connect({ host: proxy.host, port: proxy.port });
    await settle(raw, 'connect');
    if (!isHttps) return { socket: raw, absoluteForm: true };
    const authority = hostname.includes(':') ? `[${hostname}]:${port}` : `${hostname}:${port}`;
    await new Promise<void>((resolve, reject) => {
      const request = http.request({
        method: 'CONNECT',
        path: authority,
        headers: { Host: authority, 'Proxy-Authorization': proxy.authorization },
        agent: undefined,
        createConnection: () => raw,
        lookup: refusingLookup,
      });
      const timer = setTimeout(
        () => request.destroy(new GuardedGetError('timeout', 'proxy_connect_timeout')),
        Math.max(1, deadline - Date.now()),
      );
      request.once('connect', (response: IncomingMessage) => {
        clearTimeout(timer);
        if (response.statusCode === 200) return resolve();
        raw.destroy();
        if (response.statusCode === 403) {
          return reject(this.blocked(blockedReasonOf(response.headers[EGRESS_BLOCKED_HEADER])));
        }
        reject(new GuardedGetError('connection_error', `proxy_${response.statusCode ?? 0}`));
      });
      request.on('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      request.end();
    });
    return { socket: await secure(raw), absoluteForm: false };
  }
}

function blockedReasonOf(header: string | string[] | undefined): BlockedReason {
  const reason = String(header ?? '');
  return (BLOCKED_REASONS as readonly string[]).includes(reason)
    ? (reason as BlockedReason)
    : 'deny_list';
}

function flattenHeaders(res: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(res.headers)) {
    if (value === undefined) continue;
    out[name] = Array.isArray(value) ? value.join(', ') : value;
  }
  return out;
}
