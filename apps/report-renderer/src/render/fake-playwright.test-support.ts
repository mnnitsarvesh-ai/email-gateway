import { EventEmitter } from 'node:events';
import type { Browser, BrowserContextOptions, LaunchOptions, Route } from 'playwright-core';
import type { PdfOptions } from './chromium';
import { DOCUMENT_URL } from './contract';

/** A request the fake page issues through the context router. */
export interface FakeRequest {
  url: string;
  navigation: boolean;
}

export interface FakeRouteCall {
  url: string;
  navigation: boolean;
  action: 'fulfill' | 'abort';
  errorCode?: string | undefined;
  fulfil?: { status?: number; contentType?: string; body?: string | Buffer } | undefined;
}

/** Behaviour of the fake page. */
export interface FakeBehaviour {
  /** Requests issued after the document (sub-resources, navigations). */
  extraRequests?: FakeRequest[];
  /** Bytes `page.pdf` returns (default: a two-page minimal PDF). */
  pdf?: Buffer;
  /** `page.pdf` never resolves until the context closes. */
  hangPdf?: boolean;
  /** `page.goto` rejects. */
  gotoError?: Error;
}

/** A small, valid-looking two-page PDF (enough for the page counter and the `%PDF-` check). */
export function fakePdf(pages = 2): Buffer {
  const kids = Array.from({ length: pages }, (_, i) => `${i + 3} 0 R`).join(' ');
  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj',
    `2 0 obj\n<< /Type /Pages /Kids [${kids}] /Count ${pages} >>\nendobj`,
    ...Array.from(
      { length: pages },
      (_, i) => `${i + 3} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>\nendobj`,
    ),
  ];
  return Buffer.from(`%PDF-1.4\n${objects.join('\n')}\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n`);
}

export class FakePage {
  readonly calls: string[] = [];
  pdfOptions: PdfOptions | undefined;
  media: string | undefined;

  constructor(
    private readonly context: FakeContext,
    private readonly behaviour: FakeBehaviour,
  ) {}

  async goto(url: string, options: { waitUntil?: string; timeout?: number }): Promise<null> {
    this.calls.push(`goto:${url}:${options.waitUntil}`);
    if (this.behaviour.gotoError) throw this.behaviour.gotoError;
    await this.context.dispatch({ url, navigation: true });
    for (const request of this.behaviour.extraRequests ?? []) await this.context.dispatch(request);
    return null;
  }

  emulateMedia(options: { media: string }): Promise<void> {
    this.calls.push(`media:${options.media}`);
    this.media = options.media;
    return Promise.resolve();
  }

  pdf(options: PdfOptions): Promise<Buffer> {
    this.calls.push('pdf');
    this.pdfOptions = options;
    if (this.behaviour.hangPdf) {
      return new Promise((_, reject) => {
        this.context.onClose(() =>
          reject(new Error('Target page, context or browser has been closed')),
        );
      });
    }
    return Promise.resolve(this.behaviour.pdf ?? fakePdf());
  }
}

export class FakeContext {
  readonly routeCalls: FakeRouteCall[] = [];
  readonly pages: FakePage[] = [];
  closed = false;
  private handler: ((route: Route) => Promise<void>) | undefined;
  private closeListeners: Array<() => void> = [];

  constructor(
    readonly options: BrowserContextOptions,
    private readonly behaviour: FakeBehaviour,
  ) {}

  route(pattern: string, handler: (route: Route) => Promise<void>): Promise<void> {
    if (pattern !== '**/*') throw new Error(`unexpected pattern ${pattern}`);
    this.handler = handler;
    return Promise.resolve();
  }

  newPage(): Promise<FakePage> {
    const page = new FakePage(this, this.behaviour);
    this.pages.push(page);
    return Promise.resolve(page);
  }

  onClose(listener: () => void): void {
    if (this.closed) listener();
    else this.closeListeners.push(listener);
  }

  close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      for (const listener of this.closeListeners) listener();
      this.closeListeners = [];
    }
    return Promise.resolve();
  }

  async dispatch(request: FakeRequest): Promise<void> {
    if (!this.handler) throw new Error('no route handler');
    await this.handler(fakeRoute(request, this.routeCalls));
  }
}

/** A Playwright Route double recording what the router did. */
export function fakeRoute(request: FakeRequest, calls: FakeRouteCall[]): Route {
  const route = {
    request: () => ({
      url: () => request.url,
      isNavigationRequest: () => request.navigation,
    }),
    fulfill: (options: FakeRouteCall['fulfil']) => {
      calls.push({ ...request, action: 'fulfill', fulfil: options });
      return Promise.resolve();
    },
    abort: (errorCode?: string) => {
      calls.push({ ...request, action: 'abort', errorCode });
      return Promise.resolve();
    },
  };
  return route as unknown as Route;
}

export class FakeBrowser extends EventEmitter {
  closed = false;
  readonly contexts: FakeContext[] = [];
  behaviour: FakeBehaviour = {};

  version(): string {
    return '156.0.8078.4';
  }

  isConnected(): boolean {
    return !this.closed;
  }

  newContext(options: BrowserContextOptions): Promise<FakeContext> {
    const context = new FakeContext(options, this.behaviour);
    this.contexts.push(context);
    return Promise.resolve(context);
  }

  close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      this.emit('disconnected');
    }
    return Promise.resolve();
  }

  /** Simulates a Chromium crash. */
  crash(): void {
    this.closed = true;
    this.emit('disconnected');
  }
}

/** A launch function for BrowserPool recording launches; `sandbox: false` refuses the sandbox. */
export function fakeLauncher(options: { sandbox?: boolean; fail?: boolean } = {}) {
  const launches: LaunchOptions[] = [];
  const browsers: FakeBrowser[] = [];
  const launch = (o: LaunchOptions): Promise<Browser> => {
    launches.push(o);
    if (options.fail) return Promise.reject(new Error('Executable does not exist'));
    if (o.chromiumSandbox && options.sandbox === false)
      return Promise.reject(new Error('No usable sandbox!'));
    const browser = new FakeBrowser();
    browsers.push(browser);
    return Promise.resolve(browser as unknown as Browser);
  };
  return { launch, launches, browsers };
}

export const DOCUMENT = { url: DOCUMENT_URL, navigation: true } as const;
